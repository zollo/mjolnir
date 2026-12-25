"""The ACME protocol over HTTP. Every POST is a signed message (JWS); replies carry a nonce."""
from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.background import BackgroundTask

from mjolnir.api.routes import Db
from mjolnir.config import settings
from mjolnir.db import enter_tenant
from mjolnir.errors import MjolnirError, NotFound
from mjolnir.models import AcmeAccount, AcmeChallenge, AcmeEndpoint
from mjolnir.pki import jose
from mjolnir.services import access, acme
from mjolnir.services.acme import AcmeError

# Clients find everything through the directory, so the routes stay out of /docs.
router = APIRouter(prefix="/acme/{slug}/{name}", include_in_schema=False)

MAX_BODY = 128 * 1024
RENEWAL_CHECK_SECONDS = 6 * 3600


@dataclass
class Call:
    """A verified ACME request."""

    db: AsyncSession
    endpoint: AcmeEndpoint
    base: str
    url: str
    jws: jose.JWS
    account: AcmeAccount | None  # signed by a registered account...
    jwk: dict[str, str] | None  # ...or by a bare key

    @property
    def payload(self) -> dict[str, Any]:
        return self.jws.json()

    @property
    def kid(self) -> str:
        assert self.account is not None
        return f"{self.base}/acct/{self.account.id}"


Handler = Callable[[Call], Awaitable[Response]]


async def _open(db: AsyncSession, slug: str, name: str) -> tuple[AcmeEndpoint, str]:
    tenant = await access.tenant_by_slug(db, slug)
    await enter_tenant(db, tenant.id)
    endpoint = await acme.find_endpoint(db, name)
    if endpoint is None:
        raise NotFound("No such ACME endpoint")
    address = settings.acme_url or settings.public_url
    return endpoint, f"{address.rstrip('/')}/acme/{slug}/{name}"


async def _body(request: Request) -> bytes:
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY:
            raise AcmeError("malformed", "The request is too large", 413)
    return body


async def _verify(
    request: Request, db: AsyncSession, endpoint: AcmeEndpoint, base: str, signer: str
) -> Call:
    if request.headers.get("content-type", "").split(";")[0].strip() != "application/jose+json":
        raise AcmeError("malformed", "The content type must be application/jose+json", 415)
    jws = jose.JWS.parse(await _body(request))
    # The path the client signed must be the one it reached, under the public address.
    url = base + "/" + "/".join(request.url.path.split("/")[4:])
    if jws.header.get("url") != url:
        raise AcmeError("unauthorized", f"The signed url must be {url}", 403)
    has_jwk, has_kid = "jwk" in jws.header, "kid" in jws.header
    if has_jwk == has_kid:
        raise AcmeError("malformed", "Send either jwk or kid")
    account, jwk = None, None
    if has_jwk:
        if signer == "account":
            raise AcmeError("malformed", "Sign this with your account (kid)")
        key = jose.load_jwk(jws.header["jwk"])
        jwk = jose.to_jwk(key)
    else:
        if signer == "key":
            raise AcmeError("malformed", "Sign this with the key itself (jwk)")
        try:
            prefix, _, tail = str(jws.header["kid"]).rpartition("/")
            account_id = uuid.UUID(tail) if prefix == f"{base}/acct" else None
        except ValueError:
            account_id = None
        if account_id:
            account = await acme.find_account(db, endpoint, account_id=account_id)
        if account is None:
            raise AcmeError("accountDoesNotExist", "No such account")
        if account.status != "valid":
            raise AcmeError("unauthorized", f"This account is {account.status}", 403)
        key = jose.load_jwk(account.jwk)
    jws.verify(key)
    await acme.use_nonce(db, jws.header.get("nonce"))
    return Call(db, endpoint, base, url, jws, account, jwk)


async def _handle(
    request: Request, db: AsyncSession, slug: str, name: str, handler: Handler, signer="account"
) -> Response:
    endpoint, base = await _open(db, slug, name)
    tenant_id = endpoint.tenant_id
    try:
        response = await handler(await _verify(request, db, endpoint, base, signer))
    except (AcmeError, jose.BadJWS, MjolnirError) as exc:
        await db.rollback()
        if isinstance(exc, jose.BadAlgorithm):
            exc = AcmeError("badSignatureAlgorithm", str(exc), algorithms=jose.ALGORITHMS)
        elif isinstance(exc, jose.BadKey):
            exc = AcmeError("badPublicKey", str(exc))
        elif isinstance(exc, jose.BadJWS):
            exc = AcmeError("malformed", str(exc))
        elif isinstance(exc, MjolnirError):
            exc = AcmeError("malformed", exc.detail, exc.status_code)
        response = JSONResponse(
            exc.problem(), status_code=exc.status, media_type="application/problem+json"
        )
    response.headers["Replay-Nonce"] = await acme.new_nonce(db, tenant_id)
    response.headers["Cache-Control"] = "no-store"
    response.headers.append("Link", f'<{base}/directory>;rel="index"')
    return response


# ── Documents ───────────────────────────────────────────────────────────


def _account_json(call: Call, account: AcmeAccount) -> dict[str, Any]:
    return {
        "status": account.status,
        "contact": account.contact,
        "orders": f"{call.base}/acct/{account.id}/orders",
    }


async def _order_response(call: Call, order, status_code: int = 200) -> Response:
    url = f"{call.base}/order/{order.id}"
    body: dict[str, Any] = {
        "status": acme.order_status(order),
        "expires": order.expires_at.isoformat(),
        "identifiers": order.identifiers,
        "authorizations": [
            f"{call.base}/authz/{a.id}" for a in await acme.authorizations(call.db, order)
        ],
        "finalize": f"{url}/finalize",
    }
    if order.error:
        body["error"] = order.error
    if order.certificate_id:
        body["certificate"] = f"{call.base}/cert/{order.certificate_id}"
    return JSONResponse(body, status_code=status_code, headers={"Location": url})


def _challenge_json(call: Call, challenge: AcmeChallenge) -> dict[str, Any]:
    body: dict[str, Any] = {
        "type": challenge.kind,
        "url": f"{call.base}/chall/{challenge.id}",
        "token": challenge.token,
        "status": challenge.status,
    }
    if challenge.validated_at:
        body["validated"] = challenge.validated_at.isoformat()
    if challenge.error:
        body["error"] = challenge.error
    return body


# ── Unsigned requests ───────────────────────────────────────────────────


@router.get("/directory")
async def directory(slug: str, name: str, db: Db) -> dict[str, Any]:
    endpoint, base = await _open(db, slug, name)
    return {
        "newNonce": f"{base}/new-nonce",
        "newAccount": f"{base}/new-account",
        "newOrder": f"{base}/new-order",
        "revokeCert": f"{base}/revoke-cert",
        "keyChange": f"{base}/key-change",
        "renewalInfo": f"{base}/renewal-info",
        "meta": {"externalAccountRequired": endpoint.access_key_required},
    }


@router.api_route("/new-nonce", methods=["GET", "HEAD"])
async def new_nonce(slug: str, name: str, request: Request, db: Db) -> Response:
    endpoint, base = await _open(db, slug, name)
    return Response(
        status_code=200 if request.method == "HEAD" else 204,
        headers={
            "Replay-Nonce": await acme.new_nonce(db, endpoint.tenant_id),
            "Cache-Control": "no-store",
            "Link": f'<{base}/directory>;rel="index"',
        },
    )


@router.get("/renewal-info/{cert_id}")
async def renewal_info(slug: str, name: str, cert_id: str, db: Db) -> Response:
    endpoint, _ = await _open(db, slug, name)
    try:
        start, end = await acme.renewal_window(db, endpoint, cert_id)
    except AcmeError as exc:
        return JSONResponse(exc.problem(), exc.status, media_type="application/problem+json")
    return JSONResponse(
        {"suggestedWindow": {"start": start.isoformat(), "end": end.isoformat()}},
        headers={"Retry-After": str(RENEWAL_CHECK_SECONDS)},
    )


# ── Signed requests ─────────────────────────────────────────────────────


@router.post("/new-account")
async def new_account(slug: str, name: str, request: Request, db: Db) -> Response:
    async def run(call: Call) -> Response:
        account, created = await acme.register(
            call.db, call.endpoint, call.jwk, call.payload, call.url
        )
        return JSONResponse(
            _account_json(call, account),
            status_code=201 if created else 200,
            headers={"Location": f"{call.base}/acct/{account.id}"},
        )

    return await _handle(request, db, slug, name, run, signer="key")


@router.post("/acct/{account_id}")
async def account(
    slug: str, name: str, account_id: uuid.UUID, request: Request, db: Db
) -> Response:
    async def run(call: Call) -> Response:
        if call.account.id != account_id:
            raise AcmeError("unauthorized", "That is not your account", 403)
        if call.jws.payload:
            await acme.update_account(call.db, call.endpoint, call.account, call.payload)
        return JSONResponse(_account_json(call, call.account))

    return await _handle(request, db, slug, name, run)


@router.post("/acct/{account_id}/orders")
async def account_orders(
    slug: str, name: str, account_id: uuid.UUID, request: Request, db: Db
) -> Response:
    async def run(call: Call) -> Response:
        if call.account.id != account_id:
            raise AcmeError("unauthorized", "That is not your account", 403)
        orders = await acme.list_orders(call.db, call.account)
        return JSONResponse({"orders": [f"{call.base}/order/{o}" for o in orders]})

    return await _handle(request, db, slug, name, run)


@router.post("/key-change")
async def key_change(slug: str, name: str, request: Request, db: Db) -> Response:
    async def run(call: Call) -> Response:
        await acme.change_key(
            call.db, call.endpoint, call.account, call.payload, call.url, call.kid
        )
        return JSONResponse(_account_json(call, call.account), headers={"Location": call.kid})

    return await _handle(request, db, slug, name, run)


@router.post("/new-order")
async def new_order(slug: str, name: str, request: Request, db: Db) -> Response:
    async def run(call: Call) -> Response:
        order = await acme.create_order(call.db, call.endpoint, call.account, call.payload)
        return await _order_response(call, order, 201)

    return await _handle(request, db, slug, name, run)


@router.post("/order/{order_id}")
async def order(slug: str, name: str, order_id: uuid.UUID, request: Request, db: Db) -> Response:
    async def run(call: Call) -> Response:
        return await _order_response(call, await acme.get_order(call.db, call.account, order_id))

    return await _handle(request, db, slug, name, run)


@router.post("/order/{order_id}/finalize")
async def finalize(
    slug: str, name: str, order_id: uuid.UUID, request: Request, db: Db
) -> Response:
    async def run(call: Call) -> Response:
        order = await acme.finalize(call.db, call.endpoint, call.account, order_id, call.payload)
        return await _order_response(call, order)

    return await _handle(request, db, slug, name, run)


@router.post("/authz/{authorization_id}")
async def authorization(
    slug: str, name: str, authorization_id: uuid.UUID, request: Request, db: Db
) -> Response:
    async def run(call: Call) -> Response:
        if call.jws.payload and call.payload.get("status") == "deactivated":
            await acme.deactivate_authorization(call.db, call.account, authorization_id)
        found, order, challenges = await acme.get_authorization(
            call.db, call.account, authorization_id
        )
        expired = found.status == "pending" and acme.order_status(order) == "invalid"
        body: dict[str, Any] = {
            "identifier": {"type": found.kind, "value": found.name},
            "status": "invalid" if expired else found.status,
            "expires": order.expires_at.isoformat(),
            "challenges": [_challenge_json(call, c) for c in challenges],
        }
        if found.wildcard:
            body["wildcard"] = True
        return JSONResponse(body)

    return await _handle(request, db, slug, name, run)


@router.post("/chall/{challenge_id}")
async def challenge(
    slug: str, name: str, challenge_id: uuid.UUID, request: Request, db: Db
) -> Response:
    async def run(call: Call) -> Response:
        # An empty payload only reads the challenge; "{}" says it is ready to be checked.
        found, start = await acme.start_challenge(
            call.db, call.account, challenge_id, begin=call.jws.payload != b""
        )
        response = JSONResponse(_challenge_json(call, found))
        response.headers.append("Link", f'<{call.base}/authz/{found.authorization_id}>;rel="up"')
        if start:
            response.background = BackgroundTask(
                acme.run_challenge, call.endpoint.tenant_id, found.id
            )
        return response

    return await _handle(request, db, slug, name, run)


@router.post("/cert/{certificate_id}")
async def certificate(
    slug: str, name: str, certificate_id: uuid.UUID, request: Request, db: Db
) -> Response:
    async def run(call: Call) -> Response:
        pem = await acme.download(call.db, call.account, certificate_id)
        return Response(pem, media_type="application/pem-certificate-chain")

    return await _handle(request, db, slug, name, run)


@router.post("/revoke-cert")
async def revoke_cert(slug: str, name: str, request: Request, db: Db) -> Response:
    async def run(call: Call) -> Response:
        await acme.revoke(call.db, call.endpoint, call.account, call.jwk, call.payload)
        return Response(status_code=200)

    return await _handle(request, db, slug, name, run, signer="any")
