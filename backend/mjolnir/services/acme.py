"""ACME (RFC 8555, 8737, 8738, 9773): accounts, orders, authorizations and renewal hints."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from zollo_platform.secretbox import SecretBox

from mjolnir.config import settings
from mjolnir.db import database, enter_tenant
from mjolnir.errors import Conflict, Invalid, NotFound
from mjolnir.models import (
    AcmeAccessKey,
    AcmeAccount,
    AcmeAuthorization,
    AcmeChallenge,
    AcmeEndpoint,
    AcmeNonce,
    AcmeOrder,
    Certificate,
)
from mjolnir.pki import constraints, jose
from mjolnir.pki.templates import MAX_NAMES, Refused, TemplateSpec
from mjolnir.services import audit, authority, templates, validation
from mjolnir.services.access import Caller

log = logging.getLogger(__name__)

NONCE_LIFETIME = timedelta(hours=1)
ORDER_LIFETIME = timedelta(days=7)
MAX_OPEN_ORDERS = 300
# Waits before each try of a challenge: DNS records and web servers can lag a little.
ATTEMPTS = (0, 2, 5, 10)
# A check still "processing" after this long lost its worker, and may be started again.
STALLED = timedelta(minutes=2)

_box = SecretBox(settings.key_passphrase, context="mjolnir-acme-access-key")

_REASONS = {
    0: x509.ReasonFlags.unspecified,
    1: x509.ReasonFlags.key_compromise,
    3: x509.ReasonFlags.affiliation_changed,
    4: x509.ReasonFlags.superseded,
    5: x509.ReasonFlags.cessation_of_operation,
    9: x509.ReasonFlags.privilege_withdrawn,
}


class AcmeError(Exception):
    """An error the ACME client gets as a problem document."""

    def __init__(self, kind: str, detail: str, status: int = 400, **extra: Any) -> None:
        super().__init__(detail)
        self.kind, self.detail, self.status, self.extra = kind, detail, status, extra

    def problem(self) -> dict[str, Any]:
        return problem(self.kind, self.detail) | {"status": self.status} | self.extra


def problem(kind: str, detail: str) -> dict[str, Any]:
    return {"type": f"urn:ietf:params:acme:error:{kind}", "detail": detail}


def _now() -> datetime:
    return datetime.now(UTC)


# ── Managing endpoints (tenant admins) ──────────────────────────────────


async def create_endpoint(
    db: AsyncSession,
    caller: Caller,
    name: str,
    ca_id: uuid.UUID,
    template_id: uuid.UUID,
    access_key_required: bool,
) -> AcmeEndpoint:
    ca = await authority.get(db, ca_id)
    if ca.parent_id is None:
        raise Invalid("A root CA only signs other CAs. Choose an intermediate CA")
    authority.require_key(ca)
    await templates.get(db, template_id)
    endpoint = AcmeEndpoint(
        tenant_id=caller.tenant_id,
        name=name,
        ca_id=ca_id,
        template_id=template_id,
        access_key_required=access_key_required,
        enabled=True,
    )
    db.add(endpoint)
    try:
        await db.flush()
    except IntegrityError:
        raise Conflict(f"An ACME endpoint called {name} already exists") from None
    await audit.record(
        db, caller.tenant_id, caller.actor, "acme.endpoint_created", endpoint.id,
        name=name, ca_id=str(ca_id), template_id=str(template_id),
        access_key_required=access_key_required,
    )
    await db.commit()
    return endpoint


async def list_endpoints(db: AsyncSession) -> list[AcmeEndpoint]:
    return list(await db.scalars(select(AcmeEndpoint).order_by(AcmeEndpoint.name)))


async def _endpoint(db: AsyncSession, endpoint_id: uuid.UUID, lock: bool = False) -> AcmeEndpoint:
    query = select(AcmeEndpoint).where(AcmeEndpoint.id == endpoint_id)
    endpoint = await db.scalar(query.with_for_update() if lock else query)
    if endpoint is None:
        raise NotFound("No such ACME endpoint")
    return endpoint


async def update_endpoint(
    db: AsyncSession,
    caller: Caller,
    endpoint_id: uuid.UUID,
    *,
    enabled: bool,
    access_key_required: bool,
) -> AcmeEndpoint:
    endpoint = await _endpoint(db, endpoint_id, lock=True)
    endpoint.enabled, endpoint.access_key_required = enabled, access_key_required
    await db.flush()
    await audit.record(
        db, caller.tenant_id, caller.actor, "acme.endpoint_updated", endpoint.id,
        name=endpoint.name, enabled=enabled, access_key_required=access_key_required,
    )
    await db.commit()
    return endpoint


async def create_access_key(
    db: AsyncSession, caller: Caller, endpoint_id: uuid.UUID, name: str
) -> tuple[AcmeAccessKey, str]:
    """A one-time key that lets one ACME client register; its secret is only available here."""
    await _endpoint(db, endpoint_id)
    secret = jose.b64encode(secrets.token_bytes(32))
    key = AcmeAccessKey(
        tenant_id=caller.tenant_id,
        endpoint_id=endpoint_id,
        name=name,
        secret=_box.encrypt(secret),
    )
    db.add(key)
    await db.flush()
    await audit.record(
        db, caller.tenant_id, caller.actor, "acme.access_key_created", key.id,
        name=name, endpoint_id=str(endpoint_id),
    )
    await db.commit()
    return key, secret


async def list_access_keys(db: AsyncSession, endpoint_id: uuid.UUID) -> list[AcmeAccessKey]:
    await _endpoint(db, endpoint_id)
    return list(
        await db.scalars(
            select(AcmeAccessKey)
            .where(AcmeAccessKey.endpoint_id == endpoint_id)
            .order_by(AcmeAccessKey.created_at)
        )
    )


async def revoke_access_key(db: AsyncSession, caller: Caller, key_id: uuid.UUID) -> None:
    """Revoke the key and shut out the account it admitted. Certificates are not touched."""
    key = await db.scalar(
        select(AcmeAccessKey).where(AcmeAccessKey.id == key_id).with_for_update()
    )
    if key is None:
        raise NotFound("No such access key")
    if key.revoked_at is None:
        key.revoked_at, key.secret = _now(), None
        if key.account_id is not None:
            await db.execute(
                update(AcmeAccount)
                .where(AcmeAccount.id == key.account_id)
                .values(status="revoked")
            )
        await db.flush()
        await audit.record(
            db, caller.tenant_id, caller.actor, "acme.access_key_revoked", key.id,
            name=key.name, account_id=str(key.account_id) if key.account_id else None,
        )
    await db.commit()


# ── Nonces ──────────────────────────────────────────────────────────────


async def new_nonce(db: AsyncSession, tenant_id: uuid.UUID) -> str:
    nonce = secrets.token_urlsafe(32)
    now = _now()
    await db.execute(delete(AcmeNonce).where(AcmeNonce.expires_at < now))
    db.add(AcmeNonce(nonce=nonce, tenant_id=tenant_id, expires_at=now + NONCE_LIFETIME))
    await db.commit()
    return nonce


async def use_nonce(db: AsyncSession, nonce: Any) -> None:
    """Spend a nonce for good, even if the request then fails."""
    used = None
    if isinstance(nonce, str):
        used = await db.scalar(
            delete(AcmeNonce)
            .where(AcmeNonce.nonce == nonce, AcmeNonce.expires_at > _now())
            .returning(AcmeNonce.nonce)
        )
    await db.commit()
    if used is None:
        raise AcmeError("badNonce", "The nonce is unknown, used or expired")


# ── Accounts ────────────────────────────────────────────────────────────


async def find_endpoint(db: AsyncSession, name: str) -> AcmeEndpoint | None:
    return await db.scalar(
        select(AcmeEndpoint).where(AcmeEndpoint.name == name, AcmeEndpoint.enabled)
    )


async def find_account(
    db: AsyncSession, endpoint: AcmeEndpoint, *, account_id=None, thumbprint=None
) -> AcmeAccount | None:
    query = select(AcmeAccount).where(AcmeAccount.endpoint_id == endpoint.id)
    if account_id is not None:
        query = query.where(AcmeAccount.id == account_id)
    else:
        query = query.where(AcmeAccount.thumbprint == thumbprint)
    return await db.scalar(query)


def _actor(endpoint: AcmeEndpoint, account_id: uuid.UUID) -> Caller:
    return Caller(account_id, endpoint.name, frozenset(), endpoint.tenant_id, kind="acme")


def _contact(payload: dict[str, Any]) -> list[str]:
    contact = payload.get("contact") or []
    if not isinstance(contact, list) or len(contact) > 10:
        raise AcmeError("malformed", "contact must be a short list")
    for entry in contact:
        if not isinstance(entry, str) or len(entry) > 320 or not entry.isprintable():
            raise AcmeError("invalidContact", "A contact is not valid")
        if not entry.startswith("mailto:"):
            raise AcmeError("unsupportedContact", "Only mailto: contacts are supported")
    return contact


async def _check_access_key(
    db: AsyncSession, endpoint: AcmeEndpoint, binding: Any, jwk: dict[str, str], url: str
) -> AcmeAccessKey:
    """RFC 8555 section 7.3.4. Returns the key, locked."""
    refused = AcmeError("unauthorized", "The access key (EAB) is not valid", 403)
    jws = jose.JWS.parse(binding)
    try:
        key_id = uuid.UUID(str(jws.header.get("kid")))
    except ValueError:
        raise refused from None
    key = await db.scalar(
        select(AcmeAccessKey)
        .where(AcmeAccessKey.id == key_id, AcmeAccessKey.endpoint_id == endpoint.id)
        .with_for_update()
    )
    secret = _box.decrypt(key.secret) if key else None
    if key is None or secret is None or key.revoked_at or key.account_id:
        raise refused
    try:
        jws.verify_hmac(jose.b64decode(secret))
        bound = jose.to_jwk(jose.load_jwk(jws.json()))
    except jose.BadJWS:
        raise refused from None
    if jws.header.get("url") != url or "nonce" in jws.header or bound != jwk:
        raise refused
    return key


async def register(
    db: AsyncSession, endpoint: AcmeEndpoint, jwk: dict[str, str], payload: dict, url: str
) -> tuple[AcmeAccount, bool]:
    """Find or create the account for a key; the bool says if it is new."""
    thumbprint = jose.thumbprint(jwk)
    existing = await find_account(db, endpoint, thumbprint=thumbprint)
    if existing is not None:
        if existing.status != "valid":
            raise AcmeError("unauthorized", f"This account is {existing.status}", 403)
        return existing, False
    if payload.get("onlyReturnExisting"):
        raise AcmeError("accountDoesNotExist", "There is no account with this key")
    contact = _contact(payload)
    key = None
    binding = payload.get("externalAccountBinding")
    if binding is not None:
        key = await _check_access_key(db, endpoint, binding, jwk, url)
    elif endpoint.access_key_required:
        raise AcmeError(
            "externalAccountRequired", "This server needs an access key (EAB) to register", 403
        )
    account = AcmeAccount(
        tenant_id=endpoint.tenant_id,
        endpoint_id=endpoint.id,
        jwk=jwk,
        thumbprint=thumbprint,
        contact=contact,
        status="valid",
    )
    db.add(account)
    try:
        await db.flush()
    except IntegrityError:
        raise AcmeError("malformed", "This account is already being created", 409) from None
    if key is not None:
        key.account_id, key.secret = account.id, None
        await db.flush()
    await audit.record(
        db, endpoint.tenant_id, _actor(endpoint, account.id).actor, "acme.account_created",
        account.id, thumbprint=thumbprint, access_key_id=str(key.id) if key else None,
    )
    await db.commit()
    return account, True


async def update_account(
    db: AsyncSession, endpoint: AcmeEndpoint, account: AcmeAccount, payload: dict
) -> None:
    if payload.get("status") == "deactivated":
        account.status = "deactivated"
        await db.flush()
        await audit.record(
            db, endpoint.tenant_id, _actor(endpoint, account.id).actor,
            "acme.account_deactivated", account.id,
        )
    elif "contact" in payload:
        account.contact = _contact(payload)
    await db.commit()


async def change_key(
    db: AsyncSession, endpoint: AcmeEndpoint, account: AcmeAccount, inner: Any, url: str, kid: str
) -> None:
    """RFC 8555 section 7.3.5: the inner message is signed by the new key."""
    jws = jose.JWS.parse(inner)
    key = jose.load_jwk(jws.header.get("jwk"))
    jws.verify(key)
    payload = jws.json()
    old = jose.to_jwk(jose.load_jwk(payload.get("oldKey")))
    if jws.header.get("url") != url or payload.get("account") != kid or old != account.jwk:
        raise AcmeError("malformed", "The key change does not match this account")
    jwk = jose.to_jwk(key)
    thumbprint = jose.thumbprint(jwk)
    if await find_account(db, endpoint, thumbprint=thumbprint) is not None:
        raise AcmeError("malformed", "The new key already belongs to an account", 409)
    account.jwk, account.thumbprint = jwk, thumbprint
    try:
        await db.flush()
    except IntegrityError:
        raise AcmeError("malformed", "The new key already belongs to an account", 409) from None
    await audit.record(
        db, endpoint.tenant_id, _actor(endpoint, account.id).actor, "acme.key_changed",
        account.id, thumbprint=thumbprint,
    )
    await db.commit()


# ── Orders ──────────────────────────────────────────────────────────────


def _identifiers(
    spec: TemplateSpec, chain: list[x509.Certificate], requested: Any
) -> list[dict[str, str]]:
    if not isinstance(requested, list) or not 1 <= len(requested) <= MAX_NAMES:
        raise AcmeError("malformed", f"An order needs 1 to {MAX_NAMES} identifiers")
    out = []
    for item in requested:
        if not isinstance(item, dict) or not isinstance(item.get("value"), str):
            raise AcmeError("malformed", "An identifier needs a type and a value")
        kind, value = item.get("type"), item["value"]
        try:
            if kind == "dns":
                name: x509.GeneralName = x509.DNSName(value)
            elif kind == "ip":
                name = x509.IPAddress(ipaddress.ip_address(value))
            else:
                raise AcmeError("unsupportedIdentifier", "Only dns and ip are supported")
            checked = spec.check(name)
            constraints.check(chain, x509.Name([]), [checked])
        except (Refused, ValueError) as exc:
            detail = str(exc) if isinstance(exc, Refused) else f"{value!r} is not valid"
            raise AcmeError("rejectedIdentifier", detail, 403) from exc
        entry = {"type": kind, "value": str(checked.value)}
        if entry not in out:
            out.append(entry)
    return out


async def _find_replaced(
    db: AsyncSession, endpoint: AcmeEndpoint, cert_id: Any, identifiers: list[dict[str, str]]
) -> uuid.UUID:
    row = await find_by_cert_id(db, endpoint, cert_id)
    if row is None or not {i["value"] for i in identifiers} & set(row.names):
        raise AcmeError("malformed", "replaces does not name a certificate this order can renew")
    done = await db.scalar(
        select(AcmeOrder.id).where(
            AcmeOrder.replaces_id == row.id, AcmeOrder.status == "valid"
        ).limit(1)
    )
    if done is not None:
        raise AcmeError("alreadyReplaced", "That certificate has already been replaced", 409)
    return row.id


async def create_order(
    db: AsyncSession, endpoint: AcmeEndpoint, account: AcmeAccount, payload: dict
) -> AcmeOrder:
    if payload.get("notBefore") or payload.get("notAfter"):
        raise AcmeError("malformed", "Lifetimes are set by the server; leave out notBefore/After")
    template = await templates.get(db, endpoint.template_id)
    spec = TemplateSpec.model_validate(template.spec)
    ca = await authority.get(db, endpoint.ca_id)
    chain = await authority.chain_certificates(db, ca)
    identifiers = _identifiers(spec, chain, payload.get("identifiers"))
    replaces_id = None
    if payload.get("replaces") is not None:
        replaces_id = await _find_replaced(db, endpoint, payload["replaces"], identifiers)
    open_orders = await db.scalar(
        select(func.count()).select_from(AcmeOrder).where(
            AcmeOrder.account_id == account.id,
            AcmeOrder.status.in_(("pending", "ready")),
            AcmeOrder.expires_at > _now(),
        )
    )
    if open_orders >= MAX_OPEN_ORDERS:
        raise AcmeError("rateLimited", "This account has too many unfinished orders", 429)
    order = AcmeOrder(
        tenant_id=endpoint.tenant_id,
        account_id=account.id,
        status="pending",
        identifiers=identifiers,
        expires_at=_now().replace(microsecond=0) + ORDER_LIFETIME,
        replaces_id=replaces_id,
    )
    db.add(order)
    await db.flush()
    for identifier in identifiers:
        wildcard = identifier["value"].startswith("*.")
        authorization = AcmeAuthorization(
            tenant_id=endpoint.tenant_id,
            order_id=order.id,
            kind=identifier["type"],
            name=identifier["value"].removeprefix("*."),
            wildcard=wildcard,
            status="pending",
        )
        db.add(authorization)
        await db.flush()
        if wildcard:
            kinds = ["dns-01"]
        elif identifier["type"] == "ip":
            kinds = ["http-01", "tls-alpn-01"]
        else:
            kinds = ["http-01", "dns-01", "tls-alpn-01"]
        for kind in kinds:
            db.add(
                AcmeChallenge(
                    tenant_id=endpoint.tenant_id,
                    authorization_id=authorization.id,
                    kind=kind,
                    token=secrets.token_urlsafe(32),
                    status="pending",
                )
            )
    await db.commit()
    return order


def order_status(order: AcmeOrder) -> str:
    if order.status in ("pending", "ready") and order.expires_at <= _now():
        return "invalid"
    return order.status


async def get_order(
    db: AsyncSession, account: AcmeAccount, order_id: uuid.UUID, *, lock: bool = False
) -> AcmeOrder:
    query = select(AcmeOrder).where(AcmeOrder.id == order_id, AcmeOrder.account_id == account.id)
    if lock:
        query = query.with_for_update().execution_options(populate_existing=True)
    order = await db.scalar(query)
    if order is None:
        raise AcmeError("malformed", "No such order", 404)
    return order


async def list_orders(db: AsyncSession, account: AcmeAccount) -> list[uuid.UUID]:
    """Open orders, newest first (finished ones may be left out)."""
    return list(
        await db.scalars(
            select(AcmeOrder.id)
            .where(
                AcmeOrder.account_id == account.id,
                AcmeOrder.status.in_(("pending", "ready")),
                AcmeOrder.expires_at > _now(),
            )
            .order_by(AcmeOrder.created_at.desc())
            .limit(MAX_OPEN_ORDERS)
        )
    )


async def authorizations(db: AsyncSession, order: AcmeOrder) -> list[AcmeAuthorization]:
    return list(
        await db.scalars(
            select(AcmeAuthorization)
            .where(AcmeAuthorization.order_id == order.id)
            .order_by(AcmeAuthorization.name, AcmeAuthorization.wildcard)
        )
    )


async def get_authorization(
    db: AsyncSession, account: AcmeAccount, authorization_id: uuid.UUID
) -> tuple[AcmeAuthorization, AcmeOrder, list[AcmeChallenge]]:
    authorization = await db.scalar(
        select(AcmeAuthorization).where(AcmeAuthorization.id == authorization_id)
    )
    if authorization is None:
        raise AcmeError("malformed", "No such authorization", 404)
    order = await get_order(db, account, authorization.order_id)
    challenges = await db.scalars(
        select(AcmeChallenge)
        .where(AcmeChallenge.authorization_id == authorization.id)
        .order_by(AcmeChallenge.kind)
    )
    return authorization, order, list(challenges)


async def deactivate_authorization(
    db: AsyncSession, account: AcmeAccount, authorization_id: uuid.UUID
) -> None:
    authorization, order, _ = await get_authorization(db, account, authorization_id)
    order = await get_order(db, account, order.id, lock=True)
    await db.refresh(authorization)
    if authorization.status in ("pending", "valid"):
        authorization.status = "deactivated"
        if order.status in ("pending", "ready"):
            order.status = "invalid"
    await db.commit()


# ── Challenges ──────────────────────────────────────────────────────────


async def start_challenge(
    db: AsyncSession, account: AcmeAccount, challenge_id: uuid.UUID, *, begin: bool
) -> tuple[AcmeChallenge, bool]:
    """With `begin`, mark a challenge as being checked. The bool says whether the caller
    must now run the check."""
    challenge = await db.scalar(
        select(AcmeChallenge).where(AcmeChallenge.id == challenge_id).with_for_update()
    )
    if challenge is None:
        raise AcmeError("malformed", "No such challenge", 404)
    authorization, order, _ = await get_authorization(db, account, challenge.authorization_id)
    now = _now()
    waiting = challenge.status == "pending" or (
        challenge.status == "processing" and challenge.started_at < now - STALLED
    )
    open_ = authorization.status == "pending" and order_status(order) == "pending"
    start = begin and waiting and open_
    if start:
        challenge.status, challenge.started_at = "processing", now
    await db.commit()
    return challenge, start


async def run_challenge(tenant_id: uuid.UUID, challenge_id: uuid.UUID) -> None:
    """Background job: check a challenge, then settle its authorization and order."""
    try:
        async with database.sessions() as db:
            await enter_tenant(db, tenant_id)
            challenge = await db.get_one(AcmeChallenge, challenge_id)
            authorization = await db.get_one(AcmeAuthorization, challenge.authorization_id)
            order = await db.get_one(AcmeOrder, authorization.order_id)
            account = await db.get_one(AcmeAccount, order.account_id)
            key_authorization = f"{challenge.token}.{account.thumbprint}"
            await db.commit()  # don't hold a connection while waiting on the network

            failure = None
            for wait in ATTEMPTS:
                await asyncio.sleep(wait)
                try:
                    await validation.check(
                        challenge.kind, authorization.name, challenge.token, key_authorization
                    )
                    failure = None
                    break
                except validation.Failed as exc:
                    failure = exc
            await _settle(db, order.id, challenge_id, failure)
    except Exception:
        # Left "processing": the client can ask again once it counts as stalled.
        log.exception("ACME challenge %s could not be checked", challenge_id)


async def _settle(
    db: AsyncSession,
    order_id: uuid.UUID,
    challenge_id: uuid.UUID,
    failure: validation.Failed | None,
) -> None:
    # The order's lock makes "were all the others valid?" safe between parallel checks.
    fresh = {"with_for_update": True, "populate_existing": True}
    order = await db.get_one(AcmeOrder, order_id, **fresh)
    challenge = await db.get_one(AcmeChallenge, challenge_id, **fresh)
    authorization = await db.get_one(AcmeAuthorization, challenge.authorization_id, **fresh)
    if challenge.status != "processing" or authorization.status != "pending":
        await db.rollback()
        return
    details = {
        "name": authorization.name, "challenge": challenge.kind, "order_id": str(order.id)
    }
    if failure is not None:
        challenge.status = authorization.status = "invalid"
        challenge.error = problem(failure.kind, failure.detail)
        if order.status == "pending":
            order.status, order.error = "invalid", challenge.error
        action, details["error"] = "acme.name_check_failed", failure.detail
    else:
        challenge.status = authorization.status = "valid"
        challenge.validated_at = _now()
        await db.flush()
        if order.status == "pending" and all(
            a.status == "valid" for a in await authorizations(db, order)
        ):
            order.status = "ready"
        action = "acme.name_checked"
    await db.flush()
    account = await db.get_one(AcmeAccount, order.account_id)
    endpoint = await db.get_one(AcmeEndpoint, account.endpoint_id)
    await audit.record(
        db, order.tenant_id, _actor(endpoint, account.id).actor, action, authorization.id, **details
    )
    await db.commit()


# ── Issuing ─────────────────────────────────────────────────────────────


def _check_csr(der: bytes, order: AcmeOrder, account: AcmeAccount) -> str:
    """The CSR must ask for exactly the names that were proven. Returns it as PEM."""
    try:
        csr = x509.load_der_x509_csr(der)
        public_key = csr.public_key()
        try:
            san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        except x509.ExtensionNotFound:
            san = []
        common_names = [
            str(a.value).lower() for a in csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        ]
        pem = csr.public_bytes(Encoding.PEM).decode()
    except Exception as exc:
        raise AcmeError("badCSR", "The CSR could not be read") from exc
    requested = set()
    for name in san:
        if isinstance(name, x509.DNSName):
            requested.add(("dns", name.value.lower()))
        elif isinstance(name, x509.IPAddress):
            requested.add(("ip", str(name.value)))
        else:
            raise AcmeError("badCSR", "The CSR has names that are not in the order")
    proven = {(i["type"], i["value"]) for i in order.identifiers}
    if requested != proven or not set(common_names) <= {value for _, value in proven}:
        raise AcmeError("badCSR", "The CSR's names are not the ones in the order")
    form = (Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    if public_key.public_bytes(*form) == jose.load_jwk(account.jwk).public_bytes(*form):
        raise AcmeError("badCSR", "The certificate needs a different key than the account")
    return pem


async def finalize(
    db: AsyncSession,
    endpoint: AcmeEndpoint,
    account: AcmeAccount,
    order_id: uuid.UUID,
    payload: dict,
) -> AcmeOrder:
    # Locked until the certificate is saved, so an order never yields two certificates.
    order = await get_order(db, account, order_id, lock=True)
    if order_status(order) != "ready":
        raise AcmeError("orderNotReady", f"The order is {order_status(order)}", 403)
    csr = _check_csr(jose.b64decode(payload.get("csr")), order, account)

    def complete(certificate: Certificate) -> None:
        order.status, order.certificate_id = "valid", certificate.id

    try:
        await authority.issue(
            db,
            _actor(endpoint, account.id),
            endpoint.ca_id,
            endpoint.template_id,
            csr,
            on_issued=complete,
        )
    except Invalid as exc:
        raise AcmeError("badCSR", exc.detail) from exc
    except Conflict as exc:
        raise AcmeError("serverInternal", exc.detail, 503) from exc
    return order


async def download(
    db: AsyncSession, account: AcmeAccount, certificate_id: uuid.UUID
) -> str:
    """The certificate and its intermediates, for the account that ordered it."""
    row = await db.scalar(
        select(Certificate)
        .join(AcmeOrder, AcmeOrder.certificate_id == Certificate.id)
        .where(Certificate.id == certificate_id, AcmeOrder.account_id == account.id)
    )
    if row is None:
        raise AcmeError("malformed", "No such certificate", 404)
    ca = await authority.get(db, row.ca_id)
    return authority.to_pem(row.certificate) + await authority.chain_pem(db, ca)


# ── Revocation and renewal hints ────────────────────────────────────────


async def _may_revoke(db: AsyncSession, account: AcmeAccount, row: Certificate) -> bool:
    """The account that ordered it, or one that currently holds proof for every name."""
    if await db.scalar(
        select(AcmeOrder.id).where(
            AcmeOrder.certificate_id == row.id, AcmeOrder.account_id == account.id
        ).limit(1)
    ):
        return True
    held = await db.execute(
        select(AcmeAuthorization.name, AcmeAuthorization.wildcard)
        .join(AcmeOrder, AcmeOrder.id == AcmeAuthorization.order_id)
        .where(
            AcmeOrder.account_id == account.id,
            AcmeAuthorization.status == "valid",
            AcmeOrder.expires_at > _now(),
        )
    )
    names = {f"*.{name}" if wildcard else name for name, wildcard in held}
    return bool(row.names) and set(row.names) <= names


async def revoke(
    db: AsyncSession,
    endpoint: AcmeEndpoint,
    account: AcmeAccount | None,
    jwk: dict[str, str] | None,
    payload: dict,
) -> None:
    """Asked for by an account, or (with `jwk`) by whoever holds the certificate's key."""
    code = payload.get("reason", 0)
    if type(code) is not int or code not in _REASONS:
        raise AcmeError("badRevocationReason", "This revocation reason is not supported")
    der = jose.b64decode(payload.get("certificate"))
    try:
        certificate = x509.load_der_x509_certificate(der)
        serial = f"{certificate.serial_number:x}"
    except ValueError as exc:
        raise AcmeError("malformed", "The certificate could not be read") from exc
    row = await db.scalar(
        select(Certificate).where(
            Certificate.ca_id == endpoint.ca_id,
            Certificate.serial == serial,
            Certificate.subordinate_ca_id.is_(None),
        )
    )
    if row is None or row.certificate != der:
        raise AcmeError("malformed", "This server did not issue that certificate", 404)
    if account is not None:
        allowed, actor = await _may_revoke(db, account, row), _actor(endpoint, account.id)
    else:
        try:
            allowed = jose.to_jwk(certificate.public_key()) == jwk
        except (jose.BadJWS, KeyError):
            allowed = False
        actor = Caller(row.id, "certificate-key", frozenset(), endpoint.tenant_id, kind="acme")
    if not allowed:
        raise AcmeError("unauthorized", "You may not revoke this certificate", 403)
    try:
        await authority.revoke(db, actor, row.id, _REASONS[code])
    except Conflict as exc:
        raise AcmeError("alreadyRevoked", exc.detail) from exc


async def find_by_cert_id(
    db: AsyncSession, endpoint: AcmeEndpoint, cert_id: Any
) -> Certificate | None:
    """RFC 9773 section 4.1: base64url(issuer key id) "." base64url(serial)."""
    try:
        issuer, _, serial = str(cert_id).partition(".")
        issuer_id, number = jose.b64decode(issuer), int.from_bytes(jose.b64decode(serial))
    except jose.BadJWS:
        return None
    ca = await authority.get(db, endpoint.ca_id)
    extensions = x509.load_der_x509_certificate(ca.certificate).extensions
    if extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest != issuer_id:
        return None
    return await db.scalar(
        select(Certificate).where(
            Certificate.ca_id == ca.id,
            Certificate.serial == f"{number:x}",
            Certificate.subordinate_ca_id.is_(None),
        )
    )


async def renewal_window(
    db: AsyncSession, endpoint: AcmeEndpoint, cert_id: str
) -> tuple[datetime, datetime]:
    row = await find_by_cert_id(db, endpoint, cert_id)
    if row is None:
        raise AcmeError("malformed", "No such certificate", 404)
    ca = await authority.get(db, row.ca_id)
    if row.revoked_at or ca.revoked_at:
        # In the past: renew right away.
        now = _now().replace(microsecond=0)
        return now - timedelta(days=1), now - timedelta(hours=1)
    # Around two thirds of the way, spread out so clients don't all come at once.
    lifetime = row.not_after - row.not_before
    start = row.not_after - lifetime / 3
    return start.replace(microsecond=0), (start + lifetime / 12).replace(microsecond=0)
