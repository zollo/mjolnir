"""REST routes: thin wrappers over the services."""
from __future__ import annotations

import base64
import uuid
from collections.abc import Callable
from typing import Annotated

from cryptography import x509
from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from zollo_platform.health import health_router

from mjolnir.api import schemas as s
from mjolnir.api.auth import Db, get_caller
from mjolnir.config import settings
from mjolnir.db import enter_tenant, get_db
from mjolnir.errors import Forbidden
from mjolnir.models import AuditEvent, IdentityProvider, Role
from mjolnir.pki.templates import PRESETS, TemplateSpec
from mjolnir.services import access, accounts, acme, audit, authority, inventory, sso, templates
from mjolnir.services.access import Caller


async def get_operator(caller: Annotated[Caller, Depends(get_caller)]) -> Caller:
    if caller.tenant_id is not None:
        raise Forbidden("Only the operator can do this")
    return caller


async def get_member(caller: Annotated[Caller, Depends(get_caller)]) -> Caller:
    if caller.tenant_id is None:
        raise Forbidden("The operator key manages tenants only. Use a tenant's key")
    return caller


def _with_role(role: Role) -> Callable[..., Caller]:
    async def dependency(caller: Annotated[Caller, Depends(get_member)]) -> Caller:
        caller.require(role)
        return caller

    return dependency


Operator = Annotated[Caller, Depends(get_operator)]
Member = Annotated[Caller, Depends(get_member)]
Admin = Annotated[Caller, Depends(_with_role(Role.admin))]
Issuer = Annotated[Caller, Depends(_with_role(Role.issuer))]
Auditor = Annotated[Caller, Depends(_with_role(Role.auditor))]

api = APIRouter(prefix="/api")
api.include_router(health_router(get_db, env=settings.env))


@api.get("/me", tags=["sign-in"], operation_id="me")
async def me(caller: Annotated[Caller, Depends(get_caller)], db: Db) -> s.MeOut:
    """Who is calling, and what they may do."""
    tenant = await access.own_tenant(db, caller)
    return s.MeOut(
        name=caller.name,
        kind=caller.kind if tenant else "operator",
        roles=sorted(caller.roles),
        tenant=s.TenantOut.model_validate(tenant) if tenant else None,
        public_url=settings.public_url.rstrip("/"),
        acme_url=(settings.acme_url or settings.public_url).rstrip("/"),
        fips_algorithms_only=settings.fips_algorithms_only,
        has_password=await access.is_local(db, caller),
    )


@api.get("/summary", tags=["certificates"], operation_id="summary")
async def summary(_: Member, db: Db) -> s.SummaryOut:
    return s.SummaryOut(**await inventory.summary(db))


# ── Tenants (operator) ──────────────────────────────────────────────────


@api.post("/tenants", status_code=201, tags=["tenants"], operation_id="create_tenant")
async def create_tenant(body: s.TenantIn, caller: Operator, db: Db) -> s.TenantOut:
    tenant = await access.create_tenant(db, caller, body.slug, body.name)
    return s.TenantOut.model_validate(tenant)


@api.get("/tenants", tags=["tenants"], operation_id="list_tenants")
async def list_tenants(_: Operator, db: Db) -> list[s.TenantOut]:
    return [s.TenantOut.model_validate(t) for t in await access.list_tenants(db)]


@api.post(
    "/tenants/{slug}/keys", status_code=201, tags=["tenants"], operation_id="create_tenant_key"
)
async def create_tenant_key(slug: str, body: s.KeyIn, caller: Operator, db: Db) -> s.NewKeyOut:
    """Give a tenant an API key, normally its first. It shows up in the tenant's audit log."""
    tenant = await access.tenant_by_slug(db, slug)
    key, token = await access.create_key(db, caller, tenant.id, body.name, body.roles)
    return s.NewKeyOut(**s.KeyOut.model_validate(key).model_dump(), token=token)


@api.post(
    "/tenants/{slug}/users", status_code=201, tags=["tenants"], operation_id="create_tenant_user"
)
async def create_tenant_user(slug: str, body: s.UserIn, caller: Operator, db: Db) -> s.UserLinkOut:
    """Create a local account in a tenant, normally its first administrator."""
    tenant = await access.tenant_by_slug(db, slug)
    user, link = await accounts.create(db, caller, tenant.id, body.email, body.name, body.roles)
    return s.UserLinkOut(user=s.UserOut.of(user), link=link)


# ── API keys ────────────────────────────────────────────────────────────


@api.post("/keys", status_code=201, tags=["keys"], operation_id="create_key")
async def create_key(body: s.KeyIn, caller: Admin, db: Db) -> s.NewKeyOut:
    key, token = await access.create_key(db, caller, caller.tenant_id, body.name, body.roles)
    return s.NewKeyOut(**s.KeyOut.model_validate(key).model_dump(), token=token)


@api.get("/keys", tags=["keys"], operation_id="list_keys")
async def list_keys(_: Admin, db: Db) -> list[s.KeyOut]:
    return [s.KeyOut.model_validate(k) for k in await access.list_keys(db)]


@api.delete("/keys/{key_id}", status_code=204, tags=["keys"], operation_id="revoke_key")
async def revoke_key(key_id: uuid.UUID, caller: Admin, db: Db):
    await access.revoke_key(db, caller, key_id)
    return Response(status_code=204)


# ── CAs ─────────────────────────────────────────────────────────────────


@api.post("/cas", status_code=201, tags=["cas"], operation_id="create_ca")
async def create_ca(body: s.CAIn, caller: Admin, db: Db) -> s.CAOut:
    """Create a root CA, or an intermediate CA under `parent_id`."""
    fields = body.model_dump()
    if fields["path_length"] is None:
        fields["path_length"] = 1 if body.parent_id is None else 0
    fields["permitted"] = body.permitted_names
    del fields["permitted_names"]
    return s.CAOut.of(await authority.create(db, caller, authority.NewCA(**fields)))


@api.get("/cas", tags=["cas"], operation_id="list_cas")
async def list_cas(_: Member, db: Db) -> list[s.CAOut]:
    return [s.CAOut.of(ca) for ca in await authority.list_all(db)]


@api.get("/cas/{ca_id}", tags=["cas"], operation_id="get_ca")
async def get_ca(ca_id: uuid.UUID, _: Member, db: Db) -> s.CAOut:
    return s.CAOut.of(await authority.get(db, ca_id))


@api.post("/cas/import", status_code=201, tags=["cas"], operation_id="import_ca")
async def import_ca(body: s.CAImportIn, caller: Admin, db: Db) -> s.CAOut:
    """Add a CA whose key stays elsewhere, normally an offline root."""
    ca = await authority.import_external(db, caller, body.name, body.certificate_pem)
    return s.CAOut.of(ca)


@api.get("/cas/{ca_id}/urls", tags=["cas"], operation_id="ca_urls")
async def ca_urls(ca_id: uuid.UUID, _: Member, db: Db) -> s.CAUrlsOut:
    """What an offline root should write into the certificates it signs."""
    base = await authority.public_url(db, await authority.get(db, ca_id))
    return s.CAUrlsOut(crl=f"{base}.crl", certificate=f"{base}.crt")


@api.put("/cas/{ca_id}/crl", tags=["cas"], operation_id="upload_crl")
async def upload_crl(ca_id: uuid.UUID, body: s.CRLIn, caller: Admin, db: Db) -> s.CAOut:
    """Publish a CRL signed by an offline CA. CAs it revokes stop at once."""
    return s.CAOut.of(await authority.upload_crl(db, caller, ca_id, body.crl_pem))


@api.post("/ca-requests", status_code=201, tags=["cas"], operation_id="create_ca_request")
async def create_ca_request(body: s.CARequestIn, caller: Admin, db: Db) -> s.CARequestOut:
    """Start an intermediate CA that an offline root will sign: returns its CSR."""
    return s.CARequestOut.of(await authority.create_request(db, caller, **body.model_dump()))


@api.get("/ca-requests", tags=["cas"], operation_id="list_ca_requests")
async def list_ca_requests(_: Member, db: Db) -> list[s.CARequestOut]:
    return [s.CARequestOut.of(r) for r in await authority.list_requests(db)]


@api.post(
    "/ca-requests/{request_id}/complete",
    status_code=201,
    tags=["cas"],
    operation_id="complete_ca_request",
)
async def complete_ca_request(
    request_id: uuid.UUID, body: s.CACompleteIn, caller: Admin, db: Db
) -> s.CAOut:
    """Hand in the signed certificate; the CA can issue from then on."""
    ca = await authority.complete_request(db, caller, request_id, body.certificate_pem)
    return s.CAOut.of(ca)


@api.delete(
    "/ca-requests/{request_id}", status_code=204, tags=["cas"], operation_id="cancel_ca_request"
)
async def cancel_ca_request(request_id: uuid.UUID, caller: Admin, db: Db):
    """Cancel a request and destroy its key."""
    await authority.cancel_request(db, caller, request_id)
    return Response(status_code=204)


# ── Templates ───────────────────────────────────────────────────────────


@api.get("/template-presets", tags=["templates"], operation_id="template_presets")
async def template_presets(_: Member) -> dict[str, TemplateSpec]:
    """Starting points for new templates. Fill in the names each may be used for."""
    return PRESETS


@api.post("/templates", status_code=201, tags=["templates"], operation_id="create_template")
async def create_template(body: s.TemplateIn, caller: Admin, db: Db) -> s.TemplateOut:
    template = await templates.create(db, caller, body.name, body.spec)
    return s.TemplateOut.model_validate(template)


@api.get("/templates", tags=["templates"], operation_id="list_templates")
async def list_templates(_: Member, db: Db) -> list[s.TemplateOut]:
    return [s.TemplateOut.model_validate(t) for t in await templates.list_all(db)]


@api.put("/templates/{template_id}", tags=["templates"], operation_id="update_template")
async def update_template(
    template_id: uuid.UUID, body: TemplateSpec, caller: Admin, db: Db
) -> s.TemplateOut:
    template = await templates.update(db, caller, template_id, body)
    return s.TemplateOut.model_validate(template)


# ── Certificates ────────────────────────────────────────────────────────


@api.post("/certificates", status_code=201, tags=["certificates"], operation_id="issue_certificate")
async def issue_certificate(body: s.CertificateIn, caller: Issuer, db: Db) -> s.IssuedOut:
    row = await authority.issue(db, caller, body.ca_id, body.template_id, body.csr, body.days)
    chain = await authority.chain_pem(db, await authority.get(db, row.ca_id))
    return s.IssuedOut(**s.CertificateOut.of(row).model_dump(), chain_pem=chain)


@api.get("/certificates", tags=["certificates"], operation_id="list_certificates")
async def list_certificates(
    _: Member,
    db: Db,
    ca_id: uuid.UUID | None = None,
    q: Annotated[
        str | None, Query(max_length=200, description="Part of a name, subject or serial.")
    ] = None,
    status: inventory.Status | None = None,
    kind: inventory.Kind | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[s.CertificateOut]:
    """Newest first."""
    rows = await inventory.search(
        db, ca_id=ca_id, q=q, status=status, kind=kind, limit=limit, offset=offset
    )
    return [s.CertificateOut.of(row) for row in rows]


@api.get("/certificates/{certificate_id}", tags=["certificates"], operation_id="get_certificate")
async def get_certificate(certificate_id: uuid.UUID, _: Member, db: Db) -> s.CertificateOut:
    return s.CertificateOut.of(await authority.get_certificate(db, certificate_id))


@api.post(
    "/certificates/{certificate_id}/revoke",
    tags=["certificates"],
    operation_id="revoke_certificate",
)
async def revoke_certificate(
    certificate_id: uuid.UUID, body: s.RevokeIn, caller: Issuer, db: Db
) -> s.CertificateOut:
    """Revoke a certificate for good; it is in the CA's CRL when this returns. Revoking an
    intermediate CA's certificate also needs the admin role, and stops that CA."""
    row = await authority.get_certificate(db, certificate_id)
    if row.subordinate_ca_id is not None:
        caller.require(Role.admin)
    reason = x509.ReasonFlags[body.reason.value]
    return s.CertificateOut.of(await authority.revoke(db, caller, certificate_id, reason))


# ── ACME endpoints ──────────────────────────────────────────────────────


@api.post("/acme/endpoints", status_code=201, tags=["acme"], operation_id="create_acme_endpoint")
async def create_acme_endpoint(body: s.AcmeEndpointIn, caller: Admin, db: Db) -> s.AcmeEndpointOut:
    """Offer a CA and template over ACME, at `/acme/{tenant}/{name}/directory`."""
    endpoint = await acme.create_endpoint(db, caller, **body.model_dump())
    return s.AcmeEndpointOut.model_validate(endpoint)


@api.get("/acme/endpoints", tags=["acme"], operation_id="list_acme_endpoints")
async def list_acme_endpoints(_: Member, db: Db) -> list[s.AcmeEndpointOut]:
    return [s.AcmeEndpointOut.model_validate(e) for e in await acme.list_endpoints(db)]


@api.put("/acme/endpoints/{endpoint_id}", tags=["acme"], operation_id="update_acme_endpoint")
async def update_acme_endpoint(
    endpoint_id: uuid.UUID, body: s.AcmeEndpointUpdate, caller: Admin, db: Db
) -> s.AcmeEndpointOut:
    endpoint = await acme.update_endpoint(db, caller, endpoint_id, **body.model_dump())
    return s.AcmeEndpointOut.model_validate(endpoint)


@api.post(
    "/acme/endpoints/{endpoint_id}/access-keys",
    status_code=201,
    tags=["acme"],
    operation_id="create_acme_access_key",
)
async def create_acme_access_key(
    endpoint_id: uuid.UUID, body: s.AccessKeyIn, caller: Admin, db: Db
) -> s.NewAccessKeyOut:
    """A one-time key (EAB) for registering one ACME client."""
    key, secret = await acme.create_access_key(db, caller, endpoint_id, body.name)
    return s.NewAccessKeyOut(**s.AccessKeyOut.model_validate(key).model_dump(), hmac_key=secret)


@api.get(
    "/acme/endpoints/{endpoint_id}/access-keys", tags=["acme"], operation_id="list_acme_access_keys"
)
async def list_acme_access_keys(endpoint_id: uuid.UUID, _: Admin, db: Db) -> list[s.AccessKeyOut]:
    return [s.AccessKeyOut.model_validate(k) for k in await acme.list_access_keys(db, endpoint_id)]


@api.delete(
    "/acme/access-keys/{key_id}",
    status_code=204,
    tags=["acme"],
    operation_id="revoke_acme_access_key",
)
async def revoke_acme_access_key(key_id: uuid.UUID, caller: Admin, db: Db):
    """Revoke an access key and shut out the client that used it."""
    await acme.revoke_access_key(db, caller, key_id)
    return Response(status_code=204)


# ── Single sign-on and people ───────────────────────────────────────────


def _sso_out(provider: IdentityProvider | None) -> s.SsoOut:
    current = s.SsoSettings.model_validate(provider) if provider else None
    return s.SsoOut(redirect_uri=sso.redirect_uri(), settings=current)


@api.get("/sso", tags=["sign-in"], operation_id="get_sso")
async def get_sso(_: Admin, db: Db) -> s.SsoOut:
    """The tenant's OpenID Connect provider. Register `redirect_uri` with it."""
    return _sso_out(await sso.get_provider(db))


@api.put("/sso", tags=["sign-in"], operation_id="save_sso")
async def save_sso(body: s.SsoIn, caller: Admin, db: Db) -> s.SsoOut:
    """Set up single sign-on. Everyone else who signed in this way has to do so again."""
    fields = {name: getattr(body, name) for name in s.SsoIn.model_fields}
    return _sso_out(await sso.save_provider(db, caller, sso.ProviderSettings(**fields)))


@api.get("/users", tags=["people"], operation_id="list_users")
async def list_users(_: Admin, db: Db) -> list[s.UserOut]:
    """Local accounts, and everyone who has signed in with single sign-on."""
    return [s.UserOut.of(u) for u in await sso.list_users(db)]


@api.post("/users", status_code=201, tags=["people"], operation_id="create_user")
async def create_user(body: s.UserIn, caller: Admin, db: Db) -> s.UserLinkOut:
    """Create a local account. Give the person the link; they choose their own password."""
    user, link = await accounts.create(
        db, caller, caller.tenant_id, body.email, body.name, body.roles
    )
    return s.UserLinkOut(user=s.UserOut.of(user), link=link)


@api.post("/users/{user_id}/password-link", tags=["people"], operation_id="create_password_link")
async def create_password_link(user_id: uuid.UUID, caller: Admin, db: Db) -> s.UserLinkOut:
    """A new link, for a forgotten password. Earlier links stop working."""
    user, link = await accounts.new_link(db, caller, user_id)
    return s.UserLinkOut(user=s.UserOut.of(user), link=link)


@api.put("/users/{user_id}", tags=["people"], operation_id="update_user")
async def update_user(
    user_id: uuid.UUID, body: s.UserUpdate, caller: Admin, db: Db
) -> s.UserOut:
    """Change a local account's roles, or disable anyone, signing them out everywhere."""
    user = await accounts.update(db, caller, user_id, disabled=body.disabled, roles=body.roles)
    return s.UserOut.of(user)


# ── Audit log ───────────────────────────────────────────────────────────


@api.get("/audit", tags=["audit"], operation_id="list_audit_events")
async def list_audit_events(
    _: Auditor,
    db: Db,
    after: Annotated[int, Query(ge=0, description="Return events after this `seq`.")] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[s.AuditEventOut]:
    events = await db.scalars(
        select(AuditEvent).where(AuditEvent.seq > after).order_by(AuditEvent.seq).limit(limit)
    )
    return [s.AuditEventOut.model_validate(e) for e in events]


@api.get("/audit/last", tags=["audit"], operation_id="last_audit_event")
async def last_audit_event(_: Auditor, db: Db) -> s.AuditLastOut:
    """The number of the newest event, for reading the log from the end."""
    return s.AuditLastOut(last=await db.scalar(select(func.max(AuditEvent.seq))) or 0)


@api.get("/audit/verify", tags=["audit"], operation_id="verify_audit_log")
async def verify_audit_log(caller: Auditor, db: Db) -> s.AuditCheckOut:
    """Check the hash chain. Keep `head` elsewhere to detect a rewrite of the whole log."""
    return s.AuditCheckOut(**await audit.verify(db, caller.tenant_id))


# ── Public files that issued certificates point to ──────────────────────

public = APIRouter(prefix="/pki", tags=["public"])


@public.get("/{slug}/{ca_id}.crl", operation_id="download_crl")
async def download_crl(slug: str, ca_id: uuid.UUID, db: Db) -> Response:
    await enter_tenant(db, (await access.tenant_by_slug(db, slug)).id)
    return Response(
        await authority.current_crl(db, ca_id),
        media_type="application/pkix-crl",
        headers={"Cache-Control": "public, max-age=300"},
    )


@public.get("/{slug}/{ca_id}.crt", operation_id="download_ca_certificate")
async def download_ca_certificate(slug: str, ca_id: uuid.UUID, db: Db) -> Response:
    await enter_tenant(db, (await access.tenant_by_slug(db, slug)).id)
    ca = await authority.get(db, ca_id)
    return Response(ca.certificate, media_type="application/pkix-cert")


MAX_OCSP_REQUEST = 4096


async def _ocsp(db: AsyncSession, slug: str, ca_id: uuid.UUID, data: bytes) -> bytes:
    await enter_tenant(db, (await access.tenant_by_slug(db, slug)).id)
    return await authority.ocsp_answer(db, ca_id, data)


@public.post("/{slug}/{ca_id}/ocsp", operation_id="ocsp_post")
async def ocsp_post(slug: str, ca_id: uuid.UUID, request: Request, db: Db) -> Response:
    data = b""
    async for chunk in request.stream():
        data += chunk
        if len(data) > MAX_OCSP_REQUEST:
            break  # cut off, so it won't parse
    answer = await _ocsp(db, slug, ca_id, data[:MAX_OCSP_REQUEST])
    return Response(answer, media_type="application/ocsp-response")


@public.get("/{slug}/{ca_id}/ocsp/{encoded:path}", operation_id="ocsp_get")
async def ocsp_get(slug: str, ca_id: uuid.UUID, encoded: str, db: Db) -> Response:
    try:
        data = base64.b64decode(encoded + "=" * (-len(encoded) % 4), validate=True)
    except ValueError:
        data = b""
    answer = await _ocsp(db, slug, ca_id, data[:MAX_OCSP_REQUEST])
    return Response(
        answer,
        media_type="application/ocsp-response",
        headers={"Cache-Control": "public, max-age=300"},
    )
