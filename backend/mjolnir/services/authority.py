"""CAs: creating them, signing with them, and their CRLs and certificates."""
from __future__ import annotations

import asyncio
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from mjolnir.config import settings
from mjolnir.errors import Conflict, Invalid, NotFound
from mjolnir.models import CARequest, Certificate, CertificateAuthority, Tenant
from mjolnir.pki import issue as pki
from mjolnir.pki import ocsp
from mjolnir.pki.algorithms import ALGORITHMS, Algorithm
from mjolnir.pki.constraints import PermittedNames
from mjolnir.pki.keys import FileKeyProvider, KeyProvider, KeyUnavailable
from mjolnir.pki.templates import Refused, TemplateSpec
from mjolnir.services import audit
from mjolnir.services import templates as template_service
from mjolnir.services.access import Caller

DEFAULT_PROVIDER = "file"
# Not a provider: marks a CA whose key is kept elsewhere, such as an offline root.
EXTERNAL = "external"
PROVIDERS: dict[str, KeyProvider] = {
    "file": FileKeyProvider(settings.key_dir, settings.key_passphrase)
}


@dataclass(frozen=True)
class NewCA:
    name: str
    common_name: str
    algorithm: str
    days: int
    organization: str | None = None
    country: str | None = None
    parent_id: uuid.UUID | None = None
    path_length: int | None = None
    permitted: PermittedNames | None = None


async def get(
    db: AsyncSession, ca_id: uuid.UUID, *, lock: bool = False
) -> CertificateAuthority:
    query = select(CertificateAuthority).where(CertificateAuthority.id == ca_id)
    if lock:
        query = query.with_for_update().execution_options(populate_existing=True)
    ca = await db.scalar(query)
    if ca is None:
        raise NotFound("No such CA")
    return ca


async def list_all(db: AsyncSession) -> list[CertificateAuthority]:
    return list(await db.scalars(select(CertificateAuthority).order_by(CertificateAuthority.name)))


async def lineage(db: AsyncSession, ca: CertificateAuthority) -> list[CertificateAuthority]:
    """The CA and everything above it, root last."""
    chain = [ca]
    while chain[-1].parent_id is not None:
        chain.append(await get(db, chain[-1].parent_id))
    return chain


async def chain_certificates(
    db: AsyncSession, ca: CertificateAuthority
) -> list[x509.Certificate]:
    return [x509.load_der_x509_certificate(c.certificate) for c in await lineage(db, ca)]


async def _require_usable(db: AsyncSession, ca: CertificateAuthority) -> None:
    if any(c.revoked_at is not None for c in await lineage(db, ca)):
        raise Conflict("This CA, or one above it, has been revoked")


async def public_url(db: AsyncSession, ca: CertificateAuthority) -> str:
    """Where the CA's public files are; add .crl, .crt or /ocsp."""
    slug = await db.scalar(select(Tenant.slug).where(Tenant.id == ca.tenant_id))
    return f"{settings.public_url.rstrip('/')}/pki/{slug}/{ca.id}"


def require_key(ca: CertificateAuthority) -> None:
    if ca.key_provider == EXTERNAL:
        raise Conflict("This CA's key is kept elsewhere, so Mjolnir can't sign with it")


async def _issuer(db: AsyncSession, ca: CertificateAuthority) -> pki.Issuer:
    require_key(ca)
    base = await public_url(db, ca)
    key = await asyncio.to_thread(PROVIDERS[ca.key_provider].load, ca.key_ref)
    return pki.Issuer(
        certificate=x509.load_der_x509_certificate(ca.certificate),
        key=key,
        crl_url=f"{base}.crl",
        certificate_url=f"{base}.crt",
        ocsp_url=f"{base}/ocsp",
    )


def _certificate_row(certificate: x509.Certificate, **fields) -> Certificate:
    return Certificate(
        serial=f"{certificate.serial_number:x}",
        subject=certificate.subject.rfc4514_string(),
        certificate=certificate.public_bytes(Encoding.DER),
        not_before=certificate.not_valid_before_utc,
        not_after=certificate.not_valid_after_utc,
        **fields,
    )


def _ca_algorithm(name: str) -> Algorithm:
    algorithm = ALGORITHMS.get(name)
    if algorithm is None or not algorithm.ca:
        allowed = ", ".join(a.name for a in ALGORITHMS.values() if a.ca)
        raise Invalid(f"A CA key must be one of: {allowed}")
    template_service.check_algorithms([name])
    return algorithm


def _subject(common_name: str, organization: str | None, country: str | None) -> x509.Name:
    attributes = [
        (NameOID.COUNTRY_NAME, country),
        (NameOID.ORGANIZATION_NAME, organization),
        (NameOID.COMMON_NAME, common_name),
    ]
    return x509.Name([x509.NameAttribute(oid, v) for oid, v in attributes if v])


async def create(db: AsyncSession, caller: Caller, new: NewCA) -> CertificateAuthority:
    algorithm = _ca_algorithm(new.algorithm)
    parent, issuer = None, None
    if new.parent_id is not None:
        # Locked so the parent can't be revoked between this check and the commit.
        parent = await get(db, new.parent_id, lock=True)
        await _require_usable(db, parent)
        issuer = await _issuer(db, parent)

    provider = PROVIDERS[DEFAULT_PROVIDER]
    # Key generation can take seconds (RSA), so keep it off the event loop.
    ref, key = await asyncio.to_thread(provider.generate, algorithm)
    try:
        certificate = pki.create_ca(
            subject=_subject(new.common_name, new.organization, new.country),
            key=key,
            algorithm=algorithm,
            days=new.days,
            path_length=new.path_length,
            issuer=issuer,
            permitted=new.permitted,
        )
        ca = CertificateAuthority(
            tenant_id=caller.tenant_id,
            name=new.name,
            parent_id=new.parent_id,
            algorithm=algorithm.name,
            certificate=certificate.public_bytes(Encoding.DER),
            not_after=certificate.not_valid_after_utc,
            key_provider=provider.name,
            key_ref=ref,
        )
        db.add(ca)
        await db.flush()
        if parent is not None:
            db.add(
                _certificate_row(
                    certificate,
                    tenant_id=caller.tenant_id,
                    ca_id=parent.id,
                    subordinate_ca_id=ca.id,
                    names=[],
                    algorithm=algorithm.name,
                )
            )
        await audit.record(
            db, caller.tenant_id, caller.actor, "ca.created", ca.id,
            name=new.name,
            algorithm=algorithm.name,
            parent_id=str(new.parent_id) if new.parent_id else None,
            subject=certificate.subject.rfc4514_string(),
            serial=f"{certificate.serial_number:x}",
            permitted=new.permitted.model_dump() if new.permitted else None,
        )
    except BaseException as exc:
        # Nothing refers to this key yet. A failed commit below is left alone on purpose: its
        # outcome can be unknown, and a stray key file is better than a CA without its key.
        await asyncio.to_thread(provider.delete, ref)
        if isinstance(exc, IntegrityError):
            raise Conflict(f"A CA called {new.name} already exists") from None
        if isinstance(exc, Refused):
            raise Invalid(str(exc)) from exc
        raise
    await db.commit()
    return ca


async def issue(
    db: AsyncSession,
    caller: Caller,
    ca_id: uuid.UUID,
    template_id: uuid.UUID,
    csr: str,
    days: int | None = None,
    on_issued: Callable[[Certificate], None] | None = None,
) -> Certificate:
    """Issue a certificate and commit. `on_issued` can change other rows in the same
    transaction, so they and the certificate are saved together or not at all."""
    ca = await get(db, ca_id)
    template = await template_service.get(db, template_id)
    if ca.parent_id is None:
        raise Invalid("A root CA only signs other CAs. Create an intermediate CA to issue from")
    await _require_usable(db, ca)
    issuer = await _issuer(db, ca)
    chain = await chain_certificates(db, ca)
    spec = TemplateSpec.model_validate(template.spec)
    try:
        request = pki.check_request(csr, spec, days)
        template_service.check_algorithms([request.algorithm.name])
        certificate = pki.issue(request, spec, issuer, chain)
    except (Refused, Invalid) as exc:
        # Refusals belong in the audit log too.
        await audit.record(
            db, caller.tenant_id, caller.actor, "certificate.refused", ca_id,
            template=template.name, template_version=template.version, reason=str(exc),
        )
        await db.commit()
        raise Invalid(str(exc)) from exc
    row = _certificate_row(
        certificate,
        tenant_id=caller.tenant_id,
        ca_id=ca.id,
        template_id=template.id,
        template_version=template.version,
        names=request.names.display(),
        algorithm=request.algorithm.name,
    )
    db.add(row)
    await db.flush()
    if on_issued is not None:
        on_issued(row)
        await db.flush()
    await audit.record(
        db, caller.tenant_id, caller.actor, "certificate.issued", row.id,
        ca_id=str(ca.id),
        serial=row.serial,
        subject=row.subject,
        names=row.names,
        template=template.name,
        template_version=template.version,
        not_after=row.not_after.isoformat(),
    )
    # The certificate only leaves this function once its record is safely stored.
    await db.commit()
    return row


async def get_certificate(
    db: AsyncSession, certificate_id: uuid.UUID, *, lock: bool = False
) -> Certificate:
    query = select(Certificate).where(Certificate.id == certificate_id)
    if lock:
        query = query.with_for_update()
    row = await db.scalar(query)
    if row is None:
        raise NotFound("No such certificate")
    return row


async def list_certificates(
    db: AsyncSession, *, ca_id: uuid.UUID | None, limit: int, offset: int
) -> list[Certificate]:
    query = select(Certificate).order_by(Certificate.created_at.desc(), Certificate.id)
    if ca_id is not None:
        query = query.where(Certificate.ca_id == ca_id)
    return list(await db.scalars(query.limit(limit).offset(offset)))


async def revoke(
    db: AsyncSession, caller: Caller, certificate_id: uuid.UUID, reason: x509.ReasonFlags
) -> Certificate:
    """Revoke a certificate and publish it in the CA's CRL, in one transaction."""
    row = await get_certificate(db, certificate_id, lock=True)
    if row.revoked_at is not None:
        raise Conflict("This certificate is already revoked")
    ca = await get(db, row.ca_id, lock=True)
    if ca.key_provider == EXTERNAL:
        raise Conflict("Revoke this where its CA's key is, then upload the new CRL here")
    row.revoked_at = datetime.now(UTC).replace(microsecond=0)
    row.revocation_reason = reason.name
    if row.subordinate_ca_id is not None:
        subordinate = await get(db, row.subordinate_ca_id, lock=True)
        subordinate.revoked_at = row.revoked_at
    if row.certificate == ca.ocsp_certificate:
        ca.ocsp_refresh_at = None  # stop answering with this responder
    await db.flush()
    await _publish_crl(db, ca)
    await audit.record(
        db, caller.tenant_id, caller.actor, "certificate.revoked", row.id,
        ca_id=str(ca.id), serial=row.serial, reason=reason.name, crl_number=ca.crl_number,
    )
    await db.commit()
    return row


async def _publish_crl(db: AsyncSession, ca: CertificateAuthority) -> None:
    """Sign a new CRL. The caller holds the CA's row lock, so numbers never repeat."""
    now = datetime.now(UTC)
    rows = await db.execute(
        select(Certificate.serial, Certificate.revoked_at, Certificate.revocation_reason).where(
            Certificate.ca_id == ca.id,
            Certificate.revoked_at.is_not(None),
            Certificate.not_after > now,
        )
    )
    revoked = [pki.Revoked(int(r[0], 16), r[1], x509.ReasonFlags[r[2]]) for r in rows]
    issuer = await _issuer(db, ca)
    ca.crl_number += 1
    crl = await asyncio.to_thread(pki.create_crl, issuer, revoked, ca.crl_number)
    ca.crl = crl.public_bytes(Encoding.DER)
    # Renewed halfway, so a client always gets one with days left on it.
    ca.crl_refresh_at = now + pki.CRL_LIFETIME / 2
    await db.flush()


async def current_crl(db: AsyncSession, ca_id: uuid.UUID) -> bytes:
    """The CA's CRL, signed again only when it is due (this is a public endpoint)."""
    ca = await get(db, ca_id)
    if ca.key_provider == EXTERNAL:
        if ca.crl is None:
            raise NotFound("No CRL has been uploaded for this CA yet")
        return ca.crl
    if ca.crl_refresh_at is None or ca.crl_refresh_at <= datetime.now(UTC):
        ca = await get(db, ca_id, lock=True)
        # Another request may have renewed it while this one waited for the lock.
        if ca.crl_refresh_at is None or ca.crl_refresh_at <= datetime.now(UTC):
            await _publish_crl(db, ca)
        await db.commit()
    assert ca.crl is not None
    return ca.crl


async def chain_pem(db: AsyncSession, ca: CertificateAuthority) -> str:
    """The CA's certificate and its intermediates, without the root (clients have that)."""
    chain = await lineage(db, ca)
    return "".join(to_pem(c.certificate) for c in chain if c.parent_id is not None)


def to_pem(der: bytes) -> str:
    return x509.load_der_x509_certificate(der).public_bytes(Encoding.PEM).decode()


# ── OCSP ────────────────────────────────────────────────────────────────


def _responder_due(ca: CertificateAuthority) -> bool:
    return ca.ocsp_refresh_at is None or ca.ocsp_refresh_at <= datetime.now(UTC)


async def _renew_responder(db: AsyncSession, ca_id: uuid.UUID) -> CertificateAuthority:
    ca = await get(db, ca_id, lock=True)
    if not _responder_due(ca):  # another request got here first
        await db.commit()
        return ca
    issuer = await _issuer(db, ca)
    provider = PROVIDERS[DEFAULT_PROVIDER]
    ref, key = await asyncio.to_thread(provider.generate, ALGORITHMS[ca.algorithm])
    old_ref = ca.ocsp_key_ref
    try:
        certificate = pki.create_ocsp_responder(issuer, key.public_key())
        row = _certificate_row(
            certificate, tenant_id=ca.tenant_id, ca_id=ca.id, names=[], algorithm=ca.algorithm
        )
        db.add(row)
        ca.ocsp_certificate, ca.ocsp_key_ref = row.certificate, ref
        ca.ocsp_refresh_at = datetime.now(UTC) + pki.RESPONDER_LIFETIME / 2
        await db.flush()
        await audit.record(
            db, ca.tenant_id, "system", "ca.ocsp_responder_renewed", ca.id, serial=row.serial
        )
    except BaseException:
        await asyncio.to_thread(provider.delete, ref)
        raise
    await db.commit()
    if old_ref is not None:
        await asyncio.to_thread(provider.delete, old_ref)
    return ca


async def _responder(db: AsyncSession, ca: CertificateAuthority) -> ocsp.Responder:
    if _responder_due(ca):
        ca = await _renew_responder(db, ca.id)
    try:
        key = await asyncio.to_thread(PROVIDERS[DEFAULT_PROVIDER].load, ca.ocsp_key_ref)
    except KeyUnavailable:
        # Replaced by another request between reading the CA and opening its key.
        await db.refresh(ca)
        key = await asyncio.to_thread(PROVIDERS[DEFAULT_PROVIDER].load, ca.ocsp_key_ref)
    return ocsp.Responder(x509.load_der_x509_certificate(ca.ocsp_certificate), key)


async def ocsp_answer(db: AsyncSession, ca_id: uuid.UUID, data: bytes) -> bytes:
    request = ocsp.parse(data)
    if request is None:
        return ocsp.failure("malformed_request")
    ca = await get(db, ca_id)
    certificate = x509.load_der_x509_certificate(ca.certificate)
    if (
        ca.key_provider == EXTERNAL
        or ca.not_after <= datetime.now(UTC)
        or not ocsp.is_for(request, certificate)
    ):
        return ocsp.failure("unauthorized")
    responder = await _responder(db, ca)

    async def lookup(serial: int) -> ocsp.Status | None:
        row = (
            await db.execute(
                select(Certificate.revoked_at, Certificate.revocation_reason).where(
                    Certificate.ca_id == ca_id, Certificate.serial == f"{serial:x}"
                )
            )
        ).one_or_none()
        if row is None:
            return None
        return ocsp.Status(row[0], x509.ReasonFlags[row[1]] if row[1] else None)

    return await ocsp.answer(request, responder, lookup)


# ── Offline roots: CAs whose key, or whose signer's key, is elsewhere ───


async def _find_parent(
    db: AsyncSession, certificate: x509.Certificate
) -> CertificateAuthority | None:
    for ca in await list_all(db):
        candidate = x509.load_der_x509_certificate(ca.certificate)
        if pki.is_issued_by(certificate, candidate):
            return ca
    return None


async def _add_signed_elsewhere(
    db: AsyncSession,
    caller: Caller,
    name: str,
    certificate: x509.Certificate,
    algorithm: Algorithm,
    parent: CertificateAuthority | None,
    key_provider: str,
    key_ref: str,
) -> CertificateAuthority:
    """Store a CA with a certificate made outside Mjolnir. Doesn't commit."""
    if parent is not None:
        parent = await get(db, parent.id, lock=True)
        await _require_usable(db, parent)
        if parent.key_provider != EXTERNAL:
            raise Invalid("The CA that signed this is managed here; create the new CA under it")
        try:
            pki.check_below(certificate, x509.load_der_x509_certificate(parent.certificate))
        except Refused as exc:
            raise Invalid(str(exc)) from exc
    ca = CertificateAuthority(
        tenant_id=caller.tenant_id,
        name=name,
        parent_id=parent.id if parent else None,
        algorithm=algorithm.name,
        certificate=certificate.public_bytes(Encoding.DER),
        not_after=certificate.not_valid_after_utc,
        key_provider=key_provider,
        key_ref=key_ref,
    )
    db.add(ca)
    revoked: list[str] = []
    try:
        await db.flush()
        if parent is not None:
            row = _certificate_row(
                certificate,
                tenant_id=caller.tenant_id,
                ca_id=parent.id,
                subordinate_ca_id=ca.id,
                names=[],
                algorithm=algorithm.name,
            )
            db.add(row)
            await db.flush()
            if parent.crl is not None:
                revoked = await _apply_crl(db, parent, x509.load_der_x509_crl(parent.crl))
    except IntegrityError:
        raise Conflict("A CA with this name or certificate already exists") from None
    await audit.record(
        db, caller.tenant_id, caller.actor, "ca.imported", ca.id,
        name=name,
        algorithm=algorithm.name,
        key="elsewhere" if key_provider == EXTERNAL else "here",
        parent_id=str(parent.id) if parent else None,
        subject=certificate.subject.rfc4514_string(),
        serial=f"{certificate.serial_number:x}",
        revoked=revoked,
    )
    return ca


def _load(pem: str) -> tuple[x509.Certificate, Algorithm]:
    try:
        certificate, algorithm = pki.load_ca_certificate(pem)
    except Refused as exc:
        raise Invalid(str(exc)) from exc
    template_service.check_algorithms([algorithm.name])
    return certificate, algorithm


async def import_external(
    db: AsyncSession, caller: Caller, name: str, certificate_pem: str
) -> CertificateAuthority:
    """Add a CA by its certificate only: an offline root, or an intermediate below one."""
    certificate, algorithm = _load(certificate_pem)
    der = certificate.public_bytes(Encoding.DER)
    existing = next((ca for ca in await list_all(db) if ca.certificate == der), None)
    if existing is not None:
        raise Conflict(f"This CA is already here, as {existing.name}")
    parent = None
    if not pki.is_issued_by(certificate, certificate):
        parent = await _find_parent(db, certificate)
        if parent is None:
            raise Invalid("Import the CA that signed this one first, starting with the root")
    ca = await _add_signed_elsewhere(
        db, caller, name, certificate, algorithm, parent, EXTERNAL, ""
    )
    await db.commit()
    return ca


async def create_request(
    db: AsyncSession,
    caller: Caller,
    name: str,
    algorithm: str,
    common_name: str,
    organization: str | None,
    country: str | None,
) -> CARequest:
    """Create a CA key here and a CSR for an offline root to sign."""
    chosen = _ca_algorithm(algorithm)
    # Better to find out now than after the offline root has signed.
    taken = {ca.name for ca in await list_all(db)} | {r.name for r in await list_requests(db)}
    if name in taken:
        raise Conflict(f"A CA or request called {name} already exists")
    provider = PROVIDERS[DEFAULT_PROVIDER]
    ref, key = await asyncio.to_thread(provider.generate, chosen)
    try:
        request = CARequest(
            tenant_id=caller.tenant_id,
            name=name,
            algorithm=chosen.name,
            csr=pki.create_ca_request(_subject(common_name, organization, country), key, chosen),
            key_provider=provider.name,
            key_ref=ref,
        )
        db.add(request)
        await db.flush()
        await audit.record(
            db, caller.tenant_id, caller.actor, "ca.requested", request.id,
            name=name, algorithm=chosen.name,
        )
    except BaseException:
        await asyncio.to_thread(provider.delete, ref)
        raise
    await db.commit()
    return request


async def list_requests(db: AsyncSession) -> list[CARequest]:
    return list(
        await db.scalars(
            select(CARequest)
            .where(CARequest.ca_id.is_(None), CARequest.cancelled_at.is_(None))
            .order_by(CARequest.created_at)
        )
    )


async def _open_request(db: AsyncSession, request_id: uuid.UUID) -> CARequest:
    request = await db.scalar(
        select(CARequest).where(CARequest.id == request_id).with_for_update()
    )
    if request is None:
        raise NotFound("No such request")
    if request.ca_id is not None or request.cancelled_at is not None:
        raise Conflict("This request is already completed or cancelled")
    return request


async def complete_request(
    db: AsyncSession, caller: Caller, request_id: uuid.UUID, certificate_pem: str
) -> CertificateAuthority:
    """Turn a request into a working CA, with the certificate the offline root signed."""
    request = await _open_request(db, request_id)
    certificate, algorithm = _load(certificate_pem)
    csr = x509.load_pem_x509_csr(request.csr.encode())
    if certificate.public_key() != csr.public_key():
        raise Invalid("This certificate is for a different key than the request")
    parent = await _find_parent(db, certificate)
    if parent is None:
        raise Invalid("Import the root that signed this certificate first")
    ca = await _add_signed_elsewhere(
        db, caller, request.name, certificate, algorithm, parent,
        request.key_provider, request.key_ref,
    )
    request.ca_id = ca.id
    await db.commit()
    return ca


async def cancel_request(db: AsyncSession, caller: Caller, request_id: uuid.UUID) -> None:
    """Give up on a request and destroy its key."""
    request = await _open_request(db, request_id)
    request.cancelled_at = datetime.now(UTC)
    await db.flush()
    await audit.record(
        db, caller.tenant_id, caller.actor, "ca.request_cancelled", request.id, name=request.name
    )
    await db.commit()
    await asyncio.to_thread(PROVIDERS[request.key_provider].delete, request.key_ref)


async def _apply_crl(
    db: AsyncSession,
    ca: CertificateAuthority,
    crl: x509.CertificateRevocationList,
) -> list[str]:
    """Mark the certificates a CRL lists as revoked, stopping any CA among them. Returns the
    serials that are new, for the audit log."""
    revoked = []
    rows = await db.scalars(
        select(Certificate)
        .where(Certificate.ca_id == ca.id, Certificate.revoked_at.is_(None))
        .order_by(Certificate.id)
        .with_for_update()
    )
    for row in rows.all():
        entry = crl.get_revoked_certificate_by_serial_number(int(row.serial, 16))
        if entry is None:
            continue
        try:
            reason = entry.extensions.get_extension_for_class(x509.CRLReason).value.reason
        except x509.ExtensionNotFound:
            reason = x509.ReasonFlags.unspecified
        row.revoked_at, row.revocation_reason = entry.revocation_date_utc, reason.name
        revoked.append(row.serial)
        if row.subordinate_ca_id is not None:
            subordinate = await get(db, row.subordinate_ca_id, lock=True)
            subordinate.revoked_at = row.revoked_at
    await db.flush()
    return revoked


async def upload_crl(
    db: AsyncSession, caller: Caller, ca_id: uuid.UUID, crl_pem: str
) -> CertificateAuthority:
    """Publish a CRL that an offline CA signed, and act on what it revokes."""
    ca = await get(db, ca_id, lock=True)
    if ca.key_provider != EXTERNAL:
        raise Conflict("Mjolnir signs this CA's CRLs itself")
    try:
        crl = pki.load_crl(crl_pem, x509.load_der_x509_certificate(ca.certificate))
    except Refused as exc:
        raise Invalid(str(exc)) from exc
    if ca.crl is not None:
        current = x509.load_der_x509_crl(ca.crl)
        if crl.last_update_utc < current.last_update_utc:
            raise Conflict("A newer CRL is already published")
    ca.crl = crl.public_bytes(Encoding.DER)
    revoked = await _apply_crl(db, ca, crl)
    await audit.record(
        db, caller.tenant_id, caller.actor, "ca.crl_uploaded", ca.id,
        entries=len(crl), revoked=revoked, next_update=crl.next_update_utc.isoformat(),
    )
    await db.commit()
    return ca
