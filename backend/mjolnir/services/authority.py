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
from mjolnir.models import Certificate, CertificateAuthority, Tenant
from mjolnir.pki import issue as pki
from mjolnir.pki.algorithms import ALGORITHMS
from mjolnir.pki.keys import FileKeyProvider, KeyProvider
from mjolnir.pki.templates import Refused, TemplateSpec
from mjolnir.services import audit
from mjolnir.services import templates as template_service
from mjolnir.services.access import Caller

DEFAULT_PROVIDER = "file"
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


async def _require_usable(db: AsyncSession, ca: CertificateAuthority) -> None:
    if any(c.revoked_at is not None for c in await lineage(db, ca)):
        raise Conflict("This CA, or one above it, has been revoked")


async def _issuer(db: AsyncSession, ca: CertificateAuthority) -> pki.Issuer:
    slug = await db.scalar(select(Tenant.slug).where(Tenant.id == ca.tenant_id))
    base = f"{settings.public_url.rstrip('/')}/pki/{slug}/{ca.id}"
    key = await asyncio.to_thread(PROVIDERS[ca.key_provider].load, ca.key_ref)
    return pki.Issuer(
        certificate=x509.load_der_x509_certificate(ca.certificate),
        key=key,
        crl_url=f"{base}.crl",
        certificate_url=f"{base}.crt",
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


async def create(db: AsyncSession, caller: Caller, new: NewCA) -> CertificateAuthority:
    algorithm = ALGORITHMS.get(new.algorithm)
    if algorithm is None or not algorithm.ca:
        allowed = ", ".join(a.name for a in ALGORITHMS.values() if a.ca)
        raise Invalid(f"A CA key must be one of: {allowed}")
    template_service.check_algorithms([new.algorithm])

    parent, issuer = None, None
    if new.parent_id is not None:
        # Locked so the parent can't be revoked between this check and the commit.
        parent = await get(db, new.parent_id, lock=True)
        await _require_usable(db, parent)
        issuer = await _issuer(db, parent)

    attributes = [
        (NameOID.COUNTRY_NAME, new.country),
        (NameOID.ORGANIZATION_NAME, new.organization),
        (NameOID.COMMON_NAME, new.common_name),
    ]
    provider = PROVIDERS[DEFAULT_PROVIDER]
    # Key generation can take seconds (RSA), so keep it off the event loop.
    ref, key = await asyncio.to_thread(provider.generate, algorithm)
    try:
        certificate = pki.create_ca(
            subject=x509.Name([x509.NameAttribute(oid, v) for oid, v in attributes if v]),
            key=key,
            algorithm=algorithm,
            days=new.days,
            path_length=new.path_length,
            issuer=issuer,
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
    spec = TemplateSpec.model_validate(template.spec)
    try:
        request = pki.check_request(csr, spec, days)
        template_service.check_algorithms([request.algorithm.name])
        certificate = pki.issue(request, spec, await _issuer(db, ca))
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
    row.revoked_at = datetime.now(UTC).replace(microsecond=0)
    row.revocation_reason = reason.name
    ca = await get(db, row.ca_id, lock=True)
    if row.subordinate_ca_id is not None:
        subordinate = await get(db, row.subordinate_ca_id, lock=True)
        subordinate.revoked_at = row.revoked_at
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
