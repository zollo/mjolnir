"""Finding certificates, and counting them."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from enum import StrEnum

from sqlalchemy import Text, and_, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from mjolnir.models import Certificate, CertificateAuthority

SOON = timedelta(days=30)


class Status(StrEnum):
    valid = "valid"
    expiring = "expiring"
    expired = "expired"
    revoked = "revoked"


class Kind(StrEnum):
    issued = "issued"  # under a template
    ca = "ca"  # an intermediate CA's own


def _is(status: Status):
    now = datetime.now(UTC)
    if status is Status.revoked:
        return Certificate.revoked_at.is_not(None)
    rule = {
        Status.valid: Certificate.not_after > now,
        Status.expiring: and_(Certificate.not_after > now, Certificate.not_after <= now + SOON),
        Status.expired: Certificate.not_after <= now,
    }[status]
    return and_(Certificate.revoked_at.is_(None), rule)


async def search(
    db: AsyncSession,
    *,
    ca_id: uuid.UUID | None,
    q: str | None,
    status: Status | None,
    kind: Kind | None,
    limit: int,
    offset: int,
) -> list[Certificate]:
    query = select(Certificate).order_by(Certificate.created_at.desc(), Certificate.id)
    if ca_id is not None:
        query = query.where(Certificate.ca_id == ca_id)
    if q and q.strip():
        part = q.strip()
        serial = part.replace(":", "").lower()
        query = query.where(
            or_(
                Certificate.subject.icontains(part, autoescape=True),
                cast(Certificate.names, Text).icontains(part, autoescape=True),
                Certificate.serial.startswith(serial, autoescape=True),
            )
        )
    if status is not None:
        query = query.where(_is(status))
    if kind is Kind.issued:
        query = query.where(Certificate.template_id.is_not(None))
    elif kind is Kind.ca:
        query = query.where(Certificate.subordinate_ca_id.is_not(None))
    return list(await db.scalars(query.limit(limit).offset(offset)))


async def summary(db: AsyncSession) -> dict[str, int]:
    """Counts of certificates issued under templates, by status, and of CAs in service."""
    columns = [func.count().filter(_is(s)).label(s.value) for s in Status]
    row = (
        await db.execute(select(*columns).where(Certificate.template_id.is_not(None)))
    ).one()
    cas = await db.scalar(
        select(func.count())
        .select_from(CertificateAuthority)
        .where(CertificateAuthority.revoked_at.is_(None))
    )
    return {**row._mapping, "cas": cas}
