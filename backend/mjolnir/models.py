"""ORM models. Every table except `tenants` carries `tenant_id` and is under row-level security."""
from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    BigInteger,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column
from zollo_platform.models import TimestampMixin, UUIDMixin

from mjolnir.db import Base


class Role(StrEnum):
    admin = "admin"  # CAs, templates and API keys
    issuer = "issuer"  # issue and revoke certificates
    auditor = "auditor"  # read the audit log


class Tenant(UUIDMixin, TimestampMixin, Base):
    __tablename__ = "tenants"

    slug: Mapped[str] = mapped_column(String(40), unique=True)
    name: Mapped[str] = mapped_column(String(200))


class TenantOwned:
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("tenants.id", ondelete="RESTRICT"), index=True
    )


class ApiKey(UUIDMixin, TimestampMixin, Base):
    """A key for one tenant, or for the operator (no tenant), who manages tenants."""

    __tablename__ = "api_keys"

    tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("tenants.id", ondelete="RESTRICT"), index=True
    )
    name: Mapped[str] = mapped_column(String(100))
    key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    roles: Mapped[list[str]] = mapped_column(ARRAY(String(20)))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class CertificateAuthority(UUIDMixin, TimestampMixin, TenantOwned, Base):
    __tablename__ = "cas"
    __table_args__ = (UniqueConstraint("tenant_id", "name"),)

    name: Mapped[str] = mapped_column(String(100))
    parent_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("cas.id"))
    algorithm: Mapped[str] = mapped_column(String(20))
    certificate: Mapped[bytes] = mapped_column(LargeBinary)  # DER
    not_after: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    key_provider: Mapped[str] = mapped_column(String(20))
    key_ref: Mapped[str] = mapped_column(String(200))
    # Set when the CA's own certificate is revoked: it signs nothing but CRLs from then on.
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    crl: Mapped[bytes | None] = mapped_column(LargeBinary)
    crl_number: Mapped[int] = mapped_column(BigInteger, default=0)
    crl_refresh_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class Template(UUIDMixin, TimestampMixin, TenantOwned, Base):
    __tablename__ = "templates"
    __table_args__ = (UniqueConstraint("tenant_id", "name"),)

    name: Mapped[str] = mapped_column(String(100))
    version: Mapped[int] = mapped_column(Integer, default=1)
    spec: Mapped[dict[str, Any]] = mapped_column(JSONB)


class Certificate(UUIDMixin, TimestampMixin, TenantOwned, Base):
    """Every certificate a CA signed, including those of intermediate CAs."""

    __tablename__ = "certificates"
    __table_args__ = (UniqueConstraint("ca_id", "serial"),)

    ca_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("cas.id"), index=True)
    # Set when this is the certificate of an intermediate CA.
    subordinate_ca_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("cas.id"))
    template_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("templates.id"))
    template_version: Mapped[int | None] = mapped_column(Integer)
    serial: Mapped[str] = mapped_column(String(40))  # lowercase hex
    subject: Mapped[str] = mapped_column(Text)
    names: Mapped[list[str]] = mapped_column(JSONB)
    algorithm: Mapped[str] = mapped_column(String(20))
    certificate: Mapped[bytes] = mapped_column(LargeBinary)  # DER
    not_before: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    not_after: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revocation_reason: Mapped[str | None] = mapped_column(String(40))


class AuditEvent(TenantOwned, Base):
    """One link of a tenant's hash chain. The app role can insert and read, nothing else."""

    __tablename__ = "audit_events"
    __table_args__ = (UniqueConstraint("tenant_id", "seq"),)

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    seq: Mapped[int] = mapped_column(BigInteger)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    actor: Mapped[str] = mapped_column(String(200))
    action: Mapped[str] = mapped_column(String(60))
    target: Mapped[str] = mapped_column(String(200))
    details: Mapped[dict[str, Any]] = mapped_column(JSONB)
    previous_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))
