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


class IdentityProvider(UUIDMixin, TimestampMixin, TenantOwned, Base):
    """A tenant's OpenID Connect provider for single sign-on. One per tenant."""

    __tablename__ = "identity_providers"
    __table_args__ = (UniqueConstraint("tenant_id"),)

    issuer: Mapped[str] = mapped_column(String(500))
    client_id: Mapped[str] = mapped_column(String(200))
    client_secret: Mapped[str] = mapped_column(Text)  # encrypted
    # The token claim that lists someone's groups or roles, and what those are worth here.
    role_claim: Mapped[str] = mapped_column(String(200))
    role_map: Mapped[dict[str, list[str]]] = mapped_column(JSONB)
    default_roles: Mapped[list[str]] = mapped_column(ARRAY(String(20)))
    enabled: Mapped[bool]


class User(UUIDMixin, TimestampMixin, TenantOwned, Base):
    """A person: with a local account (issuer "local", see services/accounts.py), or known
    from single sign-on, where the provider owns who they are."""

    __tablename__ = "users"
    __table_args__ = (UniqueConstraint("tenant_id", "issuer", "subject"),)

    issuer: Mapped[str] = mapped_column(String(500))
    subject: Mapped[str] = mapped_column(String(255))
    email: Mapped[str] = mapped_column(String(320))
    name: Mapped[str] = mapped_column(String(200))
    roles: Mapped[list[str]] = mapped_column(ARRAY(String(20)))
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    disabled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Local accounts only.
    password_hash: Mapped[str | None] = mapped_column(String(200))
    setup_hash: Mapped[str | None] = mapped_column(String(64), unique=True)
    setup_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    failed_logins: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class BrowserSession(UUIDMixin, TimestampMixin, Base):
    """A signed-in browser: a person, or an API key typed into the sign-in page."""

    __tablename__ = "sessions"

    tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("tenants.id", ondelete="RESTRICT"), index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id"), index=True)
    api_key_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("api_keys.id"))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class CertificateAuthority(UUIDMixin, TimestampMixin, TenantOwned, Base):
    __tablename__ = "cas"
    __table_args__ = (UniqueConstraint("tenant_id", "name"),)

    name: Mapped[str] = mapped_column(String(100))
    parent_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("cas.id"))
    algorithm: Mapped[str] = mapped_column(String(20))
    certificate: Mapped[bytes] = mapped_column(LargeBinary)  # DER
    not_after: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    key_provider: Mapped[str] = mapped_column(String(20))
    # "external": the key is somewhere else (an offline root), and this CA can't sign here.
    key_ref: Mapped[str] = mapped_column(String(200))
    # Set when the CA's own certificate is revoked: it signs nothing but CRLs from then on.
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    crl: Mapped[bytes | None] = mapped_column(LargeBinary)
    crl_number: Mapped[int] = mapped_column(BigInteger, default=0)
    crl_refresh_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # The current OCSP responder, replaced regularly.
    ocsp_certificate: Mapped[bytes | None] = mapped_column(LargeBinary)
    ocsp_key_ref: Mapped[str | None] = mapped_column(String(200))
    ocsp_refresh_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class CARequest(UUIDMixin, TimestampMixin, TenantOwned, Base):
    """A CA waiting for an outside CA to sign its certificate. Its key already exists."""

    __tablename__ = "ca_requests"

    name: Mapped[str] = mapped_column(String(100))
    algorithm: Mapped[str] = mapped_column(String(20))
    csr: Mapped[str] = mapped_column(Text)  # PEM
    key_provider: Mapped[str] = mapped_column(String(20))
    key_ref: Mapped[str] = mapped_column(String(200))
    ca_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("cas.id"))
    cancelled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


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


# ── ACME ────────────────────────────────────────────────────────────────


class AcmeEndpoint(UUIDMixin, TimestampMixin, TenantOwned, Base):
    """An ACME directory: certificates from one CA under one template."""

    __tablename__ = "acme_endpoints"
    __table_args__ = (UniqueConstraint("tenant_id", "name"),)

    name: Mapped[str] = mapped_column(String(40))
    ca_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("cas.id"))
    template_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("templates.id"))
    # New accounts must present an access key (external account binding).
    access_key_required: Mapped[bool] = mapped_column(default=True)
    enabled: Mapped[bool] = mapped_column(default=True)


class AcmeAccount(UUIDMixin, TimestampMixin, TenantOwned, Base):
    __tablename__ = "acme_accounts"
    __table_args__ = (UniqueConstraint("endpoint_id", "thumbprint"),)

    endpoint_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("acme_endpoints.id"))
    jwk: Mapped[dict[str, str]] = mapped_column(JSONB)
    thumbprint: Mapped[str] = mapped_column(String(43))
    contact: Mapped[list[str]] = mapped_column(JSONB, default=list)
    status: Mapped[str] = mapped_column(String(20), default="valid")


class AcmeAccessKey(UUIDMixin, TimestampMixin, TenantOwned, Base):
    """An external account binding key. It admits one account, then its secret is erased."""

    __tablename__ = "acme_access_keys"

    endpoint_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("acme_endpoints.id"), index=True
    )
    name: Mapped[str] = mapped_column(String(100))
    secret: Mapped[str | None] = mapped_column(Text)  # encrypted
    account_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("acme_accounts.id"))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AcmeNonce(TenantOwned, Base):
    __tablename__ = "acme_nonces"

    nonce: Mapped[str] = mapped_column(String(43), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class AcmeOrder(UUIDMixin, TimestampMixin, TenantOwned, Base):
    __tablename__ = "acme_orders"

    account_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("acme_accounts.id"), index=True)
    status: Mapped[str] = mapped_column(String(20), default="pending")
    identifiers: Mapped[list[dict[str, str]]] = mapped_column(JSONB)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    error: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    certificate_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("certificates.id"), index=True
    )
    # The certificate this order renews (RFC 9773).
    replaces_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("certificates.id"), index=True
    )


class AcmeAuthorization(UUIDMixin, TimestampMixin, TenantOwned, Base):
    __tablename__ = "acme_authorizations"

    order_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("acme_orders.id"), index=True)
    kind: Mapped[str] = mapped_column(String(10))  # dns | ip
    name: Mapped[str] = mapped_column(String(255))  # without the "*." of a wildcard
    wildcard: Mapped[bool]
    status: Mapped[str] = mapped_column(String(20), default="pending")


class AcmeChallenge(UUIDMixin, TimestampMixin, TenantOwned, Base):
    __tablename__ = "acme_challenges"

    authorization_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("acme_authorizations.id"), index=True
    )
    kind: Mapped[str] = mapped_column(String(20))
    token: Mapped[str] = mapped_column(String(43))
    status: Mapped[str] = mapped_column(String(20), default="pending")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    validated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
