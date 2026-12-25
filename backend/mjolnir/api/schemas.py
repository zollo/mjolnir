"""Request and response bodies."""
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any

from cryptography import x509
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from mjolnir.models import CARequest, Certificate, CertificateAuthority, Role, User
from mjolnir.pki.constraints import PermittedNames, permitted_names
from mjolnir.pki.templates import TemplateSpec
from mjolnir.services.accounts import LOCAL
from mjolnir.services.authority import EXTERNAL, to_pem

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
Slug = Annotated[str, StringConstraints(pattern=r"^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$")]
SubjectText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]


class In(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Out(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class TenantIn(In):
    slug: Slug
    name: Name


class TenantOut(Out):
    id: uuid.UUID
    slug: str
    name: str
    created_at: datetime


class MeOut(BaseModel):
    name: str
    kind: str = Field(description="user, key or operator")
    roles: list[Role]
    tenant: TenantOut | None = Field(description="Empty for the operator.")
    public_url: str
    acme_url: str
    fips_algorithms_only: bool
    has_password: bool = Field(description="Signs in with a local account.")


class SummaryOut(BaseModel):
    valid: int
    expiring: int = Field(description="Valid, with less than 30 days left.")
    expired: int
    revoked: int
    cas: int


Group = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]


class SsoSettings(Out):
    issuer: Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)]
    client_id: Group
    role_claim: Group = Field(
        default="roles", description="The token claim with someone's groups or roles."
    )
    role_map: dict[Group, list[Role]] = Field(
        default={}, max_length=200, description="What each group or role is worth here."
    )
    default_roles: list[Role] = Field(
        default=[], description="Given to everyone who can sign in. Empty: only mapped people."
    )
    enabled: bool = True


class SsoIn(SsoSettings):
    model_config = ConfigDict(extra="forbid")

    client_secret: Annotated[str, StringConstraints(max_length=500)] | None = Field(
        default=None, description="Leave out to keep the current one."
    )


class SsoOut(BaseModel):
    redirect_uri: str
    settings: SsoSettings | None


class UserIn(In):
    email: Annotated[str, StringConstraints(strip_whitespace=True, max_length=255)]
    name: Name
    roles: set[Role] = Field(min_length=1)


class UserUpdate(In):
    disabled: bool | None = None
    roles: Annotated[set[Role], Field(min_length=1)] | None = Field(
        default=None, description="Local accounts only."
    )


class UserOut(BaseModel):
    id: uuid.UUID
    email: str
    name: str
    roles: list[Role]
    local: bool = Field(description="Signs in with a password, not single sign-on.")
    last_login_at: datetime | None
    disabled_at: datetime | None

    @classmethod
    def of(cls, user: User) -> UserOut:
        fields = {f: getattr(user, f) for f in cls.model_fields if f != "local"}
        return cls(**fields, local=user.issuer == LOCAL)


class UserLinkOut(BaseModel):
    user: UserOut
    link: str = Field(description="For the person to choose a password. Works once, for 72 hours.")


class KeyIn(In):
    name: Name
    roles: set[Role] = Field(min_length=1)


class KeyOut(Out):
    id: uuid.UUID
    name: str
    roles: list[Role]
    created_at: datetime
    revoked_at: datetime | None


class NewKeyOut(KeyOut):
    token: str = Field(description="Shown once; Mjolnir only keeps a hash of it.")


class CAIn(In):
    name: Name
    common_name: SubjectText
    organization: SubjectText | None = None
    country: Annotated[str, StringConstraints(pattern=r"^[A-Z]{2}$")] | None = None
    algorithm: str = "ecdsa-p384"
    days: int = Field(default=3650, ge=1, le=36500)
    parent_id: uuid.UUID | None = Field(default=None, description="Leave out to create a root.")
    path_length: int | None = Field(
        default=None,
        ge=0,
        le=10,
        description="How many CAs may follow below. Defaults to 1 for a root and 0 otherwise.",
    )


    permitted_names: PermittedNames | None = Field(
        default=None,
        description="Limits what this CA, and any CA below it, can ever issue for.",
    )


class CAOut(BaseModel):
    id: uuid.UUID
    name: str
    parent_id: uuid.UUID | None
    algorithm: str
    not_after: datetime
    revoked_at: datetime | None
    key_is_here: bool = Field(description="False for an imported CA, such as an offline root.")
    permitted_names: dict[str, list[str]] | None
    sha256_fingerprint: str
    certificate_pem: str

    @classmethod
    def of(cls, ca: CertificateAuthority) -> CAOut:
        certificate = x509.load_der_x509_certificate(ca.certificate)
        return cls(
            id=ca.id,
            name=ca.name,
            parent_id=ca.parent_id,
            algorithm=ca.algorithm,
            not_after=ca.not_after,
            revoked_at=ca.revoked_at,
            key_is_here=ca.key_provider != EXTERNAL,
            permitted_names=permitted_names(certificate),
            sha256_fingerprint=hashlib.sha256(ca.certificate).hexdigest(),
            certificate_pem=to_pem(ca.certificate),
        )


Pem = Annotated[str, StringConstraints(max_length=65536)]


class CAImportIn(In):
    name: Name
    certificate_pem: Pem


class CARequestIn(In):
    name: Name
    common_name: SubjectText
    organization: SubjectText | None = None
    country: Annotated[str, StringConstraints(pattern=r"^[A-Z]{2}$")] | None = None
    algorithm: str = "ecdsa-p384"


class CARequestOut(BaseModel):
    id: uuid.UUID
    name: str
    algorithm: str
    created_at: datetime
    csr_pem: str = Field(description="Have the offline root sign this.")

    @classmethod
    def of(cls, row: CARequest) -> CARequestOut:
        return cls(
            id=row.id,
            name=row.name,
            algorithm=row.algorithm,
            created_at=row.created_at,
            csr_pem=row.csr,
        )


class CACompleteIn(In):
    certificate_pem: Pem


class CRLIn(In):
    crl_pem: Annotated[str, StringConstraints(max_length=10_000_000)]


class CAUrlsOut(BaseModel):
    """The addresses to put in certificates this CA signs."""

    crl: str
    certificate: str


class TemplateIn(In):
    name: Name
    spec: TemplateSpec


class TemplateOut(Out):
    id: uuid.UUID
    name: str
    version: int
    spec: TemplateSpec


class AcmeEndpointIn(In):
    name: Slug
    ca_id: uuid.UUID
    template_id: uuid.UUID
    access_key_required: bool = Field(
        default=True, description="New clients must present an access key (EAB) to register."
    )


class AcmeEndpointUpdate(In):
    enabled: bool
    access_key_required: bool


class AcmeEndpointOut(Out):
    id: uuid.UUID
    name: str
    ca_id: uuid.UUID
    template_id: uuid.UUID
    access_key_required: bool
    enabled: bool


class AccessKeyIn(In):
    name: Name


class AccessKeyOut(Out):
    id: uuid.UUID = Field(description="The EAB key id (kid).")
    name: str
    account_id: uuid.UUID | None = Field(description="The ACME account that used it, if any.")
    created_at: datetime
    revoked_at: datetime | None


class NewAccessKeyOut(AccessKeyOut):
    hmac_key: str = Field(description="The EAB HMAC key, shown once. It admits one client.")


class CertificateIn(In):
    ca_id: uuid.UUID
    template_id: uuid.UUID
    csr: str = Field(max_length=65536, description="PEM certificate request (PKCS#10).")
    days: int | None = Field(default=None, description="Defaults to the template's default.")


class CertificateOut(BaseModel):
    id: uuid.UUID
    ca_id: uuid.UUID
    subordinate_ca_id: uuid.UUID | None
    template_id: uuid.UUID | None
    template_version: int | None
    serial: str
    subject: str
    names: list[str]
    algorithm: str
    not_before: datetime
    not_after: datetime
    revoked_at: datetime | None
    revocation_reason: str | None
    certificate_pem: str

    @classmethod
    def of(cls, row: Certificate) -> CertificateOut:
        fields = {f: getattr(row, f) for f in cls.model_fields if f != "certificate_pem"}
        return cls(**fields, certificate_pem=to_pem(row.certificate))


class IssuedOut(CertificateOut):
    chain_pem: str = Field(description="The intermediates to serve along with the certificate.")


class RevocationReason(StrEnum):
    unspecified = "unspecified"
    key_compromise = "key_compromise"
    affiliation_changed = "affiliation_changed"
    superseded = "superseded"
    cessation_of_operation = "cessation_of_operation"
    privilege_withdrawn = "privilege_withdrawn"


class RevokeIn(In):
    reason: RevocationReason = RevocationReason.unspecified


class AuditEventOut(Out):
    seq: int
    at: datetime
    actor: str
    action: str
    target: str
    details: dict[str, Any]
    previous_hash: str
    hash: str


class AuditLastOut(BaseModel):
    last: int


class AuditCheckOut(BaseModel):
    intact: bool
    events: int
    head: str
    broken_at: int | None
