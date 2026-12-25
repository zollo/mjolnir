"""Certificate templates: what a tenant is willing to sign.

A CSR only contributes its public key and the names it asks for. Usages, lifetime and
every other extension come from the template. Names are refused unless a rule allows them,
so an empty rule list allows nothing.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Annotated, Self

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from mjolnir.pki.algorithms import ALGORITHMS

MAX_NAMES = 100


class Refused(ValueError):
    """The request asks for something the template does not allow."""


class KeyUsage(StrEnum):
    digital_signature = "digital_signature"
    content_commitment = "content_commitment"
    # Only put on RSA certificates; other keys can't encipher.
    key_encipherment = "key_encipherment"


class ExtendedKeyUsage(StrEnum):
    server_auth = "server_auth"
    client_auth = "client_auth"
    code_signing = "code_signing"
    email_protection = "email_protection"

    @property
    def oid(self) -> x509.ObjectIdentifier:
        return getattr(ExtendedKeyUsageOID, self.name.upper())


class CommonName(StrEnum):
    san = "san"  # must repeat one of the certificate's alternative names
    any = "any"  # free text, for people and devices
    drop = "drop"  # left out of the certificate


_LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
_DNS = re.compile(rf"(?:\*\.)?{_LABEL}(?:\.{_LABEL})*")
Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]


def dns_name(value: str) -> str | None:
    value = value.lower()
    return value if len(value) <= 253 and _DNS.fullmatch(value) else None


@dataclass(frozen=True)
class Names:
    subject: x509.Name
    alternative: list[x509.GeneralName]

    def display(self) -> list[str]:
        return [str(n.value) for n in self.alternative]


class TemplateSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key_algorithms: list[str] = Field(
        default=["rsa-2048", "rsa-3072", "rsa-4096", "ecdsa-p256", "ecdsa-p384"], min_length=1
    )
    default_days: int = Field(default=90, ge=1, le=3650)
    max_days: int = Field(default=90, ge=1, le=3650)
    key_usage: list[KeyUsage] = [KeyUsage.digital_signature]
    extended_key_usage: list[ExtendedKeyUsage] = Field(min_length=1)

    common_name: CommonName = CommonName.san
    organization: Text | None = None
    organizational_unit: Text | None = None
    country: Annotated[str, StringConstraints(pattern=r"^[A-Z]{2}$")] | None = None

    # "example.com" allows that name; with allow_subdomains also everything under it.
    # "*" allows any DNS name.
    dns_domains: list[str] = []
    allow_subdomains: bool = True
    allow_wildcards: bool = False
    ip_ranges: list[str] = []
    email_domains: list[str] = []
    # Each must end in "/", so "spiffe://prod/" can't also match "spiffe://prod-evil/".
    uri_prefixes: list[str] = []

    @field_validator("key_algorithms")
    @classmethod
    def _known_algorithms(cls, value: list[str]) -> list[str]:
        if unknown := sorted(set(value) - ALGORITHMS.keys()):
            raise ValueError(f"Unknown algorithms: {', '.join(unknown)}")
        return value

    @field_validator("max_days")
    @classmethod
    def _max_covers_default(cls, value: int, info) -> int:
        if value < info.data.get("default_days", 0):
            raise ValueError("max_days must be at least default_days")
        return value

    @field_validator("dns_domains", "email_domains")
    @classmethod
    def _domains(cls, value: list[str], info) -> list[str]:
        out = []
        for domain in value:
            if domain == "*" and info.field_name == "dns_domains":
                out.append(domain)
                continue
            name = dns_name(domain)
            if name is None or name.startswith("*"):
                raise ValueError(f"{domain!r} is not a domain name")
            out.append(name)
        return out

    @field_validator("ip_ranges")
    @classmethod
    def _ranges(cls, value: list[str]) -> list[str]:
        return [str(ipaddress.ip_network(v)) for v in value]

    @field_validator("uri_prefixes")
    @classmethod
    def _prefixes(cls, value: list[str]) -> list[str]:
        for prefix in value:
            if "://" not in prefix or not prefix.endswith("/") or prefix.endswith("://"):
                raise ValueError(f"{prefix!r} must look like scheme://host/ and end in /")
        return value

    def days(self, requested: int | None) -> int:
        if requested is None:
            return self.default_days
        if not 1 <= requested <= self.max_days:
            raise Refused(f"This template allows 1 to {self.max_days} days")
        return requested

    def names(self: Self, csr: x509.CertificateSigningRequest) -> Names:
        """The names the certificate will carry; `Refused` if any is not allowed."""
        try:
            extension = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            requested = list(extension.value)
        except x509.ExtensionNotFound:
            requested = []
        except (ValueError, x509.DuplicateExtension) as exc:
            raise Refused("The request's extensions could not be read") from exc
        if len(requested) > MAX_NAMES:
            raise Refused(f"A certificate can carry at most {MAX_NAMES} names")
        alternative = list(dict.fromkeys(self.check(name) for name in requested))
        common_name = self._common_name(csr, alternative)
        if common_name is None and not alternative:
            raise Refused("The request names nothing this template would put in a certificate")

        attributes = [
            (NameOID.COUNTRY_NAME, self.country),
            (NameOID.ORGANIZATION_NAME, self.organization),
            (NameOID.ORGANIZATIONAL_UNIT_NAME, self.organizational_unit),
            (NameOID.COMMON_NAME, common_name),
        ]
        subject = x509.Name([x509.NameAttribute(oid, v) for oid, v in attributes if v])
        return Names(subject, alternative)

    def _common_name(
        self, csr: x509.CertificateSigningRequest, alternative: list[x509.GeneralName]
    ) -> str | None:
        values = [a.value for a in csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
        if not values or self.common_name is CommonName.drop:
            return None
        if len(values) > 1:
            raise Refused("The request has more than one common name")
        value = values[0]
        if not isinstance(value, str) or not value.strip() or not value.isprintable():
            raise Refused("The common name is not readable text")
        if len(value) > 64:
            raise Refused("The common name is longer than 64 characters")
        if self.common_name is CommonName.san:
            allowed = {str(n.value).lower() for n in alternative}
            if value.lower() not in allowed:
                raise Refused(
                    f"The common name {value!r} must also be one of the alternative names"
                )
        return value

    def check(self, name: x509.GeneralName) -> x509.GeneralName:
        """The name in the form it will be issued; `Refused` if it is not allowed."""
        if isinstance(name, x509.DNSName):
            return self._check_dns(name.value)
        if isinstance(name, x509.IPAddress):
            address = name.value
            if isinstance(address, ipaddress.IPv4Address | ipaddress.IPv6Address) and any(
                address in ipaddress.ip_network(r) for r in self.ip_ranges
            ):
                return name
        elif isinstance(name, x509.RFC822Name):
            local, _, domain = name.value.rpartition("@")
            if local and domain.lower() in self.email_domains:
                return name
        elif isinstance(name, x509.UniformResourceIdentifier):
            if ".." not in name.value and any(
                name.value.startswith(p) and name.value != p for p in self.uri_prefixes
            ):
                return name
        else:
            raise Refused("The request has a kind of name Mjolnir does not issue")
        raise Refused(f"This template does not allow {name.value}")

    def _check_dns(self, value: str) -> x509.GeneralName:
        name = dns_name(value)
        if name is None:
            raise Refused(f"{value!r} is not a valid DNS name")
        base = name
        wildcard = name.startswith("*.")
        if wildcard:
            if not self.allow_wildcards:
                raise Refused(f"This template does not allow the wildcard {name}")
            base = name[2:]
        for domain in self.dns_domains:
            # A wildcard stands for subdomains, so it needs those to be allowed.
            exact = base == domain and (self.allow_subdomains or not wildcard)
            below = self.allow_subdomains and base.endswith(f".{domain}")
            if domain == "*" or exact or below:
                return x509.DNSName(name)
        raise Refused(f"This template does not allow {name}")


# Starting points for new templates. The name rules are left for the tenant to fill in.
PRESETS: dict[str, TemplateSpec] = {
    "tls-server": TemplateSpec(
        key_usage=[KeyUsage.digital_signature, KeyUsage.key_encipherment],
        extended_key_usage=[ExtendedKeyUsage.server_auth],
    ),
    "tls-client": TemplateSpec(
        extended_key_usage=[ExtendedKeyUsage.client_auth], common_name=CommonName.any
    ),
    "user": TemplateSpec(
        key_usage=[KeyUsage.digital_signature, KeyUsage.key_encipherment],
        extended_key_usage=[ExtendedKeyUsage.client_auth, ExtendedKeyUsage.email_protection],
        common_name=CommonName.any,
        default_days=365,
        max_days=365,
    ),
    "code-signing": TemplateSpec(
        extended_key_usage=[ExtendedKeyUsage.code_signing],
        common_name=CommonName.any,
        key_algorithms=["rsa-3072", "rsa-4096", "ecdsa-p256", "ecdsa-p384"],
        default_days=365,
        max_days=365,
    ),
}
