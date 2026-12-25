"""Name constraints (RFC 5280 section 4.2.1.10): the names a CA can ever vouch for.

Clients enforce these from the CA's certificate, so they hold even if Mjolnir is broken
into. Mjolnir checks them as well before it signs, and is stricter than the RFC: under a CA
that permits some kinds of names, every kind it doesn't mention is refused.
"""
from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from typing import Self
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.x509.oid import NameOID
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from mjolnir.pki.templates import Refused, dns_name

EVERY_IP = ("0.0.0.0/0", "::/0")


class PermittedNames(BaseModel):
    """What a CA may issue for. Each domain covers its subdomains too."""

    model_config = ConfigDict(extra="forbid", from_attributes=True)

    dns_domains: list[str] = Field(default=[], max_length=100)
    ip_ranges: list[str] = Field(default=[], max_length=100)
    email_domains: list[str] = Field(default=[], max_length=100)

    @field_validator("dns_domains", "email_domains")
    @classmethod
    def _domains(cls, value: list[str]) -> list[str]:
        names = [dns_name(v) for v in value]
        if any(n is None or n.startswith("*") for n in names):
            raise ValueError("Use plain domain names, such as example.com")
        return names

    @field_validator("ip_ranges")
    @classmethod
    def _ranges(cls, value: list[str]) -> list[str]:
        return [str(ipaddress.ip_network(v)) for v in value]

    @model_validator(mode="after")
    def _not_empty(self) -> Self:
        if not (self.dns_domains or self.ip_ranges or self.email_domains):
            raise ValueError("Permit at least one kind of name, or leave this out")
        return self

    def extension(self) -> x509.NameConstraints:
        permitted: list[x509.GeneralName] = [
            *(x509.DNSName(d) for d in self.dns_domains),
            *(x509.IPAddress(ipaddress.ip_network(r)) for r in self.ip_ranges),
            *(x509.RFC822Name(d) for d in self.email_domains),
        ]
        # Constraints on one kind of name leave the others free, so shut those explicitly.
        # There is no dependable way to do that for email: only `check` below refuses those.
        excluded: list[x509.GeneralName] = []
        if not self.dns_domains:
            excluded.append(x509.DNSName(""))
        if not self.ip_ranges:
            excluded += [x509.IPAddress(ipaddress.ip_network(r)) for r in EVERY_IP]
        return x509.NameConstraints(permitted, excluded or None)


def permitted_names(certificate: x509.Certificate) -> dict[str, list[str]] | None:
    """The permitted names in a CA certificate, for display."""
    try:
        found = certificate.extensions.get_extension_for_class(x509.NameConstraints).value
    except x509.ExtensionNotFound:
        return None
    kinds = (
        ("dns_domains", x509.DNSName),
        ("ip_ranges", x509.IPAddress),
        ("email_domains", x509.RFC822Name),
    )
    permitted = found.permitted_subtrees or []
    return {key: [str(n.value) for n in permitted if isinstance(n, cls)] for key, cls in kinds}


def _under(name: str, domain: str) -> bool:
    """A leading dot (used by some CAs) means subdomains only."""
    name, domain = name.lower(), domain.lower()
    if domain.startswith("."):
        return name.endswith(domain)
    return not domain or name == domain or name.endswith(f".{domain}")


def _covers(base: x509.GeneralName, name: x509.GeneralName) -> bool:
    if type(base) is not type(name):
        return False
    if isinstance(name, x509.DNSName):
        return _under(name.value.removeprefix("*."), base.value)
    if isinstance(name, x509.IPAddress):
        return name.value.version == base.value.version and name.value in base.value
    if isinstance(name, x509.RFC822Name):
        if "@" in base.value:
            return name.value.lower() == base.value.lower()
        domain = name.value.rpartition("@")[2].lower()
        # Unlike DNS names, a plain mail domain does not cover its subdomains.
        wanted = base.value.lower()
        return domain.endswith(wanted) if wanted.startswith(".") else domain == wanted
    if isinstance(name, x509.UniformResourceIdentifier):
        host, wanted = (urlsplit(name.value).hostname or "").lower(), base.value.lower()
        return host.endswith(wanted) if wanted.startswith(".") else host == wanted
    return False


def check(
    cas: Iterable[x509.Certificate], subject: x509.Name, alternative: list[x509.GeneralName]
) -> None:
    """`Refused` if any CA in the chain rules out one of the names."""
    names = list(alternative)
    if not any(isinstance(n, x509.DNSName) for n in names):
        # Clients may read a host name out of the common name when there is no other.
        for attribute in subject.get_attributes_for_oid(NameOID.COMMON_NAME):
            value = dns_name(str(attribute.value))
            if value and "." in value and not any(str(n.value) == value for n in names):
                names.append(x509.DNSName(value))
    for ca in cas:
        try:
            found = ca.extensions.get_extension_for_class(x509.NameConstraints).value
        except x509.ExtensionNotFound:
            continue
        permitted, excluded = found.permitted_subtrees or [], found.excluded_subtrees or []
        for name in names:
            blocked = any(_covers(base, name) for base in excluded)
            if blocked or (permitted and not any(_covers(base, name) for base in permitted)):
                raise Refused(f"This CA's name constraints rule out {name.value}")
