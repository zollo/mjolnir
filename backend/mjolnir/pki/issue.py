"""Building and signing certificates and CRLs."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.x509.oid import AuthorityInformationAccessOID

from mjolnir.pki.algorithms import Algorithm, UnsupportedKey, identify
from mjolnir.pki.templates import KeyUsage, Names, Refused, TemplateSpec

# Certificates start slightly in the past, for clients whose clock runs behind.
BACKDATE = timedelta(minutes=5)
CRL_LIFETIME = timedelta(days=7)


@dataclass(frozen=True)
class Issuer:
    """A CA that can sign: its certificate, key and where its CRL and certificate live."""

    certificate: x509.Certificate
    key: Any
    crl_url: str
    certificate_url: str

    @property
    def path_length(self) -> int | None:
        constraints = self.certificate.extensions.get_extension_for_class(x509.BasicConstraints)
        return constraints.value.path_length


def _now() -> datetime:
    return datetime.now(UTC).replace(microsecond=0)


def _key_usage(**on: bool) -> x509.KeyUsage:
    fields = (
        "digital_signature content_commitment key_encipherment data_encipherment "
        "key_agreement key_cert_sign crl_sign encipher_only decipher_only"
    ).split()
    return x509.KeyUsage(**{f: on.get(f, False) for f in fields})


def _authority_key_identifier(issuer: x509.Certificate) -> x509.AuthorityKeyIdentifier:
    ski = issuer.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
    return x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski.value)


def _with_issuer_pointers(
    builder: x509.CertificateBuilder, issuer: Issuer
) -> x509.CertificateBuilder:
    uri = x509.UniformResourceIdentifier
    return (
        builder.add_extension(_authority_key_identifier(issuer.certificate), critical=False)
        .add_extension(
            x509.CRLDistributionPoints(
                [x509.DistributionPoint([uri(issuer.crl_url)], None, None, None)]
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityInformationAccess(
                [
                    x509.AccessDescription(
                        AuthorityInformationAccessOID.CA_ISSUERS, uri(issuer.certificate_url)
                    )
                ]
            ),
            critical=False,
        )
    )


def create_ca(
    *,
    subject: x509.Name,
    key: Any,
    algorithm: Algorithm,
    days: int,
    path_length: int | None,
    issuer: Issuer | None = None,
) -> x509.Certificate:
    """A root (no issuer: self-signed) or an intermediate CA certificate."""
    now = _now()
    not_after = now + timedelta(days=days)
    public_key = key.public_key()
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - BACKDATE)
        .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
        .add_extension(_key_usage(key_cert_sign=True, crl_sign=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
    )
    if issuer is None:
        return (
            builder.issuer_name(subject)
            .not_valid_after(not_after)
            .sign(key, algorithm.signature_hash)
        )

    parent_length = issuer.path_length
    if parent_length is not None and (path_length is None or path_length >= parent_length):
        raise Refused("The parent CA's path length does not leave room for this CA")
    parent = issuer.certificate
    if not_after > parent.not_valid_after_utc:
        raise Refused("A CA cannot outlive the CA that signs it")
    builder = builder.issuer_name(parent.subject).not_valid_after(not_after)
    return _with_issuer_pointers(builder, issuer).sign(
        issuer.key, identify(parent.public_key()).signature_hash
    )


@dataclass(frozen=True)
class Request:
    """A CSR that passed the template: ready to sign."""

    public_key: Any
    algorithm: Algorithm
    names: Names
    days: int


def check_request(csr_pem: str, spec: TemplateSpec, days: int | None) -> Request:
    """Check a CSR against a template; `Refused` says what is wrong with it."""
    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode())
        # Proof that the requester holds the private key.
        if not csr.is_signature_valid:
            raise Refused("The request's signature is not valid")
        public_key = csr.public_key()
        algorithm = identify(public_key)
    except Refused:
        raise
    except UnsupportedKey as exc:
        raise Refused(str(exc)) from exc
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise Refused("This is not a certificate request Mjolnir can read") from exc
    if algorithm.name not in spec.key_algorithms:
        raise Refused(f"This template does not allow {algorithm.name} keys")
    return Request(public_key, algorithm, spec.names(csr), spec.days(days))


def issue(request: Request, spec: TemplateSpec, issuer: Issuer) -> x509.Certificate:
    now = _now()
    ca = issuer.certificate
    # Never outlive the CA: shorten rather than refuse, so renewals keep working near its end.
    not_after = min(now + timedelta(days=request.days), ca.not_valid_after_utc)
    if not_after <= now:
        raise Refused("This CA has expired")
    usages = set(spec.key_usage)
    if request.algorithm.family != "rsa":
        usages.discard(KeyUsage.key_encipherment)
    builder = (
        x509.CertificateBuilder()
        .subject_name(request.names.subject)
        .issuer_name(ca.subject)
        .public_key(request.public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(max(now - BACKDATE, ca.not_valid_before_utc))
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([usage.oid for usage in spec.extended_key_usage]),
            critical=False,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(request.public_key), critical=False
        )
    )
    if usages:
        builder = builder.add_extension(_key_usage(**{u.value: True for u in usages}), True)
    if request.names.alternative:
        # RFC 5280: critical when the subject is empty.
        builder = builder.add_extension(
            x509.SubjectAlternativeName(request.names.alternative),
            critical=not list(request.names.subject),
        )
    return _with_issuer_pointers(builder, issuer).sign(
        issuer.key, identify(ca.public_key()).signature_hash
    )


@dataclass(frozen=True)
class Revoked:
    serial: int
    at: datetime
    reason: x509.ReasonFlags


def create_crl(
    issuer: Issuer, revoked: Iterable[Revoked], number: int
) -> x509.CertificateRevocationList:
    now = _now()
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer.certificate.subject)
        .last_update(now - BACKDATE)
        .next_update(now + CRL_LIFETIME)
        .add_extension(_authority_key_identifier(issuer.certificate), critical=False)
        .add_extension(x509.CRLNumber(number), critical=False)
    )
    for entry in revoked:
        item = (
            x509.RevokedCertificateBuilder().serial_number(entry.serial).revocation_date(entry.at)
        )
        if entry.reason is not x509.ReasonFlags.unspecified:
            item = item.add_extension(x509.CRLReason(entry.reason), critical=False)
        builder = builder.add_revoked_certificate(item.build())
    return builder.sign(
        issuer.key, identify(issuer.certificate.public_key()).signature_hash
    )
