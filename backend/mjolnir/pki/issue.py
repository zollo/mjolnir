"""Building and signing certificates and CRLs."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, NameOID

from mjolnir.pki import constraints
from mjolnir.pki.algorithms import Algorithm, UnsupportedKey, identify
from mjolnir.pki.constraints import PermittedNames
from mjolnir.pki.templates import KeyUsage, Names, Refused, TemplateSpec

# Certificates start slightly in the past, for clients whose clock runs behind.
BACKDATE = timedelta(minutes=5)
CRL_LIFETIME = timedelta(days=7)
RESPONDER_LIFETIME = timedelta(days=30)


@dataclass(frozen=True)
class Issuer:
    """A CA that can sign: its certificate, key and where its CRL and certificate live."""

    certificate: x509.Certificate
    key: Any
    crl_url: str
    certificate_url: str
    ocsp_url: str

    @property
    def path_length(self) -> int | None:
        constraints = self.certificate.extensions.get_extension_for_class(x509.BasicConstraints)
        return constraints.value.path_length


def now() -> datetime:
    """The current time in whole seconds, as certificates store it."""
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
                        AuthorityInformationAccessOID.OCSP, uri(issuer.ocsp_url)
                    ),
                    x509.AccessDescription(
                        AuthorityInformationAccessOID.CA_ISSUERS, uri(issuer.certificate_url)
                    ),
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
    permitted: PermittedNames | None = None,
) -> x509.Certificate:
    """A root (no issuer: self-signed) or an intermediate CA certificate."""
    issued = now()
    not_after = issued + timedelta(days=days)
    public_key = key.public_key()
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(issued - BACKDATE)
        .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
        .add_extension(_key_usage(key_cert_sign=True, crl_sign=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
    )
    if permitted is not None:
        builder = builder.add_extension(permitted.extension(), critical=True)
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


def issue(
    request: Request, spec: TemplateSpec, issuer: Issuer, chain: list[x509.Certificate]
) -> x509.Certificate:
    """`chain` is the issuing CA and every CA above it, for their name constraints."""
    constraints.check(chain, request.names.subject, request.names.alternative)
    issued = now()
    ca = issuer.certificate
    # Never outlive the CA: shorten rather than refuse, so renewals keep working near its end.
    not_after = min(issued + timedelta(days=request.days), ca.not_valid_after_utc)
    if not_after <= issued:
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
        .not_valid_before(max(issued - BACKDATE, ca.not_valid_before_utc))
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


def create_ocsp_responder(issuer: Issuer, public_key: Any) -> x509.Certificate:
    """A short-lived certificate for answering OCSP on the CA's behalf."""
    issued = now()
    ca = issuer.certificate
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "OCSP responder")]))
        .issuer_name(ca.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(max(issued - BACKDATE, ca.not_valid_before_utc))
        .not_valid_after(min(issued + RESPONDER_LIFETIME, ca.not_valid_after_utc))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_key_usage(digital_signature=True), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]), critical=False)
        # Clients don't check the responder itself for revocation; its short life covers that.
        .add_extension(x509.OCSPNoCheck(), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), critical=False)
        .add_extension(_authority_key_identifier(ca), critical=False)
        .sign(issuer.key, identify(ca.public_key()).signature_hash)
    )


@dataclass(frozen=True)
class Revoked:
    serial: int
    at: datetime
    reason: x509.ReasonFlags


def create_crl(
    issuer: Issuer, revoked: Iterable[Revoked], number: int
) -> x509.CertificateRevocationList:
    issued = now()
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer.certificate.subject)
        .last_update(issued - BACKDATE)
        .next_update(issued + CRL_LIFETIME)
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


# ── CAs signed or kept elsewhere ────────────────────────────────────────


def create_ca_request(subject: x509.Name, key: Any, algorithm: Algorithm) -> str:
    """A CSR for a CA whose certificate an outside (offline) CA will sign."""
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(_key_usage(key_cert_sign=True, crl_sign=True), critical=True)
        .sign(key, algorithm.signature_hash)
    )
    return csr.public_bytes(Encoding.PEM).decode()


_STRONG = (hashes.SHA256, hashes.SHA384, hashes.SHA512)


def load_ca_certificate(pem: str) -> tuple[x509.Certificate, Algorithm]:
    """Read a CA certificate made elsewhere; `Refused` if it can't serve as one here."""
    try:
        found = x509.load_pem_x509_certificates(pem.encode())
        if len(found) != 1:
            raise Refused("Send exactly one certificate")
        certificate = found[0]
        algorithm = identify(certificate.public_key())
        extensions = certificate.extensions
        basic = extensions.get_extension_for_class(x509.BasicConstraints).value
        usage = extensions.get_extension_for_class(x509.KeyUsage).value
        extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
        used = certificate.signature_hash_algorithm
    except Refused:
        raise
    except x509.ExtensionNotFound as exc:
        raise Refused(
            "A CA certificate needs basic constraints, key usage and a subject key identifier"
        ) from exc
    except (ValueError, UnsupportedAlgorithm, x509.DuplicateExtension) as exc:
        raise Refused("This is not a CA certificate Mjolnir can use") from exc
    if not basic.ca or not usage.key_cert_sign or not usage.crl_sign:
        raise Refused("This certificate is not for a CA that signs certificates and CRLs")
    if not algorithm.ca or (used is not None and not isinstance(used, _STRONG)):
        raise Refused("This CA certificate's key or signature is too weak")
    if not list(certificate.subject):
        raise Refused("A CA certificate needs a subject")
    current = now()
    if not certificate.not_valid_before_utc <= current < certificate.not_valid_after_utc:
        raise Refused("This CA certificate is expired or not valid yet")
    return certificate, algorithm


def is_issued_by(certificate: x509.Certificate, issuer: x509.Certificate) -> bool:
    try:
        certificate.verify_directly_issued_by(issuer)
        return True
    except (ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm):
        return False


def check_below(certificate: x509.Certificate, parent: x509.Certificate) -> None:
    """`Refused` if the parent's path length leaves no room for this CA."""
    limit, own = (
        c.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length
        for c in (parent, certificate)
    )
    if limit is not None and (limit == 0 or own is None or own >= limit):
        raise Refused("The parent CA's path length does not leave room for this CA")


def load_crl(pem: str, ca: x509.Certificate) -> x509.CertificateRevocationList:
    """Read a CRL signed elsewhere by `ca`; `Refused` if clients couldn't rely on it."""
    try:
        crl = x509.load_pem_x509_crl(pem.encode())
        valid = crl.issuer == ca.subject and crl.is_signature_valid(ca.public_key())
        partial = any(extension.critical for extension in crl.extensions)
    except (ValueError, TypeError, UnsupportedAlgorithm, x509.DuplicateExtension) as exc:
        raise Refused("This is not a CRL Mjolnir can read") from exc
    if not valid:
        raise Refused("This CRL was not signed by that CA")
    if partial:
        raise Refused("Only complete CRLs are supported, not delta or partitioned ones")
    if crl.next_update_utc is None or crl.next_update_utc <= now():
        raise Refused("This CRL has expired")
    return crl
