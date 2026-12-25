"""Certificate requests for tests."""
from __future__ import annotations

import ipaddress

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from mjolnir.pki.algorithms import ALGORITHMS


def san(value: str) -> x509.GeneralName:
    if "://" in value:
        return x509.UniformResourceIdentifier(value)
    if "@" in value:
        return x509.RFC822Name(value)
    try:
        return x509.IPAddress(ipaddress.ip_address(value))
    except ValueError:
        return x509.DNSName(value)


def make_csr(*names: str, cn: str | None = None, algorithm: str = "ecdsa-p256", extra=()) -> str:
    key = ALGORITHMS[algorithm].generate()
    subject = [x509.NameAttribute(NameOID.COMMON_NAME, cn)] if cn else []
    builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name(subject))
    if names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([san(n) for n in names]), critical=False
        )
    for extension in extra:
        builder = builder.add_extension(extension, critical=True)
    csr = builder.sign(key, ALGORITHMS[algorithm].signature_hash)
    return csr.public_bytes(Encoding.PEM).decode()
