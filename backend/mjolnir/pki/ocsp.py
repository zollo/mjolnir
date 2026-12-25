"""OCSP (RFC 6960): signed answers to "is this certificate still good?"

Answers are signed by a short-lived responder certificate, not by the CA key, so a public
endpoint never makes the CA key work.
"""
from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509 import ocsp

from mjolnir.pki.algorithms import identify
from mjolnir.pki.issue import BACKDATE, now

ANSWER_LIFETIME = timedelta(hours=1)
MAX_NONCE = 128


@dataclass(frozen=True)
class Status:
    """What the CA knows of a serial number. `revoked_at` is None for a good one."""

    revoked_at: datetime | None = None
    reason: x509.ReasonFlags | None = None


@dataclass(frozen=True)
class Responder:
    certificate: x509.Certificate
    key: Any


def failure(status: str) -> bytes:
    """An unsigned error answer: malformed_request, unauthorized, try_later..."""
    response = ocsp.OCSPResponseBuilder.build_unsuccessful(
        ocsp.OCSPResponseStatus[status.upper()]
    )
    return response.public_bytes(Encoding.DER)


def parse(data: bytes) -> ocsp.OCSPRequest | None:
    try:
        request = ocsp.load_der_ocsp_request(data)
        # Reading these raises if they are unusable; do it once, here.
        _ = request.hash_algorithm, request.extensions
        return request
    except Exception:  # also NotImplementedError: several certificates in one request
        return None


def is_for(request: ocsp.OCSPRequest, ca: x509.Certificate) -> bool:
    """Whether the request asks about certificates of this CA."""

    def digest(data: bytes) -> bytes:
        h = hashes.Hash(request.hash_algorithm)
        h.update(data)
        return h.finalize()

    return (
        request.issuer_name_hash == digest(ca.subject.public_bytes())
        and request.issuer_key_hash == digest(_public_key_bits(ca))
    )


def _public_key_bits(ca: x509.Certificate) -> bytes:
    """The subjectPublicKey BIT STRING: the last element of the SubjectPublicKeyInfo."""
    data = ca.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)

    def header(at: int) -> tuple[int, int]:
        """(start of the content, end) of the DER element at an offset."""
        length, start = data[at + 1], at + 2
        if length & 0x80:
            count = length & 0x7F
            length, start = int.from_bytes(data[start : start + count]), start + count
        return start, start + length

    inside, _ = header(0)
    _, algorithm_end = header(inside)
    start, end = header(algorithm_end)
    return data[start + 1 : end]  # skip the "unused bits" byte


async def answer(
    request: ocsp.OCSPRequest,
    responder: Responder,
    lookup: Callable[[int], Awaitable[Status | None]],
) -> bytes:
    status = await lookup(request.serial_number)
    if status is None:
        kind = ocsp.OCSPCertStatus.UNKNOWN
    elif status.revoked_at:
        kind = ocsp.OCSPCertStatus.REVOKED
    else:
        kind = ocsp.OCSPCertStatus.GOOD
    reason = status.reason if status and status.revoked_at else None
    if reason is x509.ReasonFlags.unspecified:
        reason = None
    produced = now()
    builder = (
        ocsp.OCSPResponseBuilder()
        .add_response_by_hash(
            issuer_name_hash=request.issuer_name_hash,
            issuer_key_hash=request.issuer_key_hash,
            serial_number=request.serial_number,
            algorithm=request.hash_algorithm,
            cert_status=kind,
            this_update=produced - BACKDATE,
            next_update=produced + ANSWER_LIFETIME,
            revocation_time=status.revoked_at if status else None,
            revocation_reason=reason,
        )
        .responder_id(ocsp.OCSPResponderEncoding.HASH, responder.certificate)
        .certificates([responder.certificate])
    )
    nonce = nonce_of(request)
    if nonce is not None:
        builder = builder.add_extension(x509.OCSPNonce(nonce), critical=False)
    algorithm = identify(responder.certificate.public_key())
    return builder.sign(responder.key, algorithm.signature_hash).public_bytes(Encoding.DER)


def nonce_of(request: ocsp.OCSPRequest) -> bytes | None:
    try:
        nonce = request.extensions.get_extension_for_class(x509.OCSPNonce).value.nonce
    except x509.ExtensionNotFound:
        return None
    return nonce if 1 <= len(nonce) <= MAX_NONCE else None
