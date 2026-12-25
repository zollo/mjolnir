"""The key algorithms Mjolnir knows, and how each one signs."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, mldsa, rsa


class UnsupportedKey(ValueError):
    """The key's type or size is not one Mjolnir works with."""


@dataclass(frozen=True)
class Algorithm:
    name: str
    family: str  # rsa | ec | eddsa | ml-dsa
    generate: Callable[[], Any]
    # Hash used when a key of this kind signs; None for schemes that hash internally.
    signature_hash: hashes.HashAlgorithm | None
    # Allowed when MJOLNIR_FIPS_ALGORITHMS_ONLY is on. Deliberately conservative: the EdDSA
    # keys stay off until they are checked against the validated module's security policy.
    fips: bool
    # Strong enough for a CA key.
    ca: bool = True


def _rsa(bits: int) -> Callable[[], Any]:
    return lambda: rsa.generate_private_key(public_exponent=65537, key_size=bits)


def _ec(curve: type[ec.EllipticCurve]) -> Callable[[], Any]:
    return lambda: ec.generate_private_key(curve())


ALGORITHMS: dict[str, Algorithm] = {
    a.name: a
    for a in (
        Algorithm("rsa-2048", "rsa", _rsa(2048), hashes.SHA256(), fips=True, ca=False),
        Algorithm("rsa-3072", "rsa", _rsa(3072), hashes.SHA256(), fips=True),
        Algorithm("rsa-4096", "rsa", _rsa(4096), hashes.SHA384(), fips=True),
        Algorithm("ecdsa-p256", "ec", _ec(ec.SECP256R1), hashes.SHA256(), fips=True),
        Algorithm("ecdsa-p384", "ec", _ec(ec.SECP384R1), hashes.SHA384(), fips=True),
        Algorithm("ecdsa-p521", "ec", _ec(ec.SECP521R1), hashes.SHA512(), fips=True),
        Algorithm("ed25519", "eddsa", ed25519.Ed25519PrivateKey.generate, None, fips=False),
        Algorithm("ed448", "eddsa", ed448.Ed448PrivateKey.generate, None, fips=False),
        Algorithm("ml-dsa-44", "ml-dsa", mldsa.MLDSA44PrivateKey.generate, None, fips=True),
        Algorithm("ml-dsa-65", "ml-dsa", mldsa.MLDSA65PrivateKey.generate, None, fips=True),
        Algorithm("ml-dsa-87", "ml-dsa", mldsa.MLDSA87PrivateKey.generate, None, fips=True),
    )
}

_FIXED = (
    (ed25519.Ed25519PublicKey, "ed25519"),
    (ed448.Ed448PublicKey, "ed448"),
    (mldsa.MLDSA44PublicKey, "ml-dsa-44"),
    (mldsa.MLDSA65PublicKey, "ml-dsa-65"),
    (mldsa.MLDSA87PublicKey, "ml-dsa-87"),
)
_CURVES = {"secp256r1": "ecdsa-p256", "secp384r1": "ecdsa-p384", "secp521r1": "ecdsa-p521"}


def identify(public_key: Any) -> Algorithm:
    """The algorithm of a public key; `UnsupportedKey` if Mjolnir doesn't handle it."""
    if isinstance(public_key, rsa.RSAPublicKey):
        algorithm = ALGORITHMS.get(f"rsa-{public_key.key_size}")
        if algorithm is None:
            raise UnsupportedKey(f"RSA keys of {public_key.key_size} bits are not supported")
        if public_key.public_numbers().e != 65537:
            raise UnsupportedKey("RSA keys must use the public exponent 65537")
        return algorithm
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        name = _CURVES.get(public_key.curve.name)
        if name is None:
            raise UnsupportedKey(f"The curve {public_key.curve.name} is not supported")
        return ALGORITHMS[name]
    for cls, name in _FIXED:
        if isinstance(public_key, cls):
            return ALGORITHMS[name]
    raise UnsupportedKey("This key type is not supported")
