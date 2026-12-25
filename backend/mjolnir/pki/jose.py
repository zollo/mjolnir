"""The small part of JOSE that ACME uses: flattened JWS, public JWKs and thumbprints."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature


class BadJWS(ValueError):
    """The message is malformed or its signature is wrong."""


class BadAlgorithm(BadJWS):
    """The signature algorithm or key type is not one Mjolnir accepts."""


class BadKey(BadJWS):
    """The public key is malformed or too weak."""


# curve name -> (curve, bytes per coordinate, JWS algorithm, hash)
_CURVES: dict[str, tuple[Any, int, str, Any]] = {
    "P-256": (ec.SECP256R1(), 32, "ES256", hashes.SHA256()),
    "P-384": (ec.SECP384R1(), 48, "ES384", hashes.SHA384()),
    "P-521": (ec.SECP521R1(), 66, "ES512", hashes.SHA512()),
}
_CURVE_NAMES = {"secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521"}
ALGORITHMS = ["ES256", "ES384", "ES512", "EdDSA", "RS256"]


def b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64decode(value: Any) -> bytes:
    """Strict base64url without padding, as JOSE requires."""
    if not isinstance(value, str) or not value.isascii():
        raise BadJWS("Expected a base64url string")
    try:
        data = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError) as exc:
        raise BadJWS("Not valid base64url") from exc
    if b64encode(data) != value:
        raise BadJWS("Not valid base64url")
    return data


def _json(data: bytes) -> Any:
    try:
        return json.loads(data)
    except (ValueError, RecursionError) as exc:
        raise BadJWS("Not valid JSON") from exc


def load_jwk(jwk: Any) -> Any:
    """The public key in a JWK."""
    if not isinstance(jwk, dict):
        raise BadKey("The key is not a JWK")
    if "d" in jwk or jwk.get("kty") == "oct":
        raise BadKey("Send the public key only")
    try:
        if jwk.get("kty") == "EC":
            if jwk.get("crv") not in _CURVES:
                raise BadAlgorithm("Supported curves are P-256, P-384 and P-521")
            curve, size, _, _ = _CURVES[jwk["crv"]]
            x, y = b64decode(jwk.get("x")), b64decode(jwk.get("y"))
            if len(x) != size or len(y) != size:
                raise BadKey("The key's coordinates have the wrong length")
            return ec.EllipticCurvePublicNumbers(
                int.from_bytes(x), int.from_bytes(y), curve
            ).public_key()
        if jwk.get("kty") == "RSA":
            n, e = int.from_bytes(b64decode(jwk.get("n"))), int.from_bytes(b64decode(jwk.get("e")))
            if not 2048 <= n.bit_length() <= 4096 or e != 65537:
                raise BadKey("RSA keys need 2048 to 4096 bits and the exponent 65537")
            return rsa.RSAPublicNumbers(e, n).public_key()
        if jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519":
            return ed25519.Ed25519PublicKey.from_public_bytes(b64decode(jwk.get("x")))
    except BadJWS:
        raise
    except ValueError as exc:
        raise BadKey("The key is not valid") from exc
    raise BadAlgorithm("Supported keys are EC, RSA and Ed25519")


def to_jwk(key: Any) -> dict[str, str]:
    """The canonical JWK: required members only, so equal keys give equal JWKs."""
    if isinstance(key, ec.EllipticCurvePublicKey):
        name = _CURVE_NAMES[key.curve.name]
        size, numbers = _CURVES[name][1], key.public_numbers()
        x, y = (b64encode(v.to_bytes(size)) for v in (numbers.x, numbers.y))
        return {"crv": name, "kty": "EC", "x": x, "y": y}
    if isinstance(key, rsa.RSAPublicKey):
        numbers = key.public_numbers()
        e, n = (b64encode(v.to_bytes((v.bit_length() + 7) // 8)) for v in (numbers.e, numbers.n))
        return {"e": e, "kty": "RSA", "n": n}
    if isinstance(key, ed25519.Ed25519PublicKey):
        return {"crv": "Ed25519", "kty": "OKP", "x": b64encode(key.public_bytes_raw())}
    raise BadAlgorithm("Supported keys are EC, RSA and Ed25519")


def thumbprint(jwk: dict[str, str]) -> str:
    """RFC 7638 thumbprint of a canonical JWK."""
    data = json.dumps(jwk, sort_keys=True, separators=(",", ":")).encode()
    return b64encode(hashlib.sha256(data).digest())


@dataclass(frozen=True)
class JWS:
    header: dict[str, Any]
    payload: bytes
    signature: bytes
    signing_input: bytes

    @classmethod
    def parse(cls, message: Any) -> JWS:
        if isinstance(message, bytes):
            message = _json(message)
        # An unprotected "header", or several signatures, are not allowed in ACME.
        if not isinstance(message, dict) or set(message) != {"protected", "payload", "signature"}:
            raise BadJWS("Expected a flattened JWS with protected, payload and signature")
        header = _json(b64decode(message["protected"]))
        if not isinstance(header, dict) or "crit" in header or "b64" in header:
            raise BadJWS("The protected header is not usable")
        return cls(
            header=header,
            payload=b64decode(message["payload"]),
            signature=b64decode(message["signature"]),
            signing_input=f"{message['protected']}.{message['payload']}".encode(),
        )

    def json(self) -> dict[str, Any]:
        data = _json(self.payload)
        if not isinstance(data, dict):
            raise BadJWS("The payload must be a JSON object")
        return data

    def verify(self, key: Any) -> None:
        """Check the signature. The algorithm must be the one that belongs to the key."""
        algorithm = self.header.get("alg")
        try:
            if isinstance(key, ec.EllipticCurvePublicKey):
                _, size, expected, digest = _CURVES[_CURVE_NAMES[key.curve.name]]
                self._expect(algorithm, expected)
                if len(self.signature) != 2 * size:
                    raise BadJWS("The signature is not valid")
                r, s = self.signature[:size], self.signature[size:]
                der = encode_dss_signature(int.from_bytes(r), int.from_bytes(s))
                key.verify(der, self.signing_input, ec.ECDSA(digest))
            elif isinstance(key, rsa.RSAPublicKey):
                self._expect(algorithm, "RS256")
                key.verify(
                    self.signature, self.signing_input, padding.PKCS1v15(), hashes.SHA256()
                )
            else:
                self._expect(algorithm, "EdDSA")
                key.verify(self.signature, self.signing_input)
        except InvalidSignature as exc:
            raise BadJWS("The signature is not valid") from exc

    def verify_hmac(self, secret: bytes) -> None:
        self._expect(self.header.get("alg"), "HS256")
        expected = hmac.digest(secret, self.signing_input, "sha256")
        if not hmac.compare_digest(expected, self.signature):
            raise BadJWS("The signature is not valid")

    @staticmethod
    def _expect(actual: Any, expected: str) -> None:
        if actual != expected:
            raise BadAlgorithm(f"This key needs the {expected} algorithm")
