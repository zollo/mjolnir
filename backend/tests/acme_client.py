"""A small ACME client whose requests can be bent out of shape."""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding

from mjolnir.pki import jose
from tests.helpers import make_csr

BASE = "http://pki.test"


def sign(key: Any, header: dict, payload: Any) -> dict:
    protected = jose.b64encode(json.dumps(header).encode())
    body = "" if payload is None else jose.b64encode(json.dumps(payload).encode())
    data = f"{protected}.{body}".encode()
    if isinstance(key, bytes):
        signature = hmac.digest(key, data, "sha256")
    elif isinstance(key, ec.EllipticCurvePrivateKey):
        r, s = decode_dss_signature(key.sign(data, ec.ECDSA(hashes.SHA256())))
        signature = r.to_bytes(32) + s.to_bytes(32)
    elif isinstance(key, rsa.RSAPrivateKey):
        signature = key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    else:
        signature = key.sign(data)
    return {"protected": protected, "payload": body, "signature": jose.b64encode(signature)}


def algorithm(key: Any) -> str:
    if isinstance(key, rsa.RSAPrivateKey):
        return "RS256"
    return "EdDSA" if isinstance(key, ed25519.Ed25519PrivateKey) else "ES256"


class AcmeClient:
    def __init__(self, http, directory: str, key: Any = None) -> None:
        self.http = http
        self.key = key or ec.generate_private_key(ec.SECP256R1())
        self.directory = self.get(directory).json()
        self.kid: str | None = None

    def get(self, url: str):
        assert url.startswith(BASE), url
        return self.http.get(url.removeprefix(BASE))

    def nonce(self) -> str:
        r = self.http.head(self.directory["newNonce"].removeprefix(BASE))
        return r.headers["replay-nonce"]

    @property
    def jwk(self) -> dict:
        return jose.to_jwk(self.key.public_key())

    def post(self, url: str, payload: Any = None, /, *, key=None, bare=False, **header):
        """A signed POST. `header` overrides protected header fields; None removes one."""
        key = key or self.key
        fields = {"alg": algorithm(key), "nonce": self.nonce(), "url": url}
        if bare or not self.kid:
            fields["jwk"] = jose.to_jwk(key.public_key())
        else:
            fields["kid"] = self.kid
        fields = {k: v for k, v in (fields | header).items() if v is not None}
        return self.send(url, sign(key, fields, payload))

    def send(self, url: str, body: dict):
        return self.http.post(
            url.removeprefix(BASE),
            content=json.dumps(body),
            headers={"Content-Type": "application/jose+json"},
        )

    def binding(self, access_key: dict, **header) -> dict:
        fields = {"alg": "HS256", "kid": access_key["id"], "url": self.directory["newAccount"]}
        return sign(jose.b64decode(access_key["hmac_key"]), fields | header, self.jwk)

    def register(self, access_key: dict | None = None, **payload):
        body = {"termsOfServiceAgreed": True, **payload}
        if access_key:
            body["externalAccountBinding"] = self.binding(access_key)
        r = self.post(self.directory["newAccount"], body)
        if r.status_code in (200, 201):
            self.kid = r.headers["location"]
        return r

    def order(self, *names: str, **extra):
        kinds = ["ip" if n.replace(".", "").isdigit() or ":" in n else "dns" for n in names]
        identifiers = [{"type": k, "value": n} for k, n in zip(kinds, names, strict=True)]
        return self.post(self.directory["newOrder"], {"identifiers": identifiers, **extra})

    def challenge(self, authorization: str, kind: str = "http-01") -> dict:
        body = self.post(authorization).json()
        return next(c for c in body["challenges"] if c["type"] == kind)

    def prove(self, order: dict, kind: str = "http-01") -> dict:
        for authorization in order["authorizations"]:
            self.post(self.challenge(authorization, kind)["url"], {})
        return self.post(self.url_of(order)).json()

    @staticmethod
    def url_of(order: dict) -> str:
        return order["finalize"].removesuffix("/finalize")

    def finalize(self, order: dict, *names: str, csr: str | None = None):
        pem = csr or make_csr(*names)
        der = x509.load_pem_x509_csr(pem.encode()).public_bytes(Encoding.DER)
        return self.post(order["finalize"], {"csr": jose.b64encode(der)})

    def obtain(self, *names: str, **extra) -> x509.Certificate:
        order = self.prove(self.order(*names, **extra).json())
        assert order["status"] == "ready", order
        r = self.finalize(order, *names)
        assert r.status_code == 200, r.text
        pem = self.post(r.json()["certificate"]).text
        return x509.load_pem_x509_certificates(pem.encode())[0]

    def key_authorization(self, token: str) -> str:
        return f"{token}.{jose.thumbprint(self.jwk)}"

    def txt(self, token: str) -> str:
        return jose.b64encode(hashlib.sha256(self.key_authorization(token).encode()).digest())


def cert_id(certificate: x509.Certificate) -> str:
    aki = certificate.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
    serial = certificate.serial_number
    return ".".join(
        jose.b64encode(b)
        for b in (aki.key_identifier, serial.to_bytes(serial.bit_length() // 8 + 1))
    )
