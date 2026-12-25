"""OCSP, offline roots and name constraints over HTTP, checked with the openssl CLI, which
also plays the offline root."""
from __future__ import annotations

import base64
import os
import subprocess
from datetime import timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID
from sqlalchemy import text

from tests.helpers import make_csr
from tests.test_api import load, openssl_verify

STATUS, ANSWER = ocsp.OCSPCertStatus, ocsp.OCSPResponseStatus


def request_for(serial: int, issuer: x509.Certificate, algorithm=None, nonce=None) -> bytes:
    algorithm = algorithm or hashes.SHA1()
    from mjolnir.pki.ocsp import _public_key_bits

    def digest(data: bytes) -> bytes:
        h = hashes.Hash(algorithm)
        h.update(data)
        return h.finalize()

    builder = ocsp.OCSPRequestBuilder().add_certificate_by_hash(
        digest(issuer.subject.public_bytes()), digest(_public_key_bits(issuer)), serial, algorithm
    )
    if nonce:
        builder = builder.add_extension(x509.OCSPNonce(nonce), critical=False)
    return builder.build().public_bytes(Encoding.DER)


def ask(client, ca: dict, data: bytes, slug="acme") -> ocsp.OCSPResponse:
    r = client.post(f"/pki/{slug}/{ca['id']}/ocsp", content=data)
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/ocsp-response"
    return ocsp.load_der_ocsp_response(r.content)


# ── OCSP ────────────────────────────────────────────────────────────────


@pytest.mark.parametrize("algorithm", ["ecdsa-p384", "rsa-3072", "ml-dsa-65"])
def test_openssl_accepts_the_answers(client, acme, tmp_path, algorithm):
    root = acme.ca("root", algorithm=algorithm)
    issuing = acme.ca("issuing", root, algorithm=algorithm)
    issued = acme.issue(issuing, acme.template(), make_csr("www.example.com"))
    for name, pem in (("root", root), ("issuing", issuing), ("leaf", issued)):
        (tmp_path / name).write_text(pem["certificate_pem"])
    (tmp_path / "chain").write_text(root["certificate_pem"] + issuing["certificate_pem"])

    def query() -> str:
        # No nonce: the second command would make up another one and compare that.
        run = ["openssl", "ocsp", "-no_nonce", "-issuer", tmp_path / "issuing"]
        run += ["-cert", tmp_path / "leaf"]
        subprocess.run([*run, "-reqout", tmp_path / "req"], check=True, capture_output=True)
        url = f"/pki/acme/{issuing['id']}/ocsp"
        answer = client.post(url, content=(tmp_path / "req").read_bytes()).content
        (tmp_path / "resp").write_bytes(answer)
        # -CAfile has the chain; the responder must be authorised by the issuing CA.
        result = subprocess.run(
            [*run, "-respin", tmp_path / "resp", "-CAfile", tmp_path / "chain"],
            capture_output=True, text=True,
        )
        assert "Response verify OK" in result.stderr, result.stderr
        assert "WARNING" not in result.stderr
        return result.stdout

    assert "leaf: good" in query()
    acme.post(f"/api/certificates/{issued['id']}/revoke", {"reason": "superseded"}, 200)
    assert "leaf: revoked" in query()


def test_ocsp_details(client, acme):
    root = acme.ca("root")
    issuing = acme.ca("issuing", root)
    issued = load(acme.issue(issuing, acme.template(), make_csr("www.example.com")))
    issuer = load(issuing)
    access = issued.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    urls = {a.access_method: a.access_location.value for a in access}
    path = f"/pki/acme/{issuing['id']}/ocsp"
    assert urls[AuthorityInformationAccessOID.OCSP] == f"http://pki.test{path}"

    data = request_for(issued.serial_number, issuer, hashes.SHA256(), nonce=b"n" * 32)
    response = ask(client, issuing, data)
    assert response.certificate_status is STATUS.GOOD
    assert response.extensions.get_extension_for_class(x509.OCSPNonce).value.nonce == b"n" * 32
    assert response.next_update_utc - response.this_update_utc <= timedelta(hours=2)
    # The CA key signs the responder's certificate, never the answers.
    responder = response.certificates[0]
    responder.verify_directly_issued_by(issuer)
    assert responder.public_key() != issuer.public_key()
    responder.extensions.get_extension_for_class(x509.OCSPNoCheck)

    # GET, as browsers send it, slashes and all.
    plain = request_for(issued.serial_number, issuer)
    r = client.get(f"{path}/{base64.b64encode(plain).decode()}")
    assert ocsp.load_der_ocsp_response(r.content).certificate_status is STATUS.GOOD

    assert ask(client, issuing, request_for(12345, issuer)).certificate_status is STATUS.UNKNOWN
    wrong_ca = ask(client, root, request_for(issued.serial_number, issuer))
    assert wrong_ca.response_status is ANSWER.UNAUTHORIZED
    for bad in (b"", b"junk", b"x" * 100_000):
        assert ask(client, issuing, bad).response_status is ANSWER.MALFORMED_REQUEST
    assert client.get(f"{path}/!!!").status_code == 200


def test_responder_is_reused_then_renewed(client, acme, sync_engine):
    root = acme.ca("root")
    data = request_for(1, load(root))
    keys = Path(os.environ["MJOLNIR_KEY_DIR"])

    def serial() -> int:
        return ask(client, root, data).certificates[0].serial_number

    first = serial()
    count = len(list(keys.iterdir()))
    assert serial() == first
    with sync_engine.begin() as conn:
        conn.execute(text("UPDATE cas SET ocsp_refresh_at = now()"))
    assert serial() != first
    assert len(list(keys.iterdir())) == count  # the old key is gone
    # Revoking the responder itself replaces it at once.
    current = f"{serial():x}"
    rows = client.get("/api/certificates", headers=acme.all).json()
    row = next(r for r in rows if r["serial"] == current)
    acme.post(f"/api/certificates/{row['id']}/revoke", {"reason": "key_compromise"}, 200)
    assert f"{serial():x}" != current
    check = client.get("/api/audit/verify", headers=acme.all).json()
    assert check["intact"]


# ── Offline roots ───────────────────────────────────────────────────────


class OfflineRoot:
    """A root CA run by hand with openssl, as an administrator would."""

    CONFIG = """
[ca]
default_ca = this
[this]
database = index.txt
new_certs_dir = .
serial = serial
crlnumber = crlnumber
certificate = root.crt
private_key = root.key
default_md = sha384
default_crl_days = 180
policy = any
unique_subject = no
[any]
commonName = supplied
[crl]
authorityKeyIdentifier = keyid
"""

    def __init__(self, path: Path) -> None:
        self.path = path
        (path / "ca.cnf").write_text(self.CONFIG)
        (path / "index.txt").write_text("")
        (path / "serial").write_text("1000")
        (path / "crlnumber").write_text("01")
        self.run(
            "req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout root.key"
            " -out root.crt -days 3650 -subj /CN=Offline"
            " -addext keyUsage=critical,keyCertSign,cRLSign"
        )

    def run(self, command: str) -> None:
        result = subprocess.run(
            ["openssl", *command.split()], cwd=self.path, capture_output=True, text=True
        )
        assert result.returncode == 0, result.stderr

    def read(self, name: str) -> str:
        return (self.path / name).read_text()

    @property
    def certificate(self) -> str:
        return self.read("root.crt")

    def sign(self, csr: str, urls: dict, basic="CA:TRUE,pathlen:0") -> str:
        (self.path / "sub.csr").write_text(csr)
        (self.path / "ext").write_text(
            f"basicConstraints=critical,{basic}\nkeyUsage=critical,keyCertSign,cRLSign\n"
            "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"
            f"crlDistributionPoints=URI:{urls['crl']}\n"
            f"authorityInfoAccess=caIssuers;URI:{urls['certificate']}\n"
        )
        self.run(
            "ca -batch -config ca.cnf -in sub.csr -out sub.crt -days 1825 -extfile ext -notext"
        )
        return self.read("sub.crt")

    def crl(self) -> str:
        self.run("ca -config ca.cnf -gencrl -crlexts crl -out root.crl")
        return self.read("root.crl")


@pytest.fixture
def offline(tmp_path) -> OfflineRoot:
    path = tmp_path / "offline"
    path.mkdir()
    return OfflineRoot(path)


def start(acme, offline) -> tuple[dict, dict, dict]:
    root = acme.post("/api/cas/import", {"name": "root", "certificate_pem": offline.certificate})
    request = acme.post("/api/ca-requests", {"name": "issuing", "common_name": "Issuing"})
    urls = acme.client.get(f"/api/cas/{root['id']}/urls", headers=acme.all).json()
    return root, request, urls


def test_offline_root(client, acme, offline, tmp_path):
    root, request, urls = start(acme, offline)
    assert not root["key_is_here"] and root["parent_id"] is None
    assert client.get("/api/ca-requests", headers=acme.all).json() == [request]
    path = f"/api/ca-requests/{request['id']}/complete"
    signed = offline.sign(request["csr_pem"], urls)
    issuing = acme.post(path, {"certificate_pem": signed})
    assert issuing["key_is_here"] and issuing["parent_id"] == root["id"]
    acme.post(path, {"certificate_pem": signed}, 409)
    assert client.get("/api/ca-requests", headers=acme.all).json() == []

    assert client.get(f"/pki/acme/{root['id']}.crl").status_code == 404
    acme_put(acme, root, offline.crl(), 200)
    template = acme.template()
    issued = acme.issue(issuing, template, make_csr("www.example.com"))
    result = openssl_verify(tmp_path, client, root, issued)
    assert result.returncode == 0, result.stderr

    # Mjolnir can't act for the root.
    acme.post("/api/cas", {"name": "x", "common_name": "x", "parent_id": root["id"]}, 409)
    certificates = client.get("/api/certificates", headers=acme.all).json()
    own = next(c for c in certificates if c["subordinate_ca_id"] == issuing["id"])
    acme.post(f"/api/certificates/{own['id']}/revoke", {}, 409)
    answer = ask(client, root, request_for(int(own["serial"], 16), load(root)))
    assert answer.response_status is ANSWER.UNAUTHORIZED

    # Revoked by the root, offline: the uploaded CRL stops the issuing CA.
    old = offline.read("root.crl")
    offline.run("ca -config ca.cnf -revoke sub.crt -crl_reason cessationOfOperation")
    # openssl writes whole seconds, so make sure the new CRL is not the same age.
    subprocess.run(["sleep", "1.1"], check=True)
    acme_put(acme, root, offline.crl(), 200)
    acme.issue(issuing, template, make_csr("www.example.com"), 409)
    own = client.get(f"/api/certificates/{own['id']}", headers=acme.all).json()
    assert own["revocation_reason"] == "cessation_of_operation"
    events = client.get("/api/audit?limit=500", headers=acme.all).json()
    uploads = [e["details"]["revoked"] for e in events if e["action"] == "ca.crl_uploaded"]
    assert uploads == [[], [own["serial"]]]
    acme_put(acme, root, old, 409)


def acme_put(tenant, ca: dict, crl: str, status: int) -> None:
    r = tenant.client.put(f"/api/cas/{ca['id']}/crl", json={"crl_pem": crl}, headers=tenant.all)
    assert r.status_code == status, r.text


def test_what_a_request_refuses(acme, offline, tmp_path):
    root, request, urls = start(acme, offline)
    path = f"/api/ca-requests/{request['id']}/complete"
    csr = request["csr_pem"]
    acme.post(path, {"certificate_pem": "junk"}, 422)
    acme.post(path, {"certificate_pem": offline.certificate}, 422)  # another key
    acme.post(path, {"certificate_pem": offline.sign(csr, urls, basic="CA:FALSE")}, 422)
    # A certificate for the right key, but from a root nobody imported.
    (tmp_path / "other").mkdir()
    stranger = OfflineRoot(tmp_path / "other")
    acme.post(path, {"certificate_pem": stranger.sign(csr, urls)}, 422)
    acme_put(acme, root, stranger.crl(), 422)
    acme_put(acme, root, "junk", 422)
    acme.post(path, {"certificate_pem": offline.sign(csr, urls)})


def test_cancelling_a_request_destroys_its_key(client, acme, offline):
    keys = Path(os.environ["MJOLNIR_KEY_DIR"])
    before = set(keys.iterdir())
    _, request, urls = start(acme, offline)
    assert len(set(keys.iterdir()) - before) == 1
    url = f"/api/ca-requests/{request['id']}"
    assert client.delete(url, headers=acme.all).status_code == 204
    assert set(keys.iterdir()) == before
    signed = offline.sign(request["csr_pem"], urls)
    acme.post(f"{url}/complete", {"certificate_pem": signed}, 409)


def test_import_rules(acme, globex, offline):
    acme.post("/api/cas/import", {"name": "r", "certificate_pem": offline.certificate})
    acme.post("/api/cas/import", {"name": "again", "certificate_pem": offline.certificate}, 409)
    # A taken name is refused before the offline root is bothered with it.
    acme.post("/api/ca-requests", {"name": "r", "common_name": "x"}, 409)
    acme.post("/api/ca-requests", {"name": "new", "common_name": "x"})
    acme.post("/api/ca-requests", {"name": "new", "common_name": "x"}, 409)
    # A leaf, or a CA managed here, can't be imported.
    issuing = acme.ca("issuing", acme.ca("root"))
    leaf = acme.issue(issuing, acme.template(), make_csr("www.example.com"))
    for body, status in ((leaf, 422), (issuing, 409)):
        pem = body["certificate_pem"]
        acme.post("/api/cas/import", {"name": "x", "certificate_pem": pem}, status)
    # Another tenant's root doesn't count as imported.
    request = globex.post("/api/ca-requests", {"name": "i", "common_name": "i"})
    signed = offline.sign(request["csr_pem"], {"crl": "http://x/c", "certificate": "http://x/r"})
    globex.post(f"/api/ca-requests/{request['id']}/complete", {"certificate_pem": signed}, 422)
    acme.post(f"/api/ca-requests/{request['id']}/complete", {"certificate_pem": signed}, 404)


# ── Name constraints ────────────────────────────────────────────────────


def test_name_constraints(client, acme, tmp_path):
    root = acme.ca("root")
    issuing = acme.ca("issuing", root, permitted_names={"dns_domains": ["example.com"]})
    assert issuing["permitted_names"]["dns_domains"] == ["example.com"]
    anything = acme.template(dns_domains=["*"], ip_ranges=["0.0.0.0/0"])
    issued = acme.issue(issuing, anything, make_csr("www.example.com"))
    result = openssl_verify(tmp_path, client, root, issued)
    assert result.returncode == 0, result.stderr
    # However generous the template, the CA stays within its limits.
    for name in ("www.example.net", "10.0.0.1"):
        refused = acme.issue(issuing, anything, make_csr(name), 422)
        assert "constraints" in refused["detail"]


def test_clients_enforce_the_constraints_themselves(tmp_path):
    """If Mjolnir were tricked into signing it, openssl would still say no."""
    from cryptography.hazmat.primitives.serialization import Encoding

    from mjolnir.pki import issue as pki
    from mjolnir.pki.algorithms import ALGORITHMS
    from mjolnir.pki.constraints import PermittedNames
    from mjolnir.pki.templates import TemplateSpec

    algorithm = ALGORITHMS["ecdsa-p256"]
    key = algorithm.generate()
    root = pki.create_ca(
        subject=x509.Name.from_rfc4514_string("CN=root"), key=key, algorithm=algorithm, days=10,
        path_length=0, permitted=PermittedNames(dns_domains=["example.com"]),
    )
    issuer = pki.Issuer(root, key, "http://x/crl", "http://x/crt", "http://x/ocsp")
    spec = TemplateSpec(
        extended_key_usage=["server_auth"], dns_domains=["*"], ip_ranges=["0.0.0.0/0"]
    )
    (tmp_path / "root").write_bytes(root.public_bytes(Encoding.PEM))
    for name, accepted in (("a.example.com", True), ("evil.net", False), ("10.0.0.1", False)):
        request = pki.check_request(make_csr(name), spec, None)
        leaf = pki.issue(request, spec, issuer, chain=[])  # skips Mjolnir's own check
        (tmp_path / "leaf").write_bytes(leaf.public_bytes(Encoding.PEM))
        result = subprocess.run(
            ["openssl", "verify", "-CAfile", tmp_path / "root", tmp_path / "leaf"],
            capture_output=True, text=True,
        )
        assert (result.returncode == 0) is accepted, (name, result.stderr)
