"""ACME end to end over HTTP on PostgreSQL. Name checks are faked here; test_validation.py
covers the real ones."""
from __future__ import annotations

from datetime import UTC, datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from sqlalchemy import text

from mjolnir.pki import jose
from mjolnir.services import acme as service
from mjolnir.services import validation
from tests.acme_client import BASE, AcmeClient, cert_id, sign
from tests.helpers import make_csr


@pytest.fixture
def checks(monkeypatch):
    """Names pass unless they contain "bad". Returns the checks that ran."""
    ran = []

    async def check(kind, name, token, key_authorization):
        ran.append((kind, name, token, key_authorization))
        if "bad" in name:
            raise validation.Failed("unauthorized", "nope")

    monkeypatch.setattr(validation, "check", check)
    monkeypatch.setattr(service, "ATTEMPTS", (0, 0))
    return ran


class Setup:
    def __init__(self, tenant, http) -> None:
        self.tenant, self.http = tenant, http
        self.issuing = tenant.ca("issuing", tenant.ca("root"))
        self.template = tenant.template(allow_wildcards=True, ip_ranges=["10.0.0.0/8"])
        self.endpoint = self.new_endpoint("main")

    def new_endpoint(self, name: str, **extra) -> dict:
        body = {"name": name, "ca_id": self.issuing["id"], "template_id": self.template["id"]}
        return self.tenant.post("/api/acme/endpoints", body | extra)

    def access_key(self, endpoint: dict | None = None) -> dict:
        endpoint = endpoint or self.endpoint
        path = f"/api/acme/endpoints/{endpoint['id']}/access-keys"
        return self.tenant.post(path, {"name": "web1"})

    def client(self, endpoint: str = "main", key=None) -> AcmeClient:
        return AcmeClient(
            self.http, f"{BASE}/acme/{self.tenant.slug}/{endpoint}/directory", key
        )

    def registered(self, key=None) -> AcmeClient:
        client = self.client(key=key)
        r = client.register(self.access_key())
        assert r.status_code == 201, r.text
        return client


@pytest.fixture
def setup(acme, client, checks) -> Setup:
    return Setup(acme, client)


def problem(r, kind: str, status: int | None = None) -> None:
    assert r.headers["content-type"] == "application/problem+json", r.text
    assert r.json()["type"] == f"urn:ietf:params:acme:error:{kind}", r.text
    assert r.headers.get("replay-nonce")
    if status:
        assert r.status_code == status


# ── The normal path ─────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "key",
    [
        ec.generate_private_key(ec.SECP256R1()),
        rsa.generate_private_key(65537, 2048),
        ed25519.Ed25519PrivateKey.generate(),
    ],
    ids=["ec", "rsa", "ed25519"],
)
def test_issue(setup, checks, key):
    client = setup.registered(key)
    r = client.order("www.example.com", "10.1.2.3")
    assert r.status_code == 201 and r.headers["location"] == client.url_of(r.json())
    order = client.prove(r.json())
    assert order["status"] == "ready"
    r = client.finalize(order, "www.example.com", "10.1.2.3")
    assert r.json()["status"] == "valid"
    r = client.post(r.json()["certificate"])
    assert r.headers["content-type"].startswith("application/pem-certificate-chain")
    leaf, issuing = x509.load_pem_x509_certificates(r.content)
    leaf.verify_directly_issued_by(issuing)
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert [str(n.value) for n in san] == ["www.example.com", "10.1.2.3"]
    # Each check was given the token bound to this account's key.
    assert {name for _, name, _, _ in checks} == {"www.example.com", "10.1.2.3"}
    assert all(proof == client.key_authorization(token) for _, _, token, proof in checks)

    actions = [e["action"] for e in setup.http.get("/api/audit", headers=setup.tenant.all).json()]
    assert actions[-4:] == [
        "acme.account_created", "acme.name_checked", "acme.name_checked", "certificate.issued",
    ]


def test_wildcards_only_by_dns(setup, checks):
    client = setup.registered()
    order = client.order("*.example.com").json()
    authorization = client.post(order["authorizations"][0]).json()
    assert authorization["wildcard"] and authorization["identifier"]["value"] == "example.com"
    assert [c["type"] for c in authorization["challenges"]] == ["dns-01"]
    order = client.prove(order, "dns-01")
    assert client.finalize(order, "*.example.com").json()["status"] == "valid"


def test_failed_check(setup, checks):
    client = setup.registered()
    order = client.prove(client.order("www.example.com", "bad.example.com").json())
    assert order["status"] == "invalid"
    assert order["error"]["type"].endswith(":unauthorized")
    assert len([c for c in checks if c[1] == "bad.example.com"]) == 2  # retried
    problem(client.finalize(order, "www.example.com", "bad.example.com"), "orderNotReady", 403)


def test_reading_a_challenge_does_not_start_it(setup, checks):
    client = setup.registered()
    order = client.order("www.example.com").json()
    challenge = client.challenge(order["authorizations"][0])
    assert client.post(challenge["url"]).json()["status"] == "pending"
    assert checks == []


# ── Registration ────────────────────────────────────────────────────────


def test_access_keys(setup):
    problem(setup.client().register(), "externalAccountRequired", 403)
    key = setup.access_key()
    client = setup.client()
    problem(client.register(key | {"hmac_key": jose.b64encode(b"x" * 32)}), "unauthorized", 403)
    assert client.register(key).status_code == 201
    # The same client finds its account again, but the key admits nobody else.
    assert client.post(client.directory["newAccount"], {}, bare=True).status_code == 200
    problem(setup.client().register(key), "unauthorized", 403)
    # A key only works at its own endpoint.
    setup.new_endpoint("other")
    problem(setup.client("other").register(setup.access_key()), "unauthorized", 403)
    # The binding must be for the key that is registering.
    victim, thief = setup.client(), setup.client()
    stolen = victim.binding(setup.access_key())
    r = thief.post(thief.directory["newAccount"], {"externalAccountBinding": stolen})
    problem(r, "unauthorized", 403)


def test_access_key_secret_is_encrypted_then_erased(setup, sync_engine):
    key = setup.access_key()

    def stored() -> str | None:
        with sync_engine.connect() as conn:
            return conn.scalar(text("SELECT secret FROM acme_access_keys"))

    assert stored() and key["hmac_key"] not in stored()
    setup.client().register(key)
    assert stored() is None


def test_revoking_an_access_key_shuts_out_its_client(setup):
    key = setup.access_key()
    client = setup.client()
    client.register(key)
    r = setup.http.delete(f"/api/acme/access-keys/{key['id']}", headers=setup.tenant.all)
    assert r.status_code == 204
    problem(client.order("www.example.com"), "unauthorized", 403)
    problem(client.post(client.directory["newAccount"], {}, bare=True), "unauthorized", 403)


def test_open_endpoint_and_disabling(setup):
    endpoint = setup.new_endpoint("open", access_key_required=False)
    client = setup.client("open")
    assert client.register(contact=["mailto:joe@example.com"]).status_code == 201
    problem(client.post(client.kid, {"contact": ["tel:1"]}), "unsupportedContact")
    r = setup.http.put(
        f"/api/acme/endpoints/{endpoint['id']}",
        json={"enabled": False, "access_key_required": False},
        headers=setup.tenant.all,
    )
    assert r.status_code == 200
    assert setup.http.get("/acme/acme/open/directory").status_code == 404


def test_account_deactivation_and_lookup(setup):
    client = setup.client()
    r = client.post(client.directory["newAccount"], {"onlyReturnExisting": True})
    problem(r, "accountDoesNotExist")
    client = setup.registered()
    assert client.post(client.kid, {"status": "deactivated"}).json()["status"] == "deactivated"
    problem(client.order("www.example.com"), "unauthorized", 403)


def test_key_change(setup):
    client, other = setup.registered(), setup.registered()
    url = client.directory["keyChange"]
    new = ec.generate_private_key(ec.SECP256R1())

    def change(signer, new_key, **payload):
        inner = {"account": signer.kid, "oldKey": signer.jwk} | payload
        header = {"alg": "ES256", "jwk": jose.to_jwk(new_key.public_key()), "url": url}
        return signer.post(url, sign(new_key, header, inner))

    problem(change(client, new, account=other.kid), "malformed")
    problem(change(client, new, oldKey=other.jwk), "malformed")
    problem(change(client, other.key), "malformed", 409)
    assert change(client, new).status_code == 200
    problem(client.order("www.example.com"), "malformed")  # the old key no longer signs
    client.key = new
    assert client.order("www.example.com").status_code == 201


# ── Forged, replayed and bent requests ──────────────────────────────────


def test_request_signatures(setup):
    client = setup.registered()
    url = client.directory["newOrder"]
    payload = {"identifiers": [{"type": "dns", "value": "www.example.com"}]}

    nonce = client.nonce()
    assert client.post(url, payload, nonce=nonce).status_code == 201
    problem(client.post(url, payload, nonce=nonce), "badNonce", 400)
    problem(client.post(url, payload, nonce="made-up"), "badNonce", 400)
    problem(client.post(url, payload, nonce=None), "badNonce", 400)
    problem(client.post(url, payload, url=client.directory["keyChange"]), "unauthorized", 403)
    problem(client.post(url, payload, alg="none"), "badSignatureAlgorithm")
    problem(client.post(url, payload, alg="HS256"), "badSignatureAlgorithm")
    problem(client.post(url, payload, jwk=client.jwk), "malformed")  # both jwk and kid
    problem(client.post(url, payload, bare=True), "malformed")
    problem(client.post(url, payload, crit=["exp"]), "malformed")
    problem(client.post(url, payload, kid=client.kid[:-1] + "x"), "accountDoesNotExist")
    # Someone else's key can't speak for this account.
    problem(client.post(url, payload, key=ec.generate_private_key(ec.SECP256R1())), "malformed")

    header = {"alg": "ES256", "kid": client.kid, "nonce": client.nonce(), "url": url}
    message = sign(client.key, header, payload)
    evil = {"identifiers": [{"type": "dns", "value": "evil.example.com"}]}
    changed = message | {"payload": sign(client.key, header, evil)["payload"]}
    problem(client.send(url, changed), "malformed")
    problem(client.send(url, message | {"header": {}}), "malformed")
    assert client.send(url, message).status_code == 201  # the original still works


def test_content_type_and_garbage(setup):
    path = "/acme/acme/main/new-order"
    problem(setup.http.post(path, json={}), "malformed", 415)
    headers = {"Content-Type": "application/jose+json"}
    for body in ("", "[]", "{}", "nope", '{"protected":"!","payload":"","signature":""}'):
        problem(setup.http.post(path, content=body, headers=headers), "malformed", 400)
    problem(setup.http.post(path, content="x" * 200_000, headers=headers), "malformed", 413)


def test_weak_account_keys(setup):
    client = setup.client(key=rsa.generate_private_key(65537, 1024))
    problem(client.register(setup.access_key()), "badPublicKey")


def test_accounts_cannot_touch_each_others_things(setup):
    alice, mallory = setup.registered(), setup.registered()
    order = alice.order("www.example.com").json()
    challenge = alice.challenge(order["authorizations"][0])
    order = alice.prove(order)
    done = alice.finalize(order, "www.example.com").json()
    for url in (
        alice.url_of(order), order["authorizations"][0], challenge["url"], done["certificate"],
    ):
        problem(mallory.post(url, None), "malformed", 404)
    problem(mallory.post(challenge["url"], {}), "malformed", 404)
    problem(mallory.finalize(order, "www.example.com"), "malformed", 404)
    problem(mallory.post(alice.kid), "unauthorized", 403)
    problem(mallory.post(alice.kid + "/orders"), "unauthorized", 403)


def test_endpoints_of_other_tenants(setup, globex):
    client = setup.registered()
    other = Setup(globex, setup.http)
    url = other.client().directory["newOrder"]
    payload = {"identifiers": [{"type": "dns", "value": "www.example.com"}]}
    problem(client.post(url, payload), "accountDoesNotExist")
    assert setup.http.get("/acme/globex/nope/directory").status_code == 404
    path = f"/api/acme/endpoints/{setup.endpoint['id']}/access-keys"
    globex.post(path, {"name": "x"}, 404)
    assert len(setup.http.get("/api/acme/endpoints", headers=globex.all).json()) == 1


# ── Orders and CSRs ─────────────────────────────────────────────────────


def test_order_rules(setup):
    client = setup.registered()
    problem(client.order("evil.net"), "rejectedIdentifier", 403)
    problem(client.order("www.example.com", "evil.net"), "rejectedIdentifier", 403)
    problem(client.order("192.168.1.1"), "rejectedIdentifier", 403)
    problem(client.order(), "malformed")
    problem(client.order("www.example.com", notAfter="2030-01-01T00:00:00Z"), "malformed")
    r = client.post(client.directory["newOrder"], {"identifiers": [{"type": "x", "value": "y"}]})
    problem(r, "unsupportedIdentifier")
    order = client.order("WWW.example.com", "www.example.com").json()
    assert order["identifiers"] == [{"type": "dns", "value": "www.example.com"}]
    problem(client.finalize(order, "www.example.com"), "orderNotReady", 403)
    assert client.post(client.kid + "/orders").json()["orders"] == [client.url_of(order)]


def test_orders_respect_name_constraints(setup):
    root = setup.tenant.ca("root2")
    limited = setup.tenant.ca(
        "limited", root, permitted_names={"dns_domains": ["ok.example.com"]}
    )
    endpoint = setup.new_endpoint("limited", ca_id=limited["id"])
    client = setup.client("limited")
    assert client.register(setup.access_key(endpoint)).status_code == 201
    problem(client.order("www.example.com"), "rejectedIdentifier", 403)
    client.obtain("www.ok.example.com")


def test_csr_must_match_the_order(setup):
    client = setup.registered()
    order = client.prove(client.order("www.example.com").json())
    for names in (("api.example.com",), ("www.example.com", "api.example.com"), ()):
        problem(client.finalize(order, *names), "badCSR")
    problem(client.finalize(order, csr=make_csr("www.example.com", cn="x.example.com")), "badCSR")
    problem(client.finalize(order, csr=make_csr("www.example.com", "joe@example.com")), "badCSR")
    # The account's own key may not be certified.
    builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([]))
    san = x509.SubjectAlternativeName([x509.DNSName("www.example.com")])
    csr = builder.add_extension(san, False).sign(client.key, hashes.SHA256())
    pem = csr.public_bytes(Encoding.PEM).decode()
    problem(client.finalize(order, csr=pem), "badCSR")
    # A bad CSR doesn't spoil the order, and an order gives one certificate only.
    assert client.finalize(order, "www.example.com").status_code == 200
    problem(client.finalize(order, "www.example.com"), "orderNotReady", 403)


def test_expired_and_deactivated(setup, sync_engine):
    client = setup.registered()
    order = client.prove(client.order("www.example.com").json())
    with sync_engine.begin() as conn:
        conn.execute(text("UPDATE acme_orders SET expires_at = now() - interval '1 minute'"))
    assert client.post(client.url_of(order)).json()["status"] == "invalid"
    problem(client.finalize(order, "www.example.com"), "orderNotReady", 403)

    order = client.prove(client.order("www.example.com").json())
    r = client.post(order["authorizations"][0], {"status": "deactivated"})
    assert r.json()["status"] == "deactivated"
    problem(client.finalize(order, "www.example.com"), "orderNotReady", 403)


def test_tightened_template_applies_to_open_orders(setup):
    client = setup.registered()
    order = client.prove(client.order("www.example.com").json())
    spec = setup.template["spec"] | {"dns_domains": ["example.org"]}
    path = f"/api/templates/{setup.template['id']}"
    assert setup.http.put(path, json=spec, headers=setup.tenant.all).status_code == 200
    problem(client.finalize(order, "www.example.com"), "badCSR")


# ── Revocation and renewal ──────────────────────────────────────────────


def revocation(certificate: x509.Certificate, **extra) -> dict:
    return {"certificate": jose.b64encode(certificate.public_bytes(Encoding.DER)), **extra}


def test_revocation(setup):
    owner, mallory, newcomer = setup.registered(), setup.registered(), setup.registered()
    url = owner.directory["revokeCert"]
    certificate = owner.obtain("www.example.com")
    problem(mallory.post(url, revocation(certificate)), "unauthorized", 403)
    problem(mallory.post(url, revocation(certificate), bare=True), "unauthorized", 403)
    problem(owner.post(url, revocation(certificate, reason=2)), "badRevocationReason")
    assert owner.post(url, revocation(certificate, reason=4)).status_code == 200
    problem(owner.post(url, revocation(certificate)), "alreadyRevoked", 400)
    crl = setup.http.get(f"/pki/acme/{setup.issuing['id']}.crl").content
    crl = x509.load_der_x509_crl(crl)
    assert crl.get_revoked_certificate_by_serial_number(certificate.serial_number)

    # An account that has since proven control of every name may revoke too.
    certificate = owner.obtain("www.example.com")
    newcomer.prove(newcomer.order("www.example.com").json())
    assert newcomer.post(url, revocation(certificate)).status_code == 200


def test_revocation_with_the_certificates_own_key(setup):
    client = setup.registered()
    order = client.prove(client.order("www.example.com").json())
    key = ec.generate_private_key(ec.SECP256R1())
    san = x509.SubjectAlternativeName([x509.DNSName("www.example.com")])
    builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([]))
    csr = builder.add_extension(san, False).sign(key, hashes.SHA256())
    done = client.finalize(order, csr=csr.public_bytes(Encoding.PEM).decode()).json()
    pem = client.post(done["certificate"]).content
    certificate = x509.load_pem_x509_certificates(pem)[0]
    anyone = setup.client()
    r = anyone.post(anyone.directory["revokeCert"], revocation(certificate, reason=1), key=key)
    assert r.status_code == 200


def test_renewal_information(setup):
    client = setup.registered()
    certificate = client.obtain("www.example.com")
    url = f"{client.directory['renewalInfo']}/{cert_id(certificate)}"

    def window() -> tuple[datetime, datetime]:
        r = client.get(url)
        assert r.status_code == 200 and int(r.headers["retry-after"]) > 0
        suggested = r.json()["suggestedWindow"]
        return tuple(datetime.fromisoformat(suggested[k]) for k in ("start", "end"))

    start, end = window()
    assert certificate.not_valid_before_utc < start < end < certificate.not_valid_after_utc

    problem(client.order("api.example.com", replaces=cert_id(certificate)), "malformed")
    problem(client.order("www.example.com", replaces="AAAA.AAAA"), "malformed")
    client.obtain("www.example.com", replaces=cert_id(certificate))
    r = client.order("www.example.com", replaces=cert_id(certificate))
    problem(r, "alreadyReplaced", 409)

    client.post(client.directory["revokeCert"], revocation(certificate))
    assert window()[1] < datetime.now(UTC)
    assert client.get(f"{client.directory['renewalInfo']}/AAAA.AAAA").status_code == 404
