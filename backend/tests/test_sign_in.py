"""Browser sign-in: API keys, sessions, and single sign-on against a fake provider."""
from __future__ import annotations

import base64
import hashlib
import time
from urllib.parse import parse_qs, urlsplit

import httpx2
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import text

from mjolnir.services import sso
from tests.helpers import make_csr

ISSUER = "https://idp.test/tenant"
CSRF = {"X-Mjolnir-Request": "1"}


class Provider:
    """An OpenID Connect provider whose answers can be bent."""

    def __init__(self) -> None:
        self.key = rsa.generate_private_key(65537, 2048)
        self.claims: dict = {}
        self.header = {"kid": "k1"}
        self.signing_key = self.key
        self.algorithm = "RS256"
        self.issuer = ISSUER
        self.challenge = self.nonce = None

    def handle(self, request: httpx2.Request) -> httpx2.Response:
        path = request.url.path
        if path.endswith("/openid-configuration"):
            base = "https://idp.test"
            return httpx2.Response(200, json={
                "issuer": self.issuer, "authorization_endpoint": f"{base}/authorize",
                "token_endpoint": f"{base}/token", "jwks_uri": f"{base}/keys",
            })
        if path == "/keys":
            jwk = jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
            return httpx2.Response(200, json={"keys": [jwk | {"kid": "k1", "use": "sig"}]})
        assert path == "/token"
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        verifier = hashlib.sha256(form["code_verifier"].encode()).digest()
        assert base64.urlsafe_b64encode(verifier).rstrip(b"=").decode() == self.challenge
        if form["client_secret"] != "s3cret" or form["code"] != "good":
            return httpx2.Response(400, json={"error": "invalid_grant"})
        now = int(time.time())
        claims = {
            "iss": ISSUER, "aud": "mjolnir", "sub": "u1", "iat": now, "exp": now + 300,
            "nonce": self.nonce, "email": "joe@example.com", "name": "Joe", "roles": ["pki-admins"],
        } | self.claims
        claims = {k: v for k, v in claims.items() if v is not None}
        token = jwt.encode(claims, self.signing_key, algorithm=self.algorithm, headers=self.header)
        return httpx2.Response(200, json={"id_token": token})


@pytest.fixture
def provider(monkeypatch) -> Provider:
    fake = Provider()
    monkeypatch.setattr(sso, "transport", httpx2.MockTransport(fake.handle))
    return fake


CONFIG = {
    "issuer": ISSUER, "client_id": "mjolnir", "client_secret": "s3cret", "role_claim": "roles",
    "role_map": {"pki-admins": ["admin", "auditor"], "pki-issuers": ["issuer"]},
}


@pytest.fixture
def configured(client, acme, provider):
    r = client.put("/api/sso", json=CONFIG, headers=acme.all)
    assert r.status_code == 200, r.text
    assert r.json()["redirect_uri"] == "http://pki.test/api/auth/callback"
    assert "s3cret" not in r.text
    return acme


def begin(client, provider, next_path="/certificates", slug="acme") -> str:
    r = client.get(f"/api/auth/login/{slug}", params={"next": next_path}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("https://idp.test/authorize?")
    query = {k: v[0] for k, v in parse_qs(urlsplit(r.headers["location"]).query).items()}
    assert query["code_challenge_method"] == "S256" and query["response_type"] == "code"
    provider.challenge, provider.nonce = query["code_challenge"], query["nonce"]
    return query["state"]


def callback(client, **params) -> str:
    r = client.get("/api/auth/callback", params=params, follow_redirects=False)
    assert r.status_code == 303
    return r.headers["location"]


def sign_in(client, provider, **kwargs) -> str:
    return callback(client, state=begin(client, provider, **kwargs), code="good")


# ── API keys in a browser ───────────────────────────────────────────────


def test_sign_in_with_a_key(client, acme):
    key = acme.all["Authorization"].removeprefix("Bearer ")
    assert client.post("/api/auth/key", json={"key": key}).status_code == 422  # no CSRF header
    assert client.post("/api/auth/key", json={"key": "nope"}, headers=CSRF).status_code == 401
    r = client.post("/api/auth/key", json={"key": key}, headers=CSRF)
    assert r.status_code == 204
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie and key.lower() not in cookie
    me = client.get("/api/me").json()
    assert me["tenant"]["slug"] == "acme" and me["roles"] == ["admin", "auditor", "issuer"]

    # Another site can make the browser send the cookie, but not the header.
    body = {"name": "x", "common_name": "x"}
    assert client.post("/api/cas", json=body).status_code == 403
    assert client.post("/api/cas", json=body, headers=CSRF).status_code == 201

    assert client.post("/api/auth/logout", headers=CSRF).status_code == 204
    assert client.get("/api/me").status_code == 401


def test_revoking_a_key_ends_its_sessions(client, operator, acme):
    r = client.post(
        "/api/keys", json={"name": "temp", "roles": ["auditor"]}, headers=acme.all
    ).json()
    client.post("/api/auth/key", json={"key": r["token"]}, headers=CSRF)
    assert client.get("/api/me").status_code == 200
    client.delete(f"/api/keys/{r['id']}", headers=acme.all)
    assert client.get("/api/me").status_code == 401


def test_operator_in_a_browser(client, operator):
    key = operator["Authorization"].removeprefix("Bearer ")
    client.post("/api/auth/key", json={"key": key}, headers=CSRF)
    me = client.get("/api/me").json()
    assert me["kind"] == "operator" and me["tenant"] is None
    assert client.get("/api/tenants").status_code == 200
    assert client.get("/api/cas").status_code == 403


def test_sessions_expire_and_are_stored_hashed(client, acme, sync_engine):
    key = acme.all["Authorization"].removeprefix("Bearer ")
    client.post("/api/auth/key", json={"key": key}, headers=CSRF)
    with sync_engine.begin() as conn:
        stored = conn.scalar(text("SELECT token_hash FROM sessions"))
        assert stored != client.cookies["mjolnir_session"]
        conn.execute(text("UPDATE sessions SET expires_at = now()"))
    assert client.get("/api/me").status_code == 401


# ── Single sign-on ──────────────────────────────────────────────────────


def test_sso(client, configured, provider):
    assert sign_in(client, provider) == "/certificates"
    me = client.get("/api/me").json()
    assert (me["name"], me["kind"]) == ("joe@example.com", "user")
    assert me["roles"] == ["admin", "auditor"]
    # Roles follow the provider at the next sign-in.
    provider.claims = {"roles": "pki-issuers"}
    sign_in(client, provider)
    assert client.get("/api/me").json()["roles"] == ["issuer"]
    assert len(client.get("/api/users", headers=configured.all).json()) == 1
    # What people do is logged under their name.
    issuing = configured.ca("issuing", configured.ca("root"))
    body = {
        "ca_id": issuing["id"], "template_id": configured.template()["id"],
        "csr": make_csr("www.example.com"),
    }
    assert client.post("/api/certificates", json=body, headers=CSRF).status_code == 201
    events = client.get("/api/audit?limit=500", headers=configured.all).json()
    assert events[-1]["actor"].startswith("user:joe@example.com:")


@pytest.mark.parametrize("path", ["//evil.net", "https://evil.net", "/\\evil.net", "evil", "/\n"])
def test_no_open_redirect(client, configured, provider, path):
    assert sign_in(client, provider, next_path=path) == "/"


def test_answers_must_belong_to_this_browser(client, configured, provider):
    expired = "/login?error=expired"
    state = begin(client, provider)
    assert callback(client, state="other", code="good") == expired
    assert callback(client, state=state, code="good") == expired  # the cookie is used up
    state = begin(client, provider)
    client.cookies.clear()
    assert callback(client, state=state, code="good") == expired
    state = begin(client, provider)
    assert callback(client, state=state, error="access_denied") == "/login?error=denied"
    assert callback(client) == expired
    assert client.get("/api/me").status_code == 401


@pytest.mark.parametrize(
    "bend",
    [
        {"claims": {"iss": "https://evil.net"}},
        {"claims": {"aud": "another-app"}},
        {"claims": {"aud": ["mjolnir", "another-app"]}},
        {"claims": {"nonce": "replayed"}},
        {"claims": {"nonce": None}},
        {"claims": {"exp": 1}},
        {"claims": {"exp": None}},
        {"claims": {"sub": ""}},
        {"signing_key": rsa.generate_private_key(65537, 2048)},
        {"signing_key": "x" * 40, "algorithm": "HS256"},
        {"signing_key": None, "algorithm": "none"},
        {"header": {"kid": "k2"}},
    ],
    ids=str,
)
def test_bad_tokens(client, configured, provider, bend):
    for name, value in bend.items():
        setattr(provider, name, value)
    assert sign_in(client, provider) == "/login?error=provider"
    assert client.get("/api/me").status_code == 401


def test_people_without_a_role_are_turned_away(client, configured, provider):
    sign_in(client, provider)
    assert client.get("/api/me").status_code == 200
    provider.claims = {"roles": ["sales"]}
    assert sign_in(client, provider) == "/login?error=no-role"
    assert client.get("/api/me").status_code == 401  # the earlier session ended too
    provider.claims = {"roles": None, "sub": "x" * 255}
    assert sign_in(client, provider) == "/login?error=no-role"


def test_disabling_someone(client, configured, provider):
    sign_in(client, provider)
    user = client.get("/api/users", headers=configured.all).json()[0]
    url = f"/api/users/{user['id']}"
    assert client.put(url, json={"disabled": True}, headers=CSRF).status_code == 422  # yourself
    assert client.put(url, json={"disabled": True}, headers=configured.all).status_code == 200
    assert client.get("/api/me").status_code == 401
    assert sign_in(client, provider) == "/login?error=disabled"
    client.put(url, json={"disabled": False}, headers=configured.all)
    assert sign_in(client, provider) == "/certificates"


def test_provider_settings(client, configured, provider, globex, sync_engine):
    def save(**changes):
        body = {k: v for k, v in (CONFIG | changes).items() if v is not None}
        return client.put("/api/sso", json=body, headers=configured.all)

    assert save(client_secret=None).status_code == 200  # kept
    with sync_engine.connect() as conn:
        assert "s3cret" not in conn.scalar(text("SELECT client_secret FROM identity_providers"))
    assert save(issuer="https://other.test").status_code == 422  # it calls itself something else
    # A stored secret can't be lured to another address.
    provider.issuer = "https://other.test"
    r = save(issuer="https://other.test", client_secret=None)
    assert r.status_code == 422 and "again" in r.json()["detail"]
    provider.issuer = ISSUER
    assert save(issuer="ftp://idp.test").status_code == 422
    assert save(role_map={"x": ["king"]}).status_code == 422
    # Changing the rules signs out those who came in this way, but not local accounts.
    sign_in(client, provider)
    theirs = client.cookies["mjolnir_session"]
    r = configured.post("/api/users", {"email": "l@example.com", "name": "L", "roles": ["admin"]})
    body = {"token": r["link"].partition("#")[2], "password": "correct horse battery"}
    client.post("/api/auth/set-password", json=body, headers=CSRF)
    assert save().status_code == 200
    assert client.get("/api/me").json()["name"] == "l@example.com"
    client.cookies.clear()
    client.cookies.set("mjolnir_session", theirs)
    assert client.get("/api/me").status_code == 401
    client.cookies.clear()
    # People from the provider have no password or roles of their own here.
    people = client.get("/api/users", headers=configured.all).json()
    user = next(p for p in people if not p["local"])
    url = f"/api/users/{user['id']}"
    assert client.post(f"{url}/password-link", headers=configured.all).status_code == 422
    assert client.put(url, json={"roles": ["admin"]}, headers=configured.all).status_code == 422
    assert save(enabled=False).status_code == 200
    r = client.get("/api/auth/login/acme", follow_redirects=False)
    assert r.headers["location"] == "/login?error=unavailable"
    # Other tenants, known or not, look the same and have their own settings.
    for slug in ("globex", "nobody"):
        r = client.get(f"/api/auth/login/{slug}", follow_redirects=False)
        assert r.headers["location"] == "/login?error=unavailable"
    assert client.get("/api/sso", headers=globex.all).json()["settings"] is None


def test_provider_addresses_in_production(client, acme, monkeypatch):
    from mjolnir.config import settings

    monkeypatch.setattr(settings, "env", "production")
    for issuer in ("http://idp.test", "https://127.0.0.1", "https://169.254.169.254", "https://[::1]"):
        r = client.put("/api/sso", json=CONFIG | {"issuer": issuer}, headers=acme.all)
        assert r.status_code == 422, issuer


# ── Finding certificates ────────────────────────────────────────────────


def test_search_and_summary(client, acme, sync_engine):
    issuing = acme.ca("issuing", acme.ca("root"))
    template = acme.template()
    rows = [acme.issue(issuing, template, make_csr(f"{n}.example.com")) for n in "abcd"]
    acme.post(f"/api/certificates/{rows[0]['id']}/revoke", {}, 200)
    with sync_engine.begin() as conn:
        for row, days in ((rows[1], -1), (rows[2], 5)):
            conn.execute(
                text(
                    "UPDATE certificates SET not_after = now() + :d * interval '1 day'"
                    " WHERE id = :i"
                ),
                {"d": days, "i": row["id"]},
            )

    def find(**params) -> list[str]:
        r = client.get("/api/certificates", params=params, headers=acme.all)
        assert r.status_code == 200, r.text
        return sorted((c["names"] or [c["subject"]])[0][0] for c in r.json())

    assert find(kind="issued") == list("abcd")
    assert find(kind="ca") == ["C"]
    assert find(status="revoked") == ["a"]
    assert find(status="expired") == ["b"]
    assert find(status="expiring") == ["c"]
    assert find(status="valid", kind="issued") == ["c", "d"]
    assert find(q="D.EXAMPLE") == ["d"]
    assert find(q=rows[3]["serial"][:12].upper()) == ["d"]
    assert find(q="%") == [] and find(q="a_example") == []
    assert client.get("/api/summary", headers=acme.all).json() == {
        "valid": 2, "expiring": 1, "expired": 1, "revoked": 1, "cas": 2,
    }
