"""Local accounts: links, passwords, and what happens to guesses."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import text

from mjolnir.services import accounts

CSRF = {"X-Mjolnir-Request": "1"}
GOOD = "correct horse battery"


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    """The real cost would dominate the suite."""
    monkeypatch.setattr(accounts, "ITERATIONS", 1000)


def invite(tenant, email="joe@example.com", roles=("admin",)) -> tuple[dict, str]:
    r = tenant.post("/api/users", {"email": email, "name": "Joe", "roles": list(roles)})
    assert r["link"].startswith("http://pki.test/set-password#")
    return r["user"], r["link"].partition("#")[2]


def choose(client, token: str, password: str = GOOD):
    body = {"token": token, "password": password}
    return client.post("/api/auth/set-password", json=body, headers=CSRF)


def sign_in(client, password: str = GOOD, email="joe@example.com", organization="acme") -> int:
    body = {"organization": organization, "email": email, "password": password}
    return client.post("/api/auth/password", json=body, headers=CSRF).status_code


def me(client) -> dict | None:
    r = client.get("/api/me")
    return r.json() if r.status_code == 200 else None


def test_invite_then_sign_in(client, acme):
    user, token = invite(acme, "Joe@Example.com", ["issuer"])
    assert user["email"] == "joe@example.com" and user["local"] and user["last_login_at"] is None
    assert sign_in(client, "") == 401  # no password yet
    assert choose(client, token).status_code == 204
    who = me(client)
    assert who["roles"] == ["issuer"] and who["has_password"] and who["kind"] == "user"
    assert choose(client, token).status_code == 422  # links work once

    client.post("/api/auth/logout", headers=CSRF)
    assert me(client) is None
    assert sign_in(client, organization=" ACME ", email="JOE@example.com ") == 204
    assert me(client)["name"] == "joe@example.com"
    # Without the header another site could sign someone in to an account of its choosing.
    body = {"organization": "acme", "email": "joe@example.com", "password": GOOD}
    assert client.post("/api/auth/password", json=body).status_code == 422


def test_what_is_stored(client, acme, sync_engine):
    _, token = invite(acme)

    def row():
        with sync_engine.connect() as conn:
            return conn.execute(text("SELECT password_hash, setup_hash FROM users")).one()

    assert row().setup_hash != token
    choose(client, token)
    stored = row()
    assert stored.setup_hash is None
    assert stored.password_hash.startswith("pbkdf2-sha256$1000$") and GOOD not in stored[0]


@pytest.mark.parametrize(
    "password", ["short", "aaaaaaaaaaaaaaaa", "joey-is-the-best-1", "x1y2z" * 60]
)
def test_weak_passwords(client, acme, password):
    _, token = invite(acme, "joey@example.com")
    assert choose(client, token, password).status_code == 422
    assert choose(client, token).status_code == 204  # the link survives a bad choice


def test_wrong_guesses_look_the_same(client, acme, globex):
    _, token = invite(acme)
    choose(client, token)
    client.cookies.clear()
    answers = set()
    for organization, email in (
        ("acme", "joe@example.com"), ("acme", "nobody@example.com"),
        ("nowhere", "joe@example.com"), ("globex", "joe@example.com"),
    ):
        body = {"organization": organization, "email": email, "password": "wrong"}
        r = client.post("/api/auth/password", json=body, headers=CSRF)
        answers.add((r.status_code, r.text))
    assert len(answers) == 1 and answers.pop()[0] == 401


def test_guessing_pauses_the_account(client, acme, sync_engine):
    _, token = invite(acme)
    choose(client, token)
    client.cookies.clear()
    with ThreadPoolExecutor(8) as pool:  # guessing in parallel doesn't help
        assert set(pool.map(lambda i: sign_in(client, f"guess {i}"), range(12))) == {401}
    assert sign_in(client) == 401  # even the right one, for now

    def failures() -> int:
        with sync_engine.connect() as conn:
            return conn.scalar(text("SELECT failed_logins FROM users"))

    assert failures() == accounts.FREE_TRIES
    with sync_engine.begin() as conn:
        conn.execute(text("UPDATE users SET locked_until = now()"))
    assert sign_in(client) == 204
    assert failures() == 0
    events = client.get("/api/audit?limit=500", headers=acme.all).json()
    failed = [e["details"] for e in events if e["action"] == "login.failed"]
    assert len(failed) == 5 and failed[-1] == {"failures": 5, "paused": True}


def test_pauses_grow_to_a_limit():
    from datetime import UTC, datetime, timedelta

    from mjolnir.models import User

    user = User(failed_logins=0)
    pauses = []
    for _ in range(30):
        accounts._count_failure(user)
        if user.locked_until:
            pauses.append(round((user.locked_until - datetime.now(UTC)) / timedelta(minutes=1)))
    assert pauses[:5] == [1, 2, 4, 8, 15] and set(pauses[5:]) == {15}


def test_forgotten_password(client, acme):
    user, token = invite(acme)
    choose(client, token)
    path = f"/api/users/{user['id']}/password-link"
    first = acme.client.post(path, headers=acme.all).json()["link"].partition("#")[2]
    second = acme.client.post(path, headers=acme.all).json()["link"].partition("#")[2]
    assert me(client) and sign_in(client) == 204  # nothing changes until the link is used
    assert choose(client, first, "another good one").status_code == 422
    old = client.cookies["mjolnir_session"]
    assert choose(client, second, "another good one").status_code == 204
    assert sign_in(client) == 401 and sign_in(client, "another good one") == 204
    client.cookies.clear()
    client.cookies.set("mjolnir_session", old)
    assert me(client) is None  # earlier sessions ended


def test_links_expire(client, acme, sync_engine):
    _, token = invite(acme)
    with sync_engine.begin() as conn:
        conn.execute(text("UPDATE users SET setup_expires_at = now()"))
    assert choose(client, token).status_code == 422


def test_changing_your_password(client, acme):
    _, token = invite(acme)
    choose(client, token)
    old = client.cookies["mjolnir_session"]
    path = "/api/auth/change-password"

    def change(current: str, new: str) -> int:
        body = {"current": current, "new": new}
        return client.post(path, json=body, headers=CSRF).status_code

    assert change("wrong", "another good one") == 422
    assert change(GOOD, "short") == 422
    assert change(GOOD, "another good one") == 204
    assert me(client)
    assert client.cookies["mjolnir_session"] != old
    # API keys have no password to change.
    r = client.post(path, json={"current": "x", "new": GOOD}, headers=acme.all)
    assert r.status_code == 403


def test_managing_people(client, acme, globex):
    user, token = invite(acme)
    choose(client, token)
    url = f"/api/users/{user['id']}"
    # Nobody changes their own access, so an administrator can't lock themselves out.
    for body in ({"disabled": True}, {"roles": ["issuer"]}):
        assert client.put(url, json=body, headers=CSRF).status_code == 422
    acme.post("/api/users", {"email": "joe@example.com", "name": "x", "roles": ["admin"]}, 409)
    for email in ("", "joe", "a b@example.com", "joe@", "x:y@example.com"):
        acme.post("/api/users", {"email": email, "name": "x", "roles": ["admin"]}, 422)
    acme.post("/api/users", {"email": "a@example.com", "name": "x", "roles": []}, 422)

    # Role changes apply to browsers that are already signed in.
    r = client.put(url, json={"roles": ["auditor"]}, headers=acme.all)
    assert r.json()["roles"] == ["auditor"] and me(client)["roles"] == ["auditor"]
    assert client.get("/api/users", headers=CSRF).status_code == 403

    link = client.post(f"{url}/password-link", headers=acme.all).json()["link"]
    assert client.put(url, json={"disabled": True}, headers=acme.all).status_code == 200
    assert me(client) is None and sign_in(client) == 401
    assert choose(client, link.partition("#")[2]).status_code == 422
    client.put(url, json={"disabled": False}, headers=acme.all)
    assert sign_in(client) == 204
    # Other tenants can't touch them.
    for r in (
        client.put(url, json={"disabled": True}, headers=globex.all),
        client.post(f"{url}/password-link", headers=globex.all),
    ):
        assert r.status_code == 404
    assert client.get("/api/users", headers=globex.all).json() == []


def test_operator_creates_the_first_administrator(client, operator, acme):
    body = {"email": "first@example.com", "name": "First", "roles": ["admin"]}
    r = client.post("/api/tenants/acme/users", json=body, headers=operator)
    assert r.status_code == 201
    assert choose(client, r.json()["link"].partition("#")[2]).status_code == 204
    assert me(client)["tenant"]["slug"] == "acme"
    r = client.post("/api/tenants/acme/users", json=body, headers=acme.all)
    assert r.status_code == 403
