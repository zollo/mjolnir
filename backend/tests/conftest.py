"""Fixtures: the real app against a real PostgreSQL.

Set MJOLNIR_TEST_DATABASE_URL (postgresql+asyncpg://…) to an EMPTY, throwaway database: its
tables are truncated between tests. Without it only the engine tests run.
"""
from __future__ import annotations

import os
import tempfile

import pytest

TEST_DATABASE_URL = os.environ.get("MJOLNIR_TEST_DATABASE_URL")

# Must be set before the app (and its settings/engine) is imported.
os.environ["DATABASE_URL"] = TEST_DATABASE_URL or "postgresql+asyncpg://unused@localhost/unused"
os.environ["DB_NULL_POOL"] = "true"
os.environ["MJOLNIR_KEY_DIR"] = tempfile.mkdtemp(prefix="mjolnir-test-keys-")
os.environ["MJOLNIR_KEY_PASSPHRASE"] = "test-passphrase"
os.environ["MJOLNIR_PUBLIC_URL"] = "http://pki.test"


@pytest.fixture(scope="session")
def sync_engine():
    """A plain connection as the database owner, outside the app."""
    if not TEST_DATABASE_URL:
        pytest.skip("MJOLNIR_TEST_DATABASE_URL is not set")
    from alembic import command
    from alembic.config import Config
    from sqlalchemy import create_engine

    from mjolnir.config import settings

    command.upgrade(Config("alembic.ini"), "head")
    engine = create_engine(settings.sync_database_url)
    yield engine
    engine.dispose()


@pytest.fixture
def client(sync_engine):
    from fastapi.testclient import TestClient
    from sqlalchemy import text

    from mjolnir.main import app

    with sync_engine.begin() as conn:
        conn.execute(text("TRUNCATE tenants, api_keys, cas, templates, certificates, audit_events"))
    with TestClient(app) as c:
        yield c


@pytest.fixture
def operator(client) -> dict[str, str]:
    import asyncio

    from mjolnir.manage import _operator_key

    return {"Authorization": f"Bearer {asyncio.run(_operator_key('test'))}"}


class Tenant:
    """A tenant with one key per role set, and shortcuts to build a CA."""

    def __init__(self, client, operator, slug: str) -> None:
        self.client, self.slug = client, slug
        r = client.post("/api/tenants", json={"slug": slug, "name": slug}, headers=operator)
        assert r.status_code == 201, r.text
        self.id = r.json()["id"]
        self.all = self.key(operator, "admin", "issuer", "auditor")

    def key(self, operator, *roles: str) -> dict[str, str]:
        r = self.client.post(
            f"/api/tenants/{self.slug}/keys",
            json={"name": "-".join(roles), "roles": list(roles)},
            headers=operator,
        )
        assert r.status_code == 201, r.text
        return {"Authorization": f"Bearer {r.json()['token']}"}

    def post(self, path: str, body: dict, status: int = 201) -> dict:
        r = self.client.post(path, json=body, headers=self.all)
        assert r.status_code == status, r.text
        return r.json()

    def ca(self, name: str, parent: dict | None = None, algorithm="ecdsa-p256", **extra) -> dict:
        body = {"name": name, "common_name": name, "algorithm": algorithm, "days": 365, **extra}
        if parent:
            body |= {"parent_id": parent["id"], "days": 300}
        return self.post("/api/cas", body)

    def template(self, name: str = "web", **rules) -> dict:
        spec = {"extended_key_usage": ["server_auth"], "dns_domains": ["example.com"], **rules}
        return self.post("/api/templates", {"name": name, "spec": spec})

    def issue(self, ca: dict, template: dict, csr: str, status: int = 201, **extra) -> dict:
        body = {"ca_id": ca["id"], "template_id": template["id"], "csr": csr, **extra}
        return self.post("/api/certificates", body, status)


@pytest.fixture
def acme(client, operator) -> Tenant:
    return Tenant(client, operator, "acme")


@pytest.fixture
def globex(client, operator) -> Tenant:
    return Tenant(client, operator, "globex")
