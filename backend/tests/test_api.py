"""The whole service over HTTP, on PostgreSQL. Results are checked with the openssl CLI."""
from __future__ import annotations

import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography import x509
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError

from tests.helpers import make_csr


def load(body: dict) -> x509.Certificate:
    return x509.load_pem_x509_certificate(body["certificate_pem"].encode())


def fetch(client, url: str) -> bytes:
    assert url.startswith("http://pki.test/")
    r = client.get(url.removeprefix("http://pki.test"))
    assert r.status_code == 200, r.text
    return r.content


def openssl_verify(tmp_path, client, root: dict, issued: dict) -> subprocess.CompletedProcess:
    """`openssl verify` with revocation checked against the CRLs the certificates point to."""
    leaf = load(issued)
    chain = x509.load_pem_x509_certificates(issued["chain_pem"].encode())
    args = ["openssl", "verify", "-x509_strict", "-crl_check_all"]
    for i, certificate in enumerate([leaf, *chain]):
        points = certificate.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
        path = tmp_path / f"{i}.crl"
        path.write_bytes(fetch(client, points[0].full_name[0].value))
        pem = subprocess.run(
            ["openssl", "crl", "-inform", "DER", "-in", path], capture_output=True, check=True
        )
        path.write_bytes(pem.stdout)
        args += ["-CRLfile", str(path)]
    for name, pem in (
        ("root", root["certificate_pem"]),
        ("chain", issued["chain_pem"]),
        ("leaf", issued["certificate_pem"]),
    ):
        (tmp_path / name).write_text(pem)
    args += ["-CAfile", str(tmp_path / "root"), "-untrusted", str(tmp_path / "chain")]
    return subprocess.run([*args, str(tmp_path / "leaf")], capture_output=True, text=True)


@pytest.mark.skipif(not shutil.which("openssl"), reason="needs the openssl command")
@pytest.mark.parametrize("algorithm", ["rsa-3072", "ecdsa-p384", "ed25519", "ml-dsa-65"])
def test_issue_and_revoke_verified_by_openssl(client, acme, tmp_path, algorithm):
    root = acme.ca("root", algorithm=algorithm)
    issuing = acme.ca("issuing", root, algorithm=algorithm)
    template = acme.template(key_algorithms=["ecdsa-p256", "ml-dsa-65"])
    leaf_algorithm = "ml-dsa-65" if algorithm == "ml-dsa-65" else "ecdsa-p256"
    csr = make_csr("www.example.com", cn="www.example.com", algorithm=leaf_algorithm)
    issued = acme.issue(issuing, template, csr)

    result = openssl_verify(tmp_path, client, root, issued)
    assert result.returncode == 0, result.stderr

    acme.post(f"/api/certificates/{issued['id']}/revoke", {"reason": "key_compromise"}, 200)
    result = openssl_verify(tmp_path, client, root, issued)
    assert result.returncode != 0 and "certificate revoked" in result.stderr


def test_certificate_contents_come_from_the_template(client, acme):
    root = acme.ca("root")
    issuing = acme.ca("issuing", root)
    # The request asks to be a CA; that must not carry over.
    csr = make_csr("www.example.com", extra=[x509.BasicConstraints(ca=True, path_length=None)])
    issued = acme.issue(issuing, acme.template(), csr, days=10)
    certificate = load(issued)
    extensions = certificate.extensions
    assert not extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    usage = extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(usage) == [ExtendedKeyUsageOID.SERVER_AUTH]
    # No subject, so the names must be critical (RFC 5280).
    assert extensions.get_extension_for_class(x509.SubjectAlternativeName).critical
    lifetime = certificate.not_valid_after_utc - certificate.not_valid_before_utc
    assert lifetime.days == 10
    pointer = extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    pointer = next(
        a for a in pointer if a.access_method == AuthorityInformationAccessOID.CA_ISSUERS
    )
    issuer = x509.load_der_x509_certificate(fetch(client, pointer.access_location.value))
    certificate.verify_directly_issued_by(issuer)


def test_ca_rules(acme):
    root = acme.ca("root")
    issuing = acme.ca("issuing", root)
    base = {"name": "x", "common_name": "x", "days": 100}
    # The issuing CA has path length 0: nothing below it.
    acme.post("/api/cas", base | {"parent_id": issuing["id"]}, 422)
    acme.post("/api/cas", base | {"parent_id": root["id"], "days": 9999}, 422)
    acme.post("/api/cas", base | {"algorithm": "rsa-2048"}, 422)
    acme.post("/api/cas", base | {"name": "root"}, 409)
    # Roots don't issue leaves.
    acme.issue(root, acme.template(), make_csr("www.example.com"), 422)


def test_failed_ca_leaves_no_key_behind(acme):
    import os
    from pathlib import Path

    keys = Path(os.environ["MJOLNIR_KEY_DIR"])
    acme.ca("root")
    before = set(keys.iterdir())
    acme.post("/api/cas", {"name": "root", "common_name": "x"}, 409)
    assert set(keys.iterdir()) == before


def test_revoking_an_intermediate_stops_it(client, operator, acme):
    root = acme.ca("root")
    issuing = acme.ca("issuing", root)
    template = acme.template()
    certificates = client.get("/api/certificates", headers=acme.all).json()
    own = next(c for c in certificates if c["subordinate_ca_id"] == issuing["id"])
    url = f"/api/certificates/{own['id']}/revoke"
    issuer_only = acme.key(operator, "issuer")
    assert client.post(url, json={}, headers=issuer_only).status_code == 403
    acme.post(url, {}, 200)
    acme.post(url, {}, 409)
    acme.issue(issuing, template, make_csr("www.example.com"), 409)
    crl = x509.load_der_x509_crl(fetch(client, f"http://pki.test/pki/acme/{root['id']}.crl"))
    assert crl.get_revoked_certificate_by_serial_number(int(own["serial"], 16))


def test_crl_is_only_signed_again_when_due(client, acme, sync_engine):
    root = acme.ca("root")
    url = f"http://pki.test/pki/acme/{root['id']}.crl"

    def number() -> int:
        crl = x509.load_der_x509_crl(fetch(client, url))
        return crl.extensions.get_extension_for_class(x509.CRLNumber).value.crl_number

    assert [number(), number()] == [1, 1]
    with sync_engine.begin() as conn:
        conn.execute(text("UPDATE cas SET crl_refresh_at = now() - interval '1 minute'"))
    assert [number(), number()] == [2, 2]


def test_template_versions(client, acme):
    issuing = acme.ca("issuing", acme.ca("root"))
    template = acme.template()
    first = acme.issue(issuing, template, make_csr("www.example.com"))
    spec = template["spec"] | {"dns_domains": ["example.org"]}
    r = client.put(f"/api/templates/{template['id']}", json=spec, headers=acme.all)
    assert r.json()["version"] == 2
    acme.issue(issuing, template, make_csr("www.example.com"), 422)
    second = acme.issue(issuing, template, make_csr("www.example.org"))
    assert (first["template_version"], second["template_version"]) == (1, 2)


def test_roles(client, operator, acme):
    for role, path, body in (
        ("issuer", "/api/cas", {"name": "x", "common_name": "x"}),
        ("auditor", "/api/keys", {"name": "x", "roles": ["admin"]}),
        ("admin", "/api/tenants", {"slug": "x", "name": "x"}),
    ):
        r = client.post(path, json=body, headers=acme.key(operator, role))
        assert r.status_code == 403, (role, path)
    assert client.get("/api/audit", headers=acme.key(operator, "admin")).status_code == 403
    # The operator manages tenants, but has no access to what is inside them.
    assert client.get("/api/cas", headers=operator).status_code == 403
    assert client.get("/api/cas").status_code == 401
    assert client.get("/api/cas", headers={"Authorization": "Bearer nope"}).status_code == 401


def test_revoked_key_stops_working(client, operator, acme):
    r = client.post("/api/keys", json={"name": "ci", "roles": ["issuer"]}, headers=acme.all)
    key = {"Authorization": f"Bearer {r.json()['token']}"}
    assert client.get("/api/cas", headers=key).status_code == 200
    assert client.delete(f"/api/keys/{r.json()['id']}", headers=acme.all).status_code == 204
    assert client.get("/api/cas", headers=key).status_code == 401


# ── Tenant isolation ────────────────────────────────────────────────────


def test_tenants_cannot_reach_each_other(client, acme, globex):
    root = acme.ca("root")
    issuing = acme.ca("issuing", root)
    template = acme.template()
    issued = acme.issue(issuing, template, make_csr("www.example.com"))

    other = globex.all
    for path in ("/api/cas", "/api/templates", "/api/certificates"):
        assert client.get(path, headers=other).json() == []
    assert client.get(f"/api/cas/{root['id']}", headers=other).status_code == 404
    assert client.get(f"/api/certificates/{issued['id']}", headers=other).status_code == 404
    globex.post(f"/api/certificates/{issued['id']}/revoke", {}, 404)
    globex.issue(issuing, template, make_csr("www.example.com"), 404)
    globex.post("/api/cas", {"name": "x", "common_name": "x", "parent_id": root["id"]}, 404)
    assert client.get(f"/pki/globex/{root['id']}.crl").status_code == 404
    # Names are per tenant.
    globex.ca("root")


def test_database_enforces_isolation_and_append_only_audit(sync_engine, acme, globex):
    """What the app's database role can do, with no application code in the way."""
    acme.ca("root")
    globex.ca("root")

    def as_app(sql: str, tenant: str | None):
        with sync_engine.connect() as conn:
            if tenant:
                conn.execute(
                    text("SELECT set_config('mjolnir.tenant_id', :t, true)"), {"t": tenant}
                )
            conn.execute(text("SET LOCAL ROLE mjolnir_app"))
            result = conn.execute(text(sql))
            return result.all() if result.returns_rows else result.rowcount

    for table in ("cas", "api_keys", "audit_events"):
        rows = as_app(f"SELECT DISTINCT tenant_id::text FROM {table}", acme.id)
        assert rows == [(acme.id,)]
        assert as_app(f"SELECT 1 FROM {table}", None) == []
    assert as_app(f"UPDATE cas SET name = 'x' WHERE tenant_id = '{globex.id}'", acme.id) == 0
    for sql in (
        f"UPDATE cas SET tenant_id = '{globex.id}'",
        "UPDATE audit_events SET actor = 'nobody'",
        "DELETE FROM audit_events",
        "DELETE FROM certificates",
        "TRUNCATE audit_events",
    ):
        with pytest.raises(ProgrammingError, match="row-level security|permission denied"):
            as_app(sql, acme.id)


# ── Audit log ───────────────────────────────────────────────────────────


def test_audit_log_records_and_detects_tampering(client, acme, sync_engine):
    issuing = acme.ca("issuing", acme.ca("root"))
    template = acme.template()
    issued = acme.issue(issuing, template, make_csr("www.example.com"))
    acme.issue(issuing, template, make_csr("evil.net"), 422)
    acme.post(f"/api/certificates/{issued['id']}/revoke", {}, 200)

    events = client.get("/api/audit", headers=acme.all).json()
    assert [e["action"] for e in events] == [
        "tenant.created", "key.created", "ca.created", "ca.created", "template.created",
        "certificate.issued", "certificate.refused", "certificate.revoked",
    ]
    check = client.get("/api/audit/verify", headers=acme.all).json()
    assert check == {"intact": True, "events": 8, "head": events[-1]["hash"], "broken_at": None}
    assert client.get("/api/audit/last", headers=acme.all).json() == {"last": 8}

    with sync_engine.begin() as conn:
        conn.execute(text("UPDATE audit_events SET details = '{}' WHERE seq = 6"))
    check = client.get("/api/audit/verify", headers=acme.all).json()
    assert (check["intact"], check["broken_at"]) == (False, 6)


def test_concurrent_issuance_keeps_one_chain(client, acme):
    issuing = acme.ca("issuing", acme.ca("root"))
    template = acme.template()
    csrs = [make_csr(f"n{i}.example.com") for i in range(12)]
    with ThreadPoolExecutor(6) as pool:
        issued = list(pool.map(lambda c: acme.issue(issuing, template, c), csrs))
    assert len({c["serial"] for c in issued}) == 12
    check = client.get("/api/audit/verify", headers=acme.all).json()
    assert check["intact"] and check["events"] == 5 + 12


def test_fips_algorithm_switch(acme, monkeypatch):
    from mjolnir.config import settings

    monkeypatch.setattr(settings, "fips_algorithms_only", True)
    acme.post("/api/cas", {"name": "a", "common_name": "a", "algorithm": "ed25519"}, 422)
    acme.ca("b", algorithm="ml-dsa-65")
    spec = {"extended_key_usage": ["server_auth"], "key_algorithms": ["ed25519"]}
    acme.post("/api/templates", {"name": "t", "spec": spec}, 422)


def test_every_table_is_isolated(sync_engine):
    """A new tenant table without row-level security must not slip through."""
    with sync_engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT c.relname, c.relrowsecurity, count(p.polname) FROM pg_class c"
                " LEFT JOIN pg_policy p ON p.polrelid = c.oid"
                " WHERE c.relkind = 'r' AND c.relnamespace = 'public'::regnamespace"
                " AND c.relname <> 'alembic_version' GROUP BY 1, 2"
            )
        ).all()
    assert len(rows) >= 13
    assert [r for r in rows if not (r[1] and r[2])] == []
