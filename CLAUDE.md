# CLAUDE.md

Mjolnir is a multi-tenant private certificate authority. Plan, milestones and rationale are in
Notion ("Mjolnir: first-version plan"); keep this file and the README current with the code.

## Commands

`make up`, `make operator-key`, `make test` (throwaway PostgreSQL in Docker), `make lint`.
`cd backend && pytest tests/test_engine.py` needs no database. After changing models, write a
migration and run `alembic upgrade head && alembic check`.

## Architecture (`backend/mjolnir`)

- `pki/`: the certificate engine. No database or HTTP. `algorithms.py` (registry, FIPS flags),
  `keys.py` (key providers), `templates.py` (what may be signed), `constraints.py` (name
  constraints), `issue.py` (build and sign), `ocsp.py`.
- `services/`: all logic, raising `errors.MjolnirError` subclasses. `api/routes.py` stays thin and
  checks roles.
- `services/acme.py` holds the ACME logic, `api/acme.py` the protocol (signed requests, nonces,
  problem documents), `pki/jose.py` the signatures and `services/validation.py` the name checks.
  Checks run as background tasks in the API process.
- A CA with `key_provider` "external" was imported (an offline root): Mjolnir can't sign with it,
  and its CRLs are uploaded. `ca_requests` holds CAs waiting for an offline root's signature.
- OCSP answers are signed by a responder key per CA, replaced every 15 days on demand.
- `db.py`: `enter_tenant` scopes a session to a tenant. Each transaction then runs as the
  `mjolnir_app` role with `mjolnir.tenant_id` set, and row-level security does the rest.

## Rules

- Every new table needs `tenant_id`, a grant, row-level security and a policy in its migration
  (see `0001_core.py`), and an isolation test.
- Private keys never reach the database, logs or API responses.
- A certificate is returned only after its record is committed. Each state change records an audit
  event in the same transaction, and `audit.record` comes last because it holds the tenant's lock.
- A CSR contributes its public key and names only. Everything else comes from the template.
- Key providers return an object shaped like a pyca private key. pyca accepts subclasses of its
  key ABCs that sign elsewhere, which is how an HSM provider fits in (tried with SoftHSM, P-384).
- Apache 2.0: no GPL or AGPL dependencies.
- Anything that connects to an address a client chose goes through `validation._connect`, which
  blocks loopback and link-local, and must not report what the other side answered.
- PostgreSQL only; there is no SQLite mode.
