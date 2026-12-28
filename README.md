<p align="center">
  <img src="docs/brand/web/logo-256.png" alt="Mjolnir logo" width="128" height="128">
</p>

<h1 align="center">Mjolnir</h1>

<p align="center">
  <strong>Your own certificate authority, worthy of trust.</strong><br>
  Open source, multi-tenant and ready for post-quantum cryptography.
</p>

<p align="center">
  <a href="https://github.com/zollo/mjolnir/actions/workflows/ci.yml"><img src="https://github.com/zollo/mjolnir/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://zollo.github.io/mjolnir/"><img src="https://img.shields.io/badge/docs-zollo.github.io%2Fmjolnir-2F4F86" alt="Documentation"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/zollo/mjolnir" alt="License: Apache 2.0"></a>
</p>

---

> **Early development.** It works end to end, but it has had no outside security review. Don't use it for production certificates.

## What works today

- **A web UI** for all of the below, on desktop and phone.
- **Local accounts** with email and password, and **single sign-on** with any OpenID Connect
  provider, set up per tenant, with groups mapped to roles. API keys are there for scripts.
- **Tenants**, kept apart by PostgreSQL row-level security as well as by the code.
- **Root and intermediate CAs** with RSA, ECDSA, Ed25519/Ed448 or ML-DSA keys. Keys are stored as
  encrypted files, never in the database.
- **Templates** that decide which names, key types, usages and lifetimes a CA will sign.
- **Issuing from a CSR, revocation, CRLs and OCSP.**
- **Offline roots**: keep the root key on a machine that is never online. See
  [the guide](https://zollo.github.io/mjolnir/guides/offline-root/).
- **Name constraints** (`permitted_names`) that limit what a CA can ever issue for. Clients enforce
  them too.
- **ACME**, so clients such as certbot get and renew certificates on their own: http-01, dns-01
  and tls-alpn-01 checks, wildcards, IP addresses, one-time access keys (EAB) and renewal hints
  (ARI).
- **A tamper-evident audit log**: a hash chain per tenant that the app can add to but not change.
- **A REST API** with separate admin, issuer and auditor roles. Interactive docs at `/docs`.

## Get started

Needs Docker, `make` and `openssl`.

```bash
make up             # creates .env with random secrets, builds and starts
make operator-key   # prints a key that manages tenants
```

Open <http://localhost:8000> and sign in with that key. Create a tenant and an account
for its first administrator, sign out, then open the link you were given to choose a password. The
overview page takes it from there.

Administrators add more people under *Access*. Mjolnir doesn't send email, so they pass on the
one-time links themselves, also for forgotten passwords. After five wrong passwords an account
pauses, for up to 15 minutes at a time.

**Back up** the `keys` volume, the database and `MJOLNIR_KEY_PASSPHRASE`. Losing the keys or the
passphrase means losing every CA.

## Documentation

Everything else is at **<https://zollo.github.io/mjolnir/>**:

- [Quick start](https://zollo.github.io/mjolnir/quick-start/), up to your first certificate
- [Kubernetes](https://zollo.github.io/mjolnir/install/kubernetes/), [Docker Compose](https://zollo.github.io/mjolnir/install/docker-compose/) and
  [going live](https://zollo.github.io/mjolnir/install/going-live/)
- [ACME](https://zollo.github.io/mjolnir/guides/acme/) with certbot and cert-manager
- [Single sign-on](https://zollo.github.io/mjolnir/guides/single-sign-on/)
- [REST API](https://zollo.github.io/mjolnir/reference/api/)
- [Security and limits](https://zollo.github.io/mjolnir/reference/security/)

## Development

```bash
cd backend && python3 -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]" && cd ..
make test lint
cd frontend && npm ci && npm test && npm run dev    # http://localhost:5173, uses the API on :8000
```

The documentation is in `docs/pages`, built with [Retype](https://retype.com). Preview it with
`npm install --global retypeapp@4.6.0` and `cd docs && retype start`. A merge to `main` publishes it.

## License

[Apache 2.0](LICENSE)
