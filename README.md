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
  <a href="LICENSE"><img src="https://img.shields.io/github/license/zollo/mjolnir" alt="License: Apache 2.0"></a>
</p>

---

> **Early development.** The core engine and ACME work; there is no web UI or SSO yet. It has had
> no outside security review. Don't use it for production certificates.

## What works today

- **Tenants**, kept apart by PostgreSQL row-level security as well as by the code.
- **Root and intermediate CAs** with RSA, ECDSA, Ed25519/Ed448 or ML-DSA keys. Keys are stored as
  encrypted files, never in the database.
- **Templates** that decide which names, key types, usages and lifetimes a CA will sign.
- **Issuing from a CSR, revocation, CRLs and OCSP.**
- **Offline roots**: keep the root key on a machine that is never online. See
  [the guide](docs/offline-root.md).
- **Name constraints** (`permitted_names`) that limit what a CA can ever issue for. Clients enforce
  them too.
- **ACME**, so clients such as certbot get and renew certificates on their own: http-01, dns-01
  and tls-alpn-01 checks, wildcards, IP addresses, one-time access keys (EAB) and renewal hints
  (ARI).
- **A tamper-evident audit log**: a hash chain per tenant that the app can add to but not change.
- **A REST API** with separate admin, issuer and auditor roles. Interactive docs at `/docs`.

## Try it

Needs Docker, `make`, `openssl`, `curl` and `jq`. Run it in bash from the repository root.

```bash
make up                         # creates .env with random secrets, builds and starts
OP=$(make -s operator-key)      # manages tenants, can't see inside them
api() { curl -fsS -H "Authorization: Bearer $1" -H 'Content-Type: application/json' "http://localhost:8000/api/$2" "${@:3}"; }

api $OP tenants -d '{"slug": "demo", "name": "Demo"}'
KEY=$(api $OP tenants/demo/keys -d '{"name": "me", "roles": ["admin", "issuer", "auditor"]}' | jq -r .token)

mkdir -p demo.local
api $KEY cas -d '{"name": "root", "common_name": "Demo Root", "algorithm": "ml-dsa-65"}' > demo.local/root.json
ROOT=$(jq -r .id demo.local/root.json)
CA=$(api $KEY cas -d "{\"name\": \"issuing\", \"common_name\": \"Demo Issuing\", \"algorithm\": \"ml-dsa-65\", \"days\": 1825, \"parent_id\": \"$ROOT\"}" | jq -r .id)
TPL=$(api $KEY templates -d '{"name": "web", "spec": {"extended_key_usage": ["server_auth"], "dns_domains": ["example.com"]}}' | jq -r .id)

openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout demo.local/www.key \
  -subj /CN=www.example.com -addext subjectAltName=DNS:www.example.com -out demo.local/www.csr
jq -n --rawfile csr demo.local/www.csr "{ca_id: \"$CA\", template_id: \"$TPL\", csr: \$csr}" \
  | api $KEY certificates -d @- > demo.local/www.json

jq -r .certificate_pem demo.local/root.json > demo.local/root.crt
jq -r .chain_pem demo.local/www.json > demo.local/chain.crt
jq -r .certificate_pem demo.local/www.json > demo.local/www.crt
# Needs OpenSSL 3.5 or later for ML-DSA.
openssl verify -CAfile demo.local/root.crt -untrusted demo.local/chain.crt demo.local/www.crt
api $KEY audit/verify
```

### Automatic certificates (ACME)

An ACME endpoint offers one CA and template to ACME clients. Each new client needs a one-time
access key. Continuing from above:

```bash
EP=$(api $KEY acme/endpoints -d "{\"name\": \"web\", \"ca_id\": \"$CA\", \"template_id\": \"$TPL\"}" | jq -r .id)
api $KEY acme/endpoints/$EP/access-keys -d '{"name": "web server 1"}'     # id = kid, hmac_key
```

Then on the web server, with Mjolnir's address in place of `pki.example.com`:

```bash
certbot certonly --standalone -d www.example.com --server https://pki.example.com/acme/demo/web/directory \
  --eab-kid <id> --eab-hmac-key <hmac_key>
```

In Kubernetes, use a cert-manager issuer with `externalAccountBinding`: `keyID` is the `id`, and
the secret holds the `hmac_key`.

Put an HTTPS reverse proxy in front and set `MJOLNIR_ACME_URL` to its address. Some clients, such
as lego, refuse plain http. Mjolnir must be able to reach the names it checks on port 80 (http-01) or
443 (tls-alpn-01), or look them up in DNS (dns-01). It never connects to its own machine or to
link-local addresses.

**Back up** the `keys` volume, the database and `MJOLNIR_KEY_PASSPHRASE`. Losing the keys or the
passphrase means losing every CA.

## Development

```bash
cd backend && python3 -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]" && cd ..
make test lint
```

## License

[Apache 2.0](LICENSE)
