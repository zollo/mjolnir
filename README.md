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
  [the guide](docs/offline-root.md).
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

**For real use**, put an HTTPS reverse proxy in front, set `MJOLNIR_PUBLIC_URL` and
`MJOLNIR_UI_URL` in `.env` before creating the first CA, and consider single sign-on, which brings your
provider's two-factor sign-in along. Local accounts don't have that yet.

### Single sign-on

Register Mjolnir with your provider as a web application, using the redirect address shown under
*Access*. For **Microsoft Entra**:

- The issuer is `https://login.microsoftonline.com/<directory ID>/v2.0`.
- Create app roles in the registration (for example `Mjolnir.Admin`), assign people or groups to
  them, and leave the claim set to `roles`.

For providers that send groups instead, use the name of that claim, often `groups`. If your
provider's own certificate comes from a private CA, point `SSL_CERT_FILE` in the backend at a
bundle that includes it.

### Kubernetes

Each release publishes signed images and a Helm chart. Create the secret first, and keep a copy of
the passphrase outside the cluster:

```bash
kubectl create namespace mjolnir
kubectl -n mjolnir create secret generic mjolnir-secrets \
  --from-literal=MJOLNIR_KEY_PASSPHRASE=$(openssl rand -hex 32) \
  --from-literal=POSTGRES_PASSWORD=$(openssl rand -hex 24)
helm install mjolnir oci://ghcr.io/zollo/charts/mjolnir -n mjolnir \
  --set existingSecret=mjolnir-secrets \
  --set config.MJOLNIR_PUBLIC_URL=https://pki.example.com \
  --set ingress.enabled=true --set 'ingress.hosts={pki.example.com}'
```

The notes it prints show how to create the first operator key. Set `ingress.tls` too, and turn on
`backup.enabled`: it archives the database and the encrypted CA keys every night. The API runs as
one replica, so an update pauses it for a few seconds. All options are in
[`charts/mjolnir/values.yaml`](charts/mjolnir/values.yaml).

To restore, install the chart with the same passphrase, scale the backend to 0 and unpack the
archive. Recreate the database empty and run `CREATE ROLE mjolnir_app NOLOGIN; GRANT mjolnir_app TO
mjolnir;` if that role is missing, because a dump doesn't include roles. Load `database.dump` with
`pg_restore`, unpack `keys.tar` into the keys volume (files owned by user 1000), and scale back to 1.

## Try the API

The same, from the command line. Needs `curl` and `jq` too. Run it in bash from the repository root.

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
cd frontend && npm ci && npm test && npm run dev    # http://localhost:5173, uses the API on :8000
```

## License

[Apache 2.0](LICENSE)
