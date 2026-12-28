---
label: API
order: 100
---

# REST API

Everything the web UI does goes through the API, so you can script all of it. Your own installation has the complete reference, which you can try out in the browser, at `/docs`, and the OpenAPI file at `/openapi.json`.

## Authentication

Send an [API key](../guides/people-and-access.md#api-keys) as a bearer token. Errors come back as JSON with a `detail` field.

The examples on this site use a small helper. It needs bash, `curl` and `jq`:

```bash
MJOLNIR=http://localhost:8000   # your address
KEY=mjolnir_...                 # an API key of a tenant

api() { curl -fsS -H "Authorization: Bearer $1" -H 'Content-Type: application/json' "$MJOLNIR/api/$2" "${@:3}"; }

api $KEY me
```

## From nothing to a certificate

With an operator key in `$OP`, create a tenant and a key for it:

```bash
api $OP tenants -d '{"slug": "demo", "name": "Demo"}'
KEY=$(api $OP tenants/demo/keys -d '{"name": "me", "roles": ["admin", "issuer", "auditor"]}' | jq -r .token)
```

Then a root, an issuing authority and a template:

```bash
ROOT=$(api $KEY cas -d '{"name": "root", "common_name": "Demo Root", "days": 7300}' | jq -r .id)
CA=$(api $KEY cas -d "{\"name\": \"issuing\", \"common_name\": \"Demo Issuing\", \"days\": 1825, \"parent_id\": \"$ROOT\"}" | jq -r .id)
TPL=$(api $KEY templates -d '{"name": "web", "spec": {"extended_key_usage": ["server_auth"], "dns_domains": ["example.com"]}}' | jq -r .id)
```

Add `"algorithm": "ml-dsa-65"` to both CAs for post-quantum signatures. The other names are under [Choose a key type](../guides/authorities.md#choose-a-key-type).

### Issue a certificate

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout www.key \
  -subj /CN=www.example.com -addext subjectAltName=DNS:www.example.com -out www.csr
jq -n --rawfile csr www.csr "{ca_id: \"$CA\", template_id: \"$TPL\", csr: \$csr}" \
  | api $KEY certificates -d @- > www.json

jq -r '.certificate_pem + .chain_pem' www.json > www-fullchain.pem
```

Check it against the root:

```bash
api $KEY cas/$ROOT | jq -r .certificate_pem > root.crt
jq -r .chain_pem www.json > chain.crt
openssl verify -CAfile root.crt -untrusted chain.crt www-fullchain.pem
```

### Offer it over ACME

```bash
EP=$(api $KEY acme/endpoints -d "{\"name\": \"web\", \"ca_id\": \"$CA\", \"template_id\": \"$TPL\"}" | jq -r .id)
api $KEY acme/endpoints/$EP/access-keys -d '{"name": "web server 1"}'   # id is the key ID
```

## Overview

Paths start with `/api`.

| Path | Methods | Role |
|---|---|---|
| `/me`, `/summary` | GET | any |
| `/tenants`, `/tenants/{slug}/keys`, `/tenants/{slug}/users` | GET, POST | operator |
| `/cas`, `/cas/import`, `/cas/{id}`, `/cas/{id}/urls`, `/cas/{id}/crl` | GET, POST, PUT | any to read, admin to change |
| `/ca-requests` | GET, POST, DELETE | any to read, admin to change |
| `/templates`, `/template-presets` | GET, POST, PUT | any to read, admin to change |
| `/certificates`, `/certificates/{id}`, `/certificates/{id}/revoke` | GET, POST | any to read, issuer to change |
| `/acme/endpoints`, `/acme/access-keys` | GET, POST, PUT, DELETE | any to list endpoints, admin for the rest |
| `/users`, `/keys`, `/sso` | GET, POST, PUT, DELETE | admin |
| `/audit`, `/audit/last`, `/audit/verify` | GET | auditor |

`GET /certificates` returns the newest first, 50 at a time and at most 200. It takes `q`, `status` (`valid`, `expiring`, `expired`, `revoked`), `kind` (`issued`, `ca`), `ca_id`, `limit` and `offset`.

## Public addresses

These need no key, because clients that check certificates have none:

| Path | What |
|---|---|
| `/pki/{tenant}/{CA id}.crt` | The CA's certificate (DER) |
| `/pki/{tenant}/{CA id}.crl` | Its revocation list (DER) |
| `/pki/{tenant}/{CA id}/ocsp` | OCSP, by GET or POST |
| `/acme/{tenant}/{endpoint}/directory` | ACME |
