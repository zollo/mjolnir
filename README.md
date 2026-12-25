# Mjolnir

An open source, multi-tenant private certificate authority, with post-quantum (ML-DSA) support.

> **Early development.** The core engine works; there is no ACME, web UI or SSO yet. It has had
> no outside security review. Don't use it for production certificates.

## What works today

- **Tenants**, kept apart by PostgreSQL row-level security as well as by the code.
- **Root and intermediate CAs** with RSA, ECDSA, Ed25519/Ed448 or ML-DSA keys. Keys are stored as
  encrypted files, never in the database.
- **Templates** that decide which names, key types, usages and lifetimes a CA will sign.
- **Issuing from a CSR, revocation and CRLs.**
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

**Back up** the `keys` volume, the database and `MJOLNIR_KEY_PASSPHRASE`. Losing the keys or the
passphrase means losing every CA.

## Development

```bash
cd backend && python3 -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]" && cd ..
make test lint
```

## License

[Apache 2.0](LICENSE)
