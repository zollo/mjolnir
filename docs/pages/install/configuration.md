---
order: 70
---

# Configuration

Mjolnir reads its settings from environment variables: from `.env` with Docker Compose, and from `config` and the secret in the Helm chart.

## Addresses

| Variable | Default | Meaning |
|---|---|---|
| `MJOLNIR_PUBLIC_URL` | `http://localhost:8000` | Where clients reach Mjolnir. Written into every certificate. Required by the Helm chart |
| `MJOLNIR_ACME_URL` | the public address | Where ACME clients reach it. Some, such as lego, refuse plain http |
| `MJOLNIR_UI_URL` | the ACME address | Where people open the web UI. Used for password links and the single sign-on redirect |
| `MJOLNIR_PORT` | `8000` | Docker Compose only: the local port |

[Choose your addresses](going-live.md#choose-your-addresses) explains how they fit together.

## Secrets

| Variable | Meaning |
|---|---|
| `MJOLNIR_KEY_PASSPHRASE` | Encrypts the CA keys and the secrets stored in the database. Can't be changed once there are keys |
| `POSTGRES_PASSWORD` | Password of the database user |

## Behavior

| Variable | Default | Meaning |
|---|---|---|
| `MJOLNIR_DNS_RESOLVERS` | the system's | DNS servers for ACME dns-01 checks, separated by commas |
| `MJOLNIR_FIPS_ALGORITHMS_ONLY` | `false` | Refuses algorithms that FIPS 140-3 modules don't approve, such as Ed25519. A policy switch only: Mjolnir doesn't use a validated crypto module |
| `MJOLNIR_SESSION_HOURS` | `8` | How long a browser stays signed in, 1 to 168 |
| `SSL_CERT_FILE` | | A CA bundle for outgoing connections, for a single sign-on provider with a private certificate |

The Docker Compose file doesn't pass on the last two. Add them to the backend's `environment` in a `docker-compose.override.yml`.

## Database

Mjolnir needs PostgreSQL. The Compose file and the chart set these for you.

| Variable | Default |
|---|---|
| `POSTGRES_HOST` | `localhost` |
| `POSTGRES_PORT` | `5432` |
| `POSTGRES_USER` | `mjolnir` |
| `POSTGRES_DB` | `mjolnir` |

The user must be allowed to create roles, because Mjolnir makes one, `mjolnir_app`, that can only see a single tenant at a time.

## Monitoring

- `GET /api/health` answers when the process runs, `GET /api/health/ready` when the database does too.
- `GET /metrics` on the backend has Prometheus metrics. The web UI's server doesn't pass it on, so it isn't public.
- Logs are JSON, one object per line, on standard output.
