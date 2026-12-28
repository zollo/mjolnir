---
label: Docker Compose
order: 90
---

# Install with Docker Compose

The [quick start](../quick-start.md) already gives you a complete installation. This page covers running it for longer.

`make up` builds three containers from the repository: the API, the web UI and PostgreSQL. Settings come from the `.env` file it creates, and are listed under [Configuration](configuration.md). After changing one, run `make up` again.

!!!danger Keep a copy of `.env`
`MJOLNIR_KEY_PASSPHRASE` in this file encrypts your CA keys. Without it, every CA is lost.
!!!

## Put HTTPS in front

Mjolnir listens on `127.0.0.1:8000`, so other machines can't reach it until you add a reverse proxy. Passwords, session cookies and API keys pass through, so the proxy must use HTTPS.

With [Caddy](https://caddyserver.com) on the same machine, for example:

```text
pki.example.com {
    reverse_proxy 127.0.0.1:8000
}

# Revocation lists and CA certificates, also over plain http.
http://pki.example.com {
    handle /pki/* {
        reverse_proxy 127.0.0.1:8000
    }
    handle {
        redir https://{host}{uri}
    }
}
```

Then set both addresses in `.env`. [Choose your addresses](going-live.md#choose-your-addresses) explains why there are two:

```bash
MJOLNIR_PUBLIC_URL=http://pki.example.com
MJOLNIR_ACME_URL=https://pki.example.com
```

Your proxy must pass on the `Host` and `X-Forwarded-Proto` headers. Caddy does so by default.

## Upgrade

Take a [backup](backup.md), then:

```bash
git pull
make up
```

Database changes are applied when the API starts.
