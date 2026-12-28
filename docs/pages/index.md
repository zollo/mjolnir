---
label: Welcome
icon: home
order: 100
---

# Your own certificate authority

Mjolnir is an open source certificate authority (CA) that you run yourself. It issues the TLS, client, email and code signing certificates your own systems trust, and lets servers fetch and renew theirs without anyone's help.

![The Certificates page](static/certificates.png)

!!!warning Early development
Mjolnir works end to end, but it has had no outside security review. Don't use it for production certificates yet.
!!!

## What it does

- **Root and issuing CAs** with RSA, ECDSA, Ed25519, Ed448 or post-quantum ML-DSA keys. The root's key can [stay on an offline machine](guides/offline-root.md).
- **[Templates](guides/templates.md)** that decide which names, key types, purposes and lifetimes may be signed.
- **[ACME](guides/acme.md)**, the protocol behind Let's Encrypt, so certbot, cert-manager and other clients get and renew certificates by themselves.
- **[Revocation](guides/certificates.md#revoke-a-certificate)** through CRLs and OCSP.
- **[Tenants](guides/people-and-access.md)** that are kept apart by the database itself, each with its own CAs, people and audit log.
- **[Single sign-on](guides/single-sign-on.md)** with any OpenID Connect provider, next to local accounts and API keys.
- **A [tamper-evident audit log](guides/audit-log.md)** and a **[REST API](reference/api.md)** for everything the web UI does.

## Where to start

- **Try it on your machine:** [Quick start](quick-start.md), with Docker.
- **Run it on Kubernetes:** [Install with Helm](install/kubernetes.md).
- **Decide whether it fits:** [Security and limits](reference/security.md) says what protects your keys, and what Mjolnir doesn't do yet.
