---
order: 50
---

# People and access

## Operator and tenants

The **operator** runs the installation and creates tenants. A **tenant** is an organization, a customer or a team: it has its own authorities, templates, people, keys and audit log, and never sees another tenant's.

Whoever can run commands in the backend is the operator, and creates operator keys there:

+++ Docker Compose
```bash
make operator-key
```
+++ Kubernetes
```bash
kubectl -n mjolnir exec deploy/mjolnir-backend -- \
  python -m mjolnir.manage operator-key <name>
```
+++

An operator key can't look inside a tenant. It can create accounts and API keys for one, so treat it as a master key. Each time, the tenant's audit log says so. There is no command yet to revoke an operator key.

## Roles

People and API keys have one or more of these roles:

| Role | May |
|---|---|
| **admin** | Manage authorities, templates, ACME endpoints, people, single sign-on and API keys |
| **issuer** | Issue and revoke certificates |
| **auditor** | Read and check the audit log |

Everyone in a tenant can see its authorities, templates, certificates and ACME endpoints. The roles don't include each other: an admin who should issue certificates needs *issuer* as well.

## People

![The Access page](../static/access.png)

There are two kinds of account, and a tenant can use both:

- **[Single sign-on](single-sign-on.md)**: people come from your identity provider, and so do their roles.
- **Local accounts**, with an email address and password, for small setups and as a way in when your provider is down.

To add a local account, open **Access, New person**. Mjolnir doesn't send email: it shows a link that you pass on yourself, over a private channel. The link lets the person choose a password, works once and expires after 72 hours. For a forgotten password, choose **Password link**.

- Passwords need at least 12 characters.
- After five wrong passwords in a row the account pauses, for a minute at first and up to 15 minutes at a time.
- **Local accounts have no two-factor sign-in yet.** Use single sign-on where that matters.

**Disable** signs a person out everywhere, at once. Nobody can change their own access, so a tenant should have two administrators.

## API keys

Scripts use an API key, created under **Access, New key**. It is shown once, doesn't expire, and works until you revoke it. Give each script its own, with only the roles it needs. See the [API reference](../reference/api.md).
