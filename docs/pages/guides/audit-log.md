---
order: 30
---

# Audit log

Every change in a tenant is recorded together with the change itself: who did it, when, and to what. That includes sign-ins, issued and refused certificates, and what ACME clients do.

![The audit log](../static/audit.png)

It takes the auditor role to read it, under **Audit log** or [through the API](../reference/api.md). Mjolnir can add to the log, but not change or remove anything in it.

## Check that nothing was changed

Each event carries a hash of its content and of the event before it. Changing, removing or reordering events breaks the chain, and **Check integrity** finds the first event that doesn't fit. Through the API:

```bash
api $KEY audit/verify
```

```json
{"intact": true, "events": 24, "head": "39c02890bf33…", "broken_at": null}
```

Someone with full control of the database could rebuild the whole chain. To catch that, **keep `head` somewhere else** from time to time, with the number of events. Later, the event with that number must still have that hash.

## Copy it elsewhere

Events are numbered from 1. Ask for everything after the last one you have, up to 500 at a time:

```bash
api $KEY "audit?after=0&limit=500"
```

## Events

| Starts with | About |
|---|---|
| `tenant.` | The tenant's creation |
| `ca.` | Authorities: created, imported, requested, CRLs uploaded, OCSP responder renewed |
| `template.` | Templates, with their full rules |
| `certificate.` | Issued, refused and revoked certificates |
| `acme.` | Endpoints, access keys, accounts and name checks |
| `user.`, `key.` | People and API keys |
| `login.`, `sso.` | Sign-ins, wrong passwords for existing accounts, and single sign-on settings |

The actor is written as `kind:name:id`. The kind is `user`, `key`, `acme` for an ACME client, or `operator`; Mjolnir itself is `system`.
