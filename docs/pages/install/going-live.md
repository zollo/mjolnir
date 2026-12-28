---
order: 80
---

# Going live

What to settle before other people and machines rely on your CA. Some of it can't be changed afterwards without issuing new certificates.

## Choose your addresses

`MJOLNIR_PUBLIC_URL` is written into every certificate. It is where clients look up whether a certificate was revoked, and where they download missing CA certificates. Changing it later only affects new certificates, so **set it before creating the first CA**, to a name you will keep.

Plain `http` is normal for this address. The files behind it are signed, and some clients won't fetch a revocation list over `https`, because checking that connection can need another revocation list.

Everything else needs `https`: people signing in, the API, and ACME clients. So the usual setup is one host name that answers both ways:

| Setting | Value | Used for |
|---|---|---|
| `MJOLNIR_PUBLIC_URL` | `http://pki.example.com` | Addresses inside certificates. Only `/pki/` has to answer over http |
| `MJOLNIR_ACME_URL` | `https://pki.example.com` | ACME clients |
| `MJOLNIR_UI_URL` | empty | The web UI. Empty means the ACME address, or else the public one |

If your proxy sends all http traffic on to https, make an exception for `/pki/`. If you can't, use the `https` address for everything, and check that your clients accept it.

## Keep the root offline

A root key that Mjolnir holds can be misused by whoever takes over the server, and replacing a root means visiting every client. With an [offline root](../guides/offline-root.md), you revoke the issuing CA and carry on.

## Checklist

- [ ] The key passphrase is stored outside the server, in a password manager for example.
- [ ] [Backups](backup.md) run, are kept elsewhere, and you have restored one.
- [ ] HTTPS is in front of the web UI and API.
- [ ] Addresses are settled, and `/pki/` is reachable from every client.
- [ ] Issuing CAs have [name limits](../guides/authorities.md#limit-what-a-ca-can-issue).
- [ ] People sign in through [single sign-on](../guides/single-sign-on.md) with two-factor sign-in at your provider. Local accounts don't have a second factor.
- [ ] Somebody [checks the audit log](../guides/audit-log.md), and keeps its latest hash elsewhere.
- [ ] You have read [Security and limits](../reference/security.md).
