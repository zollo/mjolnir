---
order: 90
---

# Security and limits

Mjolnir is in early development and **has had no outside security review**. This page says what it does to protect you, and where it stops.

## What protects you

**CA keys** are files, each encrypted with your passphrase and readable only by the service. They are never in the database, in logs or in API answers. Anyone with both the files and the passphrase has your CAs, and the running server has both. An [offline root](../guides/offline-root.md) limits what that is worth.

**Tenants** are kept apart twice: by the code, and by PostgreSQL's row-level security, which hides other tenants' rows even from a query that forgets to filter.

**Requests are not trusted.** A certificate request contributes its public key and names, and the [template](../guides/templates.md) decides everything else. Names are refused unless a rule allows them. [Name limits](../guides/authorities.md#limit-what-a-ca-can-issue) are part of the CA's certificate, so clients enforce them too.

**Everything is recorded.** A certificate is handed out only after its record is stored, and the [audit log](../guides/audit-log.md) shows if someone changed it.

**Sign-in:** passwords, API keys and session cookies are stored as hashes only. Accounts pause after repeated wrong passwords.

**ACME checks** connect to addresses that clients choose, so they only use ports 80, 443 and 53, never reach the server itself or link-local addresses such as cloud metadata services, and never repeat what the other side answered. They do reach private addresses, because that is where a private CA's clients live.

## What it doesn't do yet

- **Hardware security modules (HSMs).** Keys are encrypted files.
- **FIPS 140-3 validated cryptography.** `MJOLNIR_FIPS_ALGORITHMS_ONLY` limits which algorithms can be used, but the library underneath isn't a validated module.
- **Two-factor sign-in for local accounts.** Use [single sign-on](../guides/single-sign-on.md).
- **Approval by a second person.** Anyone with the issuer role can issue what a template allows.
- **Email.** Nothing is sent, neither reminders before a certificate expires nor password links.
- **High availability.** The API runs as a single instance. While it is down, nothing is issued, and clients can't fetch new CRLs or OCSP answers.
- **Other enrollment protocols**, such as SCEP and EST. There is ACME and the REST API.
- **Deleting tenants or templates**, and revoking operator keys.

Mjolnir is meant for names and machines you control. Certificates from it are not trusted by the public's browsers.

## Verify a release

The images are signed, and carry a statement of how they were built. With the [GitHub CLI](https://cli.github.com):

```bash
gh attestation verify oci://ghcr.io/zollo/mjolnir-backend:<version> --owner zollo
```

The same works for `mjolnir-frontend`. A list of what each image contains (SBOM) is attached to every [release](https://github.com/zollo/mjolnir/releases).

## Report a problem

For anything that isn't sensitive, open an [issue](https://github.com/zollo/mjolnir/issues). Please don't put the details of a security problem in a public issue: ask there for a private way to send them.
