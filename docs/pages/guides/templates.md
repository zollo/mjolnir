---
order: 90
---

# Templates

A template says what may be signed. A certificate request only contributes its public key and the names it asks for. Purposes, lifetime and everything else come from the template, whatever the request says.

![Two templates](../static/templates.png)

Administrators create templates under **Templates**, from one of four starting points:

| Starting point | Purpose | Lifetime |
|---|---|---|
| TLS server | Web servers and other services | 90 days |
| TLS client | Machines that identify themselves to a server | 90 days |
| Person | Signing in with a certificate, and email (S/MIME) | 365 days |
| Code signing | Signing software | 365 days |

## Names

**Everything is refused until a rule allows it**, so a new template issues nothing until you add names:

| Rule | Example | Allows |
|---|---|---|
| Domains | `example.com` | That name, and with **Allow subdomains** everything below it. `*` allows any domain |
| Allow wildcards | | Names such as `*.example.com`, if subdomains are allowed too |
| IP ranges | `10.0.0.0/8` | Addresses in that range |
| Email domains | `example.com` | `someone@example.com`, not subdomains |
| URI prefixes | `spiffe://prod/` | URIs that start with it. It must end in `/` |

**Common name** decides what happens to that older field:

- *Must match one of the names*: right for servers, and the default.
- *Any text*: for people and devices, whose certificates carry a name such as `Sam Example`.
- *Leave it out*.

You can also set the organization, unit and country that every certificate gets.

## Key types and lifetime

- Requests with a key type that isn't ticked are refused. RSA 2048 to 4096 and ECDSA P-256 and P-384 are ticked by default.
- **Days valid** is what a request gets if it doesn't ask for a lifetime. **At most** is the limit, up to 10 years. Short lifetimes and [ACME](acme.md) go well together.

## Changing a template

Saving makes a new version. Certificates that were already issued don't change, and remember which version they came from. The [audit log](audit-log.md) keeps the rules of every version.

Templates can't be deleted.
