---
order: 100
---

# Authorities

An authority (CA) is a key that signs certificates. You need at least two:

- A **root**, which clients are told to trust. It only signs other CAs.
- An **issuing authority** below it, which signs your certificates. If something goes wrong, you revoke it and create another one, and clients keep trusting the root.

![A root with an issuing authority below it](../static/authorities.png)

Administrators create both under **Authorities**. To keep the root's key off the server altogether, see [Offline root](offline-root.md).

## Choose a key type

| Key type | Choose it when |
|---|---|
| ECDSA P-384 (`ecdsa-p384`) | You have no special needs. It is the default and works almost everywhere |
| ECDSA P-256, P-521 (`ecdsa-p256`, `ecdsa-p521`) | A policy asks for it |
| RSA 4096, 3072 (`rsa-4096`, `rsa-3072`) | You have very old clients |
| ML-DSA (`ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`) | You want signatures that hold against quantum computers, and all your clients are new enough. OpenSSL needs version 3.5 |
| Ed25519, Ed448 (`ed25519`, `ed448`) | You know that all your clients support it. Many browsers don't |

The CA's key type is separate from that of the certificates it signs, which the [template](templates.md) decides.

## Limit what a CA can issue

Under **Limit which names it can ever issue for**, list the domains, IP ranges and email domains a CA is for. The limits become part of the CA's certificate, so clients enforce them too, even if someone breaks into Mjolnir.

- A domain includes everything below it: `example.com` also covers `www.example.com`. An email domain covers only itself.
- Once you allow one kind of name, the kinds you leave empty are refused.
- The limits also apply to CAs below this one. They can't be changed later.

## Lifetime

The form suggests 20 years for a root and 5 for an issuing authority. Nothing outlives the CA that signed it, so create the next issuing authority well before the current one runs out.

## Revoke an issuing authority

Do this when its key may have leaked, or when you no longer need it. It stops issuing at once, for good, and clients that check for revocation stop trusting everything it signed.

This goes through the [API](../reference/api.md), and needs both the admin and the issuer role. With the CA's ID in `$CA`:

```bash
CERT=$(api $KEY 'certificates?kind=ca' \
  | jq -r --arg ca "$CA" '.[] | select(.subordinate_ca_id == $ca) | .id')
api $KEY certificates/$CERT/revoke -d '{"reason": "key_compromise"}'
```

If an offline root signed it, revoke it [on the offline machine](offline-root.md#every-six-months-and-when-something-goes-wrong) instead. A root can't be revoked: remove it from the clients that trust it.
