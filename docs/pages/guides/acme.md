---
label: ACME
order: 70
---

# Automatic certificates with ACME

ACME is the protocol behind Let's Encrypt. A client on your server asks for a certificate, proves that it controls the name, and renews in time, without anyone touching it.

![An ACME endpoint](../static/acme.png)

## Create an endpoint

An **endpoint** offers one issuing authority and one template. Administrators create it under **ACME, New endpoint**. Its page shows the **directory** address that clients need:

```text
https://pki.example.com/acme/<tenant>/<endpoint>/directory
```

By default each new client needs an **access key**, known to ACME clients as *external account binding* or EAB. Choose **Access keys**, say who it is for, and copy the key ID and HMAC key. A key lets one client register, once.

!!!warning
Without access keys, anyone who can reach Mjolnir and controls a name that the template allows can get a certificate for it.
!!!

## Set up a client

Any ACME client that supports EAB should work. It needs the directory address, the key ID and the HMAC key.

If Mjolnir's own HTTPS certificate comes from your private CA, the client's machine must [trust your root](trust-the-root.md) first.

+++ certbot
```bash
certbot certonly --standalone -d www.example.com \
  --server https://pki.example.com/acme/example/web/directory \
  --eab-kid <key ID> --eab-hmac-key <HMAC key>
```

certbot brings its own list of trusted CAs. To use the system's on Debian or Ubuntu, set `REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt`.
+++ cert-manager
```bash
kubectl -n cert-manager create secret generic mjolnir-eab \
  --from-literal=hmac-key=<HMAC key>
```

```yaml
apiVersion: cert-manager.io/v1
kind: ClusterIssuer
metadata:
  name: mjolnir
spec:
  acme:
    server: https://pki.example.com/acme/example/web/directory
    # Only if Mjolnir's own certificate comes from a private CA:
    # caBundle: <base64 of the root certificate in PEM>
    externalAccountBinding:
      keyID: <key ID>
      keySecretRef:
        name: mjolnir-eab
        key: hmac-key
    privateKeySecretRef:
      name: mjolnir-account
    solvers:
      - http01:
          ingress: {}
```
+++

## How names are checked

The client picks one of three ways to prove that it controls a name. **Mjolnir must be able to reach the client's machine**, or its DNS records:

| Check | Mjolnir connects to | Good for |
|---|---|---|
| `http-01` | Port 80 of the name | Web servers |
| `tls-alpn-01` | Port 443 of the name | Servers where port 80 is closed |
| `dns-01` | A TXT record at `_acme-challenge.<name>` | Wildcards, and machines Mjolnir can't reach |

- Wildcards need `dns-01`. IP addresses can't use it.
- Mjolnir uses the system's DNS servers. Set `MJOLNIR_DNS_RESOLVERS` if your internal names live elsewhere.
- It accepts private addresses, but never connects to itself (loopback) or to link-local addresses.

## Renewal

Clients that support renewal hints (ARI) are told to renew when about a third of the lifetime is left. If a certificate or its CA is revoked, the hint says to renew right away. Other clients follow their own schedule.

## Shut out a client

Revoke its access key. The client can't get or renew certificates any more. The ones it already has keep working until they expire, so [revoke those](certificates.md#revoke-a-certificate) too if you need to.

**Turn off** stops a whole endpoint. Its template and authority can't be changed; create another endpoint instead.

## When it doesn't work

The audit log has an `acme.name_check_failed` event with the reason:

| Message | Likely cause |
|---|---|
| `Could not resolve …` | Mjolnir's DNS server doesn't know the name |
| `… only has addresses that are not allowed` | The name points to a loopback or link-local address, perhaps through `/etc/hosts` |
| `Could not connect to … on port 80` | A firewall or network policy between Mjolnir and the client, or nothing listens there |
| `… answered with the wrong content` | Another server, or a proxy, answers for that name |
| `There is no TXT record at …` | The record isn't published yet, or Mjolnir asks a DNS server that can't see it |

Two errors come before any check: `externalAccountRequired` means that the client sent no access key, and `The access key (EAB) is not valid` that it was already used, revoked, or belongs to another endpoint.
