---
order: 80
---

# Certificates

## Issue a certificate

You need the issuer role, an [issuing authority](authorities.md) and a [template](templates.md).

Create the private key and the request where the certificate will be used, so the key never travels:

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout www.key -out www.csr -subj /CN=www.example.com \
  -addext subjectAltName=DNS:www.example.com
```

Under **Certificates**, choose **Issue certificate**, pick the authority and template, and paste the request. Then choose **Download with chain**: servers must send the issuing authority's certificate along with their own.

The same [through the API](../reference/api.md#issue-a-certificate) suits scripts, and [ACME](acme.md) suits anything that renews by itself.

If a request is refused, the message says which rule it broke. Refusals are in the audit log too.

## Find certificates

Search by name, subject or serial number, and filter by status or authority. The overview page counts them and lists the ones that expire next. Mjolnir doesn't send reminders, so watch that page, or ask the API for `certificates?status=expiring`: those with less than 30 days left.

## Renew

There is no separate renewal. Issue a new certificate, with a new key if you can, and replace the old one. ACME clients do this by themselves.

## Revoke a certificate

Open the certificate, choose **Revoke** and give a reason. This can't be undone. Do it when a private key may have leaked, or when a machine or person should no longer be trusted before the certificate expires.

Clients find out in one of two ways, at addresses that are written into every certificate:

| | CRL | OCSP |
|---|---|---|
| What it is | A signed list of everything revoked | An answer about one certificate |
| Address | `/pki/<tenant>/<CA id>.crl` | `/pki/<tenant>/<CA id>/ocsp` |
| Includes a new revocation | At once | At once |
| Clients may keep an old copy | Up to 7 days | Up to 1 hour |

Many clients, browsers among them, don't check private CAs by default. Short lifetimes protect you where revocation doesn't reach.

To check a certificate by hand, with `root.crt` and the issuing authority's certificate in `issuing.crt`:

```bash
openssl ocsp -issuer issuing.crt -cert www.crt -CAfile root.crt \
  -url $(openssl x509 -in www.crt -noout -ocsp_uri)
```
