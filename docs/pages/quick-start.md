---
icon: rocket
order: 90
---

# Quick start

From nothing to a certificate signed by your own CA, on one machine.

You need Docker with Compose, `git`, `make` and `openssl`.

## 1. Start Mjolnir

```bash
git clone https://github.com/zollo/mjolnir.git
cd mjolnir
make up             # creates .env with random secrets, builds and starts
make operator-key   # prints a key that manages tenants
```

Mjolnir now answers on <http://localhost:8000>, from this machine only.

## 2. Create a tenant and an administrator

A **tenant** is an organization with its own CAs, people and audit log. The **operator** creates tenants, and does nothing else.

1. Open <http://localhost:8000>, choose **Use an API key** and paste the operator key.
2. Choose **New tenant**. The short name becomes part of web addresses and is what people type as their *organization* when they sign in. It can't be changed later.
3. Create the tenant's first administrator and copy the link you get.
4. Sign out, then open the link and choose a password.

You are now signed in as the administrator, and the overview page lists the next steps.

## 3. Create a root and an issuing authority

1. Under **Authorities**, choose **New root**. Give it a name and a common name, such as `Example Root CA`.
2. On the new root, choose **Issuing authority** and fill in the same details for the CA that will sign your certificates.

A root only ever signs other CAs, so you need both. See [Authorities](guides/authorities.md) for the choices on this form.

## 4. Create a template

Under **Templates**, choose **New template**. Keep **TLS server** as the starting point, and enter the domain you want certificates for under **Domains**, such as `example.com`. A template without any names allows nothing.

## 5. Issue a certificate

Create a private key and a certificate request (CSR) on your machine:

```bash
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout www.key -out www.csr -subj /CN=www.example.com \
  -addext subjectAltName=DNS:www.example.com
```

Under **Certificates**, choose **Issue certificate**, paste `www.csr` and choose **Download with chain**. Install that file on your server next to `www.key`. Mjolnir never needs the private key.

## Next

- Browsers and other clients don't know your CA yet: [make them trust it](guides/trust-the-root.md).
- Let servers get certificates by themselves [with ACME](guides/acme.md).
- Before using Mjolnir for more than a trial, go through [Going live](install/going-live.md).

`make down` stops Mjolnir and keeps its data.
