---
order: 75
---

# Make clients trust your root

Clients accept your certificates once they know your **root**. You install only that certificate; servers send the ones in between.

!!!warning
Whoever trusts a root believes everything signed below it. Give your issuing authorities [name limits](authorities.md#limit-what-a-ca-can-issue) before asking others to install your root.
!!!

## Get the certificate

Under **Authorities**, choose **Certificate** on the root. Save it as `example-root.crt` for the steps below.

Compare its fingerprint with the one under **Fingerprint and addresses**, above all if you got the file by email or over plain http:

```bash
openssl x509 -in example-root.crt -noout -fingerprint -sha256
```

## Install it

+++ Debian, Ubuntu
```bash
sudo cp example-root.crt /usr/local/share/ca-certificates/
sudo update-ca-certificates
```
+++ Red Hat, Fedora
```bash
sudo cp example-root.crt /etc/pki/ca-trust/source/anchors/
sudo update-ca-trust
```
+++ Windows
In a terminal as administrator:

```powershell
certutil -addstore -f Root example-root.crt
```

For a whole domain, use Group Policy: *Computer Configuration, Policies, Windows Settings, Security Settings, Public Key Policies, Trusted Root Certification Authorities*.
+++ macOS
```bash
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain example-root.crt
```
+++

Phones and tablets are best handled by your device management.

## Programs with their own list

Some programs ignore the system's list:

- **Firefox** on Linux: *Settings, Privacy & Security, Certificates, View Certificates, Authorities, Import*.
- **Java**: `keytool -importcert -cacerts -alias example-root -file example-root.crt`
- **Node.js**: set `NODE_EXTRA_CA_CERTS=/path/to/example-root.crt`.
- **Python's requests**: set `REQUESTS_CA_BUNDLE` to a bundle that includes your root.
- **Containers** have their own list. Add the root when building the image, or mount it.

## Check it

```bash
openssl s_client -connect www.example.com:443 -servername www.example.com </dev/null | grep 'Verify return code'
```

`0 (ok)` means that it works. `unable to get local issuer certificate` or `unable to verify the first certificate` usually means that the server doesn't send the issuing authority's certificate, or that the root isn't installed.
