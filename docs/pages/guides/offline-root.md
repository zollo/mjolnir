---
label: Offline root
order: 60
---

# Using an offline root

The safest place for a root key is a machine that is never on a network. Mjolnir then holds only the issuing CA's key, and a break-in can be undone by revoking that CA.

You need `openssl` 3 on the offline machine and a USB stick. `api` and `$KEY` below come from the [API reference](../reference/api.md#authentication); run those parts on your normal machine. The web UI can do them too: **Import offline root**, **Upload CRL**, **New request** and **Hand in certificate** under **Authorities**.

## 1. Create the root (offline)

```bash
mkdir offline-root && cd offline-root
cat > ca.cnf <<'EOF'
[ca]
default_ca = this
[this]
database = index.txt
new_certs_dir = .
serial = serial
crlnumber = crlnumber
certificate = root.crt
private_key = root.key
default_md = sha384
default_crl_days = 180
policy = any
unique_subject = no
[any]
countryName = optional
organizationName = optional
commonName = supplied
[crl]
authorityKeyIdentifier = keyid
EOF
touch index.txt && openssl rand -hex 16 > serial && echo 01 > crlnumber
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -keyout root.key -out root.crt \
  -days 7300 -subj "/O=Example/CN=Example Root" -addext keyUsage=critical,keyCertSign,cRLSign
openssl ca -config ca.cnf -gencrl -crlexts crl -out root.crl
```

Choose a strong passphrase for `root.key`, and keep copies of this folder in two safe places.

## 2. Import it and request an issuing CA (online)

```bash
ROOT=$(jq -n --rawfile pem root.crt '{name: "root", certificate_pem: $pem}' | api $KEY cas/import -d @- | jq -r .id)
jq -n --rawfile pem root.crl '{crl_pem: $pem}' | api $KEY cas/$ROOT/crl -X PUT -d @- > /dev/null
api $KEY cas/$ROOT/urls
api $KEY ca-requests -d '{"name": "issuing", "common_name": "Example Issuing"}' > request.json
jq -r .csr_pem request.json > issuing.csr
```

## 3. Sign it (offline)

Fill in the two addresses that `urls` printed.

```bash
cat > ext <<'EOF'
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
crlDistributionPoints = URI:<crl>
authorityInfoAccess = caIssuers;URI:<certificate>
# Optional: limit what this CA can ever issue for.
# nameConstraints = critical,permitted;DNS:example.com,excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:::/::
EOF
openssl req -in issuing.csr -noout -verify -subject
openssl ca -config ca.cnf -in issuing.csr -out issuing.crt -days 1825 -extfile ext -notext
```

## 4. Hand in the certificate (online)

```bash
jq -n --rawfile pem issuing.crt '{certificate_pem: $pem}' \
  | api $KEY ca-requests/$(jq -r .id request.json)/complete -d @-
```

The issuing CA now works like any other.

## Every six months, and when something goes wrong

The root's CRL expires after 180 days, and clients that check it then stop trusting the issuing
CA. Before that, make a new one offline and upload it as in step 2:

```bash
openssl ca -config ca.cnf -gencrl -crlexts crl -out root.crl
```

To revoke the issuing CA, run `openssl ca -config ca.cnf -revoke issuing.crt` first. Mjolnir stops
using that CA as soon as you upload the new CRL.
