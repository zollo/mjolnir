---
label: Kubernetes
order: 100
---

# Install on Kubernetes

Each release publishes container images and a Helm chart. The chart runs the API, the web UI and, unless you bring your own, a PostgreSQL database.

## Install

Create the secret first. `MJOLNIR_KEY_PASSPHRASE` encrypts every CA key, so **keep a copy outside the cluster**: without it, the keys are lost.

```bash
kubectl create namespace mjolnir
kubectl -n mjolnir create secret generic mjolnir-secrets \
  --from-literal=MJOLNIR_KEY_PASSPHRASE=$(openssl rand -hex 32) \
  --from-literal=POSTGRES_PASSWORD=$(openssl rand -hex 24)
```

Then write a `values.yaml`:

```yaml
existingSecret: mjolnir-secrets

config:
  # Written into every certificate, so settle on it before creating the first CA.
  MJOLNIR_PUBLIC_URL: https://pki.example.com

ingress:
  enabled: true
  hosts: [pki.example.com]
  tls:
    - secretName: mjolnir-tls
      hosts: [pki.example.com]

backup:
  enabled: true
```

And install:

```bash
helm install mjolnir oci://ghcr.io/zollo/charts/mjolnir -n mjolnir -f values.yaml
```

The notes that Helm prints show how to create the first operator key. From there, continue with [step 2 of the quick start](../quick-start.md#2-create-a-tenant-and-an-administrator).

See [Choose your addresses](going-live.md#choose-your-addresses) before settling on `MJOLNIR_PUBLIC_URL`.

## Values worth knowing

| Value | Default | What it does |
|---|---|---|
| `existingSecret` | | Secret with `MJOLNIR_KEY_PASSPHRASE` and `POSTGRES_PASSWORD` |
| `config` | | The [settings](configuration.md), as environment variables |
| `ingress.className`, `ingress.annotations` | | For your ingress controller |
| `keys.persistence.size`, `.storageClass`, `.existingClaim` | `1Gi` | The volume with the encrypted CA keys |
| `postgresql.enabled` | `true` | Runs a single PostgreSQL 16 instance |
| `externalDatabase.host`, `.port`, `.user`, `.database` | | Your own PostgreSQL, with `postgresql.enabled: false`. The user must be allowed to create roles |
| `backup.enabled` | `false` | A nightly archive, see [Back up and restore](backup.md) |
| `metrics.serviceMonitor.enabled` | `false` | Prometheus metrics, needs the Prometheus Operator |

All of them, with comments, are in [`values.yaml`](https://github.com/zollo/mjolnir/blob/main/charts/mjolnir/values.yaml).

## Good to know

- **The images are for amd64** (x86-64) nodes only.
- **The API runs as one replica.** The keys are on a volume that one node can use at a time, and ACME checks run inside the process. An update pauses the API for a few seconds.
- **Uninstalling keeps the keys.** Helm leaves the keys and backup volumes in place.
- **Network policies:** ACME checks connect from the backend pod to ports 80, 443 and 53 of the machines that ask for certificates. If your cluster limits outgoing traffic, allow that.

## Upgrade

```bash
helm upgrade mjolnir oci://ghcr.io/zollo/charts/mjolnir -n mjolnir -f values.yaml
```

Database changes are applied before the new version starts. Take a [backup](backup.md) first. What changed is in the [release notes](https://github.com/zollo/mjolnir/releases).
