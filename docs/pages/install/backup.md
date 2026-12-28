---
order: 60
---

# Back up and restore

A backup has three parts, and you need all of them:

1. the **database**,
2. the **keys volume**, with the encrypted CA keys,
3. **`MJOLNIR_KEY_PASSPHRASE`**, which opens them. Keep it apart from the other two.

!!!danger
Losing the keys or the passphrase means losing every CA. Certificates that were already issued keep working until they expire, but you can't renew or revoke them.
!!!

## Docker Compose

Back up the database first, so that every key it refers to is in the archive:

```bash
docker compose exec -T postgres pg_dump -U mjolnir -Fc mjolnir > database.dump
docker compose exec -T backend tar -cf - -C /var/lib/mjolnir/keys . > keys.tar
```

To restore on a machine without any Mjolnir data, put your saved `.env` in the repository folder, then:

```bash
docker compose up -d --wait postgres
docker compose exec -T postgres psql -U mjolnir -d mjolnir \
  -c 'CREATE ROLE mjolnir_app NOLOGIN' -c 'GRANT mjolnir_app TO mjolnir'
docker compose exec -T postgres pg_restore -U mjolnir -d mjolnir < database.dump
docker compose run --rm -T --no-deps --entrypoint tar backend \
  -xf - -C /var/lib/mjolnir/keys < keys.tar
make up
```

The role has to be created by hand because a database dump doesn't include roles.

## Kubernetes

Set `backup.enabled: true` in the Helm chart. Every night it writes the database and the encrypted keys as one archive to a separate volume, and keeps the last 14.

| Value | Default |
|---|---|
| `backup.schedule` | `15 3 * * *` |
| `backup.keep` | `14` |
| `backup.persistence.storageClass` | the cluster's default |
| `backup.persistence.size` | `5Gi` |

Use a storage class on other hardware than the cluster's own disks, such as NFS. The passphrase is not in the archive.

To restore:

1. Install the chart with the same passphrase, and scale the backend to 0.
2. Unpack the archive, `mjolnir-<time>.tar`. It holds `database.dump` and `keys.tar`.
3. Recreate the database empty. If the role `mjolnir_app` is missing, run `CREATE ROLE mjolnir_app NOLOGIN; GRANT mjolnir_app TO mjolnir;`.
4. Load `database.dump` with `pg_restore`.
5. Unpack `keys.tar` into the keys volume. The files must belong to user 1000.
6. Scale the backend back to 1.

## Check it

After a restore, issue a certificate. That proves that the database, the keys and the passphrase belong together. Then [verify the audit log](../guides/audit-log.md#check-that-nothing-was-changed).
