# k3s backup restore runbook

These backups deliberately separate portable, non-secret resources from
encrypted recovery material. Treat every decrypted file as a live credential.

## Required configuration

`scripts/k3s-backup.sh` requires explicit destination settings from the
environment and fails closed if any are unset:

```bash
export K3S_BACKUP_SPARK="user@100.x.y.z"                # k3s control-plane SSH target
export K3S_BACKUP_NAS="user@nas.your-tailnet.ts.net"    # off-box NAS SSH target
export K3S_BACKUP_NAS_DEST="/volume1/Backups/k3s"       # remote directory on NAS
```

Optional overrides:
- `K3S_BACKUP_AGE_RECIPIENTS` (default `~/.config/backup/k3s-age-recipients.txt`)
- `K3S_BACKUP_DEST` (default `~/k3s-backups`)
- `K3S_DB_PATH` (default `/var/lib/rancher/k3s/server/db/state.db`)
- `K3S_REQUIRED_TABLE` (default `kine`)
- `K3S_STALE_STAGE_MAX_AGE_SECS` (default `3600` — minimum lease/mtime age before abandoned `.staging.*` directories are reaped)
- `K3S_BACKUP_LOCK_WAIT_SECS` (default `0` — non-blocking exclusive local writer lock; set positive seconds to wait/serialize)
- `K3S_NAS_LOCK_WAIT_SECS` (default `30` — serialization wait budget for atomic NAS promotion/pruning lock)
- `K3S_BACKUP_LOCK_TTL_SECS` (default `3600` — lease TTL before reclaiming an abandoned cross-host lock)

## Before the first backup

1. Install `age` on the backup host.
2. Generate an age identity on a separate, offline recovery system. Keep at
   least two protected copies of that identity; do not place it on the backup
   host, the NAS, Forgejo, or the k3s cluster.
3. Put only the corresponding public recipient(s), one per line, at
   `~/.config/backup/k3s-age-recipients.txt` on the backup host (or supply the
   path through `K3S_BACKUP_AGE_RECIPIENTS`).
4. Run an isolated restore drill with `scripts/k3s-restore.sh`. A backup is not
   considered healthy until the SHA-256 manifest verifies, the age files
   decrypt, `PRAGMA integrity_check` returns `ok`, and the expected k3s table
   (`kine`) contains records.

The backup job fails closed if `age`, the recipient file, this runbook, the
SQLite source file, or expected SQLite schema/rows are missing. It never falls
back to a plaintext copy and never publishes or prunes prior generations on a
failed run. Overlapping runs against the same destination coordinate through an
exclusive PID/lease writer lock (`.k3s-backup.lock`) locally and on NAS
promotion/pruning, while every active `.staging.*` directory carries a
heartbeat lease (`.active_stage`) so concurrent or uncoordinated pruning never
deletes an in-flight transfer and only reaps truly abandoned stale stages past
`K3S_STALE_STAGE_MAX_AGE_SECS`. Off-box NAS uploads are staged in a private
temporary directory, SHA-256-verified against the transferred manifest before
atomic promotion, and pruned strictly as complete verified generation units so
interrupted transfers or orphan artifacts never consume retention slots or
evict restorable backups.

## Automated isolated restore drill

Run on an isolated recovery machine with `umask 077` and an ephemeral encrypted
target directory:

```bash
DRILL_DIR=$(mktemp -d)
./scripts/k3s-restore.sh \
    --backup-dir "$HOME/k3s-backups" \
    --timestamp "<TS>" \
    --identity "/path/to/offline-age-identity.txt" \
    --target-dir "$DRILL_DIR" \
    --require-manifest
```

This verifies `k3s-manifest.<TS>.sha256`, decrypts `k3s-state.db.<TS>.age` and
`sealedsecrets-controller-keys.<TS>.yaml.age`, validates SQLite integrity plus
non-empty `kine` table/rows, verifies no plaintext Kubernetes `Secret` leaked
into `argocd-resources.no-secrets.<TS>.yaml`, and stages mode-`0600` outputs in
`$DRILL_DIR/{db/state.db,manifests/}` without touching any live k3s paths.

Always delete `$DRILL_DIR` when the drill completes.

## Manual / full-cluster restore order

Use an isolated recovery machine with `umask 077` and sufficient encrypted
temporary storage. Never paste decrypted data into a terminal, ticket, or log.

1. Run `scripts/k3s-restore.sh` into an isolated staging directory to verify
   checksums, decrypt `k3s-state.db.<timestamp>.age`, and validate
   `PRAGMA integrity_check` (`ok`) plus non-empty `kine` table/rows.
2. Install the same k3s version and configuration used by the failed control
   plane. Stop k3s before replacing its SQLite database. Preserve the failed
   host's database separately, install the verified replacement from
   `<target-dir>/db/state.db` at `/var/lib/rancher/k3s/server/db/state.db` with
   root ownership and mode `0600`, then restart k3s. Do not overwrite a running
   datastore.
3. Once the API server is healthy, apply
   `<target-dir>/manifests/sealedsecrets-controller-keys.yaml` to the cluster
   before starting/restarting the sealed-secrets controller. Confirm the key
   Secret exists, restart the controller, and verify it can unseal a known test
   SealedSecret.
4. Apply `<target-dir>/manifests/sealedsecrets.yaml`, then
   `<target-dir>/manifests/argocd-resources.no-secrets.yaml` after their
   CRDs/controllers are installed.
5. Delete decrypted working files as soon as the drill/restore is complete.
   On SSDs and snapshots, ordinary deletion is not guaranteed secure; use an
   encrypted ephemeral volume and destroy its key.

## Legacy plaintext cleanup (mandatory once this version is deployed)

Older generations named `k3s-state.db.*`, `argocd-state.*.yaml`, and
`sealedsecrets-controller-keys.*.yaml` contain Kubernetes credentials in
plaintext/base64 form. Locate them on the backup host and the NAS without
printing their contents. Encrypt any generation that must be retained with the
public age recipient, verify decryption on the offline recovery system, and then
remove the plaintext originals and any snapshots/copies that contain them.

Rotate credentials represented in those old backups if either storage location
was accessible beyond the intended administrator account. Base64-encoded Secret
fields are plaintext for incident-response purposes.
