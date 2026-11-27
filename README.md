# alfred-infra

AI-infrastructure hardening kit for multi-machine local-LLM clusters: system and
GPU monitoring (node_exporter, DCGM, Prometheus), a ready-to-import Grafana
dashboard, cold backups across nodes, network-binding audits, and a context-
window benchmark for the Mac Studio inference box.

It assumes a common small-cluster topology:

- **Mac Studio** (Apple Silicon) — serving mlx-vlm / proxy stack, Prometheus +
  Grafana.
- **Spark A** (NVIDIA GPU box, e.g. DGX Spark) — RAG workload.
- **Spark B** (NVIDIA GPU box, e.g. DGX Spark) — voice pipeline.
- Nodes reach each other over **Tailscale** (100.x IPs).

Adapt the role labels (`rag`, `voice`) to whatever workloads your GPU nodes run.

## Dashboard

![Grafana dashboard: CPU, memory, disk, network, and GPU temperature, utilisation, memory, and power across the Mac Studio and both Spark nodes](docs/img/grafana-dashboard.png)

<!-- TODO(trevor): save the screenshot to docs/img/grafana-dashboard.png
     (exact path, lowercase, .png). Grafana -> the imported
     "alfred-infrastructure" dashboard -> set the range to 24h so the GPU and
     network panels have a visible trend -> Share -> Export -> Save as image,
     or just a full-window screenshot. Crop to the panel grid, drop the browser
     chrome, and keep it under about 1600px wide. Until the file exists this
     renders as broken alt text. -->

## Files

| File | Purpose |
|------|---------|
| `alfred-backup.sh` | Versioned cold backup. Creates immutable, SHA-256-verified snapshot generations (`snapshots/<TS>/` + atomic `latest` symlink) across both GPU nodes so source deletions never erase prior recoverable generations. |
| `scripts/config-backup.sh` | Fail-closed, secret-filtered configuration snapshot to a credential-free SSH/verified-HTTPS remote, enforced by `scripts/secret-scan.py` on staged blobs, tracked files, and pending commits (rejecting symlinks, unreadable Git objects, and unsupported binary blobs; defense-in-depth over supported formats rather than a formal guarantee against arbitrary unlabelled inline credentials). |
| `scripts/secret-scan.py` | Dependency-free, fail-closed content-based secret scanner supporting UTF-8/UTF-16/UTF-32 text, JSON, and XML/binary plists; detects private keys, provider tokens, credentialed URLs, and structured secrets, while rejecting unreadable files/Git blobs, broken symlinks, and unsupported binary blobs (with optional `--reject-symlinks`). |
| `scripts/backup-guard.sh` | Preserves the wrapped backup status and advances a heartbeat only after genuine success. |
| `scripts/sqlite-safe-backup.sh` | Fail-closed SQLite backup helper: refuses missing/empty sources before calling `sqlite3`, opens read-only via URI, and verifies `PRAGMA integrity_check` plus non-empty schema/rows. |
| `scripts/k3s-backup.sh` | Encrypts the validated k3s datastore and Sealed Secrets controller keys with `age`; coordinates overlapping writers via exclusive PID/lease locks (local and NAS), stamps active `.staging.*` directories with heartbeat leases so concurrent runs never reap live transfers, stages and SHA-256-verifies complete generations before atomic promotion, and prunes strictly complete verified generation units so interrupted transfers never evict restorable backups; omits ordinary Kubernetes Secrets. |
| `scripts/k3s-restore.sh` | Executable restore and isolated restore-drill script: verifies SHA-256 manifests, decrypts age artifacts, validates SQLite schema/integrity, and stages mode-`0600` files in an isolated target directory. |
| `scripts/k3s-RESTORE.md` | Required restore/legacy-plaintext cleanup and isolated drill procedure. |
| `scripts/alfred-status-api.py` | Loopback-only, fail-closed bearer-authenticated read-only status bridge. |
| `alfred-health.sh` | HTTP + SSH health checks across the whole cluster. |
| `setup-monitoring.sh` | Installs `node_exporter` (checksum-verified) + DCGM GPU exporter (digest-pinned) bound strictly to private/Tailscale IPs with verified socket-scope postconditions. |
| `check-bindings.sh` | Audits which services (including `:9100`/`:9400` exporters) are on 0.0.0.0 vs Tailscale-only. Shows fix commands. |
| `prometheus-scrape-config.yml` | Snippet to add to your `prometheus.yml` for new scrape targets. |
| `alfred-infrastructure-dashboard.json` | Grafana dashboard: CPU, memory, disk, network, GPU temp/util/memory/power, uptime, status. |
| `context-bench.py` | Context-window benchmark for mlx-vlm (TTFT, throughput, page-out pressure across 4K–128K). |
| `context-bench-results.json` | Sample benchmark output for reference. The TTFT and pageout columns are real; see the caveat below before citing `avg_tps`. |

### Caveat on `context-bench-results.json`

The `avg_tps` figures in that file are a measurement artifact, not throughput.
`avg_total_s` minus `avg_ttft_s` is 0.02s on every row, which means the serving
endpoint returned each completion in a single buffered frame rather than
streaming it. `tokens_per_sec` is `output_tokens / (end - first_token)`, so a
near-zero denominator produced rates around 11,000 tok/s, which no Mac Studio
achieves. The TTFT ramp (18.6s at 4K to 170.9s at 96K) and the pageout counts
are measured correctly and are the useful part of the file.

context-bench now refuses to report a rate in this situation instead of printing
one. Re-run the sweep against a streaming endpoint to get real throughput
numbers.

## Configure before use

All shell scripts read host/IP settings from environment variables so nothing is
hard-coded. Set these (e.g. in your shell profile) before running anything:

```bash
# Tailscale hostnames / SSH targets (user@host)
export STUDIO_HOST="you@100.x.y.z"         # Mac Studio
export SPARK_A_HOST="user@100.x.y.z"       # Spark A — RAG node
export SPARK_B_HOST="user@100.x.y.z"       # Spark B — Voice node

# Raw Tailscale / private bind IPs (used in setup-monitoring.sh, binding audits, and health checks)
export STUDIO_IP="100.x.y.z"
export SPARK_A_IP="100.x.y.z"
export SPARK_B_IP="100.x.y.z"

# k3s disaster-recovery backup (scripts/k3s-backup.sh — required, no defaults)
export K3S_BACKUP_SPARK="user@100.x.y.z"                # k3s control-plane SSH target
export K3S_BACKUP_NAS="user@nas.your-tailnet.ts.net"    # off-box NAS SSH target
export K3S_BACKUP_NAS_DEST="/volume1/Backups/k3s"       # remote directory on NAS
```

The `prometheus-scrape-config.yml` file uses `<SPARK_A_IP>` / `<SPARK_B_IP>`
placeholders — substitute your own Tailscale IPs before pasting it into
Prometheus.

The Grafana dashboard expects Prometheus series labelled
`machine="spark-a"` / `machine="spark-b"` / `machine="mac-studio"`. If you
change those labels in the scrape config, update the dashboard queries to
match.

## Architecture

```
                    ┌──────────────────────────┐
                    │  Mac Studio (inference)  │
                    │  - mlx-vlm / proxy       │
                    │  - Prometheus + Grafana  │
                    │  - node_exporter         │
                    └────────────┬─────────────┘
                                 │ Tailscale
                    ┌────────────┴─────────────┐
                    │                          │
          ┌─────────▼─────────┐    ┌───────────▼─────────┐
          │ Spark A (RAG)     │    │ Spark B (Voice)     │
          │ - node_exporter   │    │ - node_exporter     │
          │ - dcgm-exporter   │    │ - dcgm-exporter     │
          │ - RAG server      │    │ - Voice server      │
          └───────────────────┘    └─────────────────────┘
```

## Deployment order

1. **Audit bindings first** — `./check-bindings.sh` (read-only, safe to run
   now). Fix any service listening on `0.0.0.0` before going further.
2. **Install exporters** — `./setup-monitoring.sh` (installs node_exporter +
   DCGM on each machine over SSH).
3. **Add Prometheus targets** — paste `prometheus-scrape-config.yml` into your
   `prometheus.yml`, replace `<SPARK_A_IP>`/`<SPARK_B_IP>`, restart Prometheus.
4. **Import Grafana dashboard** — Grafana → Dashboards → Import → Upload
   `alfred-infrastructure-dashboard.json`.
5. **Set up versioned backups** — `chmod +x alfred-backup.sh`, test with
   `./alfred-backup.sh --dry-run`, then cron:
   ```
   # On Mac Studio crontab (retains 7 immutable SHA-256-verified generations by default):
   0 3 * * * /path/to/alfred-backup.sh >> /tmp/alfred-backup-cron.log 2>&1
   ```
   Each run writes a new immutable generation under `~/$BACKUP_DIR/snapshots/<TIMESTAMP>/`
   with `SHA256SUMS` and `MANIFEST.txt`, advancing `latest` only after verification.
   To restore a file deleted after an earlier backup, copy it from an earlier
   `snapshots/<TIMESTAMP>/` generation after verifying `SHA256SUMS`.
6. **Benchmark your context window** — `python3 context-bench.py` (from the
   Mac Studio, pointed at your mlx-vlm proxy) to find the largest context
   that runs without swap pressure.

## Notes

- DCGM exporter uses Docker. If Docker isn't on your GPU boxes, the installer
  falls back to an `nvidia-smi` cron that writes textfile metrics for
  node_exporter.
- The Grafana dashboard queries both DCGM and `nvidia-smi` metric names so it
  works with either exporter.
- Mac Studio GPU metrics (Apple Silicon) aren't covered by node_exporter. The
  dashboard focuses on CPU/memory/disk/network for the Mac Studio.
- Backup excludes `.lance` index files and training JSONL (large, regenerable).
  Add them back in the script if you want full corpus snapshots.
- The Tailscale IPs in the examples (`100.x.y.z`) are placeholders — replace
  them with your own Tailscale network's IPs per-install.

## Contributing

Issues and PRs welcome. This is a personal hardening kit first and a public
reference second, so expect opinionated defaults. If you adapt it for a
different topology (more nodes, different roles, no Tailscale), a PR with
those variants would be appreciated.

## Related projects

Part of a self-hosted LLM operations toolkit:

- [gordon-gateway](https://github.com/trevorgordon981/gordon-gateway) - LLM gateway for local serving: routing, tool-call translation, and OTLP tracing (monitored by this kit)
- [context-bench](https://github.com/trevorgordon981/context-bench) - context-window benchmark used from this kit to characterize new model deployments
- [alfred-rag](https://github.com/trevorgordon981/alfred-rag) - hybrid RAG stack (example workload running on this infrastructure)

## License

MIT — see [LICENSE](LICENSE).
