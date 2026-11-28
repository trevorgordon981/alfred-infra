# alfred-infra

AI-infrastructure hardening kit and serving stack for multi-machine local-LLM
clusters: a custom Apple Silicon M3 serving engine (`services/m3-custom-serving/`),
an authenticated loopback-to-LAN proxy (`services/m3-lan-proxy/`), system and GPU
monitoring (`node_exporter`, DCGM, Prometheus, and a ready-to-import Grafana
dashboard), versioned cold and `age`-encrypted k3s backups with restore drills,
and network-binding audits.

It assumes a common small-cluster topology:

- **Mac Studio** (Apple Silicon): runs `m3-custom-serving` (loopback-only MLX
  inference), `m3-lan-proxy` (bearer-authenticated LAN front door), Prometheus,
  Grafana, and `node_exporter`.
- **Spark A** (NVIDIA GPU box, e.g. DGX Spark): RAG workload, `node_exporter`,
  and DCGM exporter.
- **Spark B** (NVIDIA GPU box, e.g. DGX Spark): voice pipeline, `node_exporter`,
  and DCGM exporter.
- Nodes reach each other over **Tailscale** (`100.x` IPs).

Adapt the role labels (`rag`, `voice`) to whatever workloads your GPU nodes run.

## Architecture

```mermaid
flowchart TB
  subgraph Studio["Mac Studio (Apple Silicon)"]
    Proxy["m3-lan-proxy\n(Bearer auth, redacted /health, chunked reframing)"]
    Serve["m3-custom-serving\n(127.0.0.1 MLX batch worker, receipt-gated readiness)"]
    Obs["Prometheus + Grafana + node_exporter"]
    Proxy -->|"127.0.0.1 loopback only"| Serve
  end

  subgraph SparkA["Spark A (RAG)"]
    RAG["RAG server"]
    ExpA["node_exporter + dcgm-exporter"]
  end

  subgraph SparkB["Spark B (Voice)"]
    Voice["Voice server"]
    ExpB["node_exporter + dcgm-exporter"]
  end

  LAN["Trusted LAN / Tailscale Clients"] -->|"Bearer token"| Proxy
  Obs -->|"Tailscale 100.x scrape"| ExpA
  Obs -->|"Tailscale 100.x scrape"| ExpB
```

## Serving Services

### [`services/m3-custom-serving/`](services/m3-custom-serving/README.md)

Dependency-light, loopback-only (`127.0.0.1`) OpenAI-compatible HTTP serving
engine (`m3_serve_batched.py`, `m3_batch_core.py`, `machine_resource_lease.py`)
for MiniMax M3 on Apple Silicon / MLX:

- **Bounded priority batching & prefix caching:** Single serialized model worker
  with bounded queue (`M3_MAX_PENDING`), reserved priority-0 slots gated by an
  owner-only token file, batching for short compatible requests, and optional
  keyed automatic prefix caching (`M3_APC=1`).
- **Fail-closed startup, receipts & warmups:** Requires a canonical
  `M3_ARTIFACT_MANIFEST` bound to `M3_MODEL_DIR`, verifies package and
  batch-core digests before import and after load, enforces plain,
  constrained-JSON, native tool-call, and streaming warmup smokes before
  publishing `ready:true`, and writes a durable create-only runtime receipt.
- **Hardened request surface & resource lease:** Strict body/image/token caps
  (20 MiB body, 12 MiB image), fail-closed JSON-schema decoding, confined
  opt-in `save_to`, generic redacted client errors, and a shared owner-token
  machine resource lease across training, build, evaluation, and serving.
- **Offline CI verification (no MLX required):**
  `cd services/m3-custom-serving && python -m unittest -v tests/test_m3_serve_batched_security.py` (with Python >= 3.11)

### [`services/m3-lan-proxy/`](services/m3-lan-proxy/README.md)

Authenticated HTTP proxy (`m3_lan_proxy.py`) that exposes a loopback-only
OpenAI-compatible model server to a trusted LAN without leaking local runtime
metadata:

- **Loopback enforcement & bearer auth:** Rejects non-loopback or credentialed
  upstreams; requires an owner-only file-backed bearer token on
  `POST /v1/chat/completions` (legacy `POST /` is intentionally unsupported).
- **Redacted health & fail-closed framing:** Limits unauthenticated discovery to
  `GET /`, `GET /health`, and `GET /v1/models` with health reduced to `ready`
  and `model`; enforces body caps, methods, paths, and bounded timeouts; strips
  caller auth, priority, and hop-by-hop headers; and safely reframes streamed
  chunked responses.
- **Offline CI verification:**
  `python -m unittest discover -s services/m3-lan-proxy/tests -p 'test_*.py'` (with Python >= 3.11)

## Files

| File / Directory | Purpose |
|------|---------|
| `services/m3-custom-serving/` | Custom loopback-only Apple Silicon / MLX serving engine for MiniMax M3 with priority batching, receipt-verified readiness, fail-closed structured decoding, and offline security tests. See [README](services/m3-custom-serving/README.md). |
| `services/m3-lan-proxy/` | Bearer-authenticated loopback-to-LAN HTTP proxy with redacted health responses, header sanitization, fail-closed framing, and offline tests. See [README](services/m3-lan-proxy/README.md). |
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
| `alfred-infrastructure-dashboard.json` | Ready-to-import Grafana dashboard covering CPU, memory, disk, network, GPU temperature/utilization/memory/power, uptime, and node status across Mac Studio and both Spark nodes. |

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

## Deployment order

1. **Audit bindings first:** `./check-bindings.sh` (read-only, safe to run
   now). Fix any service listening on `0.0.0.0` before going further.
2. **Install exporters:** `./setup-monitoring.sh` (installs node_exporter +
   DCGM on each machine over SSH).
3. **Add Prometheus targets:** paste `prometheus-scrape-config.yml` into your
   `prometheus.yml`, replace `<SPARK_A_IP>`/`<SPARK_B_IP>`, restart Prometheus.
4. **Import Grafana dashboard:** Grafana -> Dashboards -> Import -> Upload
   `alfred-infrastructure-dashboard.json`.
5. **Set up versioned backups:** `chmod +x alfred-backup.sh`, test with
   `./alfred-backup.sh --dry-run`, then cron:
   ```
   # On Mac Studio crontab (retains 7 immutable SHA-256-verified generations by default):
   0 3 * * * /path/to/alfred-backup.sh >> /tmp/alfred-backup-cron.log 2>&1
   ```
   Each run writes a new immutable generation under `~/$BACKUP_DIR/snapshots/<TIMESTAMP>/`
   with `SHA256SUMS` and `MANIFEST.txt`, advancing `latest` only after verification.
   To restore a file deleted after an earlier backup, copy it from an earlier
   `snapshots/<TIMESTAMP>/` generation after verifying `SHA256SUMS`.
6. **Benchmark your context window:** run the standalone
   [trevorgordon981/context-bench](https://github.com/trevorgordon981/context-bench)
   tool against your streaming serving endpoint to measure TTFT, decode TPS, and
   swap pressure across context lengths.

## Running Tests

**Prerequisite:** **Python >= 3.11** (create the virtual environment with `python3.11` explicitly on macOS so stock system Python 3.9 is not selected), plus `sqlite3`, `age`, and `rsync` for the isolated backup/restore contract tests.

All security, backup, proxy, and custom-serving contract tests run offline:

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m compileall -q scripts tests
bash -n alfred-backup.sh alfred-health.sh check-bindings.sh setup-monitoring.sh scripts/*.sh
python -m unittest discover -s tests -p 'test_*.py' -v
python -m unittest discover -s services/m3-lan-proxy/tests -p 'test_*.py' -v
(cd services/m3-custom-serving && python -m unittest -v tests/test_m3_serve_batched_security.py)
```

## Measured Results

Verified offline in an isolated Python 3.11.14 virtual environment (Apple Silicon macOS / `Darwin arm64`, with `sqlite3`, `age`, and `rsync` installed, 2026-11-27):

- **Syntax checks** (`python -m compileall -q scripts tests` + `bash -n` across 9 shell scripts): **passed** in **0.07s** wall time.
- **Infra hardening & backup/restore suite** (`tests/`): **40/40 passed** in **36.75s** (36.80s wall time).
- **LAN proxy security suite** (`services/m3-lan-proxy/tests/`): **14/14 passed** in **2.00s** (2.06s wall time).
- **Custom serving security suite** (`services/m3-custom-serving/tests/test_m3_serve_batched_security.py`): **55/55 passed** in **0.16s** (0.25s wall time).
- **Combined offline total:** **109/109 tests passed** in **39.18s** combined wall time.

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
