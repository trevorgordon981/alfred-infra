# Changelog

All notable changes to `alfred-infra` are documented in this file.

## [0.1.0] - 2026-11-27

### Added
- Custom loopback-only Apple Silicon / MLX serving engine (`services/m3-custom-serving/`: `m3_serve_batched.py`, `m3_batch_core.py`, `machine_resource_lease.py`) with bounded priority batching, optional prefix caching, fail-closed `M3_ARTIFACT_MANIFEST` binding and package digest verification, receipt-gated warmup readiness, fail-closed JSON-schema structured decoding, and shared machine resource leasing.
- Authenticated loopback-to-LAN HTTP proxy (`services/m3-lan-proxy/m3_lan_proxy.py`) with owner-only file-backed bearer auth, loopback-only upstream enforcement, redacted `/health` responses, header sanitization, bounded header/body timeouts, and chunked stream reframing.
- Versioned cold backup (`alfred-backup.sh`) with zero-side-effect `--dry-run`, immutable SHA-256-verified snapshot generations, and atomic `latest` symlink promotion.
- Encrypted k3s disaster-recovery backup and isolated restore drill (`scripts/k3s-backup.sh`, `scripts/k3s-restore.sh`, `scripts/sqlite-safe-backup.sh`) with `age` encryption, exclusive local/NAS locks, heartbeat-leased `.staging.*` directories, and complete-generation unit retention.
- Fail-closed configuration snapshot backup (`scripts/config-backup.sh`) and dependency-free secret scanner (`scripts/secret-scan.py`) covering UTF-8/UTF-16/UTF-32 text, JSON, and XML/binary plists while rejecting unreadable blobs, symlinks, and unsupported binaries.
- Loopback-only bearer-authenticated read-only status bridge (`scripts/alfred-status-api.py`), cluster health checks (`alfred-health.sh`), network-binding auditor (`check-bindings.sh`), checksum/digest-pinned `node_exporter` + DCGM monitoring installer (`setup-monitoring.sh`), Prometheus scrape config, and Grafana dashboard (`alfred-infrastructure-dashboard.json`).
- Offline CI suites covering infra hardening (40 tests), LAN proxy security (14 tests), and custom serving contracts (55 tests) — 109 offline tests total.
