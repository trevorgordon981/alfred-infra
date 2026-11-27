#!/usr/bin/env python3
"""Isolated end-to-end regression tests for INF-1 through INF-7 hardening.

Covers:
  - INF-1: SQLite fail-closed backup (missing source, 0-byte source, zero-table
           empty DB, missing required k3s table/rows, gated publication/retention,
           and isolated end-to-end k3s-backup.sh -> k3s-restore.sh drill).
  - INF-2: Versioned immutable backup generations in alfred-backup.sh so source
           deletions preserve prior restorable generations on all destinations.
  - INF-3: Fail-closed content-based secret-scan guard on staged blobs, tracked
           files, and pending commits in scripts/config-backup.sh (including
           binary plists, UTF-16, JSON escapes, unreadable files/Git blobs,
           symlinks, and unsupported binary blobs).
  - INF-4: Scoped private bind policy, digest-pinned binary/container installs,
           and socket-scope postcondition verification in setup-monitoring.sh.
  - INF-5: Required environment variables (no author-specific host/IP defaults).
  - INF-6: Staged remote verification + complete-generation unit retention in
           scripts/k3s-backup.sh so failed manifest transfers and orphan/corrupt
           artifacts never consume retention slots or evict restorable backups.
  - INF-7: Exclusive writer locking + active-staging lease protection (local and
           NAS) in scripts/k3s-backup.sh so overlapping backup runs serialize or
           fail closed cleanly and never reap another live run's .staging.* dir,
           while genuinely stale/expired .staging.* dirs are still reaped.
"""

from __future__ import annotations

import json
import os
import plistlib
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "scripts"
SQLITE_HELPER = SCRIPTS / "sqlite-safe-backup.sh"
K3S_BACKUP = SCRIPTS / "k3s-backup.sh"
K3S_RESTORE = SCRIPTS / "k3s-restore.sh"
CONFIG_BACKUP = SCRIPTS / "config-backup.sh"
SECRET_SCANNER = SCRIPTS / "secret-scan.py"
ALFRED_BACKUP = REPO / "alfred-backup.sh"
SETUP_MONITORING = REPO / "setup-monitoring.sh"


def _make_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _create_k3s_db(path: Path, *, with_kine: bool = True, rows: int = 2) -> None:
    conn = sqlite3.connect(str(path))
    try:
        if with_kine:
            conn.execute(
                "CREATE TABLE kine (id INTEGER PRIMARY KEY, name TEXT NOT NULL, value BLOB)"
            )
            for idx in range(1, rows + 1):
                conn.execute(
                    "INSERT INTO kine (id, name, value) VALUES (?, ?, ?)",
                    (idx, f"/registry/pods/default/pod-{idx}", b"payload"),
                )
        conn.commit()
    finally:
        conn.close()


def _create_zero_table_sqlite_db(path: Path) -> None:
    """Create a valid 4 KB SQLite DB with zero user tables (passes integrity_check)."""
    conn = sqlite3.connect(str(path))
    try:
        conn.execute("CREATE TABLE _tmp (id INTEGER)")
        conn.execute("DROP TABLE _tmp")
        conn.commit()
    finally:
        conn.close()


class SqliteSafeBackupTests(unittest.TestCase):
    def test_missing_source_fails_and_never_creates_empty_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing = root / "does-not-exist.db"
            out = root / "backup.db"

            proc = subprocess.run(
                ["bash", str(SQLITE_HELPER), str(missing), str(out)],
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("does not exist", proc.stderr)
            self.assertFalse(missing.exists(), "must never silently create missing source DB")
            self.assertFalse(out.exists(), "must never publish output on failure")

    def test_zero_byte_source_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty = root / "empty.db"
            empty.write_bytes(b"")
            out = root / "backup.db"

            proc = subprocess.run(
                ["bash", str(SQLITE_HELPER), str(empty), str(out)],
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("empty", proc.stderr)
            self.assertFalse(out.exists())

    def test_zero_table_sqlite_db_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            zero_tbl = root / "zero-tables.db"
            _create_zero_table_sqlite_db(zero_tbl)
            self.assertGreater(zero_tbl.stat().st_size, 0)
            out = root / "backup.db"

            proc = subprocess.run(
                ["bash", str(SQLITE_HELPER), str(zero_tbl), str(out)],
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("zero user tables", proc.stderr)
            self.assertFalse(out.exists())

    def test_missing_required_table_or_zero_rows_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            no_rows = root / "empty-kine.db"
            _create_k3s_db(no_rows, with_kine=True, rows=0)
            out = root / "backup.db"

            proc = subprocess.run(
                ["bash", str(SQLITE_HELPER), "--required-table", "kine", str(no_rows), str(out)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("zero rows", proc.stderr)
            self.assertFalse(out.exists())

            wrong_tbl = root / "wrong-table.db"
            conn = sqlite3.connect(str(wrong_tbl))
            conn.execute("CREATE TABLE other (id INTEGER)")
            conn.execute("INSERT INTO other VALUES (1)")
            conn.commit()
            conn.close()

            proc2 = subprocess.run(
                ["bash", str(SQLITE_HELPER), "--required-table", "kine", str(wrong_tbl), str(out)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc2.returncode, 0)
            self.assertIn("required SQLite table missing", proc2.stderr)
            self.assertFalse(out.exists())

    def test_valid_db_succeeds_and_is_mode_0600(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "state.db"
            _create_k3s_db(src, with_kine=True, rows=3)
            out = root / "backup.db"

            proc = subprocess.run(
                ["bash", str(SQLITE_HELPER), "--required-table", "kine", str(src), str(out)],
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(out.is_file())
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
            conn = sqlite3.connect(f"file:{out}?mode=ro", uri=True)
            try:
                count = conn.execute("SELECT count(*) FROM kine").fetchone()[0]
                self.assertEqual(count, 3)
            finally:
                conn.close()


class K3sBackupAndIsolatedRestoreTests(unittest.TestCase):
    def _build_k3s_harness(self, root: Path):
        """Build an isolated local harness with real age, sqlite3, rsync, and local shims."""
        if not shutil.which("age") or not shutil.which("age-keygen"):
            self.skipTest("age / age-keygen required for k3s encryption/restore tests")

        identity = root / "offline-identity.txt"
        recipients = root / "recipients.txt"
        subprocess.run(
            ["age-keygen", "-o", str(identity)],
            check=True,
            capture_output=True,
            text=True,
        )
        identity.chmod(0o600)
        pub = subprocess.run(
            ["age-keygen", "-y", str(identity)],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        recipients.write_text(pub, encoding="utf-8")
        recipients.chmod(0o600)

        shims = root / "shims"
        shims.mkdir()

        # Local SSH shim: executes the remote command locally in a subshell.
        _make_executable(
            shims / "ssh",
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "while (($# > 0)); do\n"
            "  case \"$1\" in\n"
            "    -o|-i|-p|-l) shift 2 ;;\n"
            "    -*) shift ;;\n"
            "    *) break ;;\n"
            "  esac\n"
            "done\n"
            "host=\"$1\"; shift\n"
            "exec /bin/sh -c \"$*\"\n",
        )

        # Local rsync shim: rewrites synthetic user@host:/path -> /path and runs real rsync.
        real_rsync = shutil.which("rsync")
        assert real_rsync is not None
        _make_executable(
            shims / "rsync",
            f"#!/usr/bin/env bash\n"
            f"set -euo pipefail\n"
            f"args=()\n"
            f"skip_next=0\n"
            f"for arg in \"$@\"; do\n"
            f"  if (( skip_next )); then skip_next=0; continue; fi\n"
            f"  if [[ \"$arg\" == \"-e\" ]]; then skip_next=1; continue; fi\n"
            f"  if [[ \"$arg\" =~ ^[^/:]+@[^:]+:(.*)$ ]]; then\n"
            f"    args+=(\"${{BASH_REMATCH[1]}}\")\n"
            f"  else\n"
            f"    args+=(\"$arg\")\n"
            f"  fi\n"
            f"done\n"
            f"exec {real_rsync} \"${{args[@]}}\"\n",
        )

        # Synthetic kubectl shim returning deterministic non-secret manifests + controller key.
        _make_executable(
            shims / "kubectl",
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "args=\"$*\"\n"
            "if [[ \"$args\" == *\"argocd\"* ]]; then\n"
            "  cat <<'YAML'\n"
            "apiVersion: v1\n"
            "kind: List\n"
            "items:\n"
            "- apiVersion: argoproj.io/v1alpha1\n"
            "  kind: Application\n"
            "  metadata:\n"
            "    name: demo-app\n"
            "YAML\n"
            "elif [[ \"$args\" == *\"-o name\"* ]]; then\n"
            "  echo \"secret/sealed-secrets-key-demo\"\n"
            "elif [[ \"$args\" == *\"sealedsecrets.bitnami.com/sealed-secrets-key\"* ]]; then\n"
            "  cat <<'YAML'\n"
            "apiVersion: v1\n"
            "kind: Secret\n"
            "metadata:\n"
            "  name: sealed-secrets-key-demo\n"
            "  labels:\n"
            "    sealedsecrets.bitnami.com/sealed-secrets-key: active\n"
            "data:\n"
            "  tls.crt: c3ludGhldGljLWNlcnQ=\n"
            "YAML\n"
            "elif [[ \"$args\" == *\"get sealedsecrets\"* ]]; then\n"
            "  cat <<'YAML'\n"
            "apiVersion: v1\n"
            "kind: List\n"
            "items:\n"
            "- apiVersion: bitnami.com/v1alpha1\n"
            "  kind: SealedSecret\n"
            "  metadata:\n"
            "    name: demo-sealed\n"
            "YAML\n"
            "else\n"
            "  exit 1\n"
            "fi\n",
        )

        dest = root / "local-backups"
        nas_dest = root / "nas-backups"
        log_file = root / "k3s-backup.log"
        return {
            "identity": identity,
            "recipients": recipients,
            "shims": shims,
            "dest": dest,
            "nas_dest": nas_dest,
            "log_file": log_file,
        }

    def _build_k3s_env(
        self,
        h: dict,
        db_path: Path,
        ts: str,
        extra_env: dict[str, str] | None = None,
    ) -> dict[str, str]:
        env = os.environ.copy()
        env.update(
            {
                "K3S_BACKUP_DEST": str(h["dest"]),
                "K3S_BACKUP_LOG": str(h["log_file"]),
                "K3S_BACKUP_TS": ts,
                "K3S_BACKUP_AGE_RECIPIENTS": str(h["recipients"]),
                "K3S_BACKUP_SPARK": "spark@100.64.0.10",
                "K3S_BACKUP_NAS": "nas@100.64.0.20",
                "K3S_BACKUP_NAS_DEST": str(h["nas_dest"]),
                "K3S_DB_PATH": str(db_path),
                "K3S_SUDO_PREFIX": "",
                "K3S_BACKUP_KEEP_LOCAL": "2",
                "K3S_BACKUP_KEEP_NAS": "2",
                "KUBECTL_BIN": str(h["shims"] / "kubectl"),
                "AGE_BIN": shutil.which("age") or "",
                "RSYNC_BIN": str(h["shims"] / "rsync"),
                "SSH_BIN": str(h["shims"] / "ssh"),
            }
        )
        if extra_env:
            env.update(extra_env)
        return env

    def _run_k3s_backup(
        self,
        h: dict,
        db_path: Path,
        ts: str,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = self._build_k3s_env(h, db_path, ts, extra_env=extra_env)
        return subprocess.run(
            ["bash", str(K3S_BACKUP)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_requires_explicit_destination_env_vars_inf5(self):
        source = K3S_BACKUP.read_text(encoding="utf-8")
        # Must use required :? expansions, never default fallbacks with host/IP literals.
        self.assertIn("${K3S_BACKUP_SPARK:?", source)
        self.assertIn("${K3S_BACKUP_NAS:?", source)
        self.assertIn("${K3S_BACKUP_NAS_DEST:?", source)
        self.assertNotRegex(source, r"K3S_BACKUP_(?:SPARK|NAS|NAS_DEST):-")

        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/tmp"}
        proc = subprocess.run(
            ["bash", str(K3S_BACKUP)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("K3S_BACKUP_SPARK", proc.stderr)

    def test_missing_or_empty_sqlite_fails_and_preserves_prior_generations(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            h = self._build_k3s_harness(root)

            # Seed one valid generation first.
            good_db = root / "good-state.db"
            _create_k3s_db(good_db, with_kine=True, rows=2)
            gen1 = self._run_k3s_backup(h, good_db, "20261126T010000Z")
            self.assertEqual(gen1.returncode, 0, h["log_file"].read_text(encoding="utf-8"))
            self.assertTrue((h["dest"] / "k3s-state.db.20261126T010000Z.age").is_file())
            self.assertTrue((h["nas_dest"] / "k3s-state.db.20261126T010000Z.age").is_file())

            # Run against a missing DB path: must fail, must NOT create DB, must NOT publish or prune.
            missing_db = root / "missing-state.db"
            gen2 = self._run_k3s_backup(h, missing_db, "20261126T020000Z")
            self.assertNotEqual(gen2.returncode, 0)
            self.assertFalse(missing_db.exists(), "missing source DB must never be created")
            self.assertFalse((h["dest"] / "k3s-state.db.20261126T020000Z.age").exists())
            self.assertFalse((h["dest"] / "argocd-resources.no-secrets.20261126T020000Z.yaml").exists())
            self.assertTrue((h["dest"] / "k3s-state.db.20261126T010000Z.age").is_file())

            # Run against a zero-table empty SQLite DB: must fail and publish nothing.
            zero_db = root / "zero-tables.db"
            _create_zero_table_sqlite_db(zero_db)
            gen3 = self._run_k3s_backup(h, zero_db, "20261126T030000Z")
            self.assertNotEqual(gen3.returncode, 0)
            self.assertFalse((h["dest"] / "k3s-state.db.20261126T030000Z.age").exists())
            self.assertFalse((h["nas_dest"] / "k3s-state.db.20261126T030000Z.age").exists())
            self.assertTrue((h["dest"] / "k3s-state.db.20261126T010000Z.age").is_file())
            self.assertTrue((h["nas_dest"] / "k3s-state.db.20261126T010000Z.age").is_file())

    def test_end_to_end_backup_and_isolated_restore_drill(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            h = self._build_k3s_harness(root)

            good_db = root / "state.db"
            _create_k3s_db(good_db, with_kine=True, rows=4)
            ts = "20261126T040000Z"

            backup = self._run_k3s_backup(h, good_db, ts)
            self.assertEqual(backup.returncode, 0, h["log_file"].read_text(encoding="utf-8"))

            # Execute documented restore script against an isolated temporary target dir.
            restore_target = root / "isolated-restore-target"
            restore = subprocess.run(
                [
                    "bash",
                    str(K3S_RESTORE),
                    "--backup-dir",
                    str(h["nas_dest"]),
                    "--timestamp",
                    ts,
                    "--identity",
                    str(h["identity"]),
                    "--target-dir",
                    str(restore_target),
                    "--require-manifest",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(restore.returncode, 0, restore.stderr)
            self.assertIn("restore_status=ok", restore.stdout)
            self.assertIn("kine_rows=4", restore.stdout)

            restored_db = restore_target / "db" / "state.db"
            self.assertTrue(restored_db.is_file())
            self.assertEqual(stat.S_IMODE(restored_db.stat().st_mode), 0o600)
            conn = sqlite3.connect(f"file:{restored_db}?mode=ro", uri=True)
            try:
                self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")
                self.assertEqual(conn.execute("SELECT count(*) FROM kine").fetchone()[0], 4)
            finally:
                conn.close()

            self.assertTrue((restore_target / "manifests" / "sealedsecrets-controller-keys.yaml").is_file())
            self.assertTrue((restore_target / "manifests" / "sealedsecrets.yaml").is_file())
            self.assertTrue((restore_target / "manifests" / "argocd-resources.no-secrets.yaml").is_file())

            # Tampered backup artifact must fail manifest verification.
            tampered_file = h["nas_dest"] / f"sealedsecrets.{ts}.yaml"
            tampered_file.write_text("tampered: true\n", encoding="utf-8")
            bad_restore = subprocess.run(
                [
                    "bash",
                    str(K3S_RESTORE),
                    "--backup-dir",
                    str(h["nas_dest"]),
                    "--timestamp",
                    ts,
                    "--identity",
                    str(h["identity"]),
                    "--target-dir",
                    str(root / "bad-target"),
                    "--require-manifest",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(bad_restore.returncode, 0)
            self.assertIn("SHA-256 mismatch", bad_restore.stderr)

            # Live k3s target path is refused without explicit override.
            live_refusal = subprocess.run(
                [
                    "bash",
                    str(K3S_RESTORE),
                    "--backup-dir",
                    str(h["dest"]),
                    "--timestamp",
                    ts,
                    "--identity",
                    str(h["identity"]),
                    "--target-dir",
                    "/var/lib/rancher/k3s/server",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(live_refusal.returncode, 0)
            self.assertIn("refusing to restore directly into live k3s path", live_refusal.stderr)

    def _restore_and_assert(
        self,
        backup_dir: Path,
        ts: str,
        identity: Path,
        target_dir: Path,
        expected_rows: int,
    ) -> None:
        restore = subprocess.run(
            [
                "bash",
                str(K3S_RESTORE),
                "--backup-dir",
                str(backup_dir),
                "--timestamp",
                ts,
                "--identity",
                str(identity),
                "--target-dir",
                str(target_dir),
                "--require-manifest",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(restore.returncode, 0, f"restore failed for {ts}: {restore.stderr}")
        self.assertIn("restore_status=ok", restore.stdout)
        self.assertIn(f"kine_rows={expected_rows}", restore.stdout)
        restored_db = target_dir / "db" / "state.db"
        conn = sqlite3.connect(f"file:{restored_db}?mode=ro", uri=True)
        try:
            self.assertEqual(conn.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(conn.execute("SELECT count(*) FROM kine").fetchone()[0], expected_rows)
        finally:
            conn.close()

    def test_failed_manifest_transfer_preserves_keep_nas_complete_generations_inf6(self):
        """INF-6 regression: complete (#1), failed manifest transfer (#2), complete (#3)
        with KEEP_NAS=2 must leave 2 complete, independently restorable NAS generations."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            h = self._build_k3s_harness(root)

            ts1 = "20261126T010000Z"
            ts2 = "20261126T020000Z"
            ts3 = "20261126T030000Z"
            ts4 = "20261126T040000Z"

            db1 = root / "state1.db"
            _create_k3s_db(db1, with_kine=True, rows=3)
            r1 = self._run_k3s_backup(h, db1, ts1)
            self.assertEqual(r1.returncode, 0, h["log_file"].read_text(encoding="utf-8"))
            self._restore_and_assert(h["nas_dest"], ts1, h["identity"], root / "restore-1-initial", 3)

            # Inject a fault into the rsync shim that fails ONLY on ts2's manifest transfer
            # after all 4 data artifacts for ts2 have transferred.
            rsync_shim = h["shims"] / "rsync"
            orig_rsync = rsync_shim.read_text(encoding="utf-8")
            _make_executable(
                rsync_shim,
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                f"for arg in \"$@\"; do\n"
                f"  if [[ \"$arg\" == *\"k3s-manifest.{ts2}.sha256\"* ]]; then\n"
                f"    echo \"injected manifest transfer failure\" >&2\n"
                f"    exit 23\n"
                f"  fi\n"
                f"done\n"
                + orig_rsync.removeprefix("#!/usr/bin/env bash\nset -euo pipefail\n"),
            )

            db2 = root / "state2.db"
            _create_k3s_db(db2, with_kine=True, rows=5)
            r2 = self._run_k3s_backup(h, db2, ts2)
            self.assertNotEqual(r2.returncode, 0, "failed manifest transfer must fail the backup run")

            # Failed ts2 must not pollute NAS_DEST or leave staging directories behind.
            self.assertEqual(list(h["nas_dest"].glob(f"*{ts2}*")), [])
            self.assertEqual(list(h["nas_dest"].glob(".staging.*")), [])

            # Restore normal rsync and run healthy generation #3.
            _make_executable(rsync_shim, orig_rsync)
            db3 = root / "state3.db"
            _create_k3s_db(db3, with_kine=True, rows=7)
            r3 = self._run_k3s_backup(h, db3, ts3)
            self.assertEqual(r3.returncode, 0, h["log_file"].read_text(encoding="utf-8"))

            # Both #1 and #3 must be complete and independently restorable on NAS (KEEP_NAS=2).
            self._restore_and_assert(h["nas_dest"], ts1, h["identity"], root / "restore-1-after-3", 3)
            self._restore_and_assert(h["nas_dest"], ts3, h["identity"], root / "restore-3-after-3", 7)
            self.assertEqual(list(h["nas_dest"].glob(f"*{ts2}*")), [])

            # Healthy generation #4 with KEEP_NAS=2 must evict #1 as a complete 5-file unit
            # (leaving zero orphan manifests or orphan data files) while preserving #3 and #4.
            db4 = root / "state4.db"
            _create_k3s_db(db4, with_kine=True, rows=9)
            r4 = self._run_k3s_backup(h, db4, ts4)
            self.assertEqual(r4.returncode, 0, h["log_file"].read_text(encoding="utf-8"))
            self.assertEqual(list(h["nas_dest"].glob(f"*{ts1}*")), [])
            self._restore_and_assert(h["nas_dest"], ts3, h["identity"], root / "restore-3-after-4", 7)
            self._restore_and_assert(h["nas_dest"], ts4, h["identity"], root / "restore-4-after-4", 9)

    def test_preexisting_orphan_and_corrupt_generations_never_consume_retention_slots_inf6(self):
        """INF-6 unit-pruning regression: pre-existing orphan data files, corrupt-checksum
        generations, and stale .staging dirs on NAS or locally must be cleaned up without
        consuming KEEP_NAS/KEEP_LOCAL slots or evicting complete restorable generations."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            h = self._build_k3s_harness(root)

            ts1 = "20261126T010000Z"
            ts_orphan = "20261126T020000Z"
            ts_corrupt = "20261126T023000Z"
            ts3 = "20261126T030000Z"

            db1 = root / "state1.db"
            _create_k3s_db(db1, with_kine=True, rows=2)
            r1 = self._run_k3s_backup(h, db1, ts1)
            self.assertEqual(r1.returncode, 0, h["log_file"].read_text(encoding="utf-8"))

            # Plant incomplete (missing manifest), corrupt (mismatched SHA-256), and stale
            # staging artifacts in BOTH local dest and NAS dest.
            for base_dir in (h["dest"], h["nas_dest"]):
                for src_name, dst_name in (
                    (f"k3s-state.db.{ts1}.age", f"k3s-state.db.{ts_orphan}.age"),
                    (f"argocd-resources.no-secrets.{ts1}.yaml", f"argocd-resources.no-secrets.{ts_orphan}.yaml"),
                    (f"sealedsecrets.{ts1}.yaml", f"sealedsecrets.{ts_orphan}.yaml"),
                    (f"sealedsecrets-controller-keys.{ts1}.yaml.age", f"sealedsecrets-controller-keys.{ts_orphan}.yaml.age"),
                ):
                    shutil.copy2(base_dir / src_name, base_dir / dst_name)

                for src_name, dst_name in (
                    (f"k3s-state.db.{ts1}.age", f"k3s-state.db.{ts_corrupt}.age"),
                    (f"argocd-resources.no-secrets.{ts1}.yaml", f"argocd-resources.no-secrets.{ts_corrupt}.yaml"),
                    (f"sealedsecrets.{ts1}.yaml", f"sealedsecrets.{ts_corrupt}.yaml"),
                    (f"sealedsecrets-controller-keys.{ts1}.yaml.age", f"sealedsecrets-controller-keys.{ts_corrupt}.yaml.age"),
                ):
                    shutil.copy2(base_dir / src_name, base_dir / dst_name)
                manifest_text = (base_dir / f"k3s-manifest.{ts1}.sha256").read_text(encoding="utf-8")
                (base_dir / f"k3s-manifest.{ts_corrupt}.sha256").write_text(
                    manifest_text.replace(ts1, ts_corrupt),
                    encoding="utf-8",
                )
                # Corrupt one artifact so ts_corrupt fails manifest SHA-256 verification.
                (base_dir / f"sealedsecrets.{ts_corrupt}.yaml").write_text("corrupted: true\n", encoding="utf-8")

                stale_stage = base_dir / ".staging.20261126T024500Z.aborted"
                stale_stage.mkdir(mode=0o700)
                stale_part = stale_stage / "partial.tmp"
                stale_part.write_text("leftover\n", encoding="utf-8")
                old_ts = time.time() - 7200
                os.utime(stale_part, (old_ts, old_ts))
                os.utime(stale_stage, (old_ts, old_ts))

            db3 = root / "state3.db"
            _create_k3s_db(db3, with_kine=True, rows=6)
            r3 = self._run_k3s_backup(h, db3, ts3)
            self.assertEqual(r3.returncode, 0, h["log_file"].read_text(encoding="utf-8"))

            for label, base_dir in (("local", h["dest"]), ("nas", h["nas_dest"])):
                self.assertEqual(list(base_dir.glob(f"*{ts_orphan}*")), [], f"{label} orphan not cleaned")
                self.assertEqual(list(base_dir.glob(f"*{ts_corrupt}*")), [], f"{label} corrupt gen not cleaned")
                self.assertEqual(list(base_dir.glob(".staging.*")), [], f"{label} stale staging dir not cleaned")
                self._restore_and_assert(base_dir, ts1, h["identity"], root / f"restore-{label}-1", 2)
                self._restore_and_assert(base_dir, ts3, h["identity"], root / f"restore-{label}-3", 6)

    def _install_pause_on_db_rsync(
        self,
        rsync_shim: Path,
        orig_rsync: str,
        target_ts: str,
        paused_marker: Path,
        release_gate: Path,
    ) -> None:
        """Wrap rsync shim to pause Run A right after transferring target_ts's encrypted DB."""
        body = orig_rsync.removeprefix("#!/usr/bin/env bash\nset -euo pipefail\n")
        # Run real rsync first, then pause if this invocation copied target_ts's state.db.age.
        script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "should_pause=0\n"
            "for arg in \"$@\"; do\n"
            f"  if [[ \"$arg\" == *\"k3s-state.db.{target_ts}.age\"* ]]; then\n"
            "    should_pause=1\n"
            "  fi\n"
            "done\n"
            + body.replace("exec ", "")
            + "if (( should_pause )); then\n"
            + f"  printf 'paused\\n' > \"{paused_marker}\"\n"
            + f"  while [[ ! -f \"{release_gate}\" ]]; do sleep 0.05; done\n"
            + "fi\n"
        )
        _make_executable(rsync_shim, script)

    def test_overlapping_backup_same_dest_fails_closed_and_preserves_active_stage_inf7(self):
        """INF-7 regression (same destination): overlapping Run B fails closed on the
        exclusive writer lock without touching Run A's in-flight remote staging dir."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            h = self._build_k3s_harness(root)

            ts1 = "20261126T010000Z"
            ts_a = "20261126T020000Z"
            ts_b = "20261126T020500Z"

            db1 = root / "state1.db"
            _create_k3s_db(db1, with_kine=True, rows=2)
            r1 = self._run_k3s_backup(h, db1, ts1)
            self.assertEqual(r1.returncode, 0, h["log_file"].read_text(encoding="utf-8"))

            rsync_shim = h["shims"] / "rsync"
            orig_rsync = rsync_shim.read_text(encoding="utf-8")
            paused_marker = root / "run-a.paused"
            release_gate = root / "run-a.release"
            self._install_pause_on_db_rsync(rsync_shim, orig_rsync, ts_a, paused_marker, release_gate)

            db_a = root / "stateA.db"
            _create_k3s_db(db_a, with_kine=True, rows=5)
            env_a = self._build_k3s_env(h, db_a, ts_a)
            proc_a = subprocess.Popen(
                ["bash", str(K3S_BACKUP)],
                env=env_a,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 15.0
                while not paused_marker.exists() and time.monotonic() < deadline:
                    if proc_a.poll() is not None:
                        break
                    time.sleep(0.05)
                self.assertTrue(paused_marker.exists(), f"Run A did not reach pause gate; log={h['log_file'].read_text(encoding='utf-8')}")

                # Verify Run A holds the local writer lock and has an active remote stage with lease.
                self.assertTrue((h["dest"] / ".k3s-backup.lock" / "owner").is_file())
                active_stages = list(h["nas_dest"].glob(f".staging.{ts_a}.*"))
                self.assertEqual(len(active_stages), 1)
                self.assertTrue((active_stages[0] / ".active_stage").is_file())
                self.assertTrue((active_stages[0] / f"k3s-state.db.{ts_a}.age").is_file())

                # Launch overlapping Run B against the SAME local + NAS destination.
                db_b = root / "stateB.db"
                _create_k3s_db(db_b, with_kine=True, rows=8)
                res_b = self._run_k3s_backup(h, db_b, ts_b)
                self.assertEqual(res_b.returncode, 75, f"expected lock contention exit 75, got {res_b.returncode}: {res_b.stderr}")
                self.assertIn("local writer lock", res_b.stderr)

                # Run A's active remote stage and lock must still be completely intact!
                self.assertTrue(active_stages[0].is_dir(), "Run B must never delete Run A's active staging dir")
                self.assertTrue((active_stages[0] / f"k3s-state.db.{ts_a}.age").is_file())
                self.assertTrue((h["dest"] / ".k3s-backup.lock" / "owner").is_file())

                # Resume Run A and confirm it completes and publishes cleanly.
                release_gate.write_text("go\n", encoding="utf-8")
                out_a, err_a = proc_a.communicate(timeout=20)
                self.assertEqual(proc_a.returncode, 0, f"Run A failed after resume: {err_a}\n{h['log_file'].read_text(encoding='utf-8')}")
            finally:
                release_gate.write_text("go\n", encoding="utf-8")
                if proc_a.poll() is None:
                    proc_a.terminate()
                    proc_a.wait(timeout=10)

            self.assertFalse((h["dest"] / ".k3s-backup.lock").exists())
            self.assertEqual(list(h["nas_dest"].glob(".staging.*")), [])
            self._restore_and_assert(h["nas_dest"], ts1, h["identity"], root / "restore-1", 2)
            self._restore_and_assert(h["nas_dest"], ts_a, h["identity"], root / "restore-a", 5)

    def test_uncoordinated_concurrent_nas_writer_preserves_active_stage_and_reaps_expired_stage_inf7(self):
        """INF-7 regression (cross-host / separate local dests sharing the same NAS):
        when Run A pauses after DB upload to remote staging and Run B finishes and prunes
        the same NAS destination, Run B must preserve Run A's active staging directory,
        reap only truly expired stale stages, and allow Run A to resume and publish cleanly."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            h = self._build_k3s_harness(root)

            ts1 = "20261126T010000Z"
            ts_a = "20261126T020000Z"
            ts_b = "20261126T020500Z"

            dest_a = root / "local-a"
            dest_b = root / "local-b"
            log_a = root / "k3s-a.log"
            log_b = root / "k3s-b.log"

            # Seed initial complete generation #1 on NAS.
            db1 = root / "state1.db"
            _create_k3s_db(db1, with_kine=True, rows=3)
            r1 = self._run_k3s_backup(
                h,
                db1,
                ts1,
                extra_env={"K3S_BACKUP_DEST": str(dest_a), "K3S_BACKUP_LOG": str(log_a), "K3S_BACKUP_KEEP_NAS": "3"},
            )
            self.assertEqual(r1.returncode, 0, log_a.read_text(encoding="utf-8"))

            # Plant a truly stale/expired remote staging dir (2 hours old, dead PID) on NAS.
            expired_stage = h["nas_dest"] / ".staging.20261125T230000Z.expired"
            expired_stage.mkdir(mode=0o700)
            old_epoch = int(time.time()) - 7200
            expired_lease = expired_stage / ".active_stage"
            expired_lease.write_text(
                f"ts=20261125T230000Z\npid=999999\nowner_host=other-host\nstage_host=other-host\n"
                f"created_epoch={old_epoch}\nupdated_epoch={old_epoch}\n",
                encoding="utf-8",
            )
            expired_part = expired_stage / "partial.age"
            expired_part.write_text("stale-partial\n", encoding="utf-8")
            for p in (expired_lease, expired_part, expired_stage):
                os.utime(p, (old_epoch, old_epoch))

            # Pause Run A right after its encrypted DB reaches NAS staging.
            rsync_shim = h["shims"] / "rsync"
            orig_rsync = rsync_shim.read_text(encoding="utf-8")
            paused_marker = root / "run-a.paused"
            release_gate = root / "run-a.release"
            self._install_pause_on_db_rsync(rsync_shim, orig_rsync, ts_a, paused_marker, release_gate)

            db_a = root / "stateA.db"
            _create_k3s_db(db_a, with_kine=True, rows=5)
            env_a = self._build_k3s_env(
                h,
                db_a,
                ts_a,
                extra_env={"K3S_BACKUP_DEST": str(dest_a), "K3S_BACKUP_LOG": str(log_a), "K3S_BACKUP_KEEP_NAS": "3"},
            )
            proc_a = subprocess.Popen(
                ["bash", str(K3S_BACKUP)],
                env=env_a,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.monotonic() + 15.0
                while not paused_marker.exists() and time.monotonic() < deadline:
                    if proc_a.poll() is not None:
                        break
                    time.sleep(0.05)
                self.assertTrue(paused_marker.exists(), f"Run A did not pause; log={log_a.read_text(encoding='utf-8')}")

                active_stages = list(h["nas_dest"].glob(f".staging.{ts_a}.*"))
                self.assertEqual(len(active_stages), 1)
                run_a_stage = active_stages[0]
                self.assertTrue((run_a_stage / f"k3s-state.db.{ts_a}.age").is_file())
                self.assertTrue((run_a_stage / ".active_stage").is_file())

                # Run B completes end-to-end against the SAME NAS destination from a separate local dest.
                db_b = root / "stateB.db"
                _create_k3s_db(db_b, with_kine=True, rows=7)
                res_b = self._run_k3s_backup(
                    h,
                    db_b,
                    ts_b,
                    extra_env={"K3S_BACKUP_DEST": str(dest_b), "K3S_BACKUP_LOG": str(log_b), "K3S_BACKUP_KEEP_NAS": "3"},
                )
                self.assertEqual(res_b.returncode, 0, f"Run B failed: {res_b.stderr}\n{log_b.read_text(encoding='utf-8')}")

                # Before Run A resumes: expired stage MUST be reaped, Run A's active stage MUST survive untouched!
                self.assertFalse(expired_stage.exists(), "expired stale staging dir must be reaped")
                self.assertTrue(run_a_stage.is_dir(), "Run B must NEVER delete Run A's active remote staging dir")
                self.assertTrue((run_a_stage / f"k3s-state.db.{ts_a}.age").is_file())
                self.assertTrue((run_a_stage / ".active_stage").is_file())

                # Resume Run A and verify it promotes and succeeds cleanly too!
                release_gate.write_text("go\n", encoding="utf-8")
                out_a, err_a = proc_a.communicate(timeout=20)
                self.assertEqual(proc_a.returncode, 0, f"Run A failed after resume: {err_a}\n{log_a.read_text(encoding='utf-8')}")
            finally:
                release_gate.write_text("go\n", encoding="utf-8")
                if proc_a.poll() is None:
                    proc_a.terminate()
                    proc_a.wait(timeout=10)

            self.assertEqual(list(h["nas_dest"].glob(".staging.*")), [])
            self.assertFalse((h["nas_dest"] / ".k3s-backup.lock").exists())
            # All 3 generations (ts1, ts_b, ts_a) must be complete and independently restorable!
            self._restore_and_assert(h["nas_dest"], ts1, h["identity"], root / "restore-1", 3)
            self._restore_and_assert(h["nas_dest"], ts_b, h["identity"], root / "restore-b", 7)
            self._restore_and_assert(h["nas_dest"], ts_a, h["identity"], root / "restore-a", 5)

    def test_active_stage_grace_window_stale_lock_reclaim_and_serialized_wait_inf7(self):
        """INF-7 edge cases:
        1) Fresh remote-owned .staging.* (foreign host, non-local PID) is protected within
           K3S_STALE_STAGE_MAX_AGE_SECS and reaped once past it;
        2) Dead-PID local .k3s-backup.lock is automatically reclaimed;
        3) K3S_BACKUP_LOCK_WAIT_SECS serializes two overlapping local runs cleanly."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            h = self._build_k3s_harness(root)

            # Seed initial generation.
            ts1 = "20261126T010000Z"
            db1 = root / "state1.db"
            _create_k3s_db(db1, with_kine=True, rows=2)
            r1 = self._run_k3s_backup(h, db1, ts1)
            self.assertEqual(r1.returncode, 0, h["log_file"].read_text(encoding="utf-8"))

            # 1. Plant a fresh foreign-host stage and an expired foreign-host stage in both local and NAS.
            now_ep = int(time.time())
            old_ep = now_ep - 7200
            fresh_stages = []
            old_stages = []
            for base_dir in (h["dest"], h["nas_dest"]):
                fresh = base_dir / ".staging.20261126T015500Z.foreignfresh"
                fresh.mkdir(mode=0o700)
                (fresh / ".active_stage").write_text(
                    f"ts=20261126T015500Z\npid=999999\nowner_host=peer-node\nstage_host=nas-node\n"
                    f"created_epoch={now_ep}\nupdated_epoch={now_ep}\n",
                    encoding="utf-8",
                )
                fresh_stages.append(fresh)

                expired = base_dir / ".staging.20261125T200000Z.foreignold"
                expired.mkdir(mode=0o700)
                exp_lease = expired / ".active_stage"
                exp_lease.write_text(
                    f"ts=20261125T200000Z\npid=999999\nowner_host=peer-node\nstage_host=nas-node\n"
                    f"created_epoch={old_ep}\nupdated_epoch={old_ep}\n",
                    encoding="utf-8",
                )
                os.utime(exp_lease, (old_ep, old_ep))
                os.utime(expired, (old_ep, old_ep))
                old_stages.append(expired)

            # 2. Plant a crashed same-host lock with a guaranteed-dead PID.
            dead_proc = subprocess.Popen(["python3", "-c", "pass"])
            dead_pid = dead_proc.pid
            dead_proc.wait(timeout=5)
            local_host = subprocess.run(["hostname"], capture_output=True, text=True, check=True).stdout.strip()
            stale_lock = h["dest"] / ".k3s-backup.lock"
            stale_lock.mkdir(mode=0o700)
            (stale_lock / "owner").write_text(
                f"token=crashed.1\nts=20261126T013000Z\npid={dead_pid}\n"
                f"owner_host={local_host}\nlock_host={local_host}\ncreated_epoch={now_ep}\n",
                encoding="utf-8",
            )

            ts2 = "20261126T020000Z"
            db2 = root / "state2.db"
            _create_k3s_db(db2, with_kine=True, rows=4)
            r2 = self._run_k3s_backup(h, db2, ts2, extra_env={"K3S_STALE_STAGE_MAX_AGE_SECS": "3600"})
            self.assertEqual(r2.returncode, 0, f"dead-PID lock reclaim failed: {r2.stderr}\n{h['log_file'].read_text(encoding='utf-8')}")
            self.assertFalse(stale_lock.exists())

            # Fresh foreign stages MUST survive; expired foreign stages MUST be reaped.
            for fresh in fresh_stages:
                self.assertTrue(fresh.is_dir(), f"fresh stage {fresh} must be preserved within grace window")
            for expired in old_stages:
                self.assertFalse(expired.exists(), f"expired stage {expired} must be reaped")

            # Once aged past K3S_STALE_STAGE_MAX_AGE_SECS=2, the foreign stage IS reaped.
            aged_ep = int(time.time()) - 10
            for fresh in fresh_stages:
                lease = fresh / ".active_stage"
                lease.write_text(
                    f"ts=20261126T015500Z\npid=999999\nowner_host=peer-node\nstage_host=nas-node\n"
                    f"created_epoch={aged_ep}\nupdated_epoch={aged_ep}\n",
                    encoding="utf-8",
                )
                os.utime(lease, (aged_ep, aged_ep))
                os.utime(fresh, (aged_ep, aged_ep))

            ts3 = "20261126T030000Z"
            db3 = root / "state3.db"
            _create_k3s_db(db3, with_kine=True, rows=6)
            r3 = self._run_k3s_backup(h, db3, ts3, extra_env={"K3S_STALE_STAGE_MAX_AGE_SECS": "2"})
            self.assertEqual(r3.returncode, 0, h["log_file"].read_text(encoding="utf-8"))
            for fresh in fresh_stages:
                self.assertFalse(fresh.exists(), f"aged stage {fresh} should be reaped when past max age")

            # 3. Verify bounded serialization wait (K3S_BACKUP_LOCK_WAIT_SECS=15) on same dest.
            ts_s1 = "20261126T040000Z"
            ts_s2 = "20261126T040500Z"
            rsync_shim = h["shims"] / "rsync"
            orig_rsync = rsync_shim.read_text(encoding="utf-8")
            paused_marker = root / "serial.paused"
            release_gate = root / "serial.release"
            self._install_pause_on_db_rsync(rsync_shim, orig_rsync, ts_s1, paused_marker, release_gate)

            db_s1 = root / "stateS1.db"
            db_s2 = root / "stateS2.db"
            _create_k3s_db(db_s1, with_kine=True, rows=8)
            _create_k3s_db(db_s2, with_kine=True, rows=10)

            p1 = subprocess.Popen(
                ["bash", str(K3S_BACKUP)],
                env=self._build_k3s_env(h, db_s1, ts_s1),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            p2 = None
            try:
                deadline = time.monotonic() + 15.0
                while not paused_marker.exists() and time.monotonic() < deadline:
                    if p1.poll() is not None:
                        break
                    time.sleep(0.05)
                self.assertTrue(paused_marker.exists())

                p2 = subprocess.Popen(
                    ["bash", str(K3S_BACKUP)],
                    env=self._build_k3s_env(h, db_s2, ts_s2, extra_env={"K3S_BACKUP_LOCK_WAIT_SECS": "15"}),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                time.sleep(0.5)
                self.assertIsNone(p2.poll(), "waiting Run B should still be waiting while Run A holds lock")

                release_gate.write_text("go\n", encoding="utf-8")
                _, err1 = p1.communicate(timeout=20)
                _, err2 = p2.communicate(timeout=20)
                self.assertEqual(p1.returncode, 0, err1)
                self.assertEqual(p2.returncode, 0, err2)
            finally:
                release_gate.write_text("go\n", encoding="utf-8")
                for proc in (p1, p2):
                    if proc is not None and proc.poll() is None:
                        proc.terminate()
                        proc.wait(timeout=10)

            self._restore_and_assert(h["nas_dest"], ts_s1, h["identity"], root / "restore-s1", 8)
            self._restore_and_assert(h["nas_dest"], ts_s2, h["identity"], root / "restore-s2", 10)


class VersionedBackupGenerationTests(unittest.TestCase):
    def _build_remote_shims(self, root: Path, spark_a_home: Path, spark_b_home: Path) -> Path:
        shims = root / "shims"
        shims.mkdir()
        real_rsync = shutil.which("rsync")
        assert real_rsync is not None

        # SSH shim maps user@100.64.0.1 -> spark_a_home and user@100.64.0.2 -> spark_b_home.
        _make_executable(
            shims / "ssh",
            f"#!/usr/bin/env bash\n"
            f"set -euo pipefail\n"
            f"target=\"$1\"; shift\n"
            f"case \"$target\" in\n"
            f"  user@100.64.0.1) REMOTE_HOME=\"{spark_a_home}\" ;;\n"
            f"  user@100.64.0.2) REMOTE_HOME=\"{spark_b_home}\" ;;\n"
            f"  *) echo \"unknown host: $target\" >&2; exit 2 ;;\n"
            f"esac\n"
            f"HOME=\"$REMOTE_HOME\" exec /bin/sh -c \"$*\"\n",
        )

        # SCP shim translates remote host:~/... into local spark home path.
        _make_executable(
            shims / "scp",
            f"#!/usr/bin/env bash\n"
            f"set -euo pipefail\n"
            f"args=()\n"
            f"for a in \"$@\"; do\n"
            f"  [[ \"$a\" == \"-q\" ]] && continue\n"
            f"  case \"$a\" in\n"
            f"    user@100.64.0.1:~/*) args+=(\"{spark_a_home}/${{a#user@100.64.0.1:~/}}\") ;;\n"
            f"    user@100.64.0.2:~/*) args+=(\"{spark_b_home}/${{a#user@100.64.0.2:~/}}\") ;;\n"
            f"    *) args+=(\"$a\") ;;\n"
            f"  esac\n"
            f"done\n"
            f"exec cp \"${{args[@]}}\"\n",
        )

        # rsync shim translates host:~/... into local spark home path and invokes real rsync.
        _make_executable(
            shims / "rsync",
            f"#!/usr/bin/env bash\n"
            f"set -euo pipefail\n"
            f"args=()\n"
            f"for a in \"$@\"; do\n"
            f"  case \"$a\" in\n"
            f"    user@100.64.0.1:~/*) args+=(\"{spark_a_home}/${{a#user@100.64.0.1:~/}}\") ;;\n"
            f"    user@100.64.0.2:~/*) args+=(\"{spark_b_home}/${{a#user@100.64.0.2:~/}}\") ;;\n"
            f"    *) args+=(\"$a\") ;;\n"
            f"  esac\n"
            f"done\n"
            f"exec {real_rsync} \"${{args[@]}}\"\n",
        )
        return shims

    def test_source_deletion_preserves_prior_restorable_generation_everywhere(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            studio_home = root / "studio"
            spark_a_home = root / "spark-a"
            spark_b_home = root / "spark-b"
            for d in (
                studio_home / ".openclaw" / "workspace",
                studio_home / "alfred-otel",
                spark_a_home / "alfred-rag",
                spark_b_home / "alfred-voice",
            ):
                d.mkdir(parents=True)

            # Create initial source data on all 3 nodes.
            studio_file = studio_home / "alfred-otel" / "critical.yaml"
            studio_file.write_text("service: telemetry-v1\n", encoding="utf-8")
            (studio_home / ".openclaw" / "openclaw.json").write_text('{"v":1}\n', encoding="utf-8")
            rag_file = spark_a_home / "alfred-rag" / "important-corpus.txt"
            rag_file.write_text("do-not-lose-me\n", encoding="utf-8")
            voice_file = spark_b_home / "alfred-voice" / "voice-config.json"
            voice_file.write_text('{"voice":"ok"}\n', encoding="utf-8")

            shims = self._build_remote_shims(root, spark_a_home, spark_b_home)

            def run_backup(ts: str) -> subprocess.CompletedProcess[str]:
                env = {
                    "PATH": f"{shims}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                    "HOME": str(studio_home),
                    "BACKUP_DIR": "alfred-backups",
                    "BACKUP_TIMESTAMP": ts,
                    "BACKUP_RETENTION_COUNT": "4",
                    "SPARK_A_HOST": "user@100.64.0.1",
                    "SPARK_B_HOST": "user@100.64.0.2",
                }
                return subprocess.run(
                    ["bash", str(ALFRED_BACKUP)],
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )

            # Generation 1: all files present.
            r1 = run_backup("20261126-010000")
            self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)

            for base in (studio_home, spark_a_home, spark_b_home):
                gen1 = base / "alfred-backups" / "snapshots" / "20261126-010000"
                self.assertTrue((gen1 / "alfred-rag" / "important-corpus.txt").is_file())
                self.assertTrue((gen1 / "mac-studio" / "alfred-otel" / "critical.yaml").is_file())
                self.assertTrue((gen1 / "SHA256SUMS").is_file())
                self.assertTrue((gen1 / "MANIFEST.txt").is_file())
                latest = base / "alfred-backups" / "latest"
                self.assertTrue(latest.is_symlink())
                self.assertEqual(os.readlink(latest), "snapshots/20261126-010000")

            # Now delete files from the live sources!
            rag_file.unlink()
            studio_file.unlink()

            # Generation 2: runs after deletion.
            r2 = run_backup("20261126-020000")
            self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)

            for base in (studio_home, spark_a_home, spark_b_home):
                gen1 = base / "alfred-backups" / "snapshots" / "20261126-010000"
                gen2 = base / "alfred-backups" / "snapshots" / "20261126-020000"
                # Latest points to gen2 (without deleted files)...
                self.assertEqual(os.readlink(base / "alfred-backups" / "latest"), "snapshots/20261126-020000")
                self.assertFalse((gen2 / "alfred-rag" / "important-corpus.txt").exists())
                # ...while gen1 remains completely intact and restorable on ALL destinations!
                self.assertEqual(
                    (gen1 / "alfred-rag" / "important-corpus.txt").read_text(encoding="utf-8"),
                    "do-not-lose-me\n",
                )
                self.assertEqual(
                    (gen1 / "mac-studio" / "alfred-otel" / "critical.yaml").read_text(encoding="utf-8"),
                    "service: telemetry-v1\n",
                )

    def test_retention_below_two_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": tmp,
                "BACKUP_RETENTION_COUNT": "1",
                "SPARK_A_HOST": "user@100.64.0.1",
                "SPARK_B_HOST": "user@100.64.0.2",
            }
            proc = subprocess.run(
                ["bash", str(ALFRED_BACKUP), "--dry-run"],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("BACKUP_RETENTION_COUNT", proc.stderr)


class ConfigBackupSecretGuardTests(unittest.TestCase):
    def _populate_synthetic_home(self, home: Path) -> Path:
        """Create the minimal source tree expected by scripts/config-backup.sh."""
        dirs = [
            home / ".hermes" / "skills",
            home / "exitmgr-app" / "exitmgr",
            home / "exitmgr-app" / "tests",
            home / "exitmgr-app" / "data",
            home / "pipeline-automation",
            home / "Library" / "LaunchAgents",
            home / "longcall-manager",
            home / "scripts",
            home / "gordon-gauntlet" / "batteries",
        ]
        for d in dirs:
            d.mkdir(parents=True, exist_ok=True)

        (home / ".hermes" / "SOUL.md").write_text("# Soul\n", encoding="utf-8")
        (home / ".hermes" / "config.yaml").write_text("model: local\napi_key: ${OPENAI_API_KEY}\n", encoding="utf-8")
        (home / "exitmgr-app" / "app.py").write_text("print('ok')\n", encoding="utf-8")
        (home / "exitmgr-app" / "config.yaml").write_text("mode: paper\n", encoding="utf-8")
        (home / "exitmgr-app" / "README.md").write_text("# exitmgr\n", encoding="utf-8")
        for f in ("m3_serve.py", "m3_serve_batched.py", "m3_batch_core.py", "m3_lan_proxy.py", "machine_resource_lease.py"):
            (home / f).write_text("# module\n", encoding="utf-8")
        for f in (
            "build_gate_promote_abliterated_m3.sh",
            "eval_and_score.sh",
            "evaluate_m3_supervised.sh",
            "fuse_promote_m3.sh",
            "launch_bound_training.sh",
            "lib_pipeline.sh",
            "m3v2_done_watch.sh",
            "machine_resource_lease.py",
            "onready_v1.sh",
            "prepare_next_corpus.py",
            "training_run_controller.py",
        ):
            (home / "pipeline-automation" / f).write_text("#!/usr/bin/env bash\n", encoding="utf-8")
        for f in (
            "ai.alfred.m3-prod.plist",
            "ai.alfred.m3-lan-proxy.plist",
            "ai.alfred.status-api.plist",
            "ai.alfred.config-backup.plist",
            "ai.alfred.k3s-backup.plist",
        ):
            (home / "Library" / "LaunchAgents" / f).write_text(
                "<?xml version='1.0'?><plist><dict><key>Label</key><string>ai.alfred.demo</string></dict></plist>\n",
                encoding="utf-8",
            )
        (home / "gordon-gauntlet" / "run.py").write_text("print('run')\n", encoding="utf-8")
        (home / "gordon-gauntlet" / "run.sh").write_text("#!/usr/bin/env bash\n", encoding="utf-8")
        (home / "gordon-gauntlet" / "README.md").write_text("# gauntlet\n", encoding="utf-8")

        repo = home / "config-repo"
        repo.mkdir()
        subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
        subprocess.run(
            ["git", "-C", str(repo), "remote", "add", "origin", "ssh://git@example.internal/repo.git"],
            check=True,
            capture_output=True,
        )
        return repo

    def test_secret_scanner_detects_synthetic_credentials_and_redacts_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Construct synthetic fixtures dynamically so repo source holds zero secret literals.
            synth_sk = "sk-" + "proj-" + "SyntheticTokenValue0123456789ABCDEF"
            synth_key = "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nAAAA\n"
            synth_plist_tok = "RealLookingBearerValue9876543210XYZ"

            bad_yaml = root / "config.yaml"
            bad_yaml.write_text(f"provider_token: {synth_sk}\n", encoding="utf-8")

            bad_key = root / "notes.txt"
            bad_key.write_text(synth_key, encoding="utf-8")

            bad_plist = root / "agent.plist"
            bad_plist.write_text(
                "".join([
                    "<plist><dict>",
                    "<key>", "API_TOKEN", "</key>",
                    "<string>", synth_plist_tok, "</string>",
                    "</dict></plist>\n",
                ]),
                encoding="utf-8",
            )

            good_yaml = root / "clean.yaml"
            good_yaml.write_text(
                "api_key: ${API_KEY}\n"
                "token_file: /etc/service/token\n"
                "password: CHANGEME\n"
                "example_secret: <your-secret-here>\n",
                encoding="utf-8",
            )

            for bad in (bad_yaml, bad_key, bad_plist):
                proc = subprocess.run(
                    ["python3", str(SECRET_SCANNER), "--paths", str(bad)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 1, f"expected {bad.name} to be blocked")
                self.assertIn("BLOCKED", proc.stderr)
                # Scanner must NEVER echo the raw secret back to logs.
                self.assertNotIn(synth_sk, proc.stderr)
                self.assertNotIn(synth_plist_tok, proc.stderr)

            clean = subprocess.run(
                ["python3", str(SECRET_SCANNER), "--paths", str(good_yaml)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(clean.returncode, 0, clean.stderr)

    def test_config_backup_blocks_inline_plist_secret_before_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            repo = self._populate_synthetic_home(home)

            # Inject synthetic inline credential into a backed-up LaunchAgent plist.
            synth_secret = "SyntheticLaunchdSecretToken9876543210"
            (home / "Library" / "LaunchAgents" / "ai.alfred.status-api.plist").write_text(
                "".join([
                    "<plist><dict>",
                    "<key>", "ALFRED_STATUS_API_TOKEN", "</key>",
                    "<string>", synth_secret, "</string>",
                    "</dict></plist>\n",
                ]),
                encoding="utf-8",
            )

            env = os.environ.copy()
            env.update({"HOME": str(home), "NOPUSH": "1"})
            proc = subprocess.run(
                ["bash", str(CONFIG_BACKUP)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )

            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("BLOCKED", proc.stderr)
            self.assertNotIn(synth_secret, proc.stderr)
            # Ensure no commit was created.
            rev = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", "--verify", "HEAD"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(rev.returncode, 0, "blocked run must not create a commit")

    def test_config_backup_commits_clean_snapshot_and_blocks_tainted_pending_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            repo = self._populate_synthetic_home(home)

            # Clean snapshot with NOPUSH=1 succeeds and commits.
            env = os.environ.copy()
            env.update({"HOME": str(home), "NOPUSH": "1"})
            ok = subprocess.run(
                ["bash", str(CONFIG_BACKUP)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            self.assertIn("committed (NOPUSH=1", ok.stdout)

            # Manually create an unpushed commit with a synthetic token, then restore clean worktree.
            synth_tok = "ghp_" + "SyntheticPendingCommitToken0123456789"
            leaked = repo / "leaked.txt"
            leaked.write_text(f"token={synth_tok}\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "leaked.txt"], check=True)
            subprocess.run(
                [
                    "git", "-C", str(repo),
                    "-c", "user.email=test@localhost",
                    "-c", "user.name=test",
                    "commit", "-q", "-m", "tainted unpushed commit",
                ],
                check=True,
            )
            # Remove the file in HEAD so staged/tracked checks pass, leaving tainted commit in pending history.
            subprocess.run(["git", "-C", str(repo), "rm", "-q", "leaked.txt"], check=True)
            subprocess.run(
                [
                    "git", "-C", str(repo),
                    "-c", "user.email=test@localhost",
                    "-c", "user.name=test",
                    "commit", "-q", "-m", "remove leaked file",
                ],
                check=True,
            )

            # Running without NOPUSH must fail during pending-commit scan BEFORE attempting git push.
            env_push = os.environ.copy()
            env_push.update({"HOME": str(home), "NOPUSH": "0"})
            blocked = subprocess.run(
                ["bash", str(CONFIG_BACKUP)],
                env=env_push,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(blocked.returncode, 0)
            self.assertIn("pending commit", blocked.stderr)
            self.assertNotIn(synth_tok, blocked.stderr)

    def test_secret_scanner_handles_binary_plist_utf16_json_and_binary_rejection_inf3(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            synth_sk = "sk-" + "proj-" + "SyntheticBinaryToken0123456789ABCDEF"
            synth_pw = "Correct Horse Battery Staple 9876"
            synth_db_pw = "SynthDbPass987654321"

            # 1. Binary Apple plist (`bplist00`) with secret must be parsed and blocked.
            bplist_bad = root / "agent-bad.plist"
            bplist_bad.write_bytes(
                plistlib.dumps(
                    {"Label": "ai.alfred.demo", "EnvironmentVariables": {"API_TOKEN": synth_sk}},
                    fmt=plistlib.FMT_BINARY,
                )
            )
            res_bplist_bad = subprocess.run(
                ["python3", str(SECRET_SCANNER), "--paths", str(bplist_bad)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_bplist_bad.returncode, 1)
            self.assertIn("BLOCKED", res_bplist_bad.stderr)
            self.assertNotIn(synth_sk, res_bplist_bad.stderr)

            # Clean binary plist with non-secret values must pass.
            bplist_ok = root / "agent-ok.plist"
            bplist_ok.write_bytes(
                plistlib.dumps(
                    {"Label": "ai.alfred.demo", "KeepAlive": True},
                    fmt=plistlib.FMT_BINARY,
                )
            )
            res_bplist_ok = subprocess.run(
                ["python3", str(SECRET_SCANNER), "--paths", str(bplist_ok)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_bplist_ok.returncode, 0, res_bplist_ok.stderr)

            # Corrupt binary plist must fail closed.
            bplist_corrupt = root / "corrupt.plist"
            bplist_corrupt.write_bytes(b"bplist00\xff\xff\x00broken")
            res_corrupt = subprocess.run(
                ["python3", str(SECRET_SCANNER), "--paths", str(bplist_corrupt)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_corrupt.returncode, 1)
            self.assertIn("corrupt-binary-plist", res_corrupt.stderr)

            # 2. UTF-16 LE/BE (with BOM and BOM-less) secret files must be decoded and blocked.
            utf16_cases = [
                ("utf16-le-bom.yaml", f"api_key: {synth_sk}\n".encode("utf-16")),
                ("utf16-be-bom.yaml", f"api_key: {synth_sk}\n".encode("utf-16-be")),
                ("utf16-le-nobom.yaml", f"api_key: {synth_sk}\n".encode("utf-16-le")),
            ]
            for name, payload in utf16_cases:
                if name == "utf16-be-bom.yaml":
                    payload = b"\xfe\xff" + payload
                f = root / name
                f.write_bytes(payload)
                res = subprocess.run(
                    ["python3", str(SECRET_SCANNER), "--paths", str(f)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res.returncode, 1, f"{name} must be blocked")
                self.assertNotIn(synth_sk, res.stderr)

            # 3. JSON unicode escapes, quoted passwords with spaces, and postgres credentialed URLs.
            escaped_json = root / "escaped.json"
            escaped_json.write_text(
                '{"nested": {"note": "\\u0073\\u006b-proj-SyntheticJsonEscaped0123456789"}}\n',
                encoding="utf-8",
            )
            res_json = subprocess.run(
                ["python3", str(SECRET_SCANNER), "--paths", str(escaped_json)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_json.returncode, 1)
            self.assertNotIn("SyntheticJsonEscaped", res_json.stderr)

            spaced_pw = root / "spaced.yaml"
            spaced_pw.write_text(f'db_password: "{synth_pw}"\n', encoding="utf-8")
            res_pw = subprocess.run(
                ["python3", str(SECRET_SCANNER), "--paths", str(spaced_pw)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_pw.returncode, 1)
            self.assertNotIn(synth_pw, res_pw.stderr)

            pg_url = root / "db.env"
            pg_url.write_text(
                "DATABASE_URL=" + "postgres://" + "admin:" + synth_db_pw + "@10.0.0.5:5432/app\n",
                encoding="utf-8",
            )
            res_pg = subprocess.run(
                ["python3", str(SECRET_SCANNER), "--paths", str(pg_url)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_pg.returncode, 1)
            self.assertIn("credentialed-url", res_pg.stderr)
            self.assertNotIn(synth_db_pw, res_pg.stderr)

            # 4. Unsupported opaque binary blobs & NUL-prefix evasion must fail closed.
            opaque_bin = root / "blob.png"
            opaque_bin.write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe")
            res_bin = subprocess.run(
                ["python3", str(SECRET_SCANNER), "--paths", str(opaque_bin)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_bin.returncode, 1)
            self.assertIn("unsupported-binary", res_bin.stderr)

            # Explicit extension allowlist permits clean binary but still catches embedded tokens.
            res_allow_ok = subprocess.run(
                ["python3", str(SECRET_SCANNER), "--allow-binary-ext", ".png", "--paths", str(opaque_bin)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_allow_ok.returncode, 0, res_allow_ok.stderr)

            nul_evasion = root / "evasion.png"
            nul_evasion.write_bytes(b"\x00\x00\x00" + synth_sk.encode("ascii"))
            res_evasion = subprocess.run(
                ["python3", str(SECRET_SCANNER), "--allow-binary-ext", ".png", "--paths", str(nul_evasion)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_evasion.returncode, 1)
            self.assertIn("binary-embedded:provider-sk-token", res_evasion.stderr)
            self.assertNotIn(synth_sk, res_evasion.stderr)

    def test_secret_scanner_fails_closed_on_unreadable_missing_symlinks_and_corrupt_git_blobs_inf3(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # 1. Missing --paths target must fail closed (exit 2).
            missing_res = subprocess.run(
                ["python3", str(SECRET_SCANNER), "--paths", str(root / "does-not-exist.yaml")],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(missing_res.returncode, 2)

            # 2. Broken symlink must fail closed (exit 2).
            broken_link = root / "broken.yaml"
            broken_link.symlink_to(root / "missing-target.yaml")
            broken_res = subprocess.run(
                ["python3", str(SECRET_SCANNER), "--paths", str(broken_link)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(broken_res.returncode, 2)

            # 3. Symlinked directory inside scanned dir must fail closed (exit 1).
            scan_dir = root / "scan-tree"
            scan_dir.mkdir()
            ext_dir = root / "external-dir"
            ext_dir.mkdir()
            (ext_dir / "note.txt").write_text("hello\n", encoding="utf-8")
            (scan_dir / "linked-dir").symlink_to(ext_dir)
            dir_link_res = subprocess.run(
                ["python3", str(SECRET_SCANNER), "--paths", str(scan_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(dir_link_res.returncode, 1)
            self.assertIn("symlink-directory-unscanned", dir_link_res.stderr)

            # 4. --reject-symlinks rejects even a valid symlink to a clean file.
            clean_file = root / "clean.txt"
            clean_file.write_text("ok: true\n", encoding="utf-8")
            valid_link = root / "valid-link.txt"
            valid_link.symlink_to(clean_file)
            reject_link_res = subprocess.run(
                ["python3", str(SECRET_SCANNER), "--reject-symlinks", "--paths", str(valid_link)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(reject_link_res.returncode, 1)
            self.assertIn("symlink-rejected", reject_link_res.stderr)

            # 5. Unreadable file (chmod 000) must fail closed (skip only if running as root).
            if os.geteuid() != 0:
                unreadable = root / "unreadable.yaml"
                unreadable.write_text("ok: true\n", encoding="utf-8")
                unreadable.chmod(0o000)
                try:
                    unreadable_res = subprocess.run(
                        ["python3", str(SECRET_SCANNER), "--paths", str(unreadable)],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(unreadable_res.returncode, 2)
                finally:
                    unreadable.chmod(0o600)

            # 6. Unreadable/corrupt Git blob lookup must fail closed (never silently ignored).
            repo = root / "corrupt-git-repo"
            repo.mkdir()
            subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
            tracked_file = repo / "config.yaml"
            tracked_file.write_text("safe: true\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "config.yaml"], check=True, capture_output=True)
            oid = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", ":config.yaml"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            subprocess.run(
                [
                    "git", "-C", str(repo),
                    "-c", "user.email=test@localhost",
                    "-c", "user.name=test",
                    "commit", "-q", "-m", "initial",
                ],
                check=True,
            )
            # Remove the loose object file so git cat-file blob fails.
            obj_path = repo / ".git" / "objects" / oid[:2] / oid[2:]
            self.assertTrue(obj_path.is_file())
            obj_path.chmod(0o600)
            obj_path.unlink()

            for flag in ("--tracked", "--pending-commits"):
                res_git = subprocess.run(
                    ["python3", str(SECRET_SCANNER), flag, str(repo)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(res_git.returncode, 2, f"{flag} must fail closed on missing git blob")
                self.assertIn("failed to read git blob", res_git.stderr)

    def test_config_backup_blocks_unsupported_binary_and_symlink_artifacts_inf3(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            repo = self._populate_synthetic_home(home)
            env = os.environ.copy()
            env.update({"HOME": str(home), "NOPUSH": "1"})

            # 1. Opaque binary file in a synced data directory must be blocked before commit.
            opaque = home / "exitmgr-app" / "data" / "opaque.dat"
            opaque.write_bytes(b"\x00\x01\x02\xffopaque-binary-data")
            blocked_bin = subprocess.run(
                ["bash", str(CONFIG_BACKUP)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(blocked_bin.returncode, 0)
            self.assertIn("unsupported-binary", blocked_bin.stderr)
            opaque.unlink()

            # 2. Symlink inside a synced directory must be blocked before commit.
            clean_target = home / "scripts" / "real.sh"
            clean_target.write_text("#!/usr/bin/env bash\necho ok\n", encoding="utf-8")
            (home / "scripts" / "linked.sh").symlink_to(clean_target)
            blocked_link = subprocess.run(
                ["bash", str(CONFIG_BACKUP)],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(blocked_link.returncode, 0)
            self.assertIn("symlink-rejected", blocked_link.stderr)
            # Confirm no commit was created by either blocked run.
            rev = subprocess.run(
                ["git", "-C", str(repo), "rev-parse", "--verify", "HEAD"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(rev.returncode, 0)


class MonitoringInstallerPolicyTests(unittest.TestCase):
    def test_no_wildcard_listeners_and_digests_are_pinned_in_installer(self):
        text = SETUP_MONITORING.read_text(encoding="utf-8")
        self.assertNotIn("--web.listen-address=:9100", text)
        self.assertNotIn("-p 9400:9400", text)
        self.assertIn("--web.listen-address=${BIND_IP}:9100", text)
        self.assertIn('-p "${BIND_IP}:9400:9400"', text)
        self.assertIn("sha256sum -c -", text)
        self.assertIn("@sha256:", text)

    def test_check_policy_accepts_private_ips_and_rejects_wildcard_or_public(self):
        base_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "SPARK_A_HOST": "user@100.64.0.1",
            "SPARK_B_HOST": "user@100.64.0.2",
            "STUDIO_HOST": "user@100.64.0.3",
            "SPARK_A_IP": "100.64.0.1",
            "SPARK_B_IP": "10.0.0.2",
            "STUDIO_IP": "127.0.0.1",
        }
        ok = subprocess.run(
            ["bash", str(SETUP_MONITORING), "--check-policy"],
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("policy_status=ok", ok.stdout)

        for bad_ip in ("0.0.0.0", "::", "*", "8.8.8.8", "100.128.0.1"):
            bad_env = dict(base_env, SPARK_A_IP=bad_ip)
            res = subprocess.run(
                ["bash", str(SETUP_MONITORING), "--check-policy"],
                env=bad_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res.returncode, 0, f"expected {bad_ip} to be rejected")

        unpinned_env = dict(base_env, DCGM_IMAGE="nvcr.io/nvidia/k8s/dcgm-exporter:latest")
        res_img = subprocess.run(
            ["bash", str(SETUP_MONITORING), "--check-policy"],
            env=unpinned_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(res_img.returncode, 0)
        self.assertIn("@sha256", res_img.stderr)

    def test_socket_scope_postcondition_validators(self):
        def run_validator(fn: str, args: str, stdin_text: str) -> subprocess.CompletedProcess[str]:
            cmd = f'SETUP_MONITORING_LIB_ONLY=1 source "{SETUP_MONITORING}" && {fn} {args}'
            return subprocess.run(
                ["bash", "-c", cmd],
                input=stdin_text,
                capture_output=True,
                text=True,
                check=False,
            )

        # Linux ss good vs wildcard
        good_ss = "LISTEN 0 4096 100.64.0.1:9100 0.0.0.0:*\n"
        self.assertEqual(run_validator("verify_linux_socket_scope", "100.64.0.1 9100", good_ss).returncode, 0)

        wild_ss = "LISTEN 0 4096 0.0.0.0:9100 0.0.0.0:*\n"
        self.assertNotEqual(run_validator("verify_linux_socket_scope", "100.64.0.1 9100", wild_ss).returncode, 0)

        wild_v6 = "LISTEN 0 4096 [::]:9400 [::]:*\n"
        self.assertNotEqual(run_validator("verify_linux_socket_scope", "100.64.0.1 9400", wild_v6).returncode, 0)

        # macOS lsof good vs wildcard
        good_lsof = "node_expo 123 user 3u IPv4 0x1 0t0 TCP 100.64.0.3:9100 (LISTEN)\n"
        self.assertEqual(run_validator("verify_macos_socket_scope", "100.64.0.3 9100", good_lsof).returncode, 0)

        wild_lsof = "node_expo 123 user 3u IPv4 0x1 0t0 TCP *:9100 (LISTEN)\n"
        self.assertNotEqual(run_validator("verify_macos_socket_scope", "100.64.0.3 9100", wild_lsof).returncode, 0)


if __name__ == "__main__":
    unittest.main()
