#!/usr/bin/env python3
"""Isolated end-to-end regression tests for INF-1 through INF-5 hardening.

Covers:
  - INF-1: SQLite fail-closed backup (missing source, 0-byte source, zero-table
           empty DB, missing required k3s table/rows, gated publication/retention,
           and isolated end-to-end k3s-backup.sh -> k3s-restore.sh drill).
  - INF-2: Versioned immutable backup generations in alfred-backup.sh so source
           deletions preserve prior restorable generations on all destinations.
  - INF-3: Content-based secret-scan guard on staged blobs, tracked files, and
           pending commits in scripts/config-backup.sh.
  - INF-4: Scoped private bind policy, digest-pinned binary/container installs,
           and socket-scope postcondition verification in setup-monitoring.sh.
  - INF-5: Required environment variables (no author-specific host/IP defaults).
"""

from __future__ import annotations

import os
import shutil
import sqlite3
import stat
import subprocess
import tempfile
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

    def _run_k3s_backup(self, h: dict, db_path: Path, ts: str) -> subprocess.CompletedProcess[str]:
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
