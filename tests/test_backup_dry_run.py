#!/usr/bin/env python3
"""Regression tests proving alfred-backup.sh --dry-run has zero side effects."""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path


REPO = Path(__file__).resolve().parents[1]
BACKUP_SCRIPT = REPO / "alfred-backup.sh"


def _write_command_stub(stub_dir: Path, name: str, log_file: Path) -> None:
    stub = stub_dir / name
    stub.write_text(
        "#!/usr/bin/env bash\n"
        f'printf "%s %s\\n" "{name}" "$*" >> "{log_file}"\n'
        f'echo "UNEXPECTED INVOCATION: {name} $*" >&2\n'
        "exit 99\n",
        encoding="utf-8",
    )
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _snapshot_tree(root: Path) -> dict[str, bytes | None]:
    snapshot: dict[str, bytes | None] = {}
    for path in sorted(root.rglob("*")):
        rel = str(path.relative_to(root))
        snapshot[rel] = None if path.is_dir() else path.read_bytes()
    return snapshot


class BackupDryRunTests(unittest.TestCase):
    def _run_backup(
        self,
        args: list[str],
        home: Path,
        stub_dir: Path,
        *,
        include_hosts: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": f"{stub_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(home),
            "BACKUP_DIR": "alfred-backups",
        }
        if include_hosts:
            env["SPARK_A_HOST"] = "user@100.64.0.1"
            env["SPARK_B_HOST"] = "user@100.64.0.2"
        return subprocess.run(
            ["bash", str(BACKUP_SCRIPT), *args],
            cwd=str(REPO),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def _create_stubs(self, root: Path) -> tuple[Path, Path]:
        stub_dir = root / "stubs"
        stub_dir.mkdir()
        log_file = root / "invocations.log"
        for cmd in ("ssh", "scp", "rsync"):
            _write_command_stub(stub_dir, cmd, log_file)
        return stub_dir, log_file

    def _read_invocations(self, log_file: Path) -> list[str]:
        if not log_file.exists():
            return []
        return [
            line for line in log_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def test_shell_syntax_is_valid(self):
        proc = subprocess.run(
            ["bash", "-n", str(BACKUP_SCRIPT)],
            cwd=str(REPO),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_dry_run_empty_home_has_zero_network_calls_and_zero_local_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            home.mkdir()
            stub_dir, log_file = self._create_stubs(root)

            proc = self._run_backup(["--dry-run"], home, stub_dir)

            self.assertEqual(proc.returncode, 0, proc.stderr)
            invocations = self._read_invocations(log_file)
            self.assertEqual(
                invocations,
                [],
                f"Expected zero ssh/scp/rsync calls, saw: {invocations}",
            )
            self.assertEqual(_snapshot_tree(home), {})
            self.assertFalse((home / "alfred-backup.log").exists())
            self.assertFalse((home / "alfred-backups").exists())
            self.assertIn("[DRY RUN MODE]", proc.stdout)
            self.assertIn("Would run: ssh user@100.64.0.1", proc.stdout)
            self.assertIn("Would run: ssh user@100.64.0.2", proc.stdout)
            self.assertIn("Would run: scp -q", proc.stdout)

    def test_dry_run_with_existing_sources_never_stages_logs_or_calls_remotes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            (home / ".openclaw" / "workspace").mkdir(parents=True)
            (home / ".openclaw" / "openclaw.json").write_text(
                '{"ok": true}\n', encoding="utf-8"
            )
            (home / "alfred-otel").mkdir(parents=True)
            (home / "alfred-otel" / "collector.yaml").write_text(
                "receivers: {}\n", encoding="utf-8"
            )
            (home / "blockops-proxy.py").write_text(
                "print('proxy')\n", encoding="utf-8"
            )
            before = _snapshot_tree(home)
            stub_dir, log_file = self._create_stubs(root)

            proc = self._run_backup(["--dry-run"], home, stub_dir)

            self.assertEqual(proc.returncode, 0, proc.stderr)
            invocations = self._read_invocations(log_file)
            self.assertEqual(
                invocations,
                [],
                f"Expected zero ssh/scp/rsync calls, saw: {invocations}",
            )
            self.assertEqual(_snapshot_tree(home), before)
            self.assertFalse((home / "alfred-backup.log").exists())
            self.assertFalse((home / "alfred-backups").exists())
            self.assertIn("Would create directory:", proc.stdout)
            self.assertIn("openclaw.json", proc.stdout)
            self.assertIn("SKIP (not found):", proc.stdout)
            self.assertIn("Would write manifest:", proc.stdout)

    def test_unknown_argument_is_rejected_without_side_effects(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            home.mkdir()
            stub_dir, log_file = self._create_stubs(root)

            proc = self._run_backup(["--not-a-flag"], home, stub_dir)

            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(self._read_invocations(log_file), [])
            self.assertEqual(_snapshot_tree(home), {})


if __name__ == "__main__":
    unittest.main()
