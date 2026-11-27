#!/usr/bin/env python3
"""Content-based secret scanner for config-backup Git snapshots.

Dependency-free (Python 3 standard library only). Scans staged Git blobs,
tracked repository files, pending unpushed commits, or explicit filesystem
paths for embedded private keys, provider/API tokens, credentialed URLs, and
structured config/plist/YAML/shell secrets.

Findings NEVER print the matched credential value (redacted to rule + location).
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path
from typing import Iterable


PLACEHOLDER_RE = re.compile(
    r"^(?:"
    r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|"
    r"<[^>]+>|"
    r"\{\{[^}]+\}\}|"
    r"%\([^)]+\)s|"
    r"(?:your|my|example|sample|dummy|fake|test|placeholder|changeme|replace[_-]?me|redacted|todo|tbd|none|null|true|false|empty|unset)[A-Za-z0-9_.-]*|"
    r"\*+|x{4,}|0{8,}|"
    r"(?:/|~|\./)[A-Za-z0-9_./-]+"
    r")$",
    re.IGNORECASE,
)

# High-confidence token & private-key patterns (line-level).
HIGH_CONFIDENCE_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "private-key-header",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |AGE |ENCRYPTED )?PRIVATE KEY-----"
        ),
    ),
    (
        "age-secret-key",
        re.compile(r"\bAGE-SECRET-KEY-1[0-9A-Z]{20,}\b"),
    ),
    (
        "aws-access-key-id",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "github-token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    (
        "gitlab-token",
        re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),
    ),
    (
        "slack-token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ),
    (
        "provider-sk-token",
        re.compile(
            r"\b(?:sk-(?:ant-|proj-|or-v1-)?[A-Za-z0-9_-]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b"
        ),
    ),
    (
        "google-api-key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ),
    (
        "huggingface-token",
        re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
    ),
    (
        "tailscale-key",
        re.compile(r"\btskey-(?:auth|api)-[A-Za-z0-9_-]{16,}\b"),
    ),
    (
        "http-auth-header",
        re.compile(
            r"(?i)\bAuthorization\s*:\s*(?:Bearer|Basic)\s+([A-Za-z0-9._+/=-]{16,})"
        ),
    ),
    (
        "credentialed-url",
        re.compile(r"\bhttps?://[^/\s:@]+:([^/\s@]+)@[^\s\"']+"),
    ),
]

# Structured key/value assignment rule (YAML, JSON, .env, shell, INI).
KV_SECRET_RE = re.compile(
    r"""(?ix)
    (?:^|[\s,{])
    ["']?
    ([A-Za-z0-9_.-]*(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|
       bearer[_-]?token|bot[_-]?token|client[_-]?secret|webhook[_-]?secret|
       signing[_-]?secret|private[_-]?key|password|passwd|db[_-]?pass|
       slack[_-]?token|openai[_-]?key|anthropic[_-]?key|forgejo[_-]?token))
    ["']?
    \s*[:=]\s*
    (["']?)([^"'\s#,;}{]+)\2
    """
)

# macOS LaunchAgent plist <key>...</key><string>...</string> secret rule.
PLIST_SECRET_RE = re.compile(
    r"""(?isx)
    <key>\s*
    ([A-Za-z0-9_.-]*(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE[_-]?KEY|AUTH))
    \s*</key>\s*
    <string>\s*([^<]+?)\s*</string>
    """
)


def _is_placeholder(value: str) -> bool:
    stripped = value.strip().strip("\"'")
    if len(stripped) < 8:
        return True
    if PLACEHOLDER_RE.match(stripped):
        return True
    if stripped.startswith("$") or stripped.startswith("%"):
        return True
    if "${" in stripped or "$(" in stripped:
        return True
    lower = stripped.lower()
    if any(
        marker in lower
        for marker in ("example", "placeholder", "changeme", "replace_me", "replace-me", "redacted", "dummy")
    ):
        return True
    return False


def _looks_binary(data: bytes) -> bool:
    return b"\x00" in data[:4096]


def scan_bytes(label: str, data: bytes) -> list[str]:
    """Scan a single blob and return redacted findings."""
    if not data or _looks_binary(data):
        return []
    text = data.decode("utf-8", errors="replace")
    findings: list[str] = []

    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule_name, pattern in HIGH_CONFIDENCE_RULES:
            match = pattern.search(line)
            if not match:
                continue
            if rule_name in ("http-auth-header", "credentialed-url"):
                candidate = match.group(1)
                if _is_placeholder(candidate):
                    continue
            findings.append(f"{label}:{lineno}: {rule_name} (redacted)")

        for match in KV_SECRET_RE.finditer(line):
            key_name = match.group(1)
            val = match.group(3)
            # Ignore key names that clearly refer to paths/files rather than values.
            if re.search(r"(?:file|path|dir|env|var|name|header|label|length|bytes)$", key_name, re.I):
                continue
            if _is_placeholder(val):
                continue
            findings.append(f"{label}:{lineno}: inline-secret[{key_name}] (redacted)")

    for match in PLIST_SECRET_RE.finditer(text):
        key_name = match.group(1)
        val = match.group(2)
        if re.search(r"(?:file|path|dir|env|var|name|label)$", key_name, re.I):
            continue
        if _is_placeholder(val):
            continue
        lineno = text.count("\n", 0, match.start()) + 1
        findings.append(f"{label}:{lineno}: plist-secret[{key_name}] (redacted)")

    # Deduplicate preserving order.
    return list(dict.fromkeys(findings))


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        check=False,
    )


def scan_staged(repo: Path) -> list[str]:
    proc = _git(repo, "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z")
    if proc.returncode != 0:
        raise RuntimeError(f"git diff --cached failed: {proc.stderr.decode(errors='replace')}")
    findings: list[str] = []
    for raw_path in proc.stdout.split(b"\x00"):
        if not raw_path:
            continue
        rel = raw_path.decode("utf-8", errors="replace")
        blob = _git(repo, "show", f":{rel}")
        if blob.returncode == 0:
            findings.extend(scan_bytes(f"staged:{rel}", blob.stdout))
    return findings


def scan_tracked(repo: Path) -> list[str]:
    proc = _git(repo, "ls-files", "-z")
    if proc.returncode != 0:
        raise RuntimeError(f"git ls-files failed: {proc.stderr.decode(errors='replace')}")
    findings: list[str] = []
    for raw_path in proc.stdout.split(b"\x00"):
        if not raw_path:
            continue
        rel = raw_path.decode("utf-8", errors="replace")
        blob = _git(repo, "show", f":{rel}")
        if blob.returncode == 0:
            findings.extend(scan_bytes(f"tracked:{rel}", blob.stdout))
    return findings


def scan_pending_commits(repo: Path, remote: str, branch: str) -> list[str]:
    remote_ref = f"refs/remotes/{remote}/{branch}"
    ref_check = _git(repo, "rev-parse", "--verify", "--quiet", remote_ref)
    if ref_check.returncode == 0:
        rev_range = f"{remote}/{branch}..HEAD"
    else:
        rev_range = "HEAD"

    revs = _git(repo, "rev-list", rev_range)
    if revs.returncode != 0:
        # Empty repo with no commits yet is fine.
        if b"unknown revision" in revs.stderr or b"ambiguous argument 'HEAD'" in revs.stderr:
            return []
        raise RuntimeError(f"git rev-list failed: {revs.stderr.decode(errors='replace')}")

    findings: list[str] = []
    for raw_sha in revs.stdout.splitlines():
        sha = raw_sha.decode("ascii", errors="replace").strip()
        if not sha:
            continue
        short_sha = sha[:12]
        tree = _git(
            repo, "diff-tree", "--no-commit-id", "--name-only", "-r", "--root",
            "--diff-filter=ACMR", "-z", sha,
        )
        if tree.returncode != 0:
            raise RuntimeError(f"git diff-tree failed for {short_sha}")
        for raw_path in tree.stdout.split(b"\x00"):
            if not raw_path:
                continue
            rel = raw_path.decode("utf-8", errors="replace")
            blob = _git(repo, "show", f"{sha}:{rel}")
            if blob.returncode == 0:
                findings.extend(scan_bytes(f"commit:{short_sha}:{rel}", blob.stdout))
    return findings


def scan_paths(paths: Iterable[Path]) -> list[str]:
    findings: list[str] = []
    for target in paths:
        if target.is_dir():
            for child in sorted(target.rglob("*")):
                if ".git" in child.parts or not child.is_file():
                    continue
                findings.extend(scan_bytes(str(child), child.read_bytes()))
        elif target.is_file():
            findings.extend(scan_bytes(str(target), target.read_bytes()))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Content-based secret scanner")
    parser.add_argument("--staged", type=Path, help="Scan staged blobs in git repo")
    parser.add_argument("--tracked", type=Path, help="Scan all tracked index blobs in git repo")
    parser.add_argument(
        "--pending-commits",
        type=Path,
        help="Scan every unpushed commit in git repo",
    )
    parser.add_argument("--remote", default="origin", help="Remote name for --pending-commits")
    parser.add_argument("--branch", default="main", help="Branch name for --pending-commits")
    parser.add_argument("--paths", nargs="*", type=Path, help="Scan filesystem files/directories")
    args = parser.parse_args(argv)

    if not any([args.staged, args.tracked, args.pending_commits, args.paths]):
        parser.error("provide at least one of --staged, --tracked, --pending-commits, or --paths")

    findings: list[str] = []
    try:
        if args.staged:
            findings.extend(scan_staged(args.staged))
        if args.tracked:
            findings.extend(scan_tracked(args.tracked))
        if args.pending_commits:
            findings.extend(scan_pending_commits(args.pending_commits, args.remote, args.branch))
        if args.paths:
            findings.extend(scan_paths(args.paths))
    except Exception as exc:
        print(f"[secret-scan] ERROR: {exc}", file=sys.stderr)
        return 2

    if findings:
        print("[secret-scan] BLOCKED: potential credential(s) detected:", file=sys.stderr)
        for item in dict.fromkeys(findings):
            print(f"  - {item}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
