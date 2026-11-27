#!/usr/bin/env python3
"""Fail-closed content-based secret scanner for config-backup Git snapshots.

Dependency-free (Python 3 standard library only). Scans staged Git blobs,
tracked repository files, pending unpushed commits, or explicit filesystem
paths for embedded private keys, provider/API tokens, credentialed URLs, and
structured config/plist/JSON/YAML/shell secrets.

Supported formats & fail-closed boundaries:
- Decodes UTF-8 (with/without BOM), UTF-16 (LE/BE with BOM or BOM-less ASCII),
  and UTF-32 (with BOM) text files.
- Parses structured Apple Property Lists (both XML and binary `bplist00` via
  `plistlib`) and JSON documents (`json`), inspecting secret key names and
  embedded high-confidence token patterns recursively.
- Fails closed on unreadable files, unreadable/corrupt Git blob lookups,
  missing `--paths` targets, broken symlinks, symlinked directories, special
  non-regular files, Git submodules/gitlinks, corrupt binary plists, and
  unsupported binary/invalid-encoding blobs (unless explicitly allowlisted by
  extension via `--allow-binary-ext`).
- Optional `--reject-symlinks` blocks all filesystem and Git symlinks.
- Filesystem directory walks (`--paths`) skip `.git` and `__pycache__` cache
  directories; Git scans (`--staged`, `--tracked`, `--pending-commits`) inspect
  every staged, tracked, or committed blob with zero path exclusions.
- Scope note: pattern + structured-key scanning is defense-in-depth over
  supported formats; it cannot mathematically prove absence of arbitrary
  unlabelled or obfuscated inline credentials.

Findings NEVER print the matched credential value (redacted to rule + location).
"""

from __future__ import annotations

import argparse
import codecs
import json
import os
import plistlib
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable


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
        re.compile(
            r"\b(?:https?|ftps?|sftp|postgres(?:ql)?|mysql|mariadb|redis|rediss|mongodb(?:\+srv)?|amqps?)://[^/\s:@]+:([^/\s@]+)@[^\s\"']+"
        ),
    ),
]

# Structured key/value assignment rule (YAML, JSON, .env, shell, INI).
# Supports unquoted values and single/double-quoted values (including spaces).
KV_SECRET_RE = re.compile(
    r"""(?ix)
    (?:^|[\s,{])
    ["']?
    ([A-Za-z0-9_.-]*(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|
       bearer[_-]?token|bot[_-]?token|refresh[_-]?token|client[_-]?secret|
       webhook[_-]?secret|signing[_-]?secret|session[_-]?secret|jwt[_-]?secret|
       encryption[_-]?key|master[_-]?key|private[_-]?key|password|passwd|
       db[_-]?pass|slack[_-]?token|openai[_-]?key|anthropic[_-]?key|forgejo[_-]?token))
    ["']?
    \s*[:=]\s*
    (?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s#,;}{"']+))
    """
)

# macOS LaunchAgent plist <key>...</key><string>...</string> secret rule (fallback for XML fragments).
PLIST_SECRET_RE = re.compile(
    r"""(?isx)
    <key>\s*
    ([A-Za-z0-9_.-]*(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE[_-]?KEY|AUTH))
    \s*</key>\s*
    <string>\s*([^<]+?)\s*</string>
    """
)

STRUCTURED_SECRET_KEY_RE = re.compile(
    r"(?i)^[A-Za-z0-9_.-]*(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|"
    r"bearer[_-]?token|bot[_-]?token|refresh[_-]?token|client[_-]?secret|webhook[_-]?secret|"
    r"signing[_-]?secret|session[_-]?secret|jwt[_-]?secret|encryption[_-]?key|master[_-]?key|"
    r"private[_-]?key|password|passwd|db[_-]?pass|slack[_-]?token|openai[_-]?key|"
    r"anthropic[_-]?key|forgejo[_-]?token)$"
)

PLIST_SECRET_KEY_RE = re.compile(
    r"(?i)^[A-Za-z0-9_.-]*(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE[_-]?KEY|AUTH)$"
)

NON_SECRET_KEY_SUFFIX_RE = re.compile(
    r"(?:file|path|dir|env|var|name|header|label|length|bytes)$", re.I
)

ASCII_RUN_RE = re.compile(rb"[\x20-\x7e\t\r\n]{8,}")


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


def _scan_high_confidence_text(label: str, text: str, *, line_offset: int = 1, prefix: str = "") -> list[str]:
    findings: list[str] = []
    for idx, line in enumerate(text.splitlines(), start=line_offset):
        for rule_name, pattern in HIGH_CONFIDENCE_RULES:
            match = pattern.search(line)
            if not match:
                continue
            if rule_name in ("http-auth-header", "credentialed-url"):
                candidate = match.group(1)
                if _is_placeholder(candidate):
                    continue
            findings.append(f"{label}:{idx}: {prefix}{rule_name} (redacted)")
    return findings


def _scan_structured_obj(
    label: str,
    obj: Any,
    *,
    source: str,
    key_pattern: re.Pattern[str],
    key_path: str = "",
) -> list[str]:
    findings: list[str] = []
    if isinstance(obj, dict):
        for raw_key, val in obj.items():
            key_str = str(raw_key)
            full_key = f"{key_path}.{key_str}" if key_path else key_str
            is_secret_key = bool(
                key_pattern.match(key_str) and not NON_SECRET_KEY_SUFFIX_RE.search(key_str)
            )
            if isinstance(val, str):
                if is_secret_key and not _is_placeholder(val):
                    findings.append(f"{label}:0: {source}-secret[{full_key}] (redacted)")
                findings.extend(
                    _scan_high_confidence_text(label, val, line_offset=0, prefix=f"{source}:")
                )
            elif isinstance(val, (bytes, bytearray)):
                raw_bytes = bytes(val)
                decoded = _try_decode_text(raw_bytes)
                if decoded is not None:
                    if is_secret_key and not _is_placeholder(decoded):
                        findings.append(f"{label}:0: {source}-secret[{full_key}] (redacted)")
                    findings.extend(
                        _scan_high_confidence_text(label, decoded, line_offset=0, prefix=f"{source}:")
                    )
                else:
                    if is_secret_key and len(raw_bytes) >= 8:
                        findings.append(f"{label}:0: {source}-binary-secret[{full_key}] (redacted)")
                    findings.extend(_scan_binary_ascii_runs(label, raw_bytes))
            elif isinstance(val, (dict, list, tuple)):
                findings.extend(
                    _scan_structured_obj(
                        label,
                        val,
                        source=source,
                        key_pattern=key_pattern,
                        key_path=full_key,
                    )
                )
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            item_key = f"{key_path}[{idx}]"
            if isinstance(item, str):
                findings.extend(
                    _scan_high_confidence_text(label, item, line_offset=0, prefix=f"{source}:")
                )
            elif isinstance(item, (bytes, bytearray)):
                raw_bytes = bytes(item)
                decoded = _try_decode_text(raw_bytes)
                if decoded is not None:
                    findings.extend(
                        _scan_high_confidence_text(label, decoded, line_offset=0, prefix=f"{source}:")
                    )
                else:
                    findings.extend(_scan_binary_ascii_runs(label, raw_bytes))
            elif isinstance(item, (dict, list, tuple)):
                findings.extend(
                    _scan_structured_obj(
                        label,
                        item,
                        source=source,
                        key_pattern=key_pattern,
                        key_path=item_key,
                    )
                )
    return findings


def _detect_bomless_utf16(data: bytes) -> str | None:
    """Detect BOM-less UTF-16 LE/BE text composed primarily of ASCII code points."""
    sample = data[:4096]
    if len(sample) < 4 or len(data) % 2 != 0:
        return None
    even = sample[0::2]
    odd = sample[1::2]
    pairs = len(even)
    if pairs < 2:
        return None

    def _is_ascii_text_byte(b: int) -> bool:
        return b in (9, 10, 13) or 32 <= b <= 126

    odd_nuls = odd.count(0)
    even_nuls = even.count(0)
    if odd_nuls / pairs >= 0.7 and sum(_is_ascii_text_byte(b) for b in even) / pairs >= 0.7:
        encoding = "utf-16-le"
    elif even_nuls / pairs >= 0.7 and sum(_is_ascii_text_byte(b) for b in odd) / pairs >= 0.7:
        encoding = "utf-16-be"
    else:
        return None
    try:
        text = data.decode(encoding, errors="strict")
    except UnicodeDecodeError:
        return None
    if "\x00" in text:
        return None
    return text


def _try_decode_text(data: bytes) -> str | None:
    """Decode UTF-8/UTF-16/UTF-32 text strictly; return None for binary/invalid data."""
    if not data:
        return ""
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        try:
            text = data.decode("utf-32", errors="strict")
        except UnicodeDecodeError:
            return None
        return None if "\x00" in text else text
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        try:
            text = data.decode("utf-16", errors="strict")
        except UnicodeDecodeError:
            return None
        return None if "\x00" in text else text
    if data.startswith(codecs.BOM_UTF8):
        try:
            text = data.decode("utf-8-sig", errors="strict")
        except UnicodeDecodeError:
            return None
        return None if "\x00" in text else text

    if b"\x00" in data:
        return _detect_bomless_utf16(data)

    try:
        return data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return None


def _scan_binary_ascii_runs(label: str, data: bytes) -> list[str]:
    """Scan printable ASCII runs inside opaque binary blobs for high-confidence secrets."""
    findings: list[str] = []
    for run in ASCII_RUN_RE.findall(data):
        text = run.decode("ascii", errors="ignore")
        findings.extend(_scan_high_confidence_text(label, text, line_offset=0, prefix="binary-embedded:"))
    return findings


def _scan_text(label: str, text: str) -> list[str]:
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
            val = match.group(2) or match.group(3) or match.group(4) or ""
            if NON_SECRET_KEY_SUFFIX_RE.search(key_name):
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

    return findings


def _normalize_ext(path_hint: str | None) -> str:
    if not path_hint:
        return ""
    return Path(path_hint).suffix.lower()


def scan_bytes(
    label: str,
    data: bytes,
    *,
    path_hint: str | None = None,
    allow_binary_exts: frozenset[str] = frozenset(),
) -> list[str]:
    """Scan a single blob and return redacted findings.

    Fails closed on corrupt binary plists and unsupported binary/invalid-encoding
    blobs unless the file extension is explicitly listed in ``allow_binary_exts``.
    """
    if not data:
        return []

    ext = _normalize_ext(path_hint or label)
    findings: list[str] = []

    # 1. Binary Apple Property List (`bplist00`) — parse natively via plistlib.
    if data.startswith(b"bplist00"):
        try:
            parsed_plist = plistlib.loads(data)
        except Exception:
            return [f"{label}:0: corrupt-binary-plist (unscannable; fail-closed)"]
        findings.extend(
            _scan_structured_obj(
                label,
                parsed_plist,
                source="plist",
                key_pattern=PLIST_SECRET_KEY_RE,
            )
        )
        return list(dict.fromkeys(findings))

    # 2. Decode supported text encodings (UTF-8, UTF-16 LE/BE, UTF-32).
    text = _try_decode_text(data)
    if text is None:
        findings.extend(_scan_binary_ascii_runs(label, data))
        if ext not in allow_binary_exts:
            findings.append(
                f"{label}:0: unsupported-binary-or-invalid-encoding (fail-closed; unscannable format)"
            )
        return list(dict.fromkeys(findings))

    # 3. Structured format parsing for XML plists and JSON documents.
    if ext == ".plist" or "<plist" in text[:512]:
        try:
            parsed_xml_plist = plistlib.loads(text.encode("utf-8"))
        except Exception:
            parsed_xml_plist = None
        if parsed_xml_plist is not None:
            findings.extend(
                _scan_structured_obj(
                    label,
                    parsed_xml_plist,
                    source="plist",
                    key_pattern=PLIST_SECRET_KEY_RE,
                )
            )

    if ext == ".json":
        try:
            parsed_json = json.loads(text)
        except Exception:
            parsed_json = None
        if parsed_json is not None:
            findings.extend(
                _scan_structured_obj(
                    label,
                    parsed_json,
                    source="json",
                    key_pattern=STRUCTURED_SECRET_KEY_RE,
                )
            )

    # 4. Full line-based & pattern text scanning.
    findings.extend(_scan_text(label, text))

    # Deduplicate preserving order.
    return list(dict.fromkeys(findings))


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        check=False,
    )


def _read_git_blob_strict(repo: Path, oid: str, context: str) -> bytes:
    blob = _git(repo, "cat-file", "blob", oid)
    if blob.returncode != 0:
        err = blob.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"failed to read git blob {oid} ({context}): {err or 'git cat-file failed'}")
    return blob.stdout


def _scan_git_entry(
    repo: Path,
    *,
    scope: str,
    mode: str,
    oid: str,
    rel: str,
    allow_binary_exts: frozenset[str],
    reject_symlinks: bool,
) -> list[str]:
    label = f"{scope}:{rel}"
    if mode == "160000":
        return [f"{label}:0: unsupported-gitlink-submodule (fail-closed; unscannable)"]
    if mode == "120000":
        raw_target = _read_git_blob_strict(repo, oid, label)
        findings: list[str] = []
        if reject_symlinks:
            findings.append(f"{label}:0: symlink-rejected (refusing symlink in backup repo)")
        findings.extend(
            scan_bytes(label, raw_target, path_hint=rel, allow_binary_exts=allow_binary_exts)
        )
        return list(dict.fromkeys(findings))

    data = _read_git_blob_strict(repo, oid, label)
    return scan_bytes(label, data, path_hint=rel, allow_binary_exts=allow_binary_exts)


def _iter_git_raw_z_entries(raw_stdout: bytes) -> Iterable[tuple[str, str, str]]:
    """Parse `git diff --raw --no-renames -z` or `git diff-tree --raw --no-renames -z` output.

    Yields `(new_mode, new_oid, rel_path)` tuples.
    """
    tokens = raw_stdout.split(b"\x00")
    idx = 0
    total = len(tokens)
    while idx < total:
        header_b = tokens[idx]
        idx += 1
        if not header_b:
            continue
        header = header_b.decode("utf-8", errors="replace")
        if not header.startswith(":"):
            raise RuntimeError(f"unexpected git --raw record header: {header!r}")
        parts = header[1:].split()
        if len(parts) < 5:
            raise RuntimeError(f"malformed git --raw record header: {header!r}")
        new_mode = parts[1]
        new_oid = parts[3]
        status = parts[4]
        if idx >= total:
            raise RuntimeError("truncated git --raw path list")
        rel = tokens[idx].decode("utf-8", errors="replace")
        idx += 1
        if status.startswith(("R", "C")):
            # Should not happen with --no-renames, but consume destination path safely.
            if idx >= total:
                raise RuntimeError("truncated git --raw rename destination")
            rel = tokens[idx].decode("utf-8", errors="replace")
            idx += 1
        yield new_mode, new_oid, rel


def scan_staged(
    repo: Path,
    *,
    allow_binary_exts: frozenset[str] = frozenset(),
    reject_symlinks: bool = False,
) -> list[str]:
    proc = _git(repo, "diff", "--cached", "--raw", "--no-renames", "--diff-filter=ACMR", "-z")
    if proc.returncode != 0:
        raise RuntimeError(f"git diff --cached failed: {proc.stderr.decode(errors='replace')}")
    findings: list[str] = []
    for mode, oid, rel in _iter_git_raw_z_entries(proc.stdout):
        findings.extend(
            _scan_git_entry(
                repo,
                scope="staged",
                mode=mode,
                oid=oid,
                rel=rel,
                allow_binary_exts=allow_binary_exts,
                reject_symlinks=reject_symlinks,
            )
        )
    return findings


def scan_tracked(
    repo: Path,
    *,
    allow_binary_exts: frozenset[str] = frozenset(),
    reject_symlinks: bool = False,
) -> list[str]:
    proc = _git(repo, "ls-files", "--stage", "-z")
    if proc.returncode != 0:
        raise RuntimeError(f"git ls-files failed: {proc.stderr.decode(errors='replace')}")
    findings: list[str] = []
    for record in proc.stdout.split(b"\x00"):
        if not record:
            continue
        meta_b, sep, path_b = record.partition(b"\t")
        if not sep:
            raise RuntimeError("malformed git ls-files --stage record")
        meta = meta_b.decode("ascii", errors="replace").split()
        if len(meta) < 3:
            raise RuntimeError(f"malformed git ls-files --stage metadata: {meta!r}")
        mode, oid = meta[0], meta[1]
        rel = path_b.decode("utf-8", errors="replace")
        findings.extend(
            _scan_git_entry(
                repo,
                scope="tracked",
                mode=mode,
                oid=oid,
                rel=rel,
                allow_binary_exts=allow_binary_exts,
                reject_symlinks=reject_symlinks,
            )
        )
    return findings


def scan_pending_commits(
    repo: Path,
    remote: str,
    branch: str,
    *,
    allow_binary_exts: frozenset[str] = frozenset(),
    reject_symlinks: bool = False,
) -> list[str]:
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
            repo,
            "diff-tree",
            "--no-commit-id",
            "-r",
            "--root",
            "--raw",
            "--no-renames",
            "--diff-filter=ACMR",
            "-z",
            sha,
        )
        if tree.returncode != 0:
            raise RuntimeError(f"git diff-tree failed for {short_sha}")
        for mode, oid, rel in _iter_git_raw_z_entries(tree.stdout):
            findings.extend(
                _scan_git_entry(
                    repo,
                    scope=f"commit:{short_sha}",
                    mode=mode,
                    oid=oid,
                    rel=rel,
                    allow_binary_exts=allow_binary_exts,
                    reject_symlinks=reject_symlinks,
                )
            )
    return findings


def _scan_fs_file(
    path: Path,
    *,
    allow_binary_exts: frozenset[str],
    reject_symlinks: bool,
) -> list[str]:
    try:
        lstat_res = os.lstat(path)
    except OSError as exc:
        raise RuntimeError(f"cannot stat scan target {path}: {exc}") from exc

    mode = lstat_res.st_mode
    if stat.S_ISLNK(mode):
        if reject_symlinks:
            return [f"{path}:0: symlink-rejected (refusing to follow symlink)"]
        try:
            target_stat = os.stat(path)
        except OSError as exc:
            raise RuntimeError(f"broken or unreadable symlink {path}: {exc}") from exc
        if stat.S_ISDIR(target_stat.st_mode):
            return [f"{path}:0: symlink-directory-unscanned (fail-closed; refusing directory symlink)"]
        if not stat.S_ISREG(target_stat.st_mode):
            raise RuntimeError(f"symlink points to unsupported special file: {path}")
        return scan_bytes(
            str(path),
            path.read_bytes(),
            path_hint=str(path),
            allow_binary_exts=allow_binary_exts,
        )

    if stat.S_ISREG(mode):
        return scan_bytes(
            str(path),
            path.read_bytes(),
            path_hint=str(path),
            allow_binary_exts=allow_binary_exts,
        )

    raise RuntimeError(f"unsupported non-regular file cannot be scanned: {path}")


def scan_paths(
    paths: Iterable[Path],
    *,
    allow_binary_exts: frozenset[str] = frozenset(),
    reject_symlinks: bool = False,
) -> list[str]:
    findings: list[str] = []
    for target in paths:
        try:
            lstat_res = os.lstat(target)
        except OSError as exc:
            raise RuntimeError(f"scan path is missing or unreadable: {target} ({exc})") from exc

        if stat.S_ISDIR(lstat_res.st_mode):
            def _on_walk_error(err: OSError) -> None:
                raise RuntimeError(f"directory traversal error while scanning {target}: {err}") from err

            for dirpath, dirnames, filenames in os.walk(
                target, topdown=True, followlinks=False, onerror=_on_walk_error
            ):
                dirnames[:] = sorted(d for d in dirnames if d not in (".git", "__pycache__"))
                base = Path(dirpath)
                # Detect symlinked directories inside the tree (os.walk puts them in dirnames).
                for dname in list(dirnames):
                    dpath = base / dname
                    if dpath.is_symlink():
                        dirnames.remove(dname)
                        findings.extend(
                            _scan_fs_file(
                                dpath,
                                allow_binary_exts=allow_binary_exts,
                                reject_symlinks=reject_symlinks,
                            )
                        )
                for fname in sorted(filenames):
                    fpath = base / fname
                    findings.extend(
                        _scan_fs_file(
                            fpath,
                            allow_binary_exts=allow_binary_exts,
                            reject_symlinks=reject_symlinks,
                        )
                    )
        else:
            findings.extend(
                _scan_fs_file(
                    target,
                    allow_binary_exts=allow_binary_exts,
                    reject_symlinks=reject_symlinks,
                )
            )
    return findings


def _parse_allow_binary_exts(raw: str) -> frozenset[str]:
    exts: set[str] = set()
    for part in raw.split(","):
        cleaned = part.strip().lower()
        if not cleaned:
            continue
        if not cleaned.startswith("."):
            cleaned = f".{cleaned}"
        exts.add(cleaned)
    return frozenset(exts)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fail-closed content-based secret scanner")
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
    parser.add_argument(
        "--reject-symlinks",
        action="store_true",
        help="Block all filesystem and Git symlinks instead of scanning symlink targets",
    )
    parser.add_argument(
        "--allow-binary-ext",
        default="",
        help="Comma-separated extensions (e.g. .png,.jpg) exempted from fail-closed binary rejection",
    )
    args = parser.parse_args(argv)

    if not any([args.staged, args.tracked, args.pending_commits, args.paths]):
        parser.error("provide at least one of --staged, --tracked, --pending-commits, or --paths")

    allow_binary_exts = _parse_allow_binary_exts(args.allow_binary_ext)
    findings: list[str] = []
    try:
        if args.staged:
            findings.extend(
                scan_staged(
                    args.staged,
                    allow_binary_exts=allow_binary_exts,
                    reject_symlinks=args.reject_symlinks,
                )
            )
        if args.tracked:
            findings.extend(
                scan_tracked(
                    args.tracked,
                    allow_binary_exts=allow_binary_exts,
                    reject_symlinks=args.reject_symlinks,
                )
            )
        if args.pending_commits:
            findings.extend(
                scan_pending_commits(
                    args.pending_commits,
                    args.remote,
                    args.branch,
                    allow_binary_exts=allow_binary_exts,
                    reject_symlinks=args.reject_symlinks,
                )
            )
        if args.paths:
            findings.extend(
                scan_paths(
                    args.paths,
                    allow_binary_exts=allow_binary_exts,
                    reject_symlinks=args.reject_symlinks,
                )
            )
    except Exception as exc:
        print(f"[secret-scan] ERROR: {exc}", file=sys.stderr)
        return 2

    if findings:
        print("[secret-scan] BLOCKED: potential credential(s) or unscannable artifact(s) detected:", file=sys.stderr)
        for item in dict.fromkeys(findings):
            print(f"  - {item}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
