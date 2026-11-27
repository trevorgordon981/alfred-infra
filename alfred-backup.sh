#!/usr/bin/env bash
# alfred-backup.sh — Versioned cold backup of critical files to both GPU nodes (Sparks)
#
# Unlike a destructive single-directory mirror (rsync --delete), every run
# creates an immutable, SHA-256-verified snapshot generation under:
#   ~/${BACKUP_DIR}/snapshots/<TIMESTAMP>/
# and advances the `latest` symlink ONLY after checksum verification succeeds.
# Deleting a source file never destroys prior recoverable generations.
#
# Run from the Mac Studio. Cron daily or manual.
# Usage: ./alfred-backup.sh [--dry-run]
#
# Requires env vars:
#   SPARK_A_HOST           — e.g. "user@<spark-a-tailscale-ip>"  (RAG node)
#   SPARK_B_HOST           — e.g. "user@<spark-b-tailscale-ip>"  (Voice node)
# Optional env vars:
#   BACKUP_DIR             — relative dir under $HOME (default: alfred-backups)
#   BACKUP_RETENTION_COUNT — complete generations to retain >= 2 (default: 7)
#   BACKUP_TIMESTAMP       — explicit generation ID (default: UTC YYYYMMDD-HHMMSS)

set -euo pipefail

DRY_RUN=0
if [[ $# -eq 1 && "$1" == "--dry-run" ]]; then
    DRY_RUN=1
elif [[ $# -gt 0 ]]; then
    echo "Usage: $0 [--dry-run]" >&2
    exit 2
fi

SPARK_A_HOST="${SPARK_A_HOST:?set SPARK_A_HOST, e.g. user@100.x.y.z}"
SPARK_B_HOST="${SPARK_B_HOST:?set SPARK_B_HOST, e.g. user@100.x.y.z}"

# --- Configuration ---
BACKUP_DIR="${BACKUP_DIR:-alfred-backups}"
RETENTION_COUNT="${BACKUP_RETENTION_COUNT:-7}"
if [[ ! "$RETENTION_COUNT" =~ ^[0-9]+$ ]] || (( RETENTION_COUNT < 2 )); then
    echo "ERROR: BACKUP_RETENTION_COUNT must be an integer >= 2 (got: $RETENTION_COUNT)" >&2
    exit 2
fi

BACKUP_ROOT="$HOME/${BACKUP_DIR}"
SNAPSHOTS_ROOT="$BACKUP_ROOT/snapshots"
TIMESTAMP="${BACKUP_TIMESTAMP:-$(date -u +%Y%m%d-%H%M%S)}"
if (( ! DRY_RUN )) && [[ -e "$SNAPSHOTS_ROOT/$TIMESTAMP" ]]; then
    TIMESTAMP="${TIMESTAMP}-$$"
fi
LOG_FILE="$HOME/alfred-backup.log"

TARGETS=("$SPARK_A_HOST" "$SPARK_B_HOST")

if (( DRY_RUN )); then
    echo "[DRY RUN MODE] Preview only — no local files will be written and no remote commands will be executed."
fi

# --- What to back up ---
# Add/remove paths as your stack evolves
BACKUP_SOURCES=(
    # Agent identity / config
    "$HOME/.openclaw/openclaw.json"
    "$HOME/.openclaw/workspace/AGENTS.md"
    "$HOME/.openclaw/workspace/SOUL.md"

    # OTel stack configs
    "$HOME/alfred-otel/"

    # mlx-vlm / proxy configs
    "$HOME/blockops-proxy.py"
)

# Note: rsync copies into a fresh per-generation staging directory (no --delete
# against existing generations), so source deletions never destroy prior backups.
RSYNC_OPTS=(
    -avz
    --exclude='__pycache__'
    --exclude='*.pyc'
    --exclude='.git'
    --exclude='node_modules'
    --exclude='*.egg-info'
    --exclude='venv/'
    --exclude='.venv/'
    --exclude='*.log'
)

log() {
    local msg="[$(date '+%Y-%m-%d %H:%M:%S')] $*"
    if (( DRY_RUN )); then
        echo "$msg"
    else
        echo "$msg" | tee -a "$LOG_FILE"
    fi
}

generate_checksums() {
    local root_dir=$1 out_file=$2
    (
        cd "$root_dir"
        if command -v sha256sum >/dev/null 2>&1; then
            find . -type f ! -name 'MANIFEST.txt' ! -name 'SHA256SUMS' | LC_ALL=C sort | while IFS= read -r rel; do
                sha256sum "${rel#./}"
            done
        elif command -v shasum >/dev/null 2>&1; then
            find . -type f ! -name 'MANIFEST.txt' ! -name 'SHA256SUMS' | LC_ALL=C sort | while IFS= read -r rel; do
                shasum -a 256 "${rel#./}"
            done
        else
            python3 - <<'PY'
import hashlib
from pathlib import Path
root = Path(".")
for path in sorted(p for p in root.rglob("*") if p.is_file() and p.name not in ("MANIFEST.txt", "SHA256SUMS")):
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    print(f"{digest}  {path.as_posix()}")
PY
        fi
    ) > "$out_file"
}

verify_checksums() {
    local root_dir=$1 sums_file=$2
    (
        cd "$root_dir"
        if [[ ! -s "$sums_file" ]]; then
            # Empty checksum file is valid only if zero payload files exist.
            local count
            count=$(find . -type f ! -name 'MANIFEST.txt' ! -name 'SHA256SUMS' | wc -l | tr -d '[:space:]')
            [[ "$count" == "0" ]]
            exit $?
        fi
        if command -v sha256sum >/dev/null 2>&1; then
            sha256sum -c "$sums_file" >/dev/null
        elif command -v shasum >/dev/null 2>&1; then
            shasum -a 256 -c "$sums_file" >/dev/null
        else
            python3 - "$sums_file" <<'PY'
import hashlib, sys
from pathlib import Path
for line in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines():
    if not line.strip():
        continue
    expected, rel = line.split("  ", 1)
    actual = hashlib.sha256(Path(rel).read_bytes()).hexdigest()
    if actual != expected:
        sys.exit(1)
PY
        fi
    )
}

prune_local_snapshots() {
    local keep=$1
    local -a gens=()
    local entry idx=0
    while IFS= read -r entry; do
        [[ -n "$entry" ]] && gens+=("$entry")
    done < <(find "$SNAPSHOTS_ROOT" -mindepth 1 -maxdepth 1 -type d -exec basename {} \; | LC_ALL=C sort -r)
    ((${#gens[@]} <= keep)) && return 0
    for entry in "${gens[@]}"; do
        ((idx += 1))
        if (( idx > keep )); then
            rm -rf -- "$SNAPSHOTS_ROOT/$entry"
        fi
    done
}

# --- Step 1: Pull Spark data into an isolated per-generation staging directory ---
STAGING="$BACKUP_ROOT/.staging-${TIMESTAMP}-$$"
FINAL_GEN="$SNAPSHOTS_ROOT/${TIMESTAMP}"

cleanup_staging() {
    if (( ! DRY_RUN )) && [[ -n "${STAGING:-}" && -d "$STAGING" ]]; then
        rm -rf -- "$STAGING"
    fi
}
trap cleanup_staging EXIT

if (( DRY_RUN )); then
    log "[DRY RUN] Would create staging directory: $STAGING"
else
    mkdir -p "$SNAPSHOTS_ROOT" "$STAGING"
fi

log "=== Versioned Backup Started ($TIMESTAMP) ==="

log "Pulling RAG data from Spark A..."
if (( DRY_RUN )); then
    log "[DRY RUN] Would run: rsync ${RSYNC_OPTS[*]} --exclude='*.lance' --exclude='training_data/*.jsonl' ${SPARK_A_HOST}:~/alfred-rag/ $STAGING/alfred-rag/"
else
    mkdir -p "$STAGING/alfred-rag"
    rsync "${RSYNC_OPTS[@]}" \
        --exclude='*.lance' \
        --exclude='training_data/*.jsonl' \
        "${SPARK_A_HOST}:~/alfred-rag/" "$STAGING/alfred-rag/" 2>&1 | tail -1 | tee -a "$LOG_FILE"
fi

log "Pulling voice pipeline from Spark B..."
if (( DRY_RUN )); then
    log "[DRY RUN] Would run: rsync ${RSYNC_OPTS[*]} ${SPARK_B_HOST}:~/alfred-voice/ $STAGING/alfred-voice/"
else
    mkdir -p "$STAGING/alfred-voice"
    rsync "${RSYNC_OPTS[@]}" \
        "${SPARK_B_HOST}:~/alfred-voice/" "$STAGING/alfred-voice/" 2>&1 | tail -1 | tee -a "$LOG_FILE"
fi

# --- Step 2: Collect Mac Studio local files ---
for src in "${BACKUP_SOURCES[@]}"; do
    if [[ -e "$src" ]]; then
        # Preserve directory structure relative to $HOME (for both files and directories)
        rel_path="${src#$HOME/}"
        clean_rel="${rel_path%/}"
        if [[ -d "$src" ]]; then
            dest_dir="$STAGING/mac-studio/$clean_rel"
            src_arg="${src%/}/"
        else
            dest_dir="$STAGING/mac-studio/$(dirname "$clean_rel")"
            src_arg="$src"
        fi
        if (( DRY_RUN )); then
            log "[DRY RUN] Would create directory: $dest_dir"
            log "[DRY RUN] Would run: rsync ${RSYNC_OPTS[*]} $src_arg $dest_dir/"
        else
            mkdir -p "$dest_dir"
            rsync "${RSYNC_OPTS[@]}" "$src_arg" "$dest_dir/" 2>&1 | tail -1 | tee -a "$LOG_FILE"
        fi
    else
        log "SKIP (not found): $src"
    fi
done

# --- Step 3: Hash, verify, write manifest, and atomically publish local generation ---
CHECKSUMS="$STAGING/SHA256SUMS"
MANIFEST="$STAGING/MANIFEST.txt"

if (( DRY_RUN )); then
    log "[DRY RUN] Would generate and verify checksums: $CHECKSUMS"
    log "[DRY RUN] Would write manifest: $MANIFEST"
    log "[DRY RUN] Would promote generation to: $FINAL_GEN and update $BACKUP_ROOT/latest"
else
    generate_checksums "$STAGING" "$CHECKSUMS"
    verify_checksums "$STAGING" "$CHECKSUMS"

    total_files=$(find "$STAGING" -type f ! -name "MANIFEST.txt" ! -name "SHA256SUMS" | wc -l | tr -d '[:space:]')
    total_size=$(du -sh "$STAGING" | awk '{print $1}')
    {
        echo "Versioned Backup Manifest — $TIMESTAMP"
        echo "Mode: immutable-versioned-snapshot"
        echo "Generation: snapshots/$TIMESTAMP"
        echo "---"
        echo "Total files: $total_files"
        echo "Total size: $total_size"
        echo "---"
        cat "$CHECKSUMS"
    } > "$MANIFEST"

    mv "$STAGING" "$FINAL_GEN"
    STAGING=""
    ln -sfn "snapshots/${TIMESTAMP}" "$BACKUP_ROOT/latest"
    prune_local_snapshots "$RETENTION_COUNT"
    MANIFEST="$FINAL_GEN/MANIFEST.txt"
    CHECKSUMS="$FINAL_GEN/SHA256SUMS"
    log "Verified and promoted local generation: $FINAL_GEN"
fi

# --- Step 4: Push verified immutable generation to both Sparks ---
REMOTE_INCOMING="~/${BACKUP_DIR}/.incoming-${TIMESTAMP}-$$"
REMOTE_SNAPSHOT="~/${BACKUP_DIR}/snapshots/${TIMESTAMP}"

for target in "${TARGETS[@]}"; do
    log "Pushing verified generation $TIMESTAMP to ${target}..."
    if (( DRY_RUN )); then
        log "[DRY RUN] Would run: ssh ${target} \"mkdir -p ~/${BACKUP_DIR}/snapshots ${REMOTE_INCOMING}\""
        log "[DRY RUN] Would run: rsync ${RSYNC_OPTS[*]} ${FINAL_GEN}/ ${target}:${REMOTE_INCOMING}/"
        log "[DRY RUN] Would run: scp -q ${MANIFEST} ${CHECKSUMS} ${target}:${REMOTE_INCOMING}/"
        log "[DRY RUN] Would verify checksums, promote ${REMOTE_SNAPSHOT}, update ~/${BACKUP_DIR}/latest, and retain ${RETENTION_COUNT} generations on ${target}"
    else
        ssh "$target" "mkdir -p ~/${BACKUP_DIR}/snapshots ${REMOTE_INCOMING}"
        rsync "${RSYNC_OPTS[@]}" \
            --exclude='MANIFEST.txt' \
            --exclude='SHA256SUMS' \
            "${FINAL_GEN}/" "${target}:${REMOTE_INCOMING}/" 2>&1 | tail -1 | tee -a "$LOG_FILE"
        scp -q "$MANIFEST" "$CHECKSUMS" "${target}:${REMOTE_INCOMING}/"

        # Verify checksums remotely BEFORE promoting generation or moving latest symlink.
        ssh "$target" "set -eu; \
            cd ${REMOTE_INCOMING}; \
            if [ -s SHA256SUMS ]; then \
                if command -v sha256sum >/dev/null 2>&1; then sha256sum -c SHA256SUMS >/dev/null; \
                elif command -v shasum >/dev/null 2>&1; then shasum -a 256 -c SHA256SUMS >/dev/null; \
                else python3 -c 'import hashlib,sys,pathlib; [sys.exit(1) for l in pathlib.Path(\"SHA256SUMS\").read_text().splitlines() if l.strip() and hashlib.sha256(pathlib.Path(l.split(\"  \",1)[1]).read_bytes()).hexdigest() != l.split(\"  \",1)[0]]'; fi; \
            fi; \
            cd ~/${BACKUP_DIR}; \
            mv '.incoming-${TIMESTAMP}-$$' 'snapshots/${TIMESTAMP}'; \
            ln -sfn 'snapshots/${TIMESTAMP}' latest; \
            count=0; \
            for g in \$(find snapshots -mindepth 1 -maxdepth 1 -type d -exec basename {} \\; | LC_ALL=C sort -r); do \
                count=\$((count + 1)); \
                if [ \"\$count\" -gt ${RETENTION_COUNT} ]; then rm -rf \"snapshots/\$g\"; fi; \
            done"
    fi
    log "Done: ${target}"
done

if (( DRY_RUN )); then
    log "=== Dry Run Complete ==="
else
    log "=== Backup Complete ==="
fi
log "Generation: $FINAL_GEN"
log "Latest pointer: $BACKUP_ROOT/latest"
log "Pushed to: ${TARGETS[*]}"
log "Manifest: $MANIFEST"
