#!/usr/bin/env bash
# alfred-backup.sh — Cold backup of critical files to both GPU nodes (Sparks)
# Run from the Mac Studio. Cron daily or manual.
# Usage: ./alfred-backup.sh [--dry-run]
#
# Requires env vars:
#   SPARK_A_HOST   — e.g. "user@<spark-a-tailscale-ip>"  (RAG node)
#   SPARK_B_HOST   — e.g. "user@<spark-b-tailscale-ip>"  (Voice node)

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
TIMESTAMP=$(date +%Y%m%d-%H%M%S)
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

RSYNC_OPTS=(
    -avz
    --delete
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

# --- Step 1: Pull Spark data to Mac Studio staging area ---
STAGING="$HOME/${BACKUP_DIR}/staging"
if (( DRY_RUN )); then
    log "[DRY RUN] Would create staging directory: $STAGING"
else
    mkdir -p "$STAGING"
fi

log "=== Backup Started ($TIMESTAMP) ==="

log "Pulling RAG data from Spark A..."
if (( DRY_RUN )); then
    log "[DRY RUN] Would run: rsync ${RSYNC_OPTS[*]} --exclude='*.lance' --exclude='training_data/*.jsonl' ${SPARK_A_HOST}:~/alfred-rag/ $STAGING/alfred-rag/"
else
    rsync "${RSYNC_OPTS[@]}" \
        --exclude='*.lance' \
        --exclude='training_data/*.jsonl' \
        "${SPARK_A_HOST}:~/alfred-rag/" "$STAGING/alfred-rag/" 2>&1 | tail -1 | tee -a "$LOG_FILE"
fi

log "Pulling voice pipeline from Spark B..."
if (( DRY_RUN )); then
    log "[DRY RUN] Would run: rsync ${RSYNC_OPTS[*]} ${SPARK_B_HOST}:~/alfred-voice/ $STAGING/alfred-voice/"
else
    rsync "${RSYNC_OPTS[@]}" \
        "${SPARK_B_HOST}:~/alfred-voice/" "$STAGING/alfred-voice/" 2>&1 | tail -1 | tee -a "$LOG_FILE"
fi

# --- Step 2: Collect Mac Studio local files ---
for src in "${BACKUP_SOURCES[@]}"; do
    if [[ -e "$src" ]]; then
        # Preserve directory structure relative to $HOME
        rel_path="${src#$HOME/}"
        dest_dir="$STAGING/mac-studio/$(dirname "$rel_path")"
        if (( DRY_RUN )); then
            log "[DRY RUN] Would create directory: $dest_dir"
            log "[DRY RUN] Would run: rsync ${RSYNC_OPTS[*]} $src $dest_dir/"
        else
            mkdir -p "$dest_dir"
            rsync "${RSYNC_OPTS[@]}" "$src" "$dest_dir/" 2>&1 | tail -1 | tee -a "$LOG_FILE"
        fi
    else
        log "SKIP (not found): $src"
    fi
done

# --- Step 3: Push everything to both Sparks ---
for target in "${TARGETS[@]}"; do
    log "Pushing backup to ${target}..."
    if (( DRY_RUN )); then
        log "[DRY RUN] Would run: ssh ${target} \"mkdir -p ~/${BACKUP_DIR}\""
        log "[DRY RUN] Would run: rsync ${RSYNC_OPTS[*]} $STAGING/ ${target}:~/${BACKUP_DIR}/"
    else
        ssh "$target" "mkdir -p ~/${BACKUP_DIR}" 2>/dev/null || true
        rsync "${RSYNC_OPTS[@]}" \
            "$STAGING/" "${target}:~/${BACKUP_DIR}/" 2>&1 | tail -1 | tee -a "$LOG_FILE"
    fi
    log "Done: ${target}"
done

# --- Step 4: Write manifest ---
MANIFEST="$STAGING/MANIFEST.txt"
if (( DRY_RUN )); then
    log "[DRY RUN] Would write manifest: $MANIFEST"
    for target in "${TARGETS[@]}"; do
        log "[DRY RUN] Would run: scp -q $MANIFEST ${target}:~/${BACKUP_DIR}/MANIFEST.txt"
    done
else
    echo "Backup Manifest — $TIMESTAMP" > "$MANIFEST"
    echo "---" >> "$MANIFEST"
    find "$STAGING" -type f -not -name "MANIFEST.txt" | wc -l | xargs -I{} echo "Total files: {}" >> "$MANIFEST"
    du -sh "$STAGING" | awk '{print "Total size: " $1}' >> "$MANIFEST"
    echo "---" >> "$MANIFEST"
    find "$STAGING" -type f -not -name "MANIFEST.txt" -exec stat -f '%Sm %z %N' -t '%Y-%m-%d %H:%M' {} \; | sort -r | head -20 >> "$MANIFEST"

    # Push manifest
    for target in "${TARGETS[@]}"; do
        scp -q "$MANIFEST" "${target}:~/${BACKUP_DIR}/MANIFEST.txt" 2>/dev/null
    done
fi

if (( DRY_RUN )); then
    log "=== Dry Run Complete ==="
else
    log "=== Backup Complete ==="
fi
log "Staged at: $STAGING"
log "Pushed to: ${TARGETS[*]}"
log "Manifest: $MANIFEST"
