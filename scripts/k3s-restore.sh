#!/usr/bin/env bash
# Verified k3s disaster-recovery restore and isolated restore-drill script.
#
# Decrypts a timestamped k3s backup generation into an isolated target directory,
# verifies SHA-256 checksums, validates the restored SQLite database (integrity,
# non-empty schema, required k3s table and records), validates the controller
# key Secret manifest, and verifies no plaintext Secret leaked into Argo CD YAML.
set -Eeuo pipefail
umask 077

usage() {
    cat >&2 <<'EOF'
Usage:
  k3s-restore.sh \
    --backup-dir <dir> \
    --timestamp <TS> \
    --identity <age-identity-file> \
    --target-dir <isolated-target-dir> \
    [--required-table <name>] \
    [--require-manifest] \
    [--allow-live-overwrite]
EOF
    exit 2
}

BACKUP_DIR=""
TS=""
IDENTITY=""
TARGET_DIR=""
REQUIRED_TABLE="kine"
REQUIRE_MANIFEST=0
ALLOW_LIVE_OVERWRITE=0
AGE_BIN="${AGE_BIN:-$(command -v age 2>/dev/null || echo /opt/homebrew/bin/age)}"

while (($# > 0)); do
    case "$1" in
        --backup-dir)
            (($# >= 2)) || usage
            BACKUP_DIR="$2"
            shift 2
            ;;
        --timestamp)
            (($# >= 2)) || usage
            TS="$2"
            shift 2
            ;;
        --identity)
            (($# >= 2)) || usage
            IDENTITY="$2"
            shift 2
            ;;
        --target-dir)
            (($# >= 2)) || usage
            TARGET_DIR="$2"
            shift 2
            ;;
        --required-table)
            (($# >= 2)) || usage
            REQUIRED_TABLE="$2"
            shift 2
            ;;
        --require-manifest)
            REQUIRE_MANIFEST=1
            shift
            ;;
        --allow-live-overwrite)
            ALLOW_LIVE_OVERWRITE=1
            shift
            ;;
        -h|--help)
            usage
            ;;
        *)
            usage
            ;;
    esac
done

[[ -n "$BACKUP_DIR" && -n "$TS" && -n "$IDENTITY" && -n "$TARGET_DIR" ]] || usage
if [[ ! "$REQUIRED_TABLE" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
    echo "ERROR: invalid --required-table identifier: $REQUIRED_TABLE" >&2
    exit 2
fi

# Safety rail: refuse targeting the live k3s state directory unless explicitly allowed.
case "$TARGET_DIR" in
    /var/lib/rancher/k3s|/var/lib/rancher/k3s/*)
        if (( ! ALLOW_LIVE_OVERWRITE )); then
            echo "ERROR: refusing to restore directly into live k3s path without --allow-live-overwrite" >&2
            exit 1
        fi
        ;;
esac

[[ -x "$AGE_BIN" ]] || { echo "ERROR: age executable not found: $AGE_BIN" >&2; exit 1; }
command -v sqlite3 >/dev/null 2>&1 || { echo "ERROR: sqlite3 is required" >&2; exit 127; }
[[ -d "$BACKUP_DIR" ]] || { echo "ERROR: backup directory not found: $BACKUP_DIR" >&2; exit 1; }
[[ -r "$IDENTITY" && -s "$IDENTITY" ]] || { echo "ERROR: age identity file missing or empty: $IDENTITY" >&2; exit 1; }

state_age="$BACKUP_DIR/k3s-state.db.$TS.age"
keys_age="$BACKUP_DIR/sealedsecrets-controller-keys.$TS.yaml.age"
sealed_yaml="$BACKUP_DIR/sealedsecrets.$TS.yaml"
argocd_yaml="$BACKUP_DIR/argocd-resources.no-secrets.$TS.yaml"
manifest_file="$BACKUP_DIR/k3s-manifest.$TS.sha256"

for req in "$state_age" "$keys_age" "$sealed_yaml" "$argocd_yaml"; do
    [[ -f "$req" && -s "$req" ]] || {
        echo "ERROR: required backup artifact missing or empty: $req" >&2
        exit 1
    }
done

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
    fi
}

if [[ -f "$manifest_file" ]]; then
    verified_entries=0
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        expected_hash=$(awk '{print $1}' <<<"$line")
        rel_name=$(awk '{print $2}' <<<"$line")
        [[ -n "$expected_hash" && -n "$rel_name" ]] || {
            echo "ERROR: malformed manifest line in $manifest_file" >&2
            exit 1
        }
        [[ "$rel_name" != */* && "$rel_name" != ".." && "$rel_name" != "." ]] || {
            echo "ERROR: invalid filename in manifest: $rel_name" >&2
            exit 1
        }
        actual_hash=$(sha256_file "$BACKUP_DIR/$rel_name")
        if [[ "$actual_hash" != "$expected_hash" ]]; then
            echo "ERROR: SHA-256 mismatch for $rel_name" >&2
            exit 1
        fi
        ((verified_entries += 1))
    done <"$manifest_file"
    if (( verified_entries < 4 )); then
        echo "ERROR: manifest verified fewer than 4 expected artifacts ($verified_entries)" >&2
        exit 1
    fi
elif (( REQUIRE_MANIFEST )); then
    echo "ERROR: required SHA-256 manifest missing: $manifest_file" >&2
    exit 1
fi

mkdir -p "$TARGET_DIR"
chmod 700 "$TARGET_DIR"

work_dir=$(mktemp -d "$TARGET_DIR/.restore-work.XXXXXX")
chmod 700 "$work_dir"
cleanup() {
    rm -rf -- "$work_dir"
}
trap cleanup EXIT

dec_db="$work_dir/state.db"
dec_keys="$work_dir/sealedsecrets-controller-keys.yaml"

# 1. Decrypt and validate k3s SQLite database.
"$AGE_BIN" -d -i "$IDENTITY" -o "$dec_db" "$state_age"
chmod 600 "$dec_db"
[[ -s "$dec_db" ]] || { echo "ERROR: decrypted state.db is empty" >&2; exit 1; }

hdr=$(LC_ALL=C head -c 15 -- "$dec_db" 2>/dev/null || true)
if [[ "$hdr" != "SQLite format 3" ]]; then
    echo "ERROR: decrypted state.db is not a valid SQLite 3 database" >&2
    exit 1
fi

integrity=$(sqlite3 -batch -noheader -list "file:${dec_db}?mode=ro" 'PRAGMA integrity_check;' | tr -d '\r')
if [[ "$integrity" != "ok" ]]; then
    echo "ERROR: decrypted state.db failed integrity_check: $integrity" >&2
    exit 1
fi

table_count=$(sqlite3 -batch -noheader -list "file:${dec_db}?mode=ro" \
    "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';" \
    | tr -d '[:space:]')
if [[ ! "$table_count" =~ ^[0-9]+$ ]] || (( table_count < 1 )); then
    echo "ERROR: decrypted state.db has zero user tables" >&2
    exit 1
fi

has_req=$(sqlite3 -batch -noheader -list "file:${dec_db}?mode=ro" \
    "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='${REQUIRED_TABLE}';" \
    | tr -d '[:space:]')
if [[ "$has_req" != "1" ]]; then
    echo "ERROR: decrypted state.db is missing required table: $REQUIRED_TABLE" >&2
    exit 1
fi

req_rows=$(sqlite3 -batch -noheader -list "file:${dec_db}?mode=ro" \
    "SELECT count(*) FROM \"${REQUIRED_TABLE}\";" \
    | tr -d '[:space:]')
if [[ ! "$req_rows" =~ ^[0-9]+$ ]] || (( req_rows < 1 )); then
    echo "ERROR: decrypted state.db required table '$REQUIRED_TABLE' has zero rows" >&2
    exit 1
fi

# 2. Decrypt and validate Sealed Secrets controller keys (never print contents).
"$AGE_BIN" -d -i "$IDENTITY" -o "$dec_keys" "$keys_age"
chmod 600 "$dec_keys"
[[ -s "$dec_keys" ]] || { echo "ERROR: decrypted sealed-secrets keys file is empty" >&2; exit 1; }
if ! grep -q 'sealedsecrets.bitnami.com/sealed-secrets-key' "$dec_keys"; then
    echo "ERROR: decrypted keys manifest lacks expected sealed-secrets key label" >&2
    exit 1
fi

# 3. Verify Argo CD manifest does not contain plaintext Secret objects.
if grep -Eq '^[[:space:]]*kind:[[:space:]]*Secret([[:space:]]|$)' "$argocd_yaml"; then
    echo "ERROR: Argo CD backup manifest unexpectedly contains a Secret object" >&2
    exit 1
fi

# 4. Install verified artifacts into isolated target directory.
mkdir -p "$TARGET_DIR/db" "$TARGET_DIR/manifests"
chmod 700 "$TARGET_DIR/db" "$TARGET_DIR/manifests"

mv -f -- "$dec_db" "$TARGET_DIR/db/state.db"
mv -f -- "$dec_keys" "$TARGET_DIR/manifests/sealedsecrets-controller-keys.yaml"
cp -f -- "$sealed_yaml" "$TARGET_DIR/manifests/sealedsecrets.yaml"
cp -f -- "$argocd_yaml" "$TARGET_DIR/manifests/argocd-resources.no-secrets.yaml"
chmod 600 \
    "$TARGET_DIR/db/state.db" \
    "$TARGET_DIR/manifests/sealedsecrets-controller-keys.yaml" \
    "$TARGET_DIR/manifests/sealedsecrets.yaml" \
    "$TARGET_DIR/manifests/argocd-resources.no-secrets.yaml"

printf 'restore_status=ok timestamp=%s tables=%s %s_rows=%s target=%s\n' \
    "$TS" "$table_count" "$REQUIRED_TABLE" "$req_rows" "$TARGET_DIR"
