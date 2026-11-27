#!/usr/bin/env bash
# Fail-closed SQLite backup helper.
#
# Refuses missing or empty source databases BEFORE invoking sqlite3 (so sqlite3
# can never silently create a new empty database), opens the source strictly
# read-only via SQLite URI mode, snapshots with .backup into a private temp
# file, and verifies PRAGMA integrity_check plus non-empty sqlite_master schema
# (and optional required table + row count) before publishing.
set -Eeuo pipefail
umask 077

usage() {
    cat >&2 <<'EOF'
Usage:
  sqlite-safe-backup.sh [--required-table <name>] [--allow-empty-rows] <source_db> <dest_db>
  sqlite-safe-backup.sh [--required-table <name>] [--allow-empty-rows] --stdout <source_db>
EOF
    exit 2
}

REQUIRED_TABLE=""
ALLOW_EMPTY_ROWS=0
STDOUT_MODE=0

while (($# > 0)); do
    case "$1" in
        --required-table)
            (($# >= 2)) || usage
            REQUIRED_TABLE="$2"
            shift 2
            ;;
        --allow-empty-rows)
            ALLOW_EMPTY_ROWS=1
            shift
            ;;
        --stdout)
            STDOUT_MODE=1
            shift
            ;;
        -h|--help)
            usage
            ;;
        --)
            shift
            break
            ;;
        -*)
            usage
            ;;
        *)
            break
            ;;
    esac
done

if (( STDOUT_MODE )); then
    (($# == 1)) || usage
    SRC_DB="$1"
    DEST_DB=""
else
    (($# == 2)) || usage
    SRC_DB="$1"
    DEST_DB="$2"
fi

if [[ -n "$REQUIRED_TABLE" && ! "$REQUIRED_TABLE" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
    echo "ERROR: invalid required table name: $REQUIRED_TABLE" >&2
    exit 2
fi

command -v sqlite3 >/dev/null 2>&1 || {
    echo "ERROR: sqlite3 is required" >&2
    exit 127
}

# Pre-check BEFORE calling sqlite3 so a missing path can never be auto-created.
if [[ ! -f "$SRC_DB" ]]; then
    echo "ERROR: SQLite source does not exist or is not a regular file: $SRC_DB" >&2
    exit 1
fi
if [[ ! -r "$SRC_DB" ]]; then
    echo "ERROR: SQLite source is not readable: $SRC_DB" >&2
    exit 1
fi
if [[ ! -s "$SRC_DB" ]]; then
    echo "ERROR: SQLite source is empty (0 bytes): $SRC_DB" >&2
    exit 1
fi

header=$(LC_ALL=C head -c 15 -- "$SRC_DB" 2>/dev/null || true)
if [[ "$header" != "SQLite format 3" ]]; then
    echo "ERROR: source does not have a valid SQLite 3 header: $SRC_DB" >&2
    exit 1
fi

tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/sqlite-safe-backup.XXXXXX")
chmod 700 "$tmp_dir"
tmp_db="$tmp_dir/snapshot.db"
cleanup() {
    rm -rf -- "$tmp_dir"
}
trap cleanup EXIT

# Escape single quotes for SQLite dot-command quoting.
escaped_tmp=${tmp_db//\'/\'\'}

# Open source strictly read-only via SQLite URI.
if ! sqlite3 -batch -noheader "file:${SRC_DB}?mode=ro" \
    ".timeout 5000" \
    ".backup '${escaped_tmp}'" >/dev/null; then
    echo "ERROR: sqlite3 .backup failed for $SRC_DB" >&2
    exit 1
fi

if [[ ! -s "$tmp_db" ]]; then
    echo "ERROR: SQLite backup snapshot is missing or empty" >&2
    exit 1
fi
chmod 600 "$tmp_db"

integrity=$(sqlite3 -batch -noheader -list "file:${tmp_db}?mode=ro" 'PRAGMA integrity_check;' | tr -d '\r')
if [[ "$integrity" != "ok" ]]; then
    echo "ERROR: SQLite integrity_check failed: $integrity" >&2
    exit 1
fi

table_count=$(sqlite3 -batch -noheader -list "file:${tmp_db}?mode=ro" \
    "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';" \
    | tr -d '[:space:]')
if [[ ! "$table_count" =~ ^[0-9]+$ ]] || (( table_count < 1 )); then
    echo "ERROR: SQLite backup contains zero user tables" >&2
    exit 1
fi

if [[ -n "$REQUIRED_TABLE" ]]; then
    has_req=$(sqlite3 -batch -noheader -list "file:${tmp_db}?mode=ro" \
        "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='${REQUIRED_TABLE}';" \
        | tr -d '[:space:]')
    if [[ "$has_req" != "1" ]]; then
        echo "ERROR: required SQLite table missing: $REQUIRED_TABLE" >&2
        exit 1
    fi
    if (( ! ALLOW_EMPTY_ROWS )); then
        req_rows=$(sqlite3 -batch -noheader -list "file:${tmp_db}?mode=ro" \
            "SELECT count(*) FROM \"${REQUIRED_TABLE}\";" \
            | tr -d '[:space:]')
        if [[ ! "$req_rows" =~ ^[0-9]+$ ]] || (( req_rows < 1 )); then
            echo "ERROR: required SQLite table '$REQUIRED_TABLE' has zero rows" >&2
            exit 1
        fi
    fi
elif (( ! ALLOW_EMPTY_ROWS )); then
    non_empty_found=0
    while IFS= read -r tbl; do
        [[ -n "$tbl" ]] || continue
        esc_tbl=${tbl//\"/\"\"}
        cnt=$(sqlite3 -batch -noheader -list "file:${tmp_db}?mode=ro" \
            "SELECT count(*) FROM \"${esc_tbl}\";" \
            | tr -d '[:space:]')
        if [[ "$cnt" =~ ^[0-9]+$ ]] && (( cnt > 0 )); then
            non_empty_found=1
            break
        fi
    done < <(sqlite3 -batch -noheader -list "file:${tmp_db}?mode=ro" \
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';")
    if (( ! non_empty_found )); then
        echo "ERROR: SQLite backup has tables but zero rows across all user tables" >&2
        exit 1
    fi
fi

if (( STDOUT_MODE )); then
    cat -- "$tmp_db"
else
    dest_dir=$(dirname -- "$DEST_DB")
    mkdir -p "$dest_dir"
    mv -f -- "$tmp_db" "$DEST_DB"
    chmod 600 "$DEST_DB"
fi
