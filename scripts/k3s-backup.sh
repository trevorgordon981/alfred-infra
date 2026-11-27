#!/usr/bin/env bash
# Secret-safe k3s disaster-recovery backup.
#
# The cluster database and sealed-secrets controller keys contain plaintext
# secret material.  They are streamed directly into age encryption and are
# never written to local or NAS storage in plaintext.  Argo CD Secret objects
# are omitted; SealedSecret CRs are the portable source of truth.
#
# Required environment variables:
#   K3S_BACKUP_SPARK     — SSH target for the k3s control-plane node (e.g. user@100.x.y.z)
#   K3S_BACKUP_NAS       — SSH target for off-box backup storage (e.g. user@nas.example.ts.net)
#   K3S_BACKUP_NAS_DEST  — Remote destination directory on the NAS (e.g. /volume1/Backups/k3s)
set -Eeuo pipefail
umask 077

resolve_bin() {
    local preferred=$1 fallback=$2
    if [[ -x "$preferred" ]]; then
        printf '%s\n' "$preferred"
    else
        command -v "$fallback" 2>/dev/null || printf '%s\n' "$preferred"
    fi
}

readonly DEST="${K3S_BACKUP_DEST:-$HOME/k3s-backups}"
readonly LOG="${K3S_BACKUP_LOG:-$HOME/Library/Logs/k3s-backup.log}"
readonly TS="${K3S_BACKUP_TS:-$(date -u +%Y%m%dT%H%M%SZ)}"
readonly K="${KUBECTL_BIN:-$(resolve_bin /opt/homebrew/bin/kubectl kubectl)}"
readonly AGE="${AGE_BIN:-$(resolve_bin /opt/homebrew/bin/age age)}"
readonly RSYNC="${RSYNC_BIN:-$(resolve_bin /opt/homebrew/bin/rsync rsync)}"
readonly SSH_BIN="${SSH_BIN:-ssh}"
readonly RECIPIENTS="${K3S_BACKUP_AGE_RECIPIENTS:-$HOME/.config/backup/k3s-age-recipients.txt}"
readonly SPARK="${K3S_BACKUP_SPARK:?set K3S_BACKUP_SPARK to the k3s control-plane SSH target, e.g. user@100.x.y.z}"
readonly NAS="${K3S_BACKUP_NAS:?set K3S_BACKUP_NAS to the NAS SSH target, e.g. user@nas.example.ts.net}"
readonly NAS_DEST="${K3S_BACKUP_NAS_DEST:?set K3S_BACKUP_NAS_DEST to the remote backup directory, e.g. /volume1/Backups/k3s}"
readonly K3S_DB_PATH="${K3S_DB_PATH:-/var/lib/rancher/k3s/server/db/state.db}"
readonly K3S_REQUIRED_TABLE="${K3S_REQUIRED_TABLE:-kine}"
readonly K3S_SUDO_PREFIX="${K3S_SUDO_PREFIX-sudo}"
readonly KEEP_LOCAL="${K3S_BACKUP_KEEP_LOCAL:-7}"
readonly KEEP_NAS="${K3S_BACKUP_KEEP_NAS:-14}"
readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly RESTORE_RUNBOOK="$SCRIPT_DIR/k3s-RESTORE.md"
readonly RESTORE_SCRIPT="$SCRIPT_DIR/k3s-restore.sh"
readonly -a SSH=("$SSH_BIN" -o ConnectTimeout=15 -o BatchMode=yes)

if [[ ! "$TS" =~ ^[A-Za-z0-9._-]+$ ]]; then
    echo "ERROR: K3S_BACKUP_TS must contain only [A-Za-z0-9._-]" >&2
    exit 2
fi
if [[ ! "$K3S_REQUIRED_TABLE" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
    echo "ERROR: K3S_REQUIRED_TABLE must be a valid SQL identifier" >&2
    exit 2
fi
if [[ ! "$KEEP_LOCAL" =~ ^[0-9]+$ ]] || (( KEEP_LOCAL < 1 )); then
    echo "ERROR: K3S_BACKUP_KEEP_LOCAL must be a positive integer" >&2
    exit 2
fi
if [[ ! "$KEEP_NAS" =~ ^[0-9]+$ ]] || (( KEEP_NAS < 1 )); then
    echo "ERROR: K3S_BACKUP_KEEP_NAS must be a positive integer" >&2
    exit 2
fi

sh_quote() {
    printf "'%s'" "${1//\'/\'\\\'\'}"
}

mkdir -p "$DEST" "$(dirname -- "$LOG")"
chmod 700 "$DEST"
find "$DEST" -maxdepth 1 -type f -exec chmod 600 {} +
touch "$LOG"
chmod 600 "$LOG"

log() {
    echo "[$(date '+%F %T')] $*" >>"$LOG"
}

fail=0
STAGE_DIR=""

cleanup() {
    if [[ -n "$STAGE_DIR" && -d "$STAGE_DIR" ]]; then
        rm -rf -- "$STAGE_DIR"
    fi
}
trap cleanup EXIT

require_executable() {
    [[ -x "$1" ]] || {
        log "ERROR: required executable is unavailable: $1"
        exit 1
    }
}

sha256_file() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
    fi
}

verify_age_envelope() {
    local file=$1
    [[ -s "$file" ]] || return 1
    local hdr
    hdr=$(LC_ALL=C head -c 21 -- "$file" 2>/dev/null || true)
    [[ "$hdr" == "age-encryption.org/v1" ]]
}

# Shared POSIX sh library for complete-generation manifest verification and
# generation-unit retention pruning (used identically locally and on NAS).
# Only complete, SHA-256-verified generations count toward KEEP_LOCAL/KEEP_NAS;
# incomplete/corrupt/orphan files and stale .staging.* directories are cleaned
# up without ever evicting a complete restorable generation.
readonly GENERATION_UNIT_SH_LIB=$(cat <<'EOF'
sha256_one() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$1" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$1" | awk '{print $NF}'
    else
        python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
    fi
}

verify_generation_in_dir() {
    _vdir=$1
    _vts=$2
    _f1="k3s-state.db.${_vts}.age"
    _f2="argocd-resources.no-secrets.${_vts}.yaml"
    _f3="sealedsecrets.${_vts}.yaml"
    _f4="sealedsecrets-controller-keys.${_vts}.yaml.age"
    _mf="k3s-manifest.${_vts}.sha256"

    for _f in "$_f1" "$_f2" "$_f3" "$_f4" "$_mf"; do
        [ -f "$_vdir/$_f" ] && [ ! -L "$_vdir/$_f" ] && [ -s "$_vdir/$_f" ] || return 1
    done

    _s1=0
    _s2=0
    _s3=0
    _s4=0
    _bad=0
    while IFS= read -r _line || [ -n "$_line" ]; do
        [ -n "$_line" ] || continue
        _hash=$(printf '%s\n' "$_line" | awk '{print $1}')
        _name=$(printf '%s\n' "$_line" | awk '{print $2}')
        _extra=$(printf '%s\n' "$_line" | awk '{print $3}')
        if [ -n "$_extra" ] || [ -z "$_hash" ] || [ -z "$_name" ]; then
            _bad=1
            break
        fi
        case "$_hash" in
            *[!0-9a-fA-F]*)
                _bad=1
                break
                ;;
        esac
        if [ "${#_hash}" -ne 64 ]; then
            _bad=1
            break
        fi
        case "$_name" in
            "$_f1")
                [ "$_s1" -eq 0 ] || { _bad=1; break; }
                _s1=1
                ;;
            "$_f2")
                [ "$_s2" -eq 0 ] || { _bad=1; break; }
                _s2=1
                ;;
            "$_f3")
                [ "$_s3" -eq 0 ] || { _bad=1; break; }
                _s3=1
                ;;
            "$_f4")
                [ "$_s4" -eq 0 ] || { _bad=1; break; }
                _s4=1
                ;;
            *)
                _bad=1
                break
                ;;
        esac
        _actual=$(sha256_one "$_vdir/$_name") || { _bad=1; break; }
        if [ "$_actual" != "$_hash" ]; then
            _bad=1
            break
        fi
    done <"$_vdir/$_mf"

    [ "$_bad" -eq 0 ] && [ "$_s1" -eq 1 ] && [ "$_s2" -eq 1 ] && [ "$_s3" -eq 1 ] && [ "$_s4" -eq 1 ]
}

remove_generation_files() {
    _rts=$1
    rm -f -- \
        "k3s-state.db.${_rts}.age" \
        "argocd-resources.no-secrets.${_rts}.yaml" \
        "sealedsecrets.${_rts}.yaml" \
        "sealedsecrets-controller-keys.${_rts}.yaml.age" \
        "k3s-manifest.${_rts}.sha256"
}

prune_generations_in_dir() {
    _pdir=$1
    _keep=$2
    _cur_ts=$3
    cd "$_pdir" || return 1

    # Fail closed: never prune anything unless the newly promoted generation
    # itself passes complete-unit SHA-256 verification.
    verify_generation_in_dir "." "$_cur_ts" || {
        echo "ERROR: refusing retention pruning because current generation $_cur_ts failed verification" >&2
        return 1
    }

    _cand_list=$(
        {
            for _p in k3s-state.db.*.age; do
                [ -e "$_p" ] || [ -L "$_p" ] || continue
                _t=${_p#k3s-state.db.}
                printf '%s\n' "${_t%.age}"
            done
            for _p in argocd-resources.no-secrets.*.yaml; do
                [ -e "$_p" ] || [ -L "$_p" ] || continue
                _t=${_p#argocd-resources.no-secrets.}
                printf '%s\n' "${_t%.yaml}"
            done
            for _p in sealedsecrets.*.yaml; do
                [ -e "$_p" ] || [ -L "$_p" ] || continue
                _t=${_p#sealedsecrets.}
                printf '%s\n' "${_t%.yaml}"
            done
            for _p in sealedsecrets-controller-keys.*.yaml.age; do
                [ -e "$_p" ] || [ -L "$_p" ] || continue
                _t=${_p#sealedsecrets-controller-keys.}
                printf '%s\n' "${_t%.yaml.age}"
            done
            for _p in k3s-manifest.*.sha256; do
                [ -e "$_p" ] || [ -L "$_p" ] || continue
                _t=${_p#k3s-manifest.}
                printf '%s\n' "${_t%.sha256}"
            done
        } | LC_ALL=C sort -u | LC_ALL=C sort -r
    ) || return 1

    printf '%s\n' "$_cand_list" | {
        _complete_count=0
        while IFS= read -r _cts; do
            [ -n "$_cts" ] || continue
            case "$_cts" in
                */*|"."|"..") continue ;;
            esac
            if verify_generation_in_dir "." "$_cts"; then
                _complete_count=$((_complete_count + 1))
                if [ "$_complete_count" -gt "$_keep" ]; then
                    remove_generation_files "$_cts"
                fi
            else
                # Incomplete/corrupt/orphan generation does not consume a
                # retention slot and is cleaned up as a unit.
                remove_generation_files "$_cts"
            fi
        done
    } || return 1

    for _st in .staging.*; do
        [ -d "$_st" ] && rm -rf -- "$_st"
    done

    chmod 700 .
    find . -maxdepth 1 -type f ! -name 'k3s-restore.sh' -exec chmod 600 {} +
}
EOF
)

prune_local_generations() {
    local dir=$1 keep=$2 cur_ts=$3
    /bin/sh -eu -c "${GENERATION_UNIT_SH_LIB}
prune_generations_in_dir $(sh_quote "$dir") $(sh_quote "$keep") $(sh_quote "$cur_ts")" 2>>"$LOG"
}

log "=== backup $TS ==="

# Refuse to declare the backup set healthy while known plaintext generations
# remain. Names are checked without reading or printing file contents.
legacy_local=$(find "$DEST" -maxdepth 1 -type f \
    \( \( -name 'k3s-state.db.*' ! -name '*.age' \) \
       -o -name 'argocd-state.*.yaml' \
       -o \( -name 'sealedsecrets-controller-keys.*.yaml' ! -name '*.age' \) \) \
    -print -quit)
if [[ -n "$legacy_local" ]]; then
    log "ERROR: legacy plaintext Kubernetes backups remain locally; follow k3s-RESTORE.md"
    fail=1
fi
unset legacy_local

require_executable "$K"
require_executable "$AGE"
require_executable "$RSYNC"
[[ -s "$RECIPIENTS" ]] || {
    log "ERROR: age recipient file is missing/empty: $RECIPIENTS"
    exit 1
}
[[ -r "$RESTORE_RUNBOOK" ]] || {
    log "ERROR: restore runbook is missing: $RESTORE_RUNBOOK"
    exit 1
}

# Stage the full generation privately so partial/failed runs never publish
# artifacts or trigger retention pruning of prior recoverable generations.
STAGE_DIR=$(mktemp -d "$DEST/.staging.$TS.XXXXXX")
chmod 700 "$STAGE_DIR"

state_name="k3s-state.db.$TS.age"
argocd_name="argocd-resources.no-secrets.$TS.yaml"
sealed_name="sealedsecrets.$TS.yaml"
keys_name="sealedsecrets-controller-keys.$TS.yaml.age"
manifest_name="k3s-manifest.$TS.sha256"

state_stage="$STAGE_DIR/$state_name"
argocd_stage="$STAGE_DIR/$argocd_name"
sealed_stage="$STAGE_DIR/$sealed_name"
keys_stage="$STAGE_DIR/$keys_name"
manifest_stage="$STAGE_DIR/$manifest_name"

# 1. Atomically copy the k3s SQLite database on the control plane and stream it
#    straight into age.  Refuse missing/empty sources BEFORE invoking sqlite3,
#    open read-only via SQLite URI, and validate PRAGMA integrity_check plus
#    sqlite_master table/row counts before emitting any bytes.
sudo_cmd=""
if [[ -n "$K3S_SUDO_PREFIX" ]]; then
    sudo_cmd="${K3S_SUDO_PREFIX} "
fi
printf -v quoted_db '%q' "$K3S_DB_PATH"
printf -v quoted_req_table '%q' "$K3S_REQUIRED_TABLE"

remote_dump=$(cat <<EOF
set -eu
umask 077
db=${quoted_db}
req_table=${quoted_req_table}
command -v sqlite3 >/dev/null 2>&1 || { echo "ERROR: sqlite3 missing on remote" >&2; exit 127; }
${sudo_cmd}test -f "\$db" || { echo "ERROR: k3s SQLite source missing: \$db" >&2; exit 20; }
${sudo_cmd}test -s "\$db" || { echo "ERROR: k3s SQLite source empty: \$db" >&2; exit 21; }
hdr=\$(${sudo_cmd}head -c 15 "\$db" 2>/dev/null || true)
if [ "\$hdr" != "SQLite format 3" ]; then
    echo "ERROR: k3s SQLite source lacks valid SQLite header: \$db" >&2
    exit 22
fi
t=\$(${sudo_cmd}mktemp /tmp/k3s-state.db.XXXXXX) || exit 1
cleanup_remote() { ${sudo_cmd}rm -f "\$t"; }
trap cleanup_remote EXIT
${sudo_cmd}chmod 600 "\$t"
${sudo_cmd}sqlite3 -batch -noheader "file:\${db}?mode=ro" ".timeout 5000" ".backup '\$t'" >/dev/null
${sudo_cmd}test -s "\$t" || { echo "ERROR: SQLite backup snapshot empty" >&2; exit 23; }
ic=\$(${sudo_cmd}sqlite3 -batch -noheader -list "file:\${t}?mode=ro" 'PRAGMA integrity_check;' | tr -d '\r')
if [ "\$ic" != "ok" ]; then
    echo "ERROR: SQLite integrity_check failed: \$ic" >&2
    exit 24
fi
tbl_cnt=\$(${sudo_cmd}sqlite3 -batch -noheader -list "file:\${t}?mode=ro" "SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';" | tr -d '[:space:]')
case "\$tbl_cnt" in
    ''|*[!0-9]*|0) echo "ERROR: SQLite snapshot has zero user tables" >&2; exit 25 ;;
esac
has_req=\$(${sudo_cmd}sqlite3 -batch -noheader -list "file:\${t}?mode=ro" "SELECT count(*) FROM sqlite_master WHERE type='table' AND name='\${req_table}';" | tr -d '[:space:]')
if [ "\$has_req" != "1" ]; then
    echo "ERROR: required k3s table missing: \$req_table" >&2
    exit 26
fi
req_rows=\$(${sudo_cmd}sqlite3 -batch -noheader -list "file:\${t}?mode=ro" "SELECT count(*) FROM \"\${req_table}\";" | tr -d '[:space:]')
case "\$req_rows" in
    ''|*[!0-9]*|0) echo "ERROR: required k3s table '\$req_table' has zero rows" >&2; exit 27 ;;
esac
${sudo_cmd}cat "\$t"
EOF
)

if "${SSH[@]}" "$SPARK" "$remote_dump" 2>>"$LOG" \
    | "$AGE" -R "$RECIPIENTS" -o "$state_stage" 2>>"$LOG" \
    && verify_age_envelope "$state_stage"; then
    chmod 600 "$state_stage"
    log "encrypted state.db staged ($(du -h "$state_stage" | cut -f1))"
else
    log "ERROR: encrypted state.db backup failed/empty or failed validation"
    rm -f -- "$state_stage"
    fail=1
fi

# 2. Back up only non-Secret Argo CD resources.  The old dump included Secret
#    objects (base64 is encoding, not encryption) and must be remediated using
#    the legacy-cleanup section of the restore runbook.
if "$K" -n argocd get \
    applications.argoproj.io,appprojects.argoproj.io,configmaps \
    -o yaml >"$argocd_stage" 2>>"$LOG" \
    && [[ -s "$argocd_stage" ]]; then
    if grep -Eq '^[[:space:]]*kind:[[:space:]]*Secret([[:space:]]|$)' "$argocd_stage"; then
        log "ERROR: Argo CD dump unexpectedly contained a Secret object; refusing to publish"
        rm -f -- "$argocd_stage"
        fail=1
    else
        chmod 600 "$argocd_stage"
        log "Argo CD non-Secret resources staged"
    fi
else
    log "ERROR: Argo CD non-Secret resource dump failed/empty"
    rm -f -- "$argocd_stage"
    fail=1
fi

# 3. SealedSecret CRs contain ciphertext and are safe to store, but retain
#    private file modes because names/metadata can still be sensitive.
if "$K" get sealedsecrets -A -o yaml >"$sealed_stage" 2>>"$LOG" \
    && [[ -s "$sealed_stage" ]]; then
    chmod 600 "$sealed_stage"
    log "SealedSecret CRs staged"
else
    log "ERROR: SealedSecret CR dump failed/empty"
    rm -f -- "$sealed_stage"
    fail=1
fi

# 4. The controller's decryption keys are required to recover the SealedSecret
#    CRs.  Verify a key exists, then stream the YAML directly into age.
if key_names=$("$K" -n kube-system get secret \
    -l sealedsecrets.bitnami.com/sealed-secrets-key -o name 2>>"$LOG") \
    && [[ -n "$key_names" ]]; then
    unset key_names
    if "$K" -n kube-system get secret \
        -l sealedsecrets.bitnami.com/sealed-secrets-key -o yaml 2>>"$LOG" \
        | "$AGE" -R "$RECIPIENTS" -o "$keys_stage" 2>>"$LOG" \
        && verify_age_envelope "$keys_stage"; then
        chmod 600 "$keys_stage"
        log "sealed-secrets controller keys staged"
    else
        log "ERROR: sealed-secrets controller key encryption failed/empty"
        rm -f -- "$keys_stage"
        fail=1
    fi
else
    unset key_names
    log "ERROR: no sealed-secrets controller key was found"
    fail=1
fi

# Gate local publication and retention strictly on complete-generation success.
# A failed or partial run MUST NOT publish artifacts or prune prior generations.
if (( fail != 0 )); then
    log "ERROR: generation $TS failed validation; refusing publication and preserving prior generations"
    log "=== COMPLETED WITH ERRORS (fail=$fail) ==="
    exit 1
fi

# Build per-generation SHA-256 manifest before publishing.
{
    for name in "$state_name" "$argocd_name" "$sealed_name" "$keys_name"; do
        printf '%s  %s\n' "$(sha256_file "$STAGE_DIR/$name")" "$name"
    done
} >"$manifest_stage"
chmod 600 "$manifest_stage"

state_out="$DEST/$state_name"
argocd_out="$DEST/$argocd_name"
sealed_out="$DEST/$sealed_name"
keys_out="$DEST/$keys_name"
manifest_out="$DEST/$manifest_name"

mv -f -- "$state_stage" "$state_out"
mv -f -- "$argocd_stage" "$argocd_out"
mv -f -- "$sealed_stage" "$sealed_out"
mv -f -- "$keys_stage" "$keys_out"
mv -f -- "$manifest_stage" "$manifest_out"
rmdir -- "$STAGE_DIR" 2>/dev/null || rm -rf -- "$STAGE_DIR"
STAGE_DIR=""
log "complete generation $TS published locally"

# Keep KEEP_LOCAL complete, SHA-256-verified local generations as atomic units.
# Plaintext legacy names are intentionally not matched or deleted automatically.
if ! prune_local_generations "$DEST" "$KEEP_LOCAL" "$TS"; then
    log "ERROR: local complete-generation retention pruning failed"
    fail=1
fi

# 5. Stage this verified complete generation in a private temporary directory on
#    the NAS, verify all 4 SHA-256 digests against the transferred manifest on
#    the NAS, atomically promote the complete generation into NAS_DEST, and only
#    then apply complete-generation unit retention.  A failed or partial transfer
#    never pollutes NAS_DEST and never consumes a retention slot.
quoted_nas_dest=$(sh_quote "$NAS_DEST")
quoted_ts=$(sh_quote "$TS")
if "${SSH[@]}" "$NAS" "umask 077; mkdir -p ${quoted_nas_dest} && chmod 700 ${quoted_nas_dest}" \
    2>>"$LOG"; then
    nas_legacy_rc=0
    "${SSH[@]}" "$NAS" \
        "legacy=\$(find ${quoted_nas_dest} -maxdepth 1 -type f \
            \\( \\( -name 'k3s-state.db.*' ! -name '*.age' \\) \
               -o -name 'argocd-state.*.yaml' \
               -o \\( -name 'sealedsecrets-controller-keys.*.yaml' ! -name '*.age' \\) \\) \
            -print -quit) || exit 43; [ -z \"\$legacy\" ] || exit 42" \
        2>>"$LOG" || nas_legacy_rc=$?
    if (( nas_legacy_rc == 42 )); then
        log "ERROR: legacy plaintext Kubernetes backups remain on NAS; follow RESTORE.md"
        fail=1
    elif (( nas_legacy_rc != 0 )); then
        log "ERROR: could not verify NAS for legacy plaintext backups"
        fail=1
    fi

    remote_stage=""
    nas_push_ok=1
    if remote_stage=$("${SSH[@]}" "$NAS" \
        "umask 077; d=\$(mktemp -d ${quoted_nas_dest}/.staging.${quoted_ts}.XXXXXX) && chmod 700 \"\$d\" && printf '%s\n' \"\$d\"" \
        2>>"$LOG") && [[ -n "$remote_stage" && "$remote_stage" == "$NAS_DEST/.staging."* ]]; then
        for file in "$state_out" "$argocd_out" "$sealed_out" "$keys_out" "$manifest_out"; do
            if "$RSYNC" -a --chmod=u=rw,go= \
                -e "$SSH_BIN -o BatchMode=yes -o ConnectTimeout=15" \
                "$file" "$NAS:$remote_stage/" 2>>"$LOG"; then
                log "NAS(stage) <- $(basename -- "$file")"
            else
                log "ERROR: NAS push failed for $(basename -- "$file")"
                nas_push_ok=0
                fail=1
            fi
        done
    else
        log "ERROR: could not create remote staging directory on NAS"
        remote_stage=""
        nas_push_ok=0
        fail=1
    fi

    if "$RSYNC" -a --chmod=u=rw,go= \
        -e "$SSH_BIN -o BatchMode=yes -o ConnectTimeout=15" \
        "$RESTORE_RUNBOOK" "$NAS:$NAS_DEST/RESTORE.md" 2>>"$LOG"; then
        log "NAS <- RESTORE.md"
    else
        log "ERROR: NAS push failed for RESTORE.md"
        nas_push_ok=0
        fail=1
    fi

    if [[ -r "$RESTORE_SCRIPT" ]]; then
        if "$RSYNC" -a --chmod=u=rwx,go= \
            -e "$SSH_BIN -o BatchMode=yes -o ConnectTimeout=15" \
            "$RESTORE_SCRIPT" "$NAS:$NAS_DEST/k3s-restore.sh" 2>>"$LOG"; then
            log "NAS <- k3s-restore.sh"
        else
            log "ERROR: NAS push failed for k3s-restore.sh"
            nas_push_ok=0
            fail=1
        fi
    fi

    if (( nas_push_ok && fail == 0 )) && [[ -n "$remote_stage" ]]; then
        quoted_remote_stage=$(sh_quote "$remote_stage")
        quoted_keep_nas=$(sh_quote "$KEEP_NAS")
        remote_promote_and_prune=$(cat <<EOF
set -eu
umask 077
${GENERATION_UNIT_SH_LIB}
_stage=${quoted_remote_stage}
_dest=${quoted_nas_dest}
_ts=${quoted_ts}
_keep=${quoted_keep_nas}
if ! verify_generation_in_dir "\$_stage" "\$_ts"; then
    rm -rf -- "\$_stage"
    echo "ERROR: remote staged generation \$_ts failed SHA-256 verification" >&2
    exit 1
fi
chmod 600 \
    "\$_stage/k3s-state.db.\${_ts}.age" \
    "\$_stage/argocd-resources.no-secrets.\${_ts}.yaml" \
    "\$_stage/sealedsecrets.\${_ts}.yaml" \
    "\$_stage/sealedsecrets-controller-keys.\${_ts}.yaml.age" \
    "\$_stage/k3s-manifest.\${_ts}.sha256"
mv -f -- "\$_stage/k3s-state.db.\${_ts}.age" "\$_dest/k3s-state.db.\${_ts}.age"
mv -f -- "\$_stage/argocd-resources.no-secrets.\${_ts}.yaml" "\$_dest/argocd-resources.no-secrets.\${_ts}.yaml"
mv -f -- "\$_stage/sealedsecrets.\${_ts}.yaml" "\$_dest/sealedsecrets.\${_ts}.yaml"
mv -f -- "\$_stage/sealedsecrets-controller-keys.\${_ts}.yaml.age" "\$_dest/sealedsecrets-controller-keys.\${_ts}.yaml.age"
mv -f -- "\$_stage/k3s-manifest.\${_ts}.sha256" "\$_dest/k3s-manifest.\${_ts}.sha256"
rmdir -- "\$_stage" 2>/dev/null || rm -rf -- "\$_stage"
prune_generations_in_dir "\$_dest" "\$_keep" "\$_ts"
EOF
)
        if "${SSH[@]}" "$NAS" "$remote_promote_and_prune" 2>>"$LOG"; then
            log "NAS generation $TS verified, promoted, and unit retention applied"
        else
            log "ERROR: NAS generation promotion/retention failed"
            "${SSH[@]}" "$NAS" "rm -rf -- ${quoted_remote_stage}" 2>>"$LOG" || true
            fail=1
        fi
    else
        if [[ -n "$remote_stage" ]]; then
            quoted_remote_stage=$(sh_quote "$remote_stage")
            "${SSH[@]}" "$NAS" "rm -rf -- ${quoted_remote_stage}" 2>>"$LOG" || true
        fi
        log "WARNING: skipping NAS promotion and retention because transfer or verification failed"
    fi
else
    log "ERROR: NAS unreachable; local encrypted copies kept, NAS push skipped"
    fail=1
fi

sizes=$(du -sh "$DEST"/*"$TS"* 2>/dev/null | tr '\n' ' ' || true)
log "sizes: ${sizes:-none}"
if (( fail != 0 )); then
    log "=== COMPLETED WITH ERRORS (fail=$fail) ==="
    exit 1
fi
log "=== OK ==="
exit 0
