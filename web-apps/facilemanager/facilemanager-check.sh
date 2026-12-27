#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# facileManager SSH private key leak without login: check, hunt, mitigate  (v1)
# CVE-2026-159152 (GHSA-5v84-fh5m-7446), with GHSA-5qxh-hgqp-268p, GHSA-jxhm-pv2j-ggcg, GHSA-qcv6-j3qw-78gr
# The client installer branch of facileManager's admin-servers.php runs before
# any session check, gated only by an account key that is the same default on
# every install. If an administrator generated an SSH key pair (Settings >
# General > SSH Key Pair), anyone who reaches the web console can read the
# private key, then log in to every managed server as the update account
# (fm_user), whose sudo rule leads to root. Public exploit code exists; no
# attacks were reported as of Dec. 24, 2026. Not on CISA's KEV list.
#
#   Affected: facileManager core 6.0.10 and earlier. Fixed: 6.0.11, which also
#   fixes a database exposure and agent authentication bypass and a PHP file
#   inclusion. A separate client registration flaw can expose the same key
#   until the modules are updated too: fmDNS 7.4.8, fmDHCP 0.12.4, fmFirewall
#   3.4.2, fmWifi 0.9.5.
#
# Usage:
#   facilemanager-check.sh check [DIR ...]   # read-only: core and module versions on the console; fm_user, its key, and sudo rule on clients
#   facilemanager-check.sh hunt              # read-only: admin-servers.php requests with ssh= in the logs; fm_user logins and sudo use on clients
#   facilemanager-check.sh mitigate [--web auto|apache|nginx] [--dry-run] [--reload] [--force]
#                                            # refuse admin-servers.php requests that ask for an ssh_ option, checked by configtest or nginx -t
#   facilemanager-check.sh rollback [--dry-run] [--reload]
#   facilemanager-check.sh version | --help
#
# Exit codes: check: 0 nothing to do, 1 affected, 2 could not check. hunt: 0
# nothing found, 1 something to look at, 2 could not check. No facileManager:
# not applicable, exit 0.
#
# check reads the core version from fm-includes/version.php ($fm_version) and
# each module's from fm-modules/<module>/variables.inc.php, under DIR (default
# /var/www /srv /usr/share /opt /home) and in running containers. On a managed
# server it reports the client in /usr/local/facileManager, the update
# account's authorized_keys, and /etc/sudoers.d/99_fmDNS with its
# "!env_reset" default. It never prints a key or the API credentials.
#
# mitigate writes a web server rule that answers 403 to any request for
# admin-servers.php whose query names the ssh parameter, the request that
# returns the key, after the advisory's advice to block outside requests to
# admin-servers.php. Restricting the whole console to administrators' networks
# is better still. Apache must accept the rule (configtest), and nginx too
# (nginx -t), or it is undone at once; rollback removes it. After the update,
# generate a new key pair, remove the old public key from every managed
# server, and change console passwords and API credentials.
#
# Environment: FM_ROOTS, LOG_FILES, FM_USER (default fm_user), SCAN_CONTAINERS,
# STATE_DIR, NGINX_SNIPPET_DIR, NGINX_CONF_FILES, NGINX_MAIN_CONF,
# APACHE_CONF_AVAILABLE, APACHE_CONFD, PSF_LOCK_WAIT.
#
# Sources: facileManager advisories GHSA-5v84-fh5m-7446, GHSA-5qxh-hgqp-268p,
# GHSA-jxhm-pv2j-ggcg, and GHSA-qcv6-j3qw-78gr; facileManager 6.0.11 release
# notes; CWA Security's write-up; the CVE record (VulnCheck).
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/web-apps/facilemanager/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="facilemanager-check.sh"
SCRIPT_VERSION="1.0.1"
SCRIPT_DATE="2026-12-25"
CVE="CVE-2026-159152"
FM_ROOTS="${FM_ROOTS:-/var/www /srv /usr/share /opt /home}"
LOG_FILES="${LOG_FILES:-}"
FM_USER="${FM_USER:-fm_user}"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/facilemanager}"
CORE_FIXED="6.0.11"
MODS=("fmDNS|7.4.8" "fmDHCP|0.12.4" "fmFirewall|3.4.2" "fmWifi|0.9.5")
# ---------- common helpers (the same block is used in every check script) ----
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
[[ -t 1 ]] || { RED=''; GREEN=''; YELLOW=''; CYAN=''; NC=''; }
step()    { echo -e "\n${CYAN}=====${NC} $* ${CYAN}=====${NC}"; }
die()     { echo -e "${RED}[-] FATAL:${NC} $*" >&2; exit 2; }
ok()      { echo -e "  ${GREEN}check${NC} $*"; }
bad()     { echo -e "  ${RED}CRIT${NC}  $*"; }
caution() { echo -e "  ${YELLOW}WARN${NC}  $*"; }
inf()     { echo -e "  ${CYAN}info${NC}  $*"; }

# ---------- structured output and read-only mode (the same block in every script) ----------
# Generated from automation/output-block.bash by automation/psf-output.py; edit it there.
# --output jsonl (or PSF_OUTPUT=jsonl) writes JSON Lines, one record per line, when the script ends:
# a start record, an event for each finding, a text record for any other line, and a verdict.
# The format is described in automation/README.md. --output text, the default, changes nothing.
# NO_COLOR (https://no-color.org): set to anything, no color codes in the text output, for screen readers and logs.
if [[ -n "${NO_COLOR:-}" ]]; then
    for _psf_v in RED GREEN YELLOW CYAN NC BLUE BLU YEL RST GRN BOLD DIM; do [[ -n "${!_psf_v+x}" ]] && printf -v "$_psf_v" '%s' ''; done; unset _psf_v
fi
# PSF_READ_ONLY=1 refuses every command that changes the host, before it starts.
_PSF_FMT="${PSF_OUTPUT:-text}"; _psf_a=()
while (($#)); do
    case "$1" in
        --output) [[ $# -ge 2 ]] || { echo "--output needs a format: text or jsonl" >&2; exit 2; }; _PSF_FMT="$2"; shift 2 ;;
        --output=*) _PSF_FMT="${1#--output=}"; shift ;;
        *) _psf_a+=("$1"); shift ;;
    esac
done
set -- "${_psf_a[@]+"${_psf_a[@]}"}"; unset _psf_a
case "$_PSF_FMT" in text|jsonl) ;; *) echo "--output: unknown format '$_PSF_FMT' (text or jsonl; psf-report renders Markdown, HTML, and PDF)" >&2; exit 2 ;; esac
_PSF_CMD=""; for _psf_x in "$@"; do [[ "$_psf_x" == -* ]] || { _PSF_CMD="$_psf_x"; break; }; done; unset _psf_x

# A command that changes the host is refused in read-only mode, whatever else it is asked to do.
psf_refuse_change() {
    [[ "${PSF_READ_ONLY:-0}" == 1 ]] || return 0
    local m="read-only mode (PSF_READ_ONLY=1): ${1:-this change} refused; nothing was changed"
    if [[ "$_PSF_FMT" == jsonl ]]; then PSF_KIND="" _psf_ev error "$m"; else echo "$m" >&2; fi
    exit 2
}

# A check that found nothing to examine says so; only the jsonl verdict records it.
psf_not_applicable() { [[ "$_PSF_FMT" == jsonl ]] && _psf_rec applicable "" "$*"; return 0; }

if [[ "$_PSF_FMT" == jsonl ]]; then
    for _psf_v in RED GREEN YELLOW CYAN NC BLUE BLU YEL RST GRN BOLD DIM; do [[ -n "${!_psf_v+x}" ]] && printf -v "$_psf_v" '%s' ''; done; unset _psf_v   # the colors this script set
    _PSF_SELF="${BASH_SOURCE[0]}"; _PSF_TOOL="${SCRIPT_NAME:-${_PSF_SELF##*/}}"; _PSF_TOOL="${_PSF_TOOL%.sh}"
    _PSF_HOST="$(cat /proc/sys/kernel/hostname 2>/dev/null || uname -n 2>/dev/null || echo unknown)"
    _PSF_MAIN_PID="$BASHPID"; _PSF_T0="${EPOCHREALTIME:-$(date +%s)}"; _PSF_EXIT_CMD=""
    _PSF_RUN="${_PSF_HOST}-${_PSF_TOOL}-$(date -u +%Y%m%dT%H%M%SZ 2>/dev/null)-$$"
    # the tool's help and documentation page: category/folder/, or category/folder/subfolder/ for a nested tool
    _psf_d="$(cd "$(dirname "$_PSF_SELF")" 2>/dev/null && pwd)"; _psf_c="${_psf_d%/*}"; _psf_g="${_psf_c%/*}"; _psf_c="${_psf_c##*/}"; _psf_g="${_psf_g##*/}"
    case "$_psf_c" in
        servers|system|runtimes|web-apps|developer|threats) _PSF_FIX="https://privacysafe.app/docs/security-patches/${_psf_c}/${_psf_d##*/}/" ;;
        *) case "$_psf_g" in
               servers|system|runtimes|web-apps|developer|threats) _PSF_FIX="https://privacysafe.app/docs/security-patches/${_psf_g}/${_psf_c}/${_psf_d##*/}/" ;;
               *) _PSF_FIX="https://privacysafe.app/docs/security-patches/" ;;
           esac ;;
    esac; unset _psf_d _psf_c _psf_g

    _psf_s() {   # a JSON string: escapes, newlines kept, color codes, and other control characters dropped
        local s="$1"
        while [[ "$s" =~ $'\e'\[[0-9\;]*[A-Za-z] ]]; do s="${s/"${BASH_REMATCH[0]}"/}"; done
        s="${s//\\/\\\\}"; s="${s//\"/\\\"}"; s="${s//$'\n'/\\n}"; s="${s//$'\r'/}"; s="${s//$'\t'/\\t}"
        s="${s//[$'\001'-$'\037']/}"
        printf '"%s"' "$s"
    }
    # A record this block writes carries a secret marker, made fresh for each run and kept in this shell only.
    # At exit only marked lines are records; any other line, even one that looks like a record (a file name
    # with a newline in it, a log line the script prints), stays text, so output cannot forge a record.
    _PSF_MARK=""; read -r _PSF_MARK </proc/sys/kernel/random/uuid 2>/dev/null || _PSF_MARK="${RANDOM}${RANDOM}${RANDOM}${RANDOM}$$"
    _PSF_MARK=$'\036'"psf-${_PSF_MARK}"$'\036'
    _psf_rec() {   # type level message [more JSON fields]: one marked record on stdout
        local type="$1" level="$2" msg="$3" ts tsms ems cves="" rest extra="${4:-}" c er="${EPOCHREALTIME:-}"
        # one reading of the clock, written three ways: ts to the second (as records always had it), ts_ms to the
        # millisecond (as the joint event logging guide prefers), both RFC 3339 in UTC, and ts_epoch_ms, the same
        # instant as whole milliseconds since 1970 for tools that want a number. EPOCHREALTIME (bash 5) can use a
        # decimal comma; without it the time is whole seconds and the milliseconds are 000.
        if [[ "$er" =~ ^([0-9]+)[.,]([0-9]{3}) ]]; then
            TZ=UTC printf -v ts '%(%Y-%m-%dT%H:%M:%S)TZ' "${BASH_REMATCH[1]}"; tsms="${ts%Z}.${BASH_REMATCH[2]}Z"
            ems="${BASH_REMATCH[1]}${BASH_REMATCH[2]}"
        else
            TZ=UTC printf -v ts '%(%Y-%m-%dT%H:%M:%S)TZ' -1; tsms="${ts%Z}.000Z"
            printf -v ems '%(%s)T' -1; ems="${ems}000"
        fi
        rest="$msg"
        while [[ "$rest" =~ (CVE-[0-9]{4}-[0-9]{4,}) ]]; do
            c="${BASH_REMATCH[1]}"; [[ ",$cves," == *",\"$c\","* ]] || cves="${cves:+$cves,}\"$c\""; rest="${rest#*"$c"}"
        done
        local kind="${PSF_KIND:-}"
        [[ -z "$kind" && "$_PSF_CMD" == hunt && "$level" =~ ^(crit|warn)$ ]] && kind=indicator
        [[ -n "$kind" && "$level" =~ ^(crit|warn)$ ]] && extra+=",\"kind\":$(_psf_s "$kind")"
        [[ -n "${PSF_CODE:-}" ]] && extra+=",\"code\":$(_psf_s "$PSF_CODE")"
        [[ -n "${PSF_PATH:-}" ]] && extra+=",\"path\":$(_psf_s "$PSF_PATH")"
        [[ "$level" =~ ^(crit|warn)$ ]] && extra+=",\"fix\":$(_psf_s "${PSF_FIX:-$_PSF_FIX}")"
        printf '%s{"schema":1,"type":"%s","run":%s,"tool":%s,"version":%s,"host":%s,"command":%s,"ts":"%s","ts_ms":"%s","ts_epoch_ms":%s%s,"msg":%s,"cve":[%s]%s}\n' \
            "$_PSF_MARK" "$type" "$(_psf_s "$_PSF_RUN")" "$(_psf_s "$_PSF_TOOL")" "$(_psf_s "${SCRIPT_VERSION:-}")" "$(_psf_s "$_PSF_HOST")" \
            "$(_psf_s "$_PSF_CMD")" "$ts" "$tsms" "$ems" "${level:+,\"level\":\"$level\"}" "$(_psf_s "$msg")" "$cves" "$extra"
    }
    _psf_ev() { local level="$1" m; shift; printf -v m '%b' "$*"; m="${m#"${m%%[![:space:]]*}"}"; m="${m%"${m##*[![:space:]]}"}"; _psf_rec event "$level" "$m"; }

    # the helpers this script defined above now write records
    declare -F ok      >/dev/null && ok()      { _psf_ev ok "$*"; }
    declare -F pass    >/dev/null && pass()    { _psf_ev ok "$*"; }
    declare -F info    >/dev/null && info()    { _psf_ev info "$*"; }
    declare -F inf     >/dev/null && inf()     { _psf_ev info "$*"; }
    declare -F inf_hunt >/dev/null && inf_hunt() { _psf_ev info "$*"; }
    declare -F note    >/dev/null && note()    { _psf_ev info "$*"; }
    declare -F tip     >/dev/null && tip()     { _psf_ev info "$*"; }
    declare -F warn    >/dev/null && warn()    { _psf_ev warn "$*"; }
    declare -F caution >/dev/null && caution() { _psf_ev warn "$*"; }
    declare -F bad     >/dev/null && bad()     { _psf_ev crit "$*"; }
    declare -F fail    >/dev/null && fail()    { _psf_ev crit "$*"; }
    declare -F step    >/dev/null && step()    { local m; printf -v m '%b' "$*"; m="${m//$'\n'/}"; _psf_rec section "" "${m#"${m%%[![:space:]]*}"}"; }
    declare -F section >/dev/null && section() { local m; printf -v m '%b' "$*"; m="${m//$'\n'/}"; _psf_rec section "" "${m#"${m%%[![:space:]]*}"}"; }
    die() { _psf_ev error "$*"; exit 2; }

    # Everything the script prints goes to a private file; at exit it becomes records, and a verdict closes the run.
    # As root it is always /tmp (root's, sticky): a TMPDIR another account can write would let it swap the file.
    _PSF_TMPD="${TMPDIR:-/tmp}"; [[ $EUID -eq 0 ]] && _PSF_TMPD=/tmp
    _PSF_TMP="$(mktemp "$_PSF_TMPD/psf-output.XXXXXXXXXX")" || { echo "--output jsonl: cannot make a temporary file" >&2; exit 2; }
    exec {_PSF_OUT}>&1 {_PSF_ERR}>&2
    exec {_PSF_RD}<"$_PSF_TMP"        # read back at exit through this handle
    exec >>"$_PSF_TMP" 2>&1
    rm -f "$_PSF_TMP"                 # nameless from here on: nothing is left in /tmp, even when the run is killed
    _psf_rec start "" "$_PSF_TOOL ${SCRIPT_VERSION:-} ${_PSF_CMD:-(no command)}" \
        ",\"script_date\":$(_psf_s "${SCRIPT_DATE:-}"),\"docs\":$(_psf_s "$_PSF_FIX"),\"euid\":${EUID},\"read_only\":$([[ "${PSF_READ_ONLY:-0}" == 1 ]] && echo true || echo false)"
    _psf_finish() {
        local rc="$1" line crit=0 warn=0 ok=0 info=0 err=0 text=0 app=null result t1 dur seq=0
        exec 1>&"$_PSF_OUT" 2>&"$_PSF_ERR"
        _psf_out() { local r="${1#"$_PSF_MARK"}"; seq=$((seq + 1)); printf '{"schema":1,"seq":%d,%s\n' "$seq" "${r#\{\"schema\":1,}"; }   # numbered in output order
        local fd="$_PSF_RD"
        while IFS= read -r line <&"$fd" || [[ -n "$line" ]]; do
            if [[ "$line" == "$_PSF_MARK"'{"schema":1,'* ]]; then
                case "$line" in
                    *'"type":"applicable"'*) app=false ;;
                    *'"level":"crit"'*) crit=$((crit + 1)) ;;
                    *'"level":"warn"'*) warn=$((warn + 1)) ;;
                    *'"level":"ok"'*) ok=$((ok + 1)) ;;
                    *'"level":"info"'*) info=$((info + 1)) ;;
                    *'"level":"error"'*) err=$((err + 1)) ;;
                esac
                _psf_out "$line"
            else
                line="${line//$'\036'/}"
                while [[ "$line" =~ $'\e'\[[0-9\;]*[A-Za-z] ]]; do line="${line/"${BASH_REMATCH[0]}"/}"; done
                line="${line#"${line%%[![:space:]]*}"}"; line="${line%"${line##*[![:space:]]}"}"
                [[ -n "$line" ]] || continue
                text=$((text + 1)); _psf_out "$(_psf_rec text "" "$line")"
            fi
        done
        exec {fd}<&-
        case "$rc" in 0) result=clean ;; 1) result=findings ;; *) result=undecided ;; esac
        [[ "$app" == null && $((crit + warn + ok)) -gt 0 ]] && app=true
        t1="${EPOCHREALTIME:-$(date +%s)}"; dur="$(awk -v a="$_PSF_T0" -v b="$t1" 'BEGIN { printf "%.2f", b - a }' 2>/dev/null || echo 0)"
        _psf_out "$(_psf_rec verdict "" "$result" ",\"result\":\"$result\",\"exit\":$rc,\"applicable\":$app,\"duration_s\":$dur,\"counts\":{\"crit\":$crit,\"warn\":$warn,\"ok\":$ok,\"info\":$info,\"error\":$err,\"text\":$text}")"
    }
    _psf_on_exit() {
        local rc=$?
        if [[ -n "$_PSF_EXIT_CMD" ]]; then eval "$_PSF_EXIT_CMD"; fi
        [[ "$BASHPID" == "$_PSF_MAIN_PID" ]] && _psf_finish "$rc"
        exit "$rc"
    }
    # the script's own EXIT traps still run, before the verdict is written
    trap() {
        local action has_exit=0 s rest=()
        # shellcheck disable=SC2064   # the script's own trap arguments, passed on unchanged
        case "${1:-}" in ""|-p|-l) builtin trap "$@"; return ;; esac
        action="$1"; shift
        for s in "$@"; do if [[ "$s" == EXIT || "$s" == 0 ]]; then has_exit=1; else rest+=("$s"); fi; done
        if ((has_exit)); then
            if [[ "$action" == - ]]; then _PSF_EXIT_CMD=""; else _PSF_EXIT_CMD="$action"; fi
            builtin trap _psf_on_exit EXIT
        fi
        # shellcheck disable=SC2064   # the action string the script wrote, passed on as it was given
        ((${#rest[@]})) && builtin trap "$action" "${rest[@]}"
        return 0
    }
    builtin trap _psf_on_exit EXIT
fi
case "$_PSF_CMD" in
    mitigate|rollback|harden|fix|apply|restore|remove|uninstall|install|enable|disable|quarantine|purge|revert|undo)
        psf_refuse_change "$_PSF_CMD" ;;
esac
# ---------- end of structured output and read-only mode ----------

na_exit() { psf_not_applicable "$1"; echo; echo "===== Verdict ====="; echo "[i] Not applicable: $1."; exit 0; }
have()    { command -v "$1" >/dev/null 2>&1; }
print_help() { awk 'f && /^# =+$/ {exit} f {sub(/^# ?/,""); print} /^# =+$/ {f=1}' "$SELF"; }
ver_lt()  { [[ "$1" != "$2" ]] && [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" == "$1" ]]; }
read_log() { case "$1" in *.gz) gzip -dc -- "$1" 2>/dev/null ;; *) cat -- "$1" 2>/dev/null ;; esac; }
is_root() { [[ "${EUID:-$(id -u)}" -eq 0 ]]; }
SELF_CMD="$(printf '%q ' "$0" "$@")"; SELF_CMD="${SELF_CMD% }"
need_root() {
    is_root && return 0
    if have sudo; then die "${1}: run it as root, for example: sudo ${SELF_CMD}"; else die "${1}: run it as root"; fi
}
# ---------- running containers -----------------------------------------------
# An install inside a container is not on the host. For each running docker or podman container, find
# the files this check reads by name and path pattern, copy ONLY those files into a private temporary
# directory (mode 0700, removed on exit) under the same path, and let the normal checks judge the copy.
# Paths the container reports are checked before they are used, files are read with "exec cat" into regular
# files (at most 2 MB), and nothing runs in a container beyond "find" and "cat". A path shown as
# .../docker_NAME/PATH is the PATH inside the container NAME. SCAN_CONTAINERS=0 skips this.
CTR_STAGE=""; CTR_DIRS=()
# ---------- safe staging of files from containers -------------------------------
# A container is not trusted: what it reports, and what its files are, can be hostile. Files are therefore
# copied with "exec cat" into regular files this script creates (never with "docker cp", which copies a
# directory recursively and keeps the links inside it), and every write is refused unless each existing
# part of the destination below the staging directory is a real directory and the destination is not a link.
psf_stage_ok() {   # <staging root> <destination> -> 0 if the destination can be written without leaving the root
    local root="$1" d="$2" cur
    [[ -n "$root" && "$d" == "$root"/* && "$d" != *"/../"* && "$d" != *"/.." ]] || return 1
    [[ -L "$d" || ( -e "$d" && ! -f "$d" ) ]] && return 1
    cur="${d%/*}"
    while :; do
        [[ -L "$cur" ]] && return 1
        [[ -e "$cur" && ! -d "$cur" ]] && return 1
        [[ "$cur" == "$root" || "$cur" != "$root"/* ]] && break
        cur="${cur%/*}"
    done
    [[ -L "$root" ]] && return 1
    return 0
}
psf_stage_mk() {   # <staging root> <destination> -> make the destination's directories, inside the root only
    psf_stage_ok "$1" "$2" || return 1
    mkdir -p -- "${2%/*}" 2>/dev/null || return 1
    psf_stage_ok "$1" "$2"
}
psf_ctr_cat() {   # <runtime> <container> <path in the container> <staging root> <destination> [max bytes]
    local rt="$1" id="$2" src="$3" root="$4" dst="$5" max="${6:-2097152}" st
    psf_stage_mk "$root" "$dst" || return 1
    "$rt" exec "$id" cat -- "$src" 2>/dev/null | head -c "$max" > "$dst" 2>/dev/null
    st="${PIPESTATUS[0]}"
    [[ "$st" -eq 0 && -f "$dst" && ! -L "$dst" ]] || { rm -f -- "$dst"; return 1; }
}
ctr_stage() {   # <-name pattern> <-path pattern> [search roots inside the container]  -> adds staged top directories to CTR_DIRS (call it in the main shell, not in $(...))
    local name="$1" path="$2" roots="${3:-/var/www /srv /opt /home /usr/share /usr/local /app}" rt id cname list f s top
    [[ "${SCAN_CONTAINERS:-1}" == 1 ]] || return 0
    for rt in docker podman; do
        command -v "$rt" >/dev/null 2>&1 || continue
        while read -r id cname; do
            [[ -n "$id" ]] || continue
            list="$("$rt" exec "$id" sh -c "find $roots -xdev -maxdepth 9 -type f -name '$name' -path '$path' -size -2048k 2>/dev/null | head -n 50" 2>/dev/null)" || continue
            [[ -n "$list" ]] || continue
            if [[ -z "$CTR_STAGE" ]]; then
                CTR_STAGE="$(mktemp -d)" || return 0
                chmod 700 "$CTR_STAGE"
                trap 'rm -rf "${CTR_STAGE:-/nonexistent}"' EXIT
            fi
            cname="${cname:-$id}"; cname="${cname//[^A-Za-z0-9_.-]/_}"
            top="$CTR_STAGE/${rt}_${cname}"
            while IFS= read -r f; do
                [[ "$f" =~ ^/[A-Za-z0-9._/@+-]+$ && "$f" != *..* ]] || continue
                s="$top$f"; psf_ctr_cat "$rt" "$id" "$f" "$top" "$s" || continue
            done <<<"$list"
            [[ -d "$top" && " ${CTR_DIRS[*]} " != *" $top "* ]] && CTR_DIRS+=("$top")
        done < <("$rt" ps --format '{{.ID}} {{.Names}}' 2>/dev/null)
    done
}
disp() { local p="$1"; [[ -n "$CTR_STAGE" && "$p" == "$CTR_STAGE"/* ]] && p="${p#"$CTR_STAGE"/}"; echo "$p"; }

core_version() { sed -nE "s/^[[:space:]]*\\\$fm_version[[:space:]]*=[[:space:]]*'([0-9.]+)'.*/\1/p" "$1" 2>/dev/null | head -n1; }
mod_version() { sed -nE "s/^[[:space:]]*'version'[[:space:]]*=>[[:space:]]*'([0-9.]+)'.*/\1/p" "$1" 2>/dev/null | head -n1; }
find_consoles() { local d; for d in "$@"; do [[ -d "$d" ]] && find "$d" -xdev -maxdepth 7 -type f -path '*/fm-includes/version.php' 2>/dev/null; done | sed 's#/fm-includes/version.php$##' | sort -u; }

RC=0
CON_BAD=0
judge_console() {   # <server root> <label>
    local r="$1" label="$2" v e m fx mv
    v="$(core_version "$r/fm-includes/version.php")"
    if [[ -z "$v" ]]; then caution "$label $(disp "$r"): facileManager whose core version could not be read"; RC=1; CON_BAD=1
    elif ver_lt "$v" "$CORE_FIXED"; then
        PSF_KIND=affected bad "$label $(disp "$r"): facileManager core $v is affected by $CVE (public exploit): if an SSH key pair was generated, anyone who reaches the console can read the private key; the same release fixes a database exposure without login. Update the core to $CORE_FIXED"
        RC=1; CON_BAD=1
    else ok "$label $(disp "$r"): core $v"; fi
    for e in "${MODS[@]}"; do
        m="${e%%|*}"; fx="${e##*|}"
        [[ -f "$r/fm-modules/$m/variables.inc.php" ]] || continue
        mv="$(mod_version "$r/fm-modules/$m/variables.inc.php")"
        if [[ -n "$mv" ]] && ver_lt "$mv" "$fx"; then bad "$label $(disp "$r"): module $m $mv leaves the client registration flaw open (the same key can leak after a core update): update to $fx"; RC=1; CON_BAD=1
        elif [[ -n "$mv" ]]; then ok "$label $(disp "$r"): module $m $mv"; fi
    done
}

cmd_check() {
    local r d any=0 h ak sf n
    local -a roots=() cons=()
    if [[ $# -gt 0 ]]; then roots=("$@"); else read -r -a roots <<<"$FM_ROOTS"
        ctr_stage 'version.php' '*/fm-includes/version.php' "/var/www /srv /usr/share /opt"
        ctr_stage 'variables.inc.php' '*/fm-modules/fm*/variables.inc.php' "/var/www /srv /usr/share /opt"
        roots+=(${CTR_DIRS[@]+"${CTR_DIRS[@]}"})
    fi
    step "facileManager consoles"
    mapfile -t cons < <(find_consoles "${roots[@]}")
    for r in ${cons[@]+"${cons[@]}"}; do any=1; judge_console "$r" "console"; done
    [[ ${#cons[@]} -gt 0 ]] || inf "no facileManager console under ${roots[*]}"
    step "facileManager client on this host (a managed server)"
    if [[ -d /usr/local/facileManager ]]; then
        any=1
        local mods="" md; for md in /usr/local/facileManager/fm*; do [[ -d "$md" ]] && mods+="${md##*/} "; done
        inf "client installed in /usr/local/facileManager (${mods:-no module folders})"
        h="$(getent passwd "$FM_USER" | cut -d: -f6)"
        if [[ -n "$h" ]]; then
            ak="$h/.ssh/authorized_keys"
            if [[ -s "$ak" ]]; then n="$(grep -cvE '^[[:space:]]*(#|$)' "$ak")"; caution "$FM_USER has $n key(s) in $ak: if a console that held the matching private key was reachable while affected, replace the pair and remove the old key here"; RC=1
            else ok "$FM_USER has no authorized_keys (the SSH update method is not in use for this host)"; fi
        else inf "no $FM_USER account (set FM_USER if the SSH user was renamed)"; fi
        for sf in /etc/sudoers.d/99_fm*; do
            [[ -f "$sf" ]] || continue
            if grep -q '!env_reset' "$sf" 2>/dev/null; then caution "$sf keeps the caller's environment (!env_reset) for the root-run client: remove that default, and limit SSH for $FM_USER to the console's address"; RC=1
            else ok "$sf has no !env_reset"; fi
        done
    else inf "no facileManager client on this host"; fi
    [[ $any -eq 1 ]] || na_exit "no facileManager console or client found"
    echo; echo "===== Verdict ====="
    if [[ $RC -eq 1 && $CON_BAD -eq 0 ]]; then caution "Make sure the console that manages this host runs $CORE_FIXED or later. If it was reachable while affected, generate a new key pair there, replace the key above, remove !env_reset, and allow SSH for $FM_USER only from the console"; return 1; fi
    if [[ $RC -eq 1 ]]; then bad "Update the core to $CORE_FIXED and every module (above), then the clients (Config > Servers). Then generate a new SSH key pair, remove the old public key from every managed server, and change console passwords and API credentials. Until then: $SCRIPT_NAME mitigate, and limit the console to administrators' networks"; return 1; fi
    ok "Nothing to do"; return 0
}

cmd_hunt() {
    [[ $# -eq 0 ]] || die "hunt takes no options"
    local f n any=0 found=0
    local -a logs=()
    step "Web server logs: admin-servers.php asking for an ssh_ option"
    if [[ -n "$LOG_FILES" ]]; then read -r -a logs <<<"$LOG_FILES"
    else for f in /var/log/apache2/*access*.log* /var/log/httpd/*access_log* /var/log/nginx/*access*.log*; do [[ -f "$f" ]] && logs+=("$f"); done; fi
    for f in ${logs[@]+"${logs[@]}"}; do
        [[ -r "$f" ]] || continue; any=1
        n="$(read_log "$f" | grep -acE 'admin-servers\.php[^ "]*[?&]ssh=')"
        if [[ "${n:-0}" -gt 0 ]]; then
            PSF_KIND=indicator bad "$f: $n request(s) for admin-servers.php with ssh=, the request that returns the key, by address: $(read_log "$f" | grep -aE 'admin-servers\.php[^ "]*[?&]ssh=' | awk '{print $1}' | sort | uniq -c | sort -rn | head -n 5 | awk '{printf "%s (%s) ", $2, $1}')"
            found=1
        fi
    done
    [[ $any -eq 1 && $found -eq 0 ]] && ok "no request for admin-servers.php with ssh= in the logs read"
    if getent passwd "$FM_USER" >/dev/null 2>&1; then
        step "Managed server: $FM_USER logins and root-run client use"
        any=1
        for f in /var/log/auth.log* /var/log/secure*; do
            [[ -r "$f" ]] || continue
            n="$(read_log "$f" | grep -aE "Accepted [a-z]+ for $FM_USER from" | awk '{for(i=1;i<=NF;i++) if($i=="from") print $(i+1)}' | sort | uniq -c | sort -rn | head -n 5 | awk '{printf "%s (%s) ", $2, $1}')"
            [[ -n "$n" ]] && inf "$f: $FM_USER logged in from $n: each address should be the console's"
            n="$(read_log "$f" | grep -acE "sudo: +$FM_USER .*client\.php.*(dump-zone|-D )")"
            [[ "${n:-0}" -gt 0 ]] && { PSF_KIND=indicator caution "$f: $n root-run client.php call(s) with dump-zone arguments: review their arguments"; found=1; }
        done
    fi
    echo; echo "===== Verdict ====="
    [[ $any -eq 1 ]] || { echo "[?] Could not check: no log was readable (set LOG_FILES)."; return 2; }
    if [[ $found -eq 1 ]]; then caution "Something to look at (above): treat the SSH key pair as stolen, replace it, remove the old key from every managed server, and check those servers for root access"; return 1; fi
    ok "Nothing found where this could read. Also check the console for servers activated without your approval"; return 0
}

# ---------- web server guard (Apache and nginx) --------------------------------
# A rule this tool writes in its own file: Apache gets WG_NAME.conf in conf-available (a2enconf) or
# conf.d, checked with configtest; nginx gets a snippet in NGINX_SNIPPET_DIR and an include as the FIRST
# line of every server block that WG_NGINX_MATCH finds (PHP-serving blocks by default), checked with
# nginx -t. If the web server rejects the result, everything is undone at once. Every file changed is
# copied to STATE_DIR first and listed in WG_MANIFEST; rollback restores them. The tool defines
# wg_apache_text and wg_nginx_text (the rule bodies) and sets WG_NAME before calling wg_apply.
WG_MANIFEST=""; WG_DRY="${WG_DRY:-0}"; WG_RELOAD="${WG_RELOAD:-0}"
WG_NGINX_MATCH="${WG_NGINX_MATCH:-fastcgi_pass|fastcgi_param|\\.php}"
wg_note() { [[ "$WG_DRY" -eq 1 ]] || echo "$1" >>"$WG_MANIFEST"; }
wg_backup() {
    local f="$1" b
    grep -qF "conf|${f}|" "$WG_MANIFEST" 2>/dev/null && return 0
    b="${STATE_DIR}/$(printf '%s' "$f" | sed 's#/#_#g').orig"
    cp -p "$f" "$b" || return 1
    echo "conf|${f}|${b}" >>"$WG_MANIFEST"
}
wg_apache_ctl() { local c; for c in apache2ctl apachectl httpd; do have "$c" && { echo "$c"; return 0; }; done; return 1; }
wg_apache_apply() {   # -> 0 ok, 1 failed (and undone), 2 no Apache
    local ctl avail enabled confd target
    ctl="$(wg_apache_ctl)" || return 2
    avail="${APACHE_CONF_AVAILABLE:-/etc/apache2/conf-available}"; enabled="${APACHE_CONF_ENABLED:-/etc/apache2/conf-enabled}"
    confd="${APACHE_CONFD:-/etc/httpd/conf.d}"
    if [[ -d "$avail" ]]; then target="${avail}/${WG_NAME}.conf"
    elif [[ -d "$confd" ]]; then target="${confd}/${WG_NAME}.conf"
    else caution "Apache found but neither ${avail} nor ${confd} exists: add the rule by hand (see the README)"; return 1; fi
    if [[ -e "$target" ]] && ! grep -q 'psf-security-patches' "$target" 2>/dev/null; then
        caution "${target} exists and was not written by this tool: left alone"; return 1
    fi
    if [[ "$WG_DRY" -eq 1 ]]; then
        echo "  would write ${target}:"; wg_apache_text | sed 's/^/      /'
        [[ "$target" == "${avail}/"* ]] && echo "  would run: a2enconf ${WG_NAME}"
        echo "  would run: ${ctl} configtest"; return 0
    fi
    wg_apache_text >"$target" || return 1
    wg_note "file|${target}"
    if [[ "$target" == "${avail}/"* ]]; then
        if have a2enconf; then a2enconf "$WG_NAME" >/dev/null 2>&1 || true
        else mkdir -p "$enabled" && ln -sf "$target" "${enabled}/${WG_NAME}.conf"; fi
        wg_note "a2conf|${WG_NAME}|${enabled}"
    fi
    if "$ctl" configtest >/dev/null 2>&1; then ok "Apache: ${target} written and ${ctl} configtest accepts it"; return 0; fi
    bad "Apache: configtest REJECTS the new rule${WG_APACHE_HINT:+ (${WG_APACHE_HINT})}: removing it"
    have a2disconf && a2disconf "$WG_NAME" >/dev/null 2>&1 || true
    rm -f "${enabled}/${WG_NAME}.conf" "$target"; return 1
}
wg_nginx_files() {
    local f
    if [[ -n "${NGINX_CONF_FILES:-}" ]]; then for f in $NGINX_CONF_FILES; do [[ -r "$f" ]] && echo "$f"; done; return 0; fi
    { nginx -T 2>/dev/null | sed -n 's/^# configuration file \(.*\):$/\1/p'
      echo /etc/nginx/nginx.conf; ls /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/* 2>/dev/null; } | while IFS= read -r f; do [[ -f "$f" && -r "$f" ]] && echo "$f"; done | awk '!s[$0]++'
}
read -r -d '' WG_AWK_NGINX <<'AWKEOF'
function flush(   i) {
    for (i = 1; i <= n; i++) {
        print buf[i]
        if (i == 1 && hit && !has) print "    include " snip ";"
    }
    n = 0; hit = 0; has = 0
}
{
    raw = $0; code = raw; sub(/#.*/, "", code)
    o = gsub(/\{/, "{", code); c = gsub(/\}/, "}", code)
    if (!inserv) {
        if (raw ~ /^[ \t]*server[ \t]*\{/) {
            inserv = 1; sdepth = depth; buf[++n] = raw; depth += o - c
            if (code ~ match_re) hit = 1
            if (depth <= sdepth) { flush(); inserv = 0 }
        } else { print raw; depth += o - c }
    } else {
        buf[++n] = raw
        if (code ~ match_re) hit = 1
        if (index(raw, snip)) has = 1
        depth += o - c
        if (depth <= sdepth) { flush(); inserv = 0 }
    }
}
END { if (n > 0) flush() }
AWKEOF
wg_nginx_test() { if [[ -n "${NGINX_MAIN_CONF:-}" ]]; then nginx -t -c "$NGINX_MAIN_CONF" >/dev/null 2>&1; else nginx -t >/dev/null 2>&1; fi; }
wg_nginx_apply() {   # -> 0 ok, 1 failed (and undone), 2 no nginx
    local snipdir snip f tmp n changed=0 line
    local -a files=()
    have nginx || return 2
    snipdir="${NGINX_SNIPPET_DIR:-/etc/nginx/snippets}"; snip="${snipdir}/${WG_NAME}.conf"
    while IFS= read -r f; do [[ -n "$f" ]] && files+=("$f"); done < <(wg_nginx_files)
    if [[ ${#files[@]} -eq 0 ]]; then caution "nginx found but no readable configuration file: add the rule by hand (see the README)"; return 1; fi
    if [[ "$WG_DRY" -eq 0 ]]; then
        mkdir -p "$snipdir" || return 1
        wg_nginx_text >"$snip" || return 1
        wg_note "file|${snip}"
    else echo "  would write ${snip}:"; wg_nginx_text | sed 's/^/      /'; fi
    tmp="$(mktemp "${TMPDIR:-/tmp}/wgng.XXXXXX")" || return 1
    for f in "${files[@]}"; do
        awk -v snip="$snip" -v match_re="$WG_NGINX_MATCH" "$WG_AWK_NGINX" "$f" >"$tmp" || continue
        cmp -s "$f" "$tmp" && continue
        n=$(diff "$f" "$tmp" | grep -c '^>')
        if [[ "$WG_DRY" -eq 1 ]]; then echo "  would add ${n} include line(s) to ${f}"
        else wg_backup "$f" && cat "$tmp" >"$f" && { ok "nginx: added the include to ${n} server block(s) in ${f}"; changed=1; }; fi
    done
    rm -f "$tmp"
    if [[ "$WG_DRY" -eq 1 ]]; then echo "  would run: nginx -t"; return 0; fi
    [[ $changed -eq 1 ]] || inf "nginx: no matching server block needed the include"
    if wg_nginx_test; then ok "nginx: nginx -t accepts the new configuration"; return 0; fi
    bad "nginx: nginx -t REJECTS the new configuration: restoring the originals now"
    while IFS= read -r line; do
        [[ "$line" == conf\|* ]] || continue
        f="${line#conf|}"; f="${f%%|*}"; cat "${line##*|}" >"$f"
    done <"$WG_MANIFEST"
    rm -f "$snip"; : >"$WG_MANIFEST"; return 1
}
wg_reload() {
    [[ "${WG_RELOAD:-0}" -eq 1 && "$WG_DRY" -eq 0 ]] || return 0
    local u did=0 ctl
    for u in "$@"; do
        if have systemctl && systemctl is-active --quiet "$u" 2>/dev/null; then
            systemctl reload "$u" && { inf "reloaded ${u} (graceful)"; did=1; }
        fi
    done
    if [[ $did -eq 0 ]]; then   # no systemd unit running: ask the servers directly
        if [[ " $* " == *" nginx "* ]] && have nginx && pgrep -x nginx >/dev/null 2>&1; then
            if [[ -n "${NGINX_MAIN_CONF:-}" ]]; then nginx -c "$NGINX_MAIN_CONF" -s reload; else nginx -s reload; fi && { inf "reloaded nginx (nginx -s reload)"; did=1; }
        fi
        if [[ " $* " == *" apache2 "* || " $* " == *" httpd "* ]] && ctl="$(wg_apache_ctl)" && pgrep -x 'apache2|httpd' >/dev/null 2>&1; then
            "$ctl" graceful && { inf "reloaded Apache (${ctl} graceful)"; did=1; }
        fi
    fi
    [[ $did -eq 1 ]] || caution "--reload given but no running web server could be reloaded: reload it yourself"
}
wg_apply() {   # web(auto|apache|nginx) -> 0 a rule is in place, 1 failed or nothing to put it in
    local web="$1" r any=0 rc=0
    local -a units=()
    if [[ "$WG_DRY" -eq 0 ]]; then
        mkdir -p "$STATE_DIR" || die "cannot create ${STATE_DIR}"
        WG_MANIFEST="${STATE_DIR}/web-manifest.txt"; touch "$WG_MANIFEST"
    else WG_MANIFEST=/dev/null; fi
    if [[ "$web" == auto || "$web" == apache ]]; then
        wg_apache_apply; r=$?
        case $r in 0) any=1; units+=(apache2 httpd) ;; 1) rc=1 ;; 2) [[ "$web" == apache ]] && { caution "no Apache found"; rc=1; } ;; esac
    fi
    if [[ "$web" == auto || "$web" == nginx ]]; then
        wg_nginx_apply; r=$?
        case $r in 0) any=1; units+=(nginx) ;; 1) rc=1 ;; 2) [[ "$web" == nginx ]] && { caution "no nginx found"; rc=1; } ;; esac
    fi
    if [[ $any -eq 0 && $rc -eq 0 ]]; then caution "no Apache or nginx found: put the rule in your proxy or WAF by hand (see the README)"; return 1; fi
    [[ $any -eq 1 ]] && wg_reload "${units[@]}"
    [[ $any -eq 1 && "$WG_DRY" -eq 0 && "$WG_RELOAD" -eq 0 ]] && inf "reload the web server for the rule to take effect (or re-run with --reload)"
    [[ $any -eq 1 ]] && return "$rc"
    return 1
}
wg_rollback() {   # -> 0 done or nothing to do, 1 something left
    local line f b kind rc=0 name enabled
    WG_MANIFEST="${STATE_DIR}/web-manifest.txt"
    [[ -s "$WG_MANIFEST" ]] || return 0
    step "Removing the web server rule"
    while IFS= read -r line; do
        kind="${line%%|*}"
        case "$kind" in
            conf) f="${line#conf|}"; f="${f%%|*}"; b="${line##*|}"
                  if [[ ! -r "$b" ]]; then bad "${f}: backup ${b} is missing, left alone"; rc=1; continue; fi
                  if [[ "$WG_DRY" -eq 1 ]]; then echo "  would restore ${f} from ${b}"; else cat "$b" >"$f" && ok "restored ${f}"; fi ;;
            a2conf) name="${line#a2conf|}"; enabled="${name#*|}"; name="${name%%|*}"
                  if [[ "$WG_DRY" -eq 1 ]]; then echo "  would disable ${name}"; else { have a2disconf && a2disconf "$name" >/dev/null 2>&1; rm -f "${enabled}/${name}.conf"; } || true; ok "disabled ${name}"; fi ;;
            file) f="${line#file|}"
                  if [[ "$WG_DRY" -eq 1 ]]; then echo "  would remove ${f}"; else rm -f "$f" && ok "removed ${f}"; fi ;;
        esac
    done <"$WG_MANIFEST"
    if [[ "$WG_DRY" -eq 0 && $rc -eq 0 ]]; then
        mv "$WG_MANIFEST" "${WG_MANIFEST}.rolled-back-$(date +%s)" 2>/dev/null || true
        if have nginx && ! wg_nginx_test; then caution "nginx -t does not accept the configuration after rollback: look at it before reloading"; rc=1; fi
        wg_reload apache2 httpd nginx
        [[ "$WG_RELOAD" -eq 1 ]] || inf "reload the web server for the removal to take effect"
    fi
    return "$rc"
}
wg_allow_ok() {   # validate a comma-separated list of addresses or CIDRs
    local a
    [[ -n "$1" ]] || return 1
    for a in ${1//,/ }; do [[ "$a" =~ ^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$ ]] || return 1; done
}
WG_NAME="psf-facilemanager-ssh"
wg_apache_text() {
    echo "# psf-security-patches: $CVE stopgap (facilemanager-check.sh mitigate). Remove with: rollback"
    echo "<If \"%{REQUEST_URI} =~ m#admin-servers\\.php# && %{QUERY_STRING} =~ /(^|&)ssh=/\">"
    echo "    Require all denied"
    echo "</If>"
}
wg_nginx_text() {
    echo "# psf-security-patches: $CVE stopgap (facilemanager-check.sh mitigate). Remove with: rollback"
    echo "if (\$request_uri ~* \"admin-servers\\.php[^ ]*[?&]ssh=\") { return 403; }"
}
cmd_mitigate() {
    local web=auto force=0 rc n=0 r v
    local -a roots=() cons=()
    WG_DRY=0; WG_RELOAD=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dry-run) WG_DRY=1 ;; --reload) WG_RELOAD=1 ;; --force) force=1 ;;
            --web) shift; web="${1:-}"; case "$web" in auto|apache|nginx) ;; *) die "--web needs auto, apache or nginx" ;; esac ;;
            *) die "Unknown mitigate option: $1 (--web --dry-run --reload --force)" ;;
        esac
        shift
    done
    [[ $WG_DRY -eq 1 ]] || need_root "mitigate changes the host"
    read -r -a roots <<<"$FM_ROOTS"; mapfile -t cons < <(find_consoles "${roots[@]}")
    for r in ${cons[@]+"${cons[@]}"}; do v="$(core_version "$r/fm-includes/version.php")"; [[ -z "$v" ]] || ver_lt "$v" "$CORE_FIXED" && n=$((n+1)); done
    if [[ $n -eq 0 && $force -eq 0 ]]; then ok "No affected facileManager console here: nothing to do (--force writes the rule anyway)"; return 0; fi
    [[ $WG_DRY -eq 1 ]] && step "Dry run: nothing will be changed"
    step "Web server rule: refuse admin-servers.php requests for an ssh_ option"
    wg_apply "$web"; rc=$?
    echo; echo "===== Verdict ====="
    if [[ $WG_DRY -eq 1 ]]; then echo "[i] Dry run finished: nothing was changed."
    elif [[ $rc -eq 0 ]]; then
        ok "Requests for admin-servers.php with ssh= are refused. Undo with: $SCRIPT_NAME rollback"
        inf "Check: curl -s -o /dev/null -w '%{http_code}' 'https://CONSOLE/admin-servers.php?ssh=x' should print 403"
        caution "This blocks the key request only: the database exposure fixed in $CORE_FIXED stays open. Limit the console to administrators' networks and update"
    fi
    return "$rc"
}
cmd_rollback() {
    while [[ $# -gt 0 ]]; do
        case "$1" in --dry-run) WG_DRY=1 ;; --reload) WG_RELOAD=1 ;; *) die "Unknown rollback option: $1 (--dry-run --reload)" ;; esac
        shift
    done
    [[ -s "${STATE_DIR}/web-manifest.txt" ]] || { echo "[i] Nothing to roll back (no manifest in ${STATE_DIR})."; return 0; }
    [[ "${WG_DRY:-0}" -eq 1 ]] || need_root "rollback changes the host"
    wg_rollback
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "facileManager SSH private key leak without login ($CVE)"
    case "$CMD" in
        check) cmd_check "$@" ;;
        hunt) cmd_hunt "$@" ;;
        mitigate) cmd_mitigate "$@" ;;
        rollback) cmd_rollback "$@" ;;
        *) die "Unknown command: ${CMD} (check|hunt|mitigate|rollback|version)" ;;
    esac
}
lock_for_change() {
    [[ -z "${PSF_LOCK_HELD:-}" ]] || return 0
    local lk_cmds=" $1 " lk_arg lk_hit=0 lk_dir lk_rc; shift
    for lk_arg in "$@"; do
        case "$lk_arg" in --dry-run|-h|--help|help|-V|--version|version) return 0 ;; esac
        [[ "$lk_cmds" == *" $lk_arg "* ]] && lk_hit=1
    done
    [[ $lk_hit -eq 1 ]] || return 0
    psf_refuse_change "lock_for_change"
    command -v flock >/dev/null 2>&1 || return 0
    lk_dir="${STATE_DIR:-/var/lib/psf-security-patches/${SCRIPT_NAME%.sh}}"
    { mkdir -p "$lk_dir" && [[ -w "$lk_dir" ]]; } 2>/dev/null || return 0
    if [[ "${_PSF_FMT:-}" == jsonl ]]; then
        { exec {lk_rc}>>"$lk_dir/.lock" && flock -w "${PSF_LOCK_WAIT:-30}" "$lk_rc"; } 2>/dev/null || die "another run of ${SCRIPT_NAME} that changes this host is still in progress (lock: $lk_dir/.lock)"
        PSF_LOCK_HELD=1; return 0
    fi
    lk_rc=0; PSF_LOCK_HELD=1 flock -o -E 99 -w "${PSF_LOCK_WAIT:-30}" "$lk_dir/.lock" "${BASH:-bash}" "$0" "$@" || lk_rc=$?
    [[ $lk_rc -eq 99 ]] && die "another run of ${SCRIPT_NAME} that changes this host is still in progress after ${PSF_LOCK_WAIT:-30} seconds (lock: $lk_dir/.lock)"
    exit "$lk_rc"
}
lock_for_change "mitigate rollback" "$@"

main "$@"; exit
# Assisted-by: Claude Opus 5.5
