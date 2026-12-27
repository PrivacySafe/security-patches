#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# =============================================================================
# Joomla core, September 2026 security release (16 issues): checker with mitigation  (v1)
# CVE-2026-90915 and CVE-2026-92222 (High), CVE-2026-92227 (MFA bypass) and others
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/web-apps/joomla/
#
# Joomla 5.4.9 and 6.1.4, released Sept. 29, 2026, fix 16 core security issues
# (CVE-2026-90906 to CVE-2026-92232). The Joomla Security Strike Team rates two High:
#
#   CVE-2026-90915  Arbitrary directory deletion. The cache purge action (System, Clear
#                   Cache) did not confine the cache group name, so a path traversal in
#                   the file-based cache could delete any directory the web server can
#                   write to. Affects 4.0.0 to 5.4.8 and 6.0.0 to 6.1.3.
#   CVE-2026-92222  Server-side request forgery through URL fields (feed and request URLs)
#                   in several core extensions. Affects 3.0.0 and later; needs a Manager
#                   account or above.
#
# Others in the same release, as named in the advisories: CVE-2026-92227 (a multi-factor
# authentication bypass through remember-me cookies issued too early; needs the password
# first), CVE-2026-90916 (improper access checks in the content history comparison view),
# cross-site scripting in HTMLHelper::link and the link toolbar (CVE-2026-90906,
# CVE-2026-92224), tagged items (CVE-2026-90917) and two InputFilter bypasses
# (CVE-2026-92231, CVE-2026-92232), and access-control fixes in the Joomla API
# (CVE-2026-90913, CVE-2026-92226).
#
#   Affected: Joomla 6.0.0 to 6.1.3, and 4.0.0 to 5.4.8 (the SSRF flaw reaches back to
#             3.0.0, one XSS flaw to 1.5.0).
#   Fixed:    5.4.9 and 6.1.4. Sites on 3.x or 4.x or on 5.0 to 5.3 are past
#             security support, so the fix is to move to 5.4.9 or later in 5.x, or to
#             6.1.4 or later.
#
# How this script reads an install. Version.php holds the version as constants
# (MAJOR_VERSION, MINOR_VERSION, PATCH_VERSION). It also reads one file the fix changed,
# libraries/src/Cache/Storage/FileStorage.php: the cache-purge fix adds
# Path::check($dir, $this->_root). That single signature confirms the High cache flaw and
# catches a partial update; the other fifteen fixes are judged by the version.
#
# "check" is read-only; "mitigate" and "rollback" are the only commands that change anything.
#
# Usage:
#   ./joomla-check.sh [command] [DIR ...]
#   check (default)  find Joomla by libraries/src/Version.php (default /var/www /srv /home
#                    /opt /usr/share). Exit 0 = nothing exposed, 1 = exposed or unclear.
#   mitigate --allow LIST [options]   (root) changes the host. PrivacySafe protection:
#                    restricts /administrator to the
#                    addresses or CIDRs in LIST (comma separated) plus loopback; every
#                    other address gets a 403. Only when an exposed Joomla is found
#                    (--force overrides). --allow is mandatory, because without it
#                    everyone would be locked out. Options:
#                      --web auto|apache|nginx  which web server (default auto: every one found)
#                      --dir DIR                where to look for Joomla (repeat)
#                      --server-name NAME       nginx: only the server block that lists NAME
#                      --dry-run                show the changes, change nothing
#                      --reload                 graceful reload afterwards (systemd)
#                      --force                  apply even if no exposed Joomla is found
#                    Apache: psf-joomla-admin-allow.conf with "Require ip", checked with a
#                    configtest. nginx: a geo and map block included right after "http {",
#                    and an include as the first line of every PHP-serving server block,
#                    checked with nginx -t. If the web server rejects the result everything
#                    is undone at once. A proxy or CDN in front hides client addresses:
#                    the rule then sees only the proxy. Keep a second way in.
#   rollback [--dry-run] [--reload]   remove what mitigate added and restore the files it edited.
#   version          print the script version.
# Containers: with no directory argument the check also copies the files it reads from running
# docker and podman containers (SCAN_CONTAINERS=1, the default; 0 skips them) and judges them like
# host installs. The copies are temporary: a path shown as .../docker_NAME_PATH is the PATH inside
# the container NAME.
#      PSF_LOCK_WAIT    seconds a run that changes the host waits for another one that is already
#                       changing it (default 30), then stops with exit 2; the lock is STATE_DIR/.lock
# =============================================================================

# Commands run as "cmd_${CMD}", which shellcheck cannot follow
# shellcheck disable=SC2317,SC2329
set -uo pipefail

SCRIPT_NAME="joomla-check.sh"
SCRIPT_VERSION="1.1.3"
SCRIPT_DATE="2026-12-25"
SELF="$0"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/joomla}"

# ---------- common helpers (the same block is used in every check script) ----
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
[[ -t 1 ]] || { RED=''; GREEN=''; YELLOW=''; CYAN=''; NC=''; }
info()    { echo -e "${GREEN}[+]${NC} $*"; }
warn()    { echo -e "${YELLOW}[!]${NC} $*"; }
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
have()    { command -v "$1" >/dev/null 2>&1; }
is_root() { [[ "${EUID:-$(id -u)}" -eq 0 ]]; }
SELF_CMD="$(printf '%q ' "$0" "$@")"; SELF_CMD="${SELF_CMD% }"
# need_root WHAT [HOW]: stop unless root, and name the sudo command to run instead. HOW ends the
# message (default: offer --dry-run); pass "" for a command that has no dry run.
need_root() {
    local how="${2-, or add --dry-run to see what it would do}" msg
    if is_root; then root_note; return 0; fi
    if command -v sudo >/dev/null 2>&1; then msg="${1}: run it as root, for example: sudo ${SELF_CMD}${how}"
    else msg="${1}: run it as root (sudo is not installed here)${how}"; fi
    die "$msg"
}
# root_note: one line, never a stop, for someone logged in as the root account itself while sudo is
# available. Shown once, only on a terminal, not under sudo or in a container. PSF_NO_ROOT_NOTE=1 hides it.
ROOT_NOTED=0
root_note() {
    [[ $ROOT_NOTED -eq 0 ]] || return 0
    ROOT_NOTED=1
    [[ -z "${PSF_NO_ROOT_NOTE:-}" && -z "${SUDO_USER:-}" && -t 2 && ! -f /.dockerenv ]] || return 0
    command -v sudo >/dev/null 2>&1 && [[ "$(logname 2>/dev/null || true)" == root ]] || return 0
    echo "[!] You are logged in as the root account. Prefer a named admin account and sudo, which records who made the change (PSF_NO_ROOT_NOTE=1 hides this note)." >&2
}

# Version helpers: strip a leading v and any -prerelease or +build suffix, then compare with
# sort -V. A pre-release of the boundary itself (6.3.0-rc2 against 6.3.0) is below it, as in
# semantic versioning, so a pre-release of a fixed release is never reported as the release.
norm_ver() { local v="${1#v}"; v="${v%%[-+]*}"; echo "$v"; }
ver_lt() {
    local a b
    a="$(norm_ver "$1")"; b="$(norm_ver "$2")"
    if [[ "$a" == "$b" ]]; then [[ "${1#v}" =~ ^[0-9][0-9.]*-(alpha|beta|rc|dev|pre) ]]; return; fi
    [[ "$(printf '%s\n%s\n' "$a" "$b" | sort -V | head -n1)" == "$a" ]]
}


# Print the help text: everything between the first two ===== lines of this file.
print_help() { awk 'f && /^# =+$/ {exit} f {sub(/^# ?/,""); print} /^# =+$/ {f=1}' "$SELF"; }
# ---------- reading an install -----------------------------------------------
jm_const() {   # root NAME -> the number in "const NAME = 5;"
    sed -nE "s/^[[:space:]]*(public[[:space:]]+)?const[[:space:]]+$2[[:space:]]*=[[:space:]]*([0-9]+);.*/\\2/p" "$1/libraries/src/Version.php" 2>/dev/null | head -n1
}
# prints: fixed | affected | eol
#   eol = a branch with no fixed release (3.x, 4.x, and 5.0 to 5.3): move to 5.4.9+ or 6.1.4+
joomla_status() {
    local maj="$1" min="$2" pat="$3" v="$1.$2.$3"
    (( maj >= 7 )) && { echo fixed; return; }
    if (( maj == 6 )); then ver_lt "$v" 6.1.4 && echo affected || echo fixed; return; fi
    if (( maj == 5 )); then
        (( min < 4 )) && { echo eol; return; }
        ver_lt "$v" 5.4.9 && echo affected || echo fixed; return
    fi
    echo eol
}
cache_fix_in_source() {
    local f="$1/libraries/src/Cache/Storage/FileStorage.php"
    [[ -r "$f" ]] || { echo "n/a"; return; }
    if grep -F -- 'Path::check($dir, $this->_root)' "$f" >/dev/null; then echo yes; else echo no; fi
}

# ---------- running containers -----------------------------------------------
# An install inside a container is not on the host. For each running container, find installs by
# their marker file, copy ONLY the files this check reads into a temporary directory (one per
# install, named after the container and the path inside it, mode 0700, removed on exit), and let
# the normal checks judge it like a host install. Paths the container reports are checked before
# they are used. The check never runs anything in a container beyond "find" and "cat".
# It runs once, in the main shell (a subshell's exit would delete the copies early).
STAGE=""
declare -a STAGED_DIRS=()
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
stage_containers() {   # <marker file, relative to the install root> <other relative files the check reads>...
    local marker="$1" rt id name roots r f s; shift
    [[ "${SCAN_CONTAINERS:-1}" == 1 ]] || return 0
    for rt in docker podman; do
        have "$rt" || continue
        while read -r id name; do
            [[ -n "$id" ]] || continue
            roots="$("$rt" exec "$id" sh -c "find /var/www /srv /opt /home /usr/share -maxdepth 8 -path '*/${marker}' -type f 2>/dev/null | head -n 20" 2>/dev/null)" || continue
            while read -r r; do
                [[ "$r" =~ ^/[A-Za-z0-9._/@+-]+$ && "$r" == */"$marker" ]] || continue
                r="${r%/"$marker"}"
                if [[ -z "$STAGE" ]]; then
                    STAGE="$(mktemp -d)" || return 0
                    trap 'rm -rf "${STAGE:-}"' EXIT
                fi
                s="$STAGE/${rt}_${name:-$id}_${r//\//_}"; mkdir -p "$s"
                for f in "$marker" "$@"; do
                    psf_ctr_cat "$rt" "$id" "${r}/${f}" "$s" "$s/$f" || true
                done
                STAGED_DIRS+=("$s")
            done <<<"$roots"
        done < <("$rt" ps --format '{{.ID}} {{.Names}}' 2>/dev/null)
    done
}

cmd_check() {
    # running containers: stage once, here in the main shell, then pass the staged directories on
    # as ordinary directory arguments
    if [[ $# -eq 0 ]]; then
        stage_containers 'libraries/src/Version.php' 'libraries/src/Cache/Storage/FileStorage.php'
        if [[ ${#STAGED_DIRS[@]} -gt 0 ]]; then
            local _d; local -a _a=()
            for _d in /var/www /srv /home /opt /usr/share; do [[ -d "$_d" ]] && _a+=("$_d"); done
            set -- ${_a[@]:+"${_a[@]}"} "${STAGED_DIRS[@]}"
        fi
    fi
    local -a dirs=() existing=() roots=()
    local rc=0 found=0 d f root maj min pat ver st sig
    if [[ $# -gt 0 ]]; then dirs=("$@"); else dirs=(/var/www /srv /home /opt /usr/share); fi
    for d in "${dirs[@]}"; do [[ -d "$d" ]] && existing+=("$d"); done
    step "Looking for Joomla"
    if [[ ${#existing[@]} -eq 0 ]]; then info "None of the search directories exist"; return 0; fi
    while IFS= read -r f; do roots+=("$(dirname "$(dirname "$(dirname "$f")")")"); done < <(find "${existing[@]}" -xdev -maxdepth 8 -path '*/libraries/src/Version.php' -type f 2>/dev/null | sort -u)
    for root in "${roots[@]:-}"; do
        [[ -n "$root" ]] || continue
        found=$((found+1))
        maj="$(jm_const "$root" MAJOR_VERSION)"; min="$(jm_const "$root" MINOR_VERSION)"; pat="$(jm_const "$root" PATCH_VERSION)"
        step "Joomla ${maj:-?}.${min:-?}.${pat:-?} at ${root}"
        if [[ -z "$maj" || -z "$min" || -z "$pat" ]]; then caution "could not read the version constants from libraries/src/Version.php"; rc=1; continue; fi
        ver="${maj}.${min}.${pat}"; st="$(joomla_status "$maj" "$min" "$pat")"; sig="$(cache_fix_in_source "$root")"
        case "$st" in
            fixed)
                if [[ "$sig" == no ]]; then caution "Joomla ${ver} is a fixed release, but FileStorage.php still lacks the cache-purge fix (CVE-2026-90915): the files do not match the version (a partial or failed update)"; rc=1
                else ok "Joomla ${ver} has the September 2026 fixes"; fi ;;
            affected)
                bad "Joomla ${ver} is below the fixed release of its branch: it has the 16 core issues of the September 2026 release, including CVE-2026-90915 (arbitrary directory deletion) and CVE-2026-92222 (SSRF). Update to $([[ $maj -eq 6 ]] && echo 6.1.4 || echo 5.4.9) or later"
                [[ "$sig" == yes ]] && inf "FileStorage.php already carries the cache-purge fix, so this looks like a partial update or a manual patch: the other fixes are still missing"
                rc=1 ;;
            eol)
                bad "Joomla ${ver} is on a branch past security support (3.x, 4.x, and 5.0 to 5.3) and has these flaws. Move to 5.4.9 or later, or 6.1.4 or later"
                rc=1 ;;
        esac
    done
    step "Verdict"
    if [[ $found -eq 0 ]]; then info "No Joomla found under: ${existing[*]}"
    elif [[ $rc -eq 0 ]]; then info "No exposed Joomla found (${found} checked)."
    else
        warn "Exposed Joomla found. Update from the Joomla administrator (System, Update, Joomla) or with the update package."
        inf "Until then (the project's suggestion, not Joomla's): most of these need a logged-in account, so limit who holds Manager or higher and restrict the administrator path by address"
        inf "Advisories: https://developer.joomla.org/security-centre.html"
    fi
    return "$rc"
}


# ---------- mitigate and rollback --------------------------------------------
JM_MANIFEST=""; JM_DRY=0
jm_run() { if [[ "$JM_DRY" -eq 1 ]]; then echo "  would run: $*"; return 0; fi; "$@"; }
jm_note() { [[ "$JM_DRY" -eq 1 ]] || echo "$1" >>"$JM_MANIFEST"; }
jm_backup() {
    local f="$1" b
    grep -qF "conf|${f}|" "$JM_MANIFEST" 2>/dev/null && return 0
    b="${STATE_DIR}/$(printf '%s' "$f" | sed 's#/#_#g').orig"
    cp -p "$f" "$b" || return 1
    echo "conf|${f}|${b}" >>"$JM_MANIFEST"
}
jm_restore_all() {
    local line f
    while IFS= read -r line; do
        [[ "$line" == conf\|* ]] || continue
        f="${line#conf|}"; f="${f%%|*}"; cat "${line##*|}" >"$f"
    done <"$JM_MANIFEST"
}
jm_nginx_files() {
    local f
    if [[ -n "${NGINX_CONF_FILES:-}" ]]; then for f in $NGINX_CONF_FILES; do [[ -r "$f" ]] && echo "$f"; done; return 0; fi
    { nginx -T 2>/dev/null | sed -n 's/^# configuration file \(.*\):$/\1/p'
      echo /etc/nginx/nginx.conf; ls /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/* 2>/dev/null; } | while IFS= read -r f; do [[ -f "$f" && -r "$f" ]] && echo "$f"; done | awk '!s[$0]++'
}
read -r -d '' JM_AWK_SERVER <<'AWKEOF'
function chk(code,    t) {
    if (code ~ trig) hit = 1
    if (only != "" && code ~ /server_name/) {
        t = code; sub(/;.*/, "", t); sub(/^[ \t]*server_name[ \t]+/, "", t)
        if (index(" " t " ", " " only " ") > 0) sn = 1
    }
}
function flush(   i) {
    for (i = 1; i <= n; i++) {
        print buf[i]
        if (i == 1 && hit && (only == "" || sn) && !has) print "    include " snip ";"
    }
    n = 0; hit = 0; has = 0; sn = 0
}
{
    raw = $0; code = raw; sub(/#.*/, "", code)
    o = gsub(/\{/, "{", code); c = gsub(/\}/, "}", code)
    if (!inserv) {
        if (raw ~ /^[ \t]*server[ \t]*\{/) {
            inserv = 1; sdepth = depth; buf[++n] = raw; chk(code); depth += o - c
            if (depth <= sdepth) { flush(); inserv = 0 }
        } else { print raw; depth += o - c }
    } else {
        buf[++n] = raw; chk(code)
        if (index(raw, snip)) has = 1
        depth += o - c
        if (depth <= sdepth) { flush(); inserv = 0 }
    }
}
END { if (n > 0) flush() }
AWKEOF
read -r -d '' JM_AWK_HTTP <<'AWKEOF'
{
    print $0
    if (!done && $0 !~ /^[ \t]*#/ && $0 ~ /^[ \t]*http[ \t]*\{/) {
        if (!already) print "    include " snip ";"
        done = 1
    }
}
AWKEOF
jm_nginx_test() {
    if [[ -n "${NGINX_MAIN_CONF:-}" ]]; then nginx -t -c "$NGINX_MAIN_CONF" >/dev/null 2>&1; else nginx -t >/dev/null 2>&1; fi
}
# jm_nginx_apply HTTP_TEXT SERVER_TEXT TRIGGER_REGEX ONLY_SERVER_NAME -> 0 ok, 1 failed (undone), 2 no nginx
jm_nginx_apply() {
    local http_text="$1" server_text="$2" trig="$3" only="$4"
    local snipdir sh ss f tmp n changed=0 already files=() hdr
    have nginx || return 2
    snipdir="${NGINX_SNIPPET_DIR:-/etc/nginx/snippets}"; sh="${snipdir}/psf-joomla-admin-http.conf"; ss="${snipdir}/psf-joomla-admin-server.conf"
    hdr='# psf-security-patches: Joomla core protective measure (joomla-check.sh mitigate). Remove with: rollback'
    while IFS= read -r f; do [[ -n "$f" ]] && files+=("$f"); done < <(jm_nginx_files)
    if [[ ${#files[@]} -eq 0 ]]; then caution "nginx found but no readable configuration file: add the rule by hand (see the README)"; return 1; fi
    if [[ "$JM_DRY" -eq 0 ]]; then
        mkdir -p "$snipdir" || return 1
        printf '%s\n%s\n' "$hdr" "$http_text" >"$sh" || return 1
        printf '%s\n%s\n' "$hdr" "$server_text" >"$ss" || return 1
        jm_note "file|${sh}"; jm_note "file|${ss}"
    else
        echo "  would write ${sh}:"; printf '%s\n' "$http_text" | sed 's/^/      /'
        echo "  would write ${ss}:"; printf '%s\n' "$server_text" | sed 's/^/      /'
    fi
    tmp="$(mktemp "${TMPDIR:-/tmp}/psfng.XXXXXX")" || return 1
    for f in "${files[@]}"; do
        already=0; grep -qF "$sh" "$f" && already=1
        awk -v snip="$sh" -v already="$already" "$JM_AWK_HTTP" "$f" >"$tmp" || continue
        if ! cmp -s "$f" "$tmp"; then
            if [[ "$JM_DRY" -eq 1 ]]; then echo "  would add the http include to ${f}"
            elif jm_backup "$f" && cat "$tmp" >"$f"; then ok "nginx: added the http-level include to ${f}"; changed=1; fi
        fi
        awk -v snip="$ss" -v trig="$trig" -v only="$only" "$JM_AWK_SERVER" "$f" >"$tmp" || continue
        if ! cmp -s "$f" "$tmp"; then
            n=$(diff "$f" "$tmp" | grep -c '^>')
            if [[ "$JM_DRY" -eq 1 ]]; then echo "  would add the include to ${n} server block(s) in ${f}"
            elif jm_backup "$f" && cat "$tmp" >"$f"; then ok "nginx: added the include to ${n} server block(s) in ${f}"; changed=1; fi
        fi
    done
    rm -f "$tmp"
    if [[ "$JM_DRY" -eq 1 ]]; then echo "  would run: nginx -t"; return 0; fi
    [[ $changed -eq 1 ]] || inf "nginx: no matching server block needed the include"
    if jm_nginx_test; then ok "nginx: nginx -t accepts the new configuration"; return 0; fi
    bad "nginx: nginx -t REJECTS the new configuration: restoring the originals now"
    jm_restore_all; rm -f "$sh" "$ss"; : >"$JM_MANIFEST"; return 1
}
jm_reload() {
    [[ "${JM_RELOAD:-0}" -eq 1 ]] || return 0
    local u did=0
    for u in "$@"; do
        if have systemctl && grep -q "^${u}" <<<"$(systemctl list-unit-files 2>/dev/null)"; then jm_run systemctl reload "$u" && inf "reloaded ${u} (graceful)"; did=1; fi
    done
    [[ $did -eq 1 ]] || caution "--reload given but no matching systemd unit found: reload the web server yourself"
}
jm_rollback_core() {   # shared rollback loop
    local line f b kind rc=0 name enabled
    while IFS= read -r line; do
        kind="${line%%|*}"
        case "$kind" in
            conf) f="${line#conf|}"; f="${f%%|*}"; b="${line##*|}"
                  if [[ ! -r "$b" ]]; then bad "${f}: backup ${b} is missing, left alone"; rc=1; continue; fi
                  if [[ $JM_DRY -eq 1 ]]; then echo "  would restore ${f} from ${b}"; else cat "$b" >"$f" && ok "restored ${f}"; fi ;;
            a2conf) name="${line#a2conf|}"; enabled="${name#*|}"; name="${name%%|*}"
                  if [[ $JM_DRY -eq 1 ]]; then echo "  would disable ${name}"; else { have a2disconf && a2disconf "$name" >/dev/null 2>&1; rm -f "${enabled}/${name}.conf"; } || true; ok "disabled ${name}"; fi ;;
            file) f="${line#file|}"
                  if [[ $JM_DRY -eq 1 ]]; then echo "  would remove ${f}"; else rm -f "$f" && ok "removed ${f}"; fi ;;
        esac
    done <"$JM_MANIFEST"
    return $rc
}

jm_valid_cidr() {
    local c="$1"
    [[ "$c" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?$ ]] && return 0
    [[ "$c" == *:* && "$c" =~ ^[0-9A-Fa-f:]+(/[0-9]{1,3})?$ ]] && return 0
    return 1
}
jm_apache_ctl() { local c; for c in apache2ctl apachectl httpd; do have "$c" && { echo "$c"; return 0; }; done; return 1; }
jm_apache_text() {   # CIDR list (space separated)
    printf '%s\n' '# psf-security-patches: Joomla core protective measure (joomla-check.sh mitigate). Remove with: rollback' \
        '<LocationMatch "(?i)^/administrator(/|$)">' "    Require ip 127.0.0.1 ::1 ${1}" '</LocationMatch>'
}
jm_apache_apply() {   # CIDRs -> 0 ok, 1 failed (undone), 2 no apache
    local ctl avail enabled confd target name=psf-joomla-admin-allow
    ctl="$(jm_apache_ctl)" || return 2
    avail="${APACHE_CONF_AVAILABLE:-/etc/apache2/conf-available}"; enabled="${APACHE_CONF_ENABLED:-/etc/apache2/conf-enabled}"; confd="${APACHE_CONFD:-/etc/httpd/conf.d}"
    if [[ -d "$avail" ]]; then target="${avail}/${name}.conf"
    elif [[ -d "$confd" ]]; then target="${confd}/${name}.conf"
    else caution "Apache found but neither ${avail} nor ${confd} exists: add the rule by hand (see the README)"; return 1; fi
    if [[ "$JM_DRY" -eq 1 ]]; then
        echo "  would write ${target}:"; jm_apache_text "$1" | sed 's/^/      /'
        [[ "$target" == "${avail}/"* ]] && echo "  would run: a2enconf ${name}"
        echo "  would run: ${ctl} configtest"; return 0
    fi
    jm_apache_text "$1" >"$target" || return 1
    jm_note "file|${target}"
    if [[ "$target" == "${avail}/"* ]]; then
        if have a2enconf; then a2enconf "$name" >/dev/null 2>&1 || true
        else mkdir -p "$enabled" && ln -sf "$target" "${enabled}/${name}.conf"; fi
        jm_note "a2conf|${name}|${enabled}"
    fi
    if "$ctl" configtest >/dev/null 2>&1; then ok "Apache: ${target} written and ${ctl} configtest accepts it"; return 0; fi
    bad "Apache: configtest REJECTS the new rule: removing it"
    have a2disconf && a2disconf "$name" >/dev/null 2>&1 || true
    rm -f "${enabled}/${name}.conf" "$target"; return 1
}

cmd_mitigate() {
    local web=auto force=0 rc=0 allow="" c r any_web=0 only="" geo=""
    local -a dirs=() cidrs=() reload_units=()
    JM_DRY=0; JM_RELOAD=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dry-run) JM_DRY=1 ;; --reload) JM_RELOAD=1 ;; --force) force=1 ;;
            --allow) shift; [[ -n "${1:-}" ]] || die "--allow needs a comma separated list of addresses or CIDRs"; allow="$1" ;;
            --web) shift; web="${1:-}"; case "$web" in auto|apache|nginx) ;; *) die "--web needs auto, apache or nginx" ;; esac ;;
            --dir) shift; [[ -n "${1:-}" ]] || die "--dir needs a directory"; dirs+=("$1") ;;
            --server-name) shift; [[ -n "${1:-}" ]] || die "--server-name needs a name"; only="$1" ;;
            *) die "Unknown mitigate option: $1 (--allow LIST --web --dir --server-name --dry-run --reload --force)" ;;
        esac
        shift
    done
    [[ -n "$allow" ]] || die "mitigate needs --allow LIST: the addresses or CIDRs that may still reach /administrator. Without it everyone would be locked out. Nothing was changed."
    for c in ${allow//,/ }; do jm_valid_cidr "$c" || die "not an address or CIDR: ${c}"; cidrs+=("$c"); done
    [[ $JM_DRY -eq 1 ]] || need_root "mitigate changes the host"
    [[ ${#dirs[@]} -gt 0 ]] || dirs=(/var/www /srv /home /opt /usr/share)
    step "Is there an affected Joomla?"
    if cmd_check "${dirs[@]}" >/dev/null 2>&1; then
        if [[ $force -eq 0 ]]; then info "No exposed Joomla found: nothing to do (use --force to apply the rule anyway)"; return 0; fi
        caution "no exposed Joomla found, applying anyway because of --force"
    else bad "an exposed Joomla was found: restricting /administrator to ${allow} (and loopback)"; fi
    if [[ $JM_DRY -eq 0 ]]; then
        mkdir -p "$STATE_DIR" || die "cannot create ${STATE_DIR}"
        JM_MANIFEST="${STATE_DIR}/manifest.txt"; touch "$JM_MANIFEST"
    else JM_MANIFEST=/dev/null; step "Dry run: nothing will be changed"; fi
    caution "if a proxy or CDN sits in front of this server, the address it sees is the proxy's: check that real client addresses reach the web server before relying on this rule, and keep a way in (a second session, console access)"
    step "Web server rule"
    if [[ "$web" == auto || "$web" == apache ]]; then
        jm_apache_apply "${cidrs[*]}"; r=$?
        case $r in 0) any_web=1; reload_units+=(apache2 httpd) ;; 1) rc=1 ;; 2) [[ "$web" == apache ]] && { caution "no Apache found"; rc=1; } ;; esac
    fi
    if [[ "$web" == auto || "$web" == nginx ]]; then
        geo=$'geo $psf_admin_ok {\n    default 0;\n    127.0.0.1 1;\n    ::1 1;'
        for c in "${cidrs[@]}"; do geo+=$'\n'"    ${c} 1;"; done
        geo+=$'\n}\nmap "$psf_admin_ok:$uri" $psf_admin_denied {\n    default 0;\n    "~*^0:/administrator(/|$)" 1;\n}'
        jm_nginx_apply "$geo" 'if ($psf_admin_denied) { return 403; }' 'fastcgi_pass|fastcgi_param|[.]php' "$only"; r=$?
        case $r in 0) any_web=1; reload_units+=(nginx) ;; 1) rc=1 ;; 2) [[ "$web" == nginx ]] && { caution "no nginx found"; rc=1; } ;; esac
    fi
    if [[ $any_web -eq 0 && $rc -eq 0 ]]; then caution "no Apache or nginx found: add the rule by hand (see the README)"; rc=1; fi
    [[ $any_web -eq 1 && $JM_DRY -eq 0 ]] && jm_reload "${reload_units[@]}"
    step "Result"
    if [[ $JM_DRY -eq 1 ]]; then info "Dry run finished: nothing was changed"
    elif [[ $any_web -eq 1 ]]; then
        info "/administrator now answers 403 to every address except ${allow} and loopback. Backups and manifest: ${STATE_DIR}. Undo with: $0 rollback"
        [[ $JM_RELOAD -eq 1 ]] || inf "reload the web server for it to take effect (or re-run with --reload)"
    fi
    inf "This is PrivacySafe's recommendation: it limits who can reach the administrator login. Update to 5.4.9 or 6.1.4 or newer."
    return "$rc"
}

cmd_rollback() {
    local rc=0
    JM_DRY=0; JM_RELOAD=0
    while [[ $# -gt 0 ]]; do
        case "$1" in --dry-run) JM_DRY=1 ;; --reload) JM_RELOAD=1 ;; *) die "Unknown rollback option: $1 (--dry-run --reload)" ;; esac
        shift
    done
    JM_MANIFEST="${STATE_DIR}/manifest.txt"
    [[ -s "$JM_MANIFEST" ]] || { info "Nothing to roll back (no manifest in ${STATE_DIR})"; return 0; }
    [[ $JM_DRY -eq 1 ]] || need_root "rollback changes the host"
    step "Rolling back"
    jm_rollback_core || rc=1
    if [[ $JM_DRY -eq 0 && $rc -eq 0 ]]; then
        mv "$JM_MANIFEST" "${JM_MANIFEST}.rolled-back-$(date +%s)" 2>/dev/null || true
        info "Rolled back. Reload the web server for it to take effect."
    fi
    jm_reload apache2 httpd nginx
    return "$rc"
}

main() {
    CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "Joomla 5.4.9 and 6.1.4 security release (CVE-2026-90915, CVE-2026-92222, and others)"
    case "$CMD" in
        check) cmd_check "$@" ;;
        mitigate) cmd_mitigate "$@" ;;
        rollback) cmd_rollback "$@" ;;
        *) die "Unknown command: ${CMD} (check|mitigate|rollback|version)" ;;
    esac
}
# ---------- one change at a time ---------------------------------------------------------------------
# lock_for_change CMDS ARGS...: when a command that changes this host is asked for, and it is not a dry run
# (a * in CMDS stands for the default command, for a tool whose default changes the host),
# run the script again under flock(1), so two runs cannot interleave their changes. The second run waits
# PSF_LOCK_WAIT seconds (default 30) and then stops with exit 2. flock -o leaves the lock with the waiting
# flock process, so a service this script starts does not inherit it and hold it. The lock file is
# STATE_DIR/.lock, or /var/lib/psf-security-patches/<script>/.lock. Without flock (macOS) nothing is locked.
# PSF_LOCK_HELD marks the re-run so it does not lock again: the script sets it, leave it unset.
lock_for_change() {
    [[ -z "${PSF_LOCK_HELD:-}" ]] || return 0
    local lk_cmds=" $1 " lk_arg lk_hit=0 lk_words=0 lk_dir lk_rc; shift
    for lk_arg in "$@"; do
        case "$lk_arg" in --dry-run|-h|--help|help|-V|--version|version) return 0 ;; esac
        [[ "$lk_cmds" == *" $lk_arg "* ]] && lk_hit=1
        case "$lk_arg" in -*) ;; *) lk_words=$((lk_words + 1)) ;; esac
    done
    [[ $lk_words -eq 0 && "$lk_cmds" == *" * "* ]] && lk_hit=1      # no command named, and the default command changes the host
    [[ $lk_hit -eq 1 ]] || return 0
    psf_refuse_change "lock_for_change"
    command -v flock >/dev/null 2>&1 || return 0
    lk_dir="${STATE_DIR:-/var/lib/psf-security-patches/${SCRIPT_NAME%.sh}}"
    { mkdir -p "$lk_dir" && [[ -w "$lk_dir" ]]; } 2>/dev/null || return 0
    if [[ "${_PSF_FMT:-}" == jsonl ]]; then   # --output jsonl: take the lock in this run, so its records are kept
        { exec {lk_rc}>>"$lk_dir/.lock" && flock -w "${PSF_LOCK_WAIT:-30}" "$lk_rc"; } 2>/dev/null || die "another run of ${SCRIPT_NAME} that changes this host is still in progress after ${PSF_LOCK_WAIT:-30} seconds (lock: $lk_dir/.lock): wait for it to finish, then run it again"
        PSF_LOCK_HELD=1; return 0
    fi
    lk_rc=0; PSF_LOCK_HELD=1 flock -o -E 99 -w "${PSF_LOCK_WAIT:-30}" "$lk_dir/.lock" "${BASH:-bash}" "$0" "$@" || lk_rc=$?   # || keeps set -e from stopping here
    [[ $lk_rc -eq 99 ]] && die "another run of ${SCRIPT_NAME} that changes this host is still in progress after ${PSF_LOCK_WAIT:-30} seconds (lock: $lk_dir/.lock): wait for it to finish, then run it again"
    exit "$lk_rc"
}
lock_for_change "mitigate rollback" "$@"

main "$@"; exit

# Assisted-by: Claude Sonnet 5.5
