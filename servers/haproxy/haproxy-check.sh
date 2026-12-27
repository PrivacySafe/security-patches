#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# =============================================================================
# HAProxy truncated HTTP/2 PING frame denial of service: checker  (v1)
# CVE-2026-110353
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/servers/haproxy/
#
# HAProxy's HTTP/2 multiplexer did not treat a truncated PING frame as a short
# read. A PING frame cannot be consumed until it is complete, but its presence
# was enough to wake the connection up, so the worker thread never went back to
# idle. A remote, unauthenticated client that opens a connection and keeps a
# partial PING frame pending can hold a thread at 100% CPU for as long as the
# connection stays open (or until "timeout http-request" expires, when one is
# set). The impact is moderate and grows with the share of such connections
# among all concurrent connections.
#
# AFFECTED RANGE: two sources disagree.
#   The CVE description says "3.2 before 3.4.6". HAProxy's own release notes say
#   the bug was introduced in 3.1 (the short-read handling was fixed in 2.5 but
#   PING was missed, and it only became a problem in 3.1 when the wake-up logic
#   changed), and that the fixes shipped on Oct. 14, 2026 in 3.4.7, 3.3.17 and
#   3.2.26. 3.4.6 is therefore NOT fixed. This script follows the vendor:
#     3.1.x       affected, branch is end of life: move to a supported branch
#     3.2.x       affected before 3.2.26
#     3.3.x       affected before 3.3.17
#     3.4.x       affected before 3.4.7
#     3.0 and older   outside this CVE's range (the vendor says 3.1 introduced it)
#     3.5-dev     development builds: check the commit yourself
#   The same releases fix a second CPU-exhaustion flaw in the HTTP/1 parser (a
#   chunked request with a chunk-size line longer than the buffer). The vendor
#   does not state its affected range in the release notes, so this script does
#   not rule any HTTP-mode HAProxy out because of it.
#
# Vendor workaround (documented for the PING flaw): setting "timeout http-request"
# to a low value such as 1 to 5 seconds limits the CPU consumption.
#
# HTTP/2 reachability, which decides exposure: TLS listeners offer HTTP/2 only
# when the bind line has "alpn h2". Clear-text HTTP listeners accept the HTTP/2
# connection preface by default and upgrade the connection, unless the frontend
# has "option disable-h2-upgrade". "proto h2" on a bind line forces HTTP/2.
#
# "check" is read-only; "mitigate" and "rollback" are the only commands that change
# anything. "check" finds HAProxy binaries (PATH, usual locations and
# running processes), reads the version from "haproxy -v", reads the
# configuration files the running process was started with (or the defaults) and
# reports HTTP/2 reachability and the http-request timeout. It never reloads or
# restarts HAProxy.
#
# Usage:
#   ./haproxy-check.sh [command] [PATH-TO-haproxy ...]
#
#   check (default)  read-only. Exit 0 = nothing exposed, 1 = an affected version
#                    is exposed or its configuration could not be read.
#   mitigate [options]   (root) changes the host. Applies the vendor's workaround
#                    for the PING flaw: adds "timeout http-request 5s" to every
#                    "defaults" section that has no such line (it never lowers or
#                    changes a value you set). It limits CPU use; it does NOT fix
#                    the bug, so upgrade as well. The configuration is checked with
#                    "haproxy -c" before and after, every file is copied first, and
#                    if HAProxy rejects the result the originals are put back at
#                    once. Nothing is reloaded unless you add --reload. Options:
#                      --timeout SECONDS     value to add, 1 to 60 (default 5)
#                      --disable-h2-upgrade  also add "option disable-h2-upgrade"
#                                            to those sections, so clear-text
#                                            connections cannot be upgraded to
#                                            HTTP/2. Leaves "alpn h2" on TLS binds
#                                            alone. Breaks only clients that use
#                                            HTTP/2 over clear text (h2c).
#                      --dry-run             show the changes, change nothing
#                      --reload              graceful reload afterwards (systemd)
#                      --force               apply even if this version is outside the affected
#                                            range (3.1 to 3.4 before the fixed releases)
#   rollback [--dry-run] [--reload]   put back every file mitigate changed.
#   version          print the script version.
#
# STATE_DIR=/var/lib/psf-security-patches/haproxy holds the backups and manifest.
# HAPROXY_CFG (space separated files or directories) replaces configuration discovery.
# Containers: with no argument the check also looks in running docker and podman containers
# (SCAN_CONTAINERS=1, the default; 0 skips them). A read-only probe captures the daemon's version
# output and its configuration (secrets are redacted inside the container before anything is
# copied) into a private temporary directory, and this script then runs once per container, in
# isolation, against that copy. Paths shown as .../docker_NAME/... are inside the container NAME.
#      PSF_LOCK_WAIT    seconds a run that changes the host waits for another one that is already
#                       changing it (default 30), then stops with exit 2; the lock is STATE_DIR/.lock
# =============================================================================

# Commands run as "cmd_${CMD}", which shellcheck can't follow
# shellcheck disable=SC2317,SC2329
set -uo pipefail

SCRIPT_NAME="haproxy-check.sh"
SCRIPT_VERSION="1.1.3"
SCRIPT_DATE="2026-12-25"
SELF="$0"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/haproxy}"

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
is_semver() { [[ "$(norm_ver "$1")" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)*$ ]]; }

# distro_mentions FILE CVE...
# Distributions often backport a fix without changing the upstream version
# string. This looks at the changelog of the package that owns FILE.
#   return 0: changelog mentions one of the CVE ids (DISTRO_HIT, DISTRO_PKG set)
#   return 1: FILE is package-managed but the changelog does not mention them
#   return 2: FILE is not owned by a dpkg or rpm package
DISTRO_PKG=""; DISTRO_HIT=""
distro_mentions() {
    local f real pkg="" cl="" c id
    f="$1"; shift
    real="$(readlink -f "$f" 2>/dev/null || echo "$f")"
    if have dpkg; then
        pkg="$(dpkg -S "$real" 2>/dev/null | head -n1 | cut -d: -f1)"
        if [[ -n "$pkg" ]]; then
            for c in "/usr/share/doc/${pkg}/changelog.Debian.gz" "/usr/share/doc/${pkg}/changelog.gz"; do
                [[ -r "$c" ]] && cl+="$(zcat "$c" 2>/dev/null)"
            done
        fi
    fi
    if [[ -z "$pkg" ]] && have rpm; then
        pkg="$(rpm -qf "$real" 2>/dev/null | head -n1)"
        [[ "$pkg" == *"not owned"* ]] && pkg=""
        [[ -n "$pkg" ]] && cl="$(rpm -q --changelog "$pkg" 2>/dev/null)"
    fi
    [[ -n "$pkg" ]] || return 2
    DISTRO_PKG="$pkg"
    for id in "$@"; do
        if grep -qF "$id" <<<"$cl"; then DISTRO_HIT="$id"; return 0; fi
    done
    return 1
}

# Print the help text: everything between the first two ===== lines of this file.
print_help() { awk 'f && /^# =+$/ {exit} f {sub(/^# ?/,""); print} /^# =+$/ {f=1}' "$SELF"; }

# ---------- version rule -----------------------------------------------------
# prints: vulnerable | fixed | eol | notaffected | dev | unknown
haproxy_status() {
    local raw="$1" n major minor
    [[ "$raw" == *-dev* ]] && { echo dev; return; }
    n="$(norm_ver "$raw")"
    is_semver "$n" || { echo unknown; return; }
    major="${n%%.*}"; minor="${n#*.}"; minor="${minor%%.*}"
    if (( major > 3 )); then echo fixed; return; fi
    if (( major < 3 )); then echo notaffected; return; fi
    case "$minor" in
        0) echo notaffected ;;
        1) echo eol ;;
        2) ver_lt "$n" "3.2.26" && echo vulnerable || echo fixed ;;
        3) ver_lt "$n" "3.3.17" && echo vulnerable || echo fixed ;;
        4) ver_lt "$n" "3.4.7"  && echo vulnerable || echo fixed ;;
        *) echo fixed ;;
    esac
}

# ---------- discovery --------------------------------------------------------
bin_version() {   # binary -> raw version string such as 3.4.6-abcdef
    "$1" -v 2>/dev/null | head -n1 | sed -n 's/^HA-\{0,1\}[Pp]roxy version \([^ ]*\).*/\1/p'
}

discover_bins() {
    local -a out=()
    local b pid exe
    for b in "$(command -v haproxy 2>/dev/null)" /usr/sbin/haproxy /usr/local/sbin/haproxy /usr/bin/haproxy /usr/local/bin/haproxy; do
        [[ -n "$b" && -x "$b" ]] && out+=("$(readlink -f "$b")")
    done
    shopt -s nullglob
    for b in /opt/haproxy*/sbin/haproxy /opt/haproxy*/bin/haproxy /opt/*/sbin/haproxy; do
        [[ -x "$b" ]] && out+=("$(readlink -f "$b")")
    done
    shopt -u nullglob
    if have ps; then
        while read -r pid; do
            exe="$(readlink "/proc/${pid}/exe" 2>/dev/null)"
            [[ -n "$exe" && "$exe" != *"(deleted)" && -x "$exe" ]] && out+=("$exe")
        done < <(ps -eo pid=,comm= 2>/dev/null | awk '$2=="haproxy"{print $1}')
    fi
    [[ ${#out[@]} -gt 0 ]] || return 0
    printf '%s\n' "${out[@]}" | awk 'NF && !seen[$0]++'
}

running_pids() { ps -eo pid=,comm= 2>/dev/null | awk '$2=="haproxy"{print $1}'; }

config_files() {   # -> readable configuration files, from the running process or defaults
    local -a paths=()
    local f p
    if have ps; then
        while read -r p; do paths+=("$p"); done < <(ps -eo args= 2>/dev/null | awk '/(^|\/)haproxy( |$)/' \
            | grep -oE -- '-f[[:space:]]+[^[:space:]]+' | sed -E 's/^-f[[:space:]]+//')
    fi
    # HAPROXY_CFG (space separated files or directories) overrides discovery
    [[ -z "${HAPROXY_CFG:-}" ]] || read -r -a paths <<<"$HAPROXY_CFG"
    [[ ${#paths[@]} -gt 0 ]] || paths=(/etc/haproxy/haproxy.cfg /etc/haproxy/conf.d /usr/local/etc/haproxy/haproxy.cfg)
    for p in "${paths[@]}"; do
        if [[ -d "$p" ]]; then
            for f in "$p"/*.cfg; do [[ -r "$f" ]] && echo "$f"; done
        elif [[ -r "$p" ]]; then echo "$p"; fi
    done | awk '!s[$0]++'
}

timeout_seconds() {   # "5s" "2m" "1500" (milliseconds by default) -> seconds
    local v="$1" n u
    n="${v//[!0-9]/}"; u="${v//[0-9]/}"
    [[ -n "$n" ]] || { echo ""; return; }
    case "$u" in
        us) echo 0 ;; ms|'') echo $(( n / 1000 )) ;; s) echo "$n" ;; m) echo $(( n * 60 )) ;; h) echo $(( n * 3600 )) ;; d) echo $(( n * 86400 )) ;;
        *) echo "" ;;
    esac
}

H2_EXPLICIT=0; H2_UPGRADE_OFF=0; HTTP_MODE=0; CLEAR_BIND=0; HTTP_REQ_TIMEOUT=""
analyze_config() {   # file -> sets the globals above
    local f="$1" body t
    body="$(sed -E 's/[[:space:]]*#.*$//' "$f")"
    grep -qE '^[[:space:]]*bind[[:space:]].*(alpn[[:space:]]+[^[:space:]]*h2|proto[[:space:]]+h2)' <<<"$body" && H2_EXPLICIT=1
    grep -qE '^[[:space:]]*option[[:space:]]+disable-h2-upgrade' <<<"$body" && H2_UPGRADE_OFF=1
    grep -qE '^[[:space:]]*mode[[:space:]]+http' <<<"$body" && HTTP_MODE=1
    awk '/^[ \t]*bind[ \t]/ && !/[ \t]ssl([ \t]|$)/ {f=1} END{exit f?0:1}' <<<"$body" && CLEAR_BIND=1
    t="$(sed -nE 's/^[[:space:]]*timeout[[:space:]]+http-request[[:space:]]+([0-9]+[a-z]*).*/\1/p' <<<"$body" | tail -n1)"
    [[ -n "$t" ]] && HTTP_REQ_TIMEOUT="$t"
    return 0
}

# ---------- check ------------------------------------------------------------
# ---------- running containers -----------------------------------------------
# A project inside a container is not on the host. For each running container, a small read-only
# probe (find, grep, test; nothing is modified or started) lists what this check needs, and those
# are copied into a private temporary directory (mode 0700, removed on exit) that the normal
# checks then judge like a host directory. Each probe line is one of:
#   F <path>          copy this file
#   D <path>          create this directory (its existence is what the check looks at)
#   E <path>          create an empty file (only its name matters, no content leaves the container)
#   L <path> <text>   write one short sanitized line of text
#   B <path> <base64> write a decoded blob (size-capped): captured command output, or a configuration
#                     file with its secrets already redacted INSIDE the container
# Paths the container reports are validated before use, each file is read with "exec cat" into a regular
# file (never "docker cp", which would bring links and whole directories along), and the number of
# copied files is capped. It runs once, in the main shell (a subshell's exit would delete the copies).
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
stage_probe() {   # <probe script, run with sh -s inside each running container>
    local probe="$1" rt id name out kind p rest s nf
    [[ "${SCAN_CONTAINERS:-1}" == 1 ]] || return 0
    for rt in docker podman; do
        command -v "$rt" >/dev/null 2>&1 || continue
        while read -r id name; do
            [[ -n "$id" ]] || continue
            out="$(printf '%s\n' "$probe" | "$rt" exec -i "$id" sh -s 2>/dev/null | head -n 6000)" || continue
            [[ -n "$out" ]] || continue
            s=""; nf=0
            while read -r kind p rest; do
                [[ "$p" =~ ^/[]A-Za-z0-9._/@+[-]+$ && "$p" != *..* ]] || continue
                if [[ -z "$s" ]]; then
                    if [[ -z "$STAGE" ]]; then STAGE="$(mktemp -d)" || return 0; trap 'rm -rf "${STAGE:-}"' EXIT; fi
                    s="$STAGE/${rt}_${name:-$id}"; mkdir -p "$s"
                fi
                case "$kind" in
                    F) nf=$((nf + 1)); [[ $nf -le 400 ]] || continue
                       psf_ctr_cat "$rt" "$id" "$p" "$s" "$s$p" || true ;;
                    D) psf_stage_mk "$s" "$s$p/.d" && mkdir -p -- "$s$p" ;;
                    E) psf_stage_mk "$s" "$s$p" && : > "$s$p" ;;
                    L) [[ "$rest" =~ ^[A-Za-z0-9_=.,:/@-]{0,120}$ ]] || continue
                       psf_stage_mk "$s" "$s$p" || continue; printf '%s\n' "$rest" > "$s$p" ;;
                    B) [[ ${#rest} -le 200000 && "$rest" != *[!A-Za-z0-9+/=]* ]] || continue
                       psf_stage_mk "$s" "$s$p" || continue
                       printf '%s' "$rest" | base64 -d > "$s$p" 2>/dev/null || rm -f "$s$p" ;;
                esac
            done <<<"$out"
            [[ -z "$s" ]] || STAGED_DIRS+=("$s")
        done < <("$rt" ps --format '{{.ID}} {{.Names}}' 2>/dev/null)
    done
}

HAPROXY_PROBE="$(cat <<'EOS'
n=""
for c in /usr/sbin/haproxy /usr/local/sbin/haproxy /usr/bin/haproxy /usr/local/bin/haproxy; do [ -x "$c" ] && { n=$c; break; }; done
[ -n "$n" ] || exit 0
echo "B /.out_v $("$n" -v 2>/dev/null | head -n 1 | base64 | tr -d '\n')"
red() { sed -E 's/(password[[:space:]]+)[^[:space:]]+/\1REDACTED/g; s/(auth[[:space:]]+[^:[:space:]]+:)[^[:space:]]+/\1REDACTED/g' "$1" | base64 | tr -d '\n'; }
for p in /etc/haproxy/haproxy.cfg /usr/local/etc/haproxy/haproxy.cfg; do [ -f "$p" ] && echo "B $p $(red "$p")"; done
find /etc/haproxy/conf.d -maxdepth 1 -type f -name "*.cfg" -size -512k 2>/dev/null | head -n 40 | while read -r p; do echo "B $p $(red "$p")"; done
exit 0
EOS
)"

container_run() {   # <staged directory> : HAProxy in one container, judged by this script run in isolation
    local s="$1" out rc
    [[ -s "$s/.out_v" ]] || return 0
    cat >"$s/haproxy" <<STUB
#!/bin/sh
case "\$1" in
  -v) cat "$s/.out_v" ;;
esac
STUB
    chmod 755 "$s/haproxy"
    step "HAProxy in a container (${s##*/})"
    out="$(SCAN_CONTAINERS=0 HAPROXY_CFG="$s/etc/haproxy/haproxy.cfg $s/etc/haproxy/conf.d $s/usr/local/etc/haproxy/haproxy.cfg" bash "$SELF" check "$s/haproxy" 2>&1)"; rc=$?
    tail -n +3 <<<"$out"
    return "$rc"
}

cmd_check() {
    local rc=0 crc=0 _s
    if [[ $# -eq 0 && "${SCAN_CONTAINERS:-1}" == 1 ]]; then
        stage_probe "$HAPROXY_PROBE"
        for _s in ${STAGED_DIRS[@]:+"${STAGED_DIRS[@]}"}; do
            container_run "$_s" || crc=1
        done
    fi
    cmd_check_host "$@" || rc=$?
    if [[ $crc -eq 1 && $rc -eq 0 ]]; then rc=1; fi
    return "$rc"
}

cmd_check_host() {
    local -a bins=()
    local rc=0 found=0 b raw st pid exe stale=0 f read_any h2exposed rt
    if [[ $# -gt 0 ]]; then bins=("$@")
    else while IFS= read -r b; do [[ -n "$b" ]] && bins+=("$b"); done < <(discover_bins); fi
    step "Looking for HAProxy"
    if [[ ${#bins[@]} -eq 0 ]]; then info "No HAProxy found on this host"; return 0; fi
    for b in "${bins[@]}"; do
        [[ -x "$b" ]] || { caution "${b}: not an executable file"; continue; }
        raw="$(bin_version "$b")"
        [[ -n "$raw" ]] || { caution "${b}: could not read a version from -v; treating it as not confirmed fixed"; rc=1; found=$((found+1)); continue; }
        found=$((found+1))
        step "HAProxy ${raw} at ${b}"
        st="$(haproxy_status "$raw")"
        case "$st" in
            notaffected) ok "HAProxy ${raw} is older than 3.1, outside the range of CVE-2026-110353 (the vendor says 3.1 introduced it)"
                         # Red Hat shipped an advisory for its 3.0 build anyway: a Red Hat build gets the note
                         [[ "$raw" =~ \.(hum|el)[0-9] ]] && caution "Red Hat shipped RHSA-2026:83844 for its 3.0 build (haproxy-3.0.30-0.1.hum1) against this CVE, although HAProxy gives 3.1 as the first affected line. If ${raw} is a Red Hat build older than that release, update it (see the README)"
                         continue ;;
            fixed)       ok "HAProxy ${raw} has the fix (3.2.26, 3.3.17, 3.4.7 or newer)" ;;
            dev)         caution "HAProxy ${raw} is a 3.5 development build: check that it includes the fix 'properly handle short reads on PING frames'"; rc=1; continue ;;
            unknown)     caution "cannot parse version '${raw}'; treating it as not confirmed fixed"; rc=1; continue ;;
            eol)         bad "HAProxy ${raw} is on 3.1, which is affected and end of life: move to 3.2.26, 3.3.17 or 3.4.7 or newer"; rc=1 ;;
            vulnerable)  bad "HAProxy ${raw} is affected by CVE-2026-110353 (fixed in 3.2.26, 3.3.17 and 3.4.7)" ;;
        esac
        # running processes: are they on the fixed binary?
        while read -r pid; do
            [[ -n "$pid" ]] || continue
            exe="$(readlink "/proc/${pid}/exe" 2>/dev/null)"
            if [[ "$exe" == *"(deleted)" ]]; then stale=$((stale+1)); fi
        done < <(running_pids)
        [[ $stale -gt 0 ]] && caution "${stale} running HAProxy process(es) use a binary that was replaced on disk: reload or restart to run the new one"
        [[ "$st" == "fixed" ]] && continue
        if distro_mentions "$b" CVE-2026-110353; then
            ok "package ${DISTRO_PKG} changelog mentions ${DISTRO_HIT}: the distribution may have backported the fix"
            continue
        elif [[ $? -eq 1 ]]; then
            inf "package ${DISTRO_PKG} owns this binary and its changelog does not mention the CVE yet"
        fi
        # configuration
        H2_EXPLICIT=0; H2_UPGRADE_OFF=0; HTTP_MODE=0; CLEAR_BIND=0; HTTP_REQ_TIMEOUT=""; read_any=0
        while IFS= read -r f; do
            [[ -n "$f" ]] || continue
            read_any=1; analyze_config "$f"; inf "read ${f}"
        done < <(config_files)
        if [[ $read_any -eq 0 ]]; then
            caution "no readable HAProxy configuration found: exposure cannot be decided, treating as exposed"
            rc=1; continue
        fi
        h2exposed=0
        if [[ $H2_EXPLICIT -eq 1 ]]; then
            bad "HTTP/2 is explicitly enabled on a bind line (alpn h2 or proto h2): exposed to CVE-2026-110353"; h2exposed=1
        elif [[ $HTTP_MODE -eq 1 && $CLEAR_BIND -eq 1 && $H2_UPGRADE_OFF -eq 0 ]]; then
            bad "a clear-text HTTP listener accepts the HTTP/2 preface by default (no 'option disable-h2-upgrade'): exposed to CVE-2026-110353"; h2exposed=1
        elif [[ $HTTP_MODE -eq 1 ]]; then
            ok "no HTTP/2 path found: no 'alpn h2' or 'proto h2', and no clear-text HTTP listener without 'option disable-h2-upgrade'"
        else
            ok "no 'mode http' found in the configuration: the HTTP/2 multiplexer is not in use"
        fi
        rt="$(timeout_seconds "$HTTP_REQ_TIMEOUT")"
        if [[ -z "$HTTP_REQ_TIMEOUT" ]]; then
            caution "no 'timeout http-request' set: nothing bounds how long a partial frame can pin a thread (vendor workaround: 1 to 5 seconds)"
        elif [[ -n "$rt" && "$rt" -le 5 ]]; then
            ok "timeout http-request is ${HTTP_REQ_TIMEOUT}: the vendor's workaround for the PING flaw is in place (this limits CPU use, it is not the fix)"
        else
            caution "timeout http-request is ${HTTP_REQ_TIMEOUT}: the vendor's workaround suggests 1 to 5 seconds"
        fi
        if [[ $h2exposed -eq 1 || $HTTP_MODE -eq 1 ]]; then
            [[ $h2exposed -eq 1 ]] && rc=1
            [[ $h2exposed -eq 0 ]] && inf "HTTP mode is in use, so the HTTP/1 chunk-size flaw fixed in the same releases is still reachable: update anyway"
        fi
    done
    step "Verdict"
    if [[ $found -eq 0 ]]; then
        info "No HAProxy version could be read"
    elif [[ $rc -eq 0 ]]; then
        info "No exposed HAProxy found (${found} checked)"
    else
        warn "Exposed or unverifiable HAProxy found. Upgrade to 3.2.26, 3.3.17, or 3.4.7 (or newer), then reload."
        inf "Vendor workaround for the PING flaw: apply it with  $0 mitigate --dry-run  (then without --dry-run). It sets 'timeout http-request 5s' in each defaults section that has none, checks the result with haproxy -c, and keeps backups. It limits CPU consumption and does not fix the bug."
        inf "PrivacySafe recommendation: if you do not need clear-text HTTP/2, add 'option disable-h2-upgrade' to HTTP frontends and drop 'h2' from alpn lists."
        inf "Release notes: https://www.mail-archive.com/haproxy@formilux.org/msg47598.html (3.4.7)"
    fi
    return "$rc"
}


# ---------- mitigate and rollback --------------------------------------------
HM_MANIFEST=""
hm_run() { if [[ "${HM_DRY:-0}" -eq 1 ]]; then echo "  would run: $*"; return 0; fi; "$@"; }

hm_validate() {   # binary file...  -> 0 when "haproxy -c" accepts them all
    local bin="$1" f; shift
    local -a args=()
    for f in "$@"; do args+=(-f "$f"); done
    "$bin" -c "${args[@]}" >/dev/null 2>&1
}

# hm_rewrite FILE SECONDS H2FLAG -> prints the new content on stdout
hm_rewrite() {
    awk -v ts="$2" -v h2="$3" '
    function flush(   i) {
        if (n == 0) return
        for (i = 1; i <= n; i++) {
            print buf[i]
            if (i == 1 && indef) {
                if (!has_to) print "    timeout http-request " ts "s"
                if (h2 == 1 && !has_h2) print "    option disable-h2-upgrade"
            }
        }
        n = 0; indef = 0; has_to = 0; has_h2 = 0
    }
    {
        line = $0
        if (line ~ /^[ \t]*(global|defaults|frontend|backend|listen|userlist|peers|resolvers|cache|program|mailers|http-errors|ring|log-forward|fcgi-app|crt-store|traces)([ \t]|$)/) {
            flush(); buf[++n] = line
            indef = (line ~ /^[ \t]*defaults([ \t]|$)/)
            next
        }
        if (n == 0) { print line; next }
        buf[++n] = line
        if (line ~ /^[ \t]*timeout[ \t]+http-request([ \t]|$)/) has_to = 1
        if (line ~ /^[ \t]*(no[ \t]+)?option[ \t]+disable-h2-upgrade([ \t]|$)/) has_h2 = 1
    }
    END { flush() }' "$1"
}

hm_backup() {
    local f="$1" b
    grep -qF "conf|${f}|" "$HM_MANIFEST" 2>/dev/null && return 0
    b="${STATE_DIR}/$(printf '%s' "$f" | sed 's#/#_#g').orig"
    cp -p "$f" "$b" || return 1
    echo "conf|${f}|${b}" >>"$HM_MANIFEST"
}

hm_reload() {
    [[ "${HM_RELOAD:-0}" -eq 1 ]] || return 0
    if have systemctl && grep -q '^haproxy' <<<"$(systemctl list-unit-files 2>/dev/null)"; then
        hm_run systemctl reload haproxy && inf "reloaded haproxy (graceful)"
    else
        caution "--reload given but no haproxy systemd unit found: reload it yourself"
    fi
}

cmd_mitigate() {
    local secs=5 h2=0 f bin tmp rc=0 changed=0 nfiles=0 sections force=0 raw st
    local -a files=() touched=()
    HM_DRY=0; HM_RELOAD=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dry-run) HM_DRY=1 ;;
            --reload) HM_RELOAD=1 ;;
            --disable-h2-upgrade) h2=1 ;;
            --force) force=1 ;;
            --timeout) shift; secs="${1:-}"; [[ "$secs" =~ ^[0-9]+$ && "$secs" -ge 1 && "$secs" -le 60 ]] || die "--timeout needs a number of seconds from 1 to 60" ;;
            *) die "Unknown mitigate option: $1 (--timeout N --disable-h2-upgrade --dry-run --reload --force)" ;;
        esac
        shift
    done
    [[ $HM_DRY -eq 1 ]] || need_root "mitigate changes the host"
    bin="$(discover_bins | head -n1)"
    if [[ -z "$bin" ]]; then info "No HAProxy found on this host: nothing to do"; return 0; fi
    raw="$(bin_version "$bin")"; st="$(haproxy_status "$raw")"
    if [[ $force -eq 0 ]]; then
        case "$st" in
            notaffected) info "HAProxy ${raw} is older than 3.1, outside the range of CVE-2026-110353: nothing to do (use --force to apply the workaround anyway)"; return 0 ;;
            fixed) info "HAProxy ${raw} has the fix: nothing to do (use --force to apply the workaround anyway)"; return 0 ;;
        esac
    fi
    while IFS= read -r f; do [[ -n "$f" ]] && files+=("$f"); done < <(config_files)
    if [[ ${#files[@]} -eq 0 ]]; then caution "no readable HAProxy configuration found: set HAPROXY_CFG"; return 1; fi
    step "Checking the current configuration"
    if ! hm_validate "$bin" "${files[@]}"; then
        bad "haproxy -c rejects the configuration as it is now: not touching it (fix that first)"
        return 1
    fi
    ok "haproxy -c accepts the current configuration (${#files[@]} file(s))"
    if [[ $HM_DRY -eq 0 ]]; then
        mkdir -p "$STATE_DIR" || die "cannot create ${STATE_DIR}"
        HM_MANIFEST="${STATE_DIR}/manifest.txt"; touch "$HM_MANIFEST"
    else
        HM_MANIFEST=/dev/null; step "Dry run: nothing will be changed"
    fi
    step "Configuration changes"
    for f in "${files[@]}"; do
        nfiles=$((nfiles+1))
        tmp="$(mktemp "${TMPDIR:-/tmp}/haproxy-psf.XXXXXX")" || { bad "no temp file"; return 1; }
        hm_rewrite "$f" "$secs" "$h2" >"$tmp"
        if cmp -s "$f" "$tmp"; then inf "${f}: nothing to add"; rm -f "$tmp"; continue; fi
        sections=$(diff <(cat "$f") "$tmp" | grep -c '^>')
        if [[ $HM_DRY -eq 1 ]]; then
            echo "  would add ${sections} line(s) to ${f}:"; diff "$f" "$tmp" | grep '^>' | sed 's/^/      /'
        else
            if ! hm_backup "$f"; then bad "${f}: could not back it up, left alone"; rm -f "$tmp"; rc=1; continue; fi
            cat "$tmp" >"$f" && { ok "${f}: added ${sections} line(s)"; touched+=("$f"); changed=1; }
        fi
        rm -f "$tmp"
    done
    if [[ $HM_DRY -eq 0 && $changed -eq 1 ]]; then
        step "Checking the new configuration"
        if hm_validate "$bin" "${files[@]}"; then
            ok "haproxy -c accepts the new configuration"
        else
            bad "haproxy -c REJECTS the new configuration: restoring the originals now"
            while IFS= read -r line; do
                [[ "$line" == conf\|* ]] || continue
                f="${line#conf|}"; f="${f%%|*}"; cat "${line##*|}" >"$f"
            done <"$HM_MANIFEST"
            : >"$HM_MANIFEST"
            bad "originals restored, nothing was changed"
            return 1
        fi
    fi
    hm_reload
    step "Result"
    if [[ $HM_DRY -eq 1 ]]; then info "Dry run finished: nothing was changed"
    elif [[ $changed -eq 1 ]]; then
        info "Workaround applied to ${#touched[@]} file(s). Backups are in ${STATE_DIR}. Undo with: $0 rollback"
        [[ $HM_RELOAD -eq 1 ]] || inf "reload HAProxy for it to take effect (or re-run with --reload)"
    else info "Nothing needed changing"; fi
    inf "This limits CPU use while a partial PING frame is pending. It is not the fix: upgrade to 3.2.26, 3.3.17 or 3.4.7 or newer."
    return "$rc"
}

cmd_rollback() {
    local line f b rc=0
    HM_DRY=0; HM_RELOAD=0
    while [[ $# -gt 0 ]]; do
        case "$1" in --dry-run) HM_DRY=1 ;; --reload) HM_RELOAD=1 ;; *) die "Unknown rollback option: $1 (--dry-run --reload)" ;; esac
        shift
    done
    HM_MANIFEST="${STATE_DIR}/manifest.txt"
    [[ -s "$HM_MANIFEST" ]] || { info "Nothing to roll back (no manifest in ${STATE_DIR})"; return 0; }
    [[ $HM_DRY -eq 1 ]] || need_root "rollback changes the host"
    step "Rolling back"
    while IFS= read -r line; do
        [[ "$line" == conf\|* ]] || continue
        f="${line#conf|}"; f="${f%%|*}"; b="${line##*|}"
        if [[ ! -r "$b" ]]; then bad "${f}: backup ${b} is missing, left alone"; rc=1; continue; fi
        if [[ $HM_DRY -eq 1 ]]; then echo "  would restore ${f} from ${b}"; else cat "$b" >"$f" && ok "restored ${f}"; fi
    done <"$HM_MANIFEST"
    if [[ $HM_DRY -eq 0 && $rc -eq 0 ]]; then
        mv "$HM_MANIFEST" "${HM_MANIFEST}.rolled-back-$(date +%s)" 2>/dev/null || true
        info "Rolled back. Reload HAProxy for the restored configuration to take effect."
    fi
    hm_reload
    return "$rc"
}

# ---------- dispatch ---------------------------------------------------------
main() {
    CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "CVE-2026-110353; fixed in HAProxy 3.4.7, 3.3.17, and 3.2.26"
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
