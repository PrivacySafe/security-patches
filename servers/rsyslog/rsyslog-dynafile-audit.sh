#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: audit
# =============================================================================
# rsyslog dynaFile path traversal: configuration audit  (v1)
# CVE-2026-92709 (GHSA-xmp9-244p-5ggv)
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/servers/rsyslog/
#
# rsyslog's omfile dynaFile feature builds an output file name from a template.
# When a template puts a value that an outside party can influence (the HOSTNAME
# or program name of an incoming message, the message text, structured data...)
# into a path component WITHOUT explicit secure-path handling, the rendered path
# can escape the intended log directory. rsyslog usually runs as root or with
# broad write access to /var/log, so the result is an arbitrary file write, which
# the advisory title and several trackers escalate to code execution. Rated High,
# CVSS 8.1. The flaw is not limited to the RFC 5424 HOSTNAME field: any untrusted
# value that reaches a path component creates the condition. A PoC reference is
# listed by one aggregator; the page we saw held only the advisory text.
#
#   Affected: rsyslog 1.15.0 through 8.2610.0, WHEN a dynaFile template uses an
#             untrusted value in a path component without secure-path handling
#   Fixed:    NO UPSTREAM RELEASE IS LISTED AS FULLY PATCHED (Oct. 30, 2026). Debian,
#             Cyberus and nixpkgs trackers show it as open. The daily stable
#             documentation describes new dynaFile controls and a rule that the
#             path must stay under a fixed leading prefix, which hints that a fix
#             is on the way; no upstream release carries it yet, so do not
#             wait for it. Red Hat shipped fixed packages on Dec. 1, 2026:
#             RHEL 10.3 rsyslog-8.2604.0-5.el10_3.4 (RHSA-2026:106286) and
#             RHEL 8.10 rsyslog-8.2102.0-15.el8_10.5 (RHSA-2026:106287).
#
# The documented, recommended defense, which works on every version, is explicit
# secure-path handling for each untrusted value in a dynaFile path:
#     string templates:   %HOSTNAME:::secpath-replace%     (or secpath-drop)
#     list templates:     property(name="hostname" securePath="replace")
# Both forms were validated with rsyslogd -N1 on 8.2312.0.
#
#   CAUTION: global(compatibility.defaults.secure="strict"), which defaults
#   unprotected dynaFile fields to secpath-replace, is only known to newer
#   rsyslog. On 8.2312.0 it is a configuration ERROR ("parameter ... not known").
#   Test any change with rsyslogd -N1 before you restart.
#
# "audit" is read-only; "mitigate" and "rollback" are the only commands that change
# anything. "audit" reads the rsyslog version, the main configuration
# and everything it includes, finds the templates used by dynaFile, and lists any
# path component that comes from an untrusted property without secure-path
# handling. It reports whether remote input modules are configured and which
# user rsyslogd runs as. It does not restart rsyslog and does not send any
# message. It is a text search over the configuration, not a full parser.
#
# Usage:
#   ./rsyslog-dynafile-audit.sh [command]
#
#   audit (default)  read-only. Exit 0 = no unprotected untrusted value in a
#                    dynaFile path, 1 = at least one was found or could not be judged.
#   mitigate [--dry-run] [--restart]   (root) changes the host. Applies the
#                    documented defense: for every template that a dynaFile action
#                    uses, it adds secpath-replace to each untrusted property
#                    (%HOSTNAME% becomes %HOSTNAME:::secpath-replace%; in list
#                    templates securePath="replace" is added to the property). It
#                    never touches a template no dynaFile uses, or a property that
#                    already has secure-path handling. Every file is copied first,
#                    the configuration is checked with rsyslogd -N1 before and after,
#                    and if rsyslog rejects the result the originals are put back at
#                    once. Nothing is restarted unless you add --restart (rsyslog
#                    reads its configuration at start; a restart can drop UDP syslog
#                    messages for a moment). Then it runs the audit again.
#                    Limits: a template written across lines with a backslash is
#                    not rewritten, and a template used both as a file path and as a
#                    message format would change the message too: the audit run at
#                    the end tells you whether anything was missed.
#   rollback [--dry-run] [--restart]   put back every file mitigate changed.
#   version          print the script version.
#
# Environment: RSYSLOG_CONF (space separated files) replaces configuration discovery.
#              STATE_DIR (default /var/lib/psf-security-patches/rsyslog) holds the
#              backups and the manifest.
#      PSF_LOCK_WAIT    seconds a run that changes the host waits for another one that is already
#                       changing it (default 30), then stops with exit 2; the lock is STATE_DIR/.lock
# =============================================================================

# Commands run as "cmd_${CMD}", which shellcheck can't follow
# shellcheck disable=SC2317,SC2329
set -uo pipefail

SCRIPT_NAME="rsyslog-dynafile-audit.sh"
SCRIPT_VERSION="1.1.3"
SCRIPT_DATE="2026-12-12"
SELF="$0"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/rsyslog}"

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

# ---------- the template parser (portable awk: works with mawk and gawk) -----
# Emits one record per template: TPL <TAB> file <TAB> name <TAB> specs
# and one per dynaFile reference:  REF <TAB> file <TAB> name
# A spec is  property|secpath-flag  and specs are joined by the ASCII record separator.
read -r -d '' AWK_PARSE <<'AWKEOF'
function lc(s) { return tolower(s) }
function scan_close(s, start, op, cl,    i, c, depth, inq) {
    depth = 1; inq = 0
    for (i = start; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (inq) { if (c == "\\") { i++; continue } if (c == "\"") inq = 0; continue }
        if (c == "\"") { inq = 1; continue }
        if (c == op) depth++
        else if (c == cl) { depth--; if (depth == 0) return i }
    }
    return 0
}
function getattr(s, key,    re, seg, l) {
    l = lc(s); re = "(^|[ \t\n])" key "[ \t\n]*=[ \t\n]*\"[^\"]*\""
    if (match(l, re)) {
        seg = substr(s, RSTART, RLENGTH)
        sub(/^[^"]*"/, "", seg); sub(/"$/, "", seg)
        return seg
    }
    return ""
}
function specs_from_string(s,    out, expr, a, n, i, opts, flag) {
    out = ""
    while (match(s, /%[^%]*%/)) {
        expr = substr(s, RSTART + 1, RLENGTH - 2)
        s = substr(s, RSTART + RLENGTH)
        if (expr == "") continue
        n = split(expr, a, ":")
        opts = ""
        for (i = 4; i <= n; i++) opts = opts (i > 4 ? ":" : "") a[i]
        flag = (lc(opts) ~ /secpath|securepath/) ? "secpath" : ""
        out = out (out == "" ? "" : "\036") lc(a[1]) "|" flag
    }
    return out
}
{ txt = txt $0 "\n" }
END {
    n = split(txt, L, "\n")
    for (i = 1; i <= n; i++) {
        line = L[i]; l = lc(line)
        # legacy: $template NAME,"string"[,options]
        if (match(l, /^[ \t]*\$template[ \t]+/)) {
            rest = substr(line, RSTART + RLENGTH)
            c = index(rest, ",")
            if (c > 0) {
                nm = substr(rest, 1, c - 1); gsub(/[ \t]/, "", nm)
                r2 = substr(rest, c + 1)
                q1 = index(r2, "\"")
                if (q1 > 0) {
                    r3 = substr(r2, q1 + 1); q2 = 0
                    for (k = length(r3); k >= 1; k--) if (substr(r3, k, 1) == "\"") { q2 = k; break }
                    if (q2 > 0) printf "TPL\t%s\t%s\t%s\n", FILENAME, nm, specs_from_string(substr(r3, 1, q2 - 1))
                }
            }
            continue
        }
        # legacy action reference: ?Name or -?Name (not on $-directive lines)
        if (line !~ /^[ \t]*\$/ && match(line, /[ \t:]-?\?[A-Za-z_][A-Za-z0-9_.-]*/)) {
            ref = substr(line, RSTART, RLENGTH); sub(/^[^?]*\?/, "", ref)
            printf "REF\t%s\t%s\n", FILENAME, ref
        }
    }
    # RainerScript: template( ... ) and dynaFile="..."
    lt = lc(txt); pos = 1
    while (pos <= length(txt) && match(substr(lt, pos), /(^|[^a-z0-9_$])template[ \t\n]*\(/)) {
        op = pos + RSTART - 1 + RLENGTH - 1
        cl = scan_close(txt, op + 1, "(", ")")
        if (cl == 0) break
        args = substr(txt, op + 1, cl - op - 1)
        pos = cl + 1
        nm = getattr(args, "name"); ty = lc(getattr(args, "type")); st = getattr(args, "string")
        if (nm == "") continue
        if (ty == "list") {
            j = cl + 1
            while (j <= length(txt) && substr(txt, j, 1) ~ /[ \t\n]/) j++
            if (substr(txt, j, 1) == "{") {
                e = scan_close(txt, j + 1, "{", "}")
                if (e > 0) {
                    blk = substr(txt, j + 1, e - j - 1); lb = lc(blk); bp = 1; sp = ""
                    while (bp <= length(blk) && match(substr(lb, bp), /(^|[^a-z0-9_])property[ \t\n]*\(/)) {
                        po = bp + RSTART - 1 + RLENGTH - 1
                        pc = scan_close(blk, po + 1, "(", ")")
                        if (pc == 0) break
                        pa = substr(blk, po + 1, pc - po - 1); bp = pc + 1
                        fl = (lc(pa) ~ /securepath|secpath/) ? "secpath" : ""
                        sp = sp (sp == "" ? "" : "\036") lc(getattr(pa, "name")) "|" fl
                    }
                    printf "TPL\t%s\t%s\t%s\n", FILENAME, nm, sp
                    pos = e + 1
                }
            }
        } else if (st != "" || ty == "string") {
            printf "TPL\t%s\t%s\t%s\n", FILENAME, nm, specs_from_string(st)
        } else {
            printf "TPL\t%s\t%s\t%s\n", FILENAME, nm, "?unanalyzable|"
        }
    }
    p2 = 1
    while (p2 <= length(txt) && match(substr(lt, p2), /dynafile[ \t\n]*=[ \t\n]*"[^"]+"/)) {
        seg = substr(txt, p2 + RSTART - 1, RLENGTH); p2 = p2 + RSTART - 1 + RLENGTH
        sub(/^[^"]*"/, "", seg); sub(/"$/, "", seg)
        printf "REF\t%s\t%s\n", FILENAME, seg
    }
}
AWKEOF

# ---------- helpers ----------------------------------------------------------
# property class: safe | sender | unknown
prop_class() {
    local p; p="$(tr '[:upper:]' '[:lower:]' <<<"$1")"
    case "$p" in
        fromhost-ip|inputname|timegenerated|timereported|timestamp|now|year|month|day|hour|minute|pri|pri-text|syslogfacility|syslogfacility-text|syslogseverity|syslogseverity-text|iut) echo safe ;;
        '$now'|'$year'|'$month'|'$day'|'$hour'|'$minute'|'$myhostname'|'$now-utc'|'$year-utc'|'$month-utc'|'$day-utc'|'$hour-utc'|'$minute-utc') echo safe ;;
        hostname|source|fromhost|programname|app-name|syslogtag|msg|rawmsg|rawmsg-after-pri|procid|msgid|structured-data|protocol-version) echo sender ;;
        '$!'*) echo sender ;;
        *) echo unknown ;;
    esac
}

# resolve the configuration files: main file, then $IncludeConfig / include(file=)
collect_conf() {   # file depth
    local f="$1" depth="$2" inc g
    [[ -r "$f" && -f "$f" ]] || return 0
    case " ${SEEN_CONF:-} " in *" $f "*) return 0 ;; esac
    SEEN_CONF="${SEEN_CONF:-} $f"
    echo "$f"
    (( depth >= 5 )) && return 0
    while IFS= read -r inc; do
        [[ -n "$inc" ]] || continue
        if [[ -d "$inc" ]]; then
            for g in "$inc"/*; do [[ -f "$g" ]] && collect_conf "$g" $((depth+1)); done
        else
            # shellcheck disable=SC2086
            for g in $inc; do collect_conf "$g" $((depth+1)); done
        fi
    done < <( {
        sed -E 's/^[[:space:]]*#.*$//' "$f" | grep -iE '^[[:space:]]*\$includeconfig[[:space:]]+' | sed -E 's/^[[:space:]]*\$[Ii]nclude[Cc]onfig[[:space:]]+//; s/[[:space:]]+$//'
        sed -E 's/^[[:space:]]*#.*$//' "$f" | grep -ioE 'include[[:space:]]*\([^)]*file[[:space:]]*=[[:space:]]*"[^"]+"' | sed -E 's/.*file[[:space:]]*=[[:space:]]*"([^"]+)"/\1/I'
    } )
}

config_files() {
    local f
    SEEN_CONF=""
    if [[ -n "${RSYSLOG_CONF:-}" ]]; then for f in $RSYSLOG_CONF; do collect_conf "$f" 0; done; return 0; fi
    collect_conf /etc/rsyslog.conf 0
}

# ---------- audit ------------------------------------------------------------
cmd_audit() {
    local rc=0 f raw v b files=() tmp kind file name specs ref t sp p flag cls
    local -A TPL_SPECS=() TPL_FILE=() REFS=()
    local unsafe=0 dyn=0 strict=0 remote="" user

    step "rsyslog version"
    b="$(command -v rsyslogd 2>/dev/null)"; [[ -z "$b" && -x /usr/sbin/rsyslogd ]] && b=/usr/sbin/rsyslogd
    if [[ -n "$b" ]]; then
        raw="$("$b" -v 2>/dev/null | head -n1 | grep -oE '[0-9]+\.[0-9]{4}\.[0-9]+' | head -n1)"
        if [[ -n "$raw" ]]; then
            if ver_lt "$raw" "8.2610.1"; then
                caution "rsyslog ${raw} is in the affected range (1.15.0 through 8.2610.0) and no upstream release is listed as fully patched (Red Hat fixed its RHEL 8.10 and 10.3 packages on Dec. 1): the configuration audit below decides your exposure"
            else
                inf "rsyslog ${raw} is newer than the last affected release (8.2610.0). Check its release notes for the dynaFile fix; the audit below still applies."
            fi
            if distro_mentions "$b" CVE-2026-92709; then
                ok "package ${DISTRO_PKG} changelog mentions ${DISTRO_HIT}: the distribution may have shipped a mitigation"
            elif [[ $? -eq 1 ]]; then
                inf "package ${DISTRO_PKG} owns this binary and its changelog does not mention the CVE yet"
            fi
        else
            inf "could not read a version from ${b} -v"
        fi
        user="$(ps -o user= -C rsyslogd 2>/dev/null | head -n1 | tr -d ' ')"
        if [[ -n "$user" ]]; then
            if [[ "$user" == "root" ]]; then caution "rsyslogd is running as root: a path escape writes as root"
            else inf "rsyslogd is running as user '${user}': a path escape writes with that user's permissions"; fi
        else
            inf "rsyslogd is not running (or its process is not visible): the user it runs as was not checked"
        fi
    else
        inf "rsyslogd not found on PATH or in /usr/sbin: the version was not checked"
    fi

    step "Configuration files"
    while IFS= read -r f; do [[ -n "$f" ]] && files+=("$f"); done < <(config_files)
    if [[ ${#files[@]} -eq 0 ]]; then
        caution "no readable rsyslog configuration found (looked at /etc/rsyslog.conf): exposure cannot be judged, treating as exposed"
        return 1
    fi
    for f in "${files[@]}"; do inf "read ${f}"; done

    AUDIT_TMP="$(mktemp -d 2>/dev/null || mktemp -d -t rsyslogaudit)"; tmp="$AUDIT_TMP"
    for f in "${files[@]}"; do
        sed -E 's/^[[:space:]]*#.*$//; s/\r$//' "$f" | sed -e ':a' -e '/\\$/N; s/\\\n//; ta' > "$tmp/$(basename "$f").$$.flat"
        # awk reads the flattened copy but reports the original file name
        awk -v FILENAME_OVERRIDE="$f" "$AWK_PARSE" "$tmp/$(basename "$f").$$.flat" | sed "s#$tmp/[^	]*\\.flat#$f#"
    done > "$tmp/records.tsv"

    strict=0
    for f in "${files[@]}"; do grep -qiE 'compatibility\.defaults\.secure[[:space:]]*=[[:space:]]*"strict"' "$f" && strict=1; done
    remote="$(for f in "${files[@]}"; do sed -E 's/^[[:space:]]*#.*$//' "$f"; done | grep -ioE 'imudp|imtcp|imrelp|imptcp|imhttp|imgssapi|imkafka|UDPServerRun|InputTCPServerRun|InputRELPServerRun' | tr '[:upper:]' '[:lower:]' | sort -u | tr '\n' ' ')"

    while IFS=$'\t' read -r kind file name specs; do
        case "$kind" in
            TPL) TPL_SPECS["$name"]="$specs"; TPL_FILE["$name"]="$file" ;;
            REF) REFS["$name"]="$file" ;;
        esac
    done < "$tmp/records.tsv"

    step "dynaFile templates"
    dyn=${#REFS[@]}
    if [[ $dyn -eq 0 ]]; then
        ok "no omfile dynaFile (and no ?Template action) was found in the configuration: nothing here builds a path from message data"
    else
        for ref in "${!REFS[@]}"; do
            if [[ -z "${TPL_FILE[$ref]+x}" ]]; then
                caution "dynaFile template '${ref}' (used in ${REFS[$ref]}) is not defined in the files read: review it by hand"
                unsafe=$((unsafe+1)); continue
            fi
            inf "template '${ref}' defined in ${TPL_FILE[$ref]}, used by dynaFile in ${REFS[$ref]}"
            specs="${TPL_SPECS[$ref]}"
            if [[ -z "$specs" ]]; then ok "template '${ref}' has no property in its path"; continue; fi
            local bad_here=0 strict_used=0
            IFS=$'\036' read -r -a sp <<<"$specs"
            for t in "${sp[@]}"; do
                p="${t%%|*}"; flag="${t#*|}"
                if [[ "$p" == "?unanalyzable" ]]; then
                    caution "template '${ref}' is a subtree or plugin template that this script cannot analyze: review it by hand"; bad_here=1; continue
                fi
                cls="$(prop_class "$p")"
                if [[ -n "$flag" ]]; then
                    inf "  ${p}: secure-path handling present"
                elif [[ "$cls" == "safe" ]]; then
                    inf "  ${p}: not controllable by a sender"
                elif [[ $strict -eq 1 ]]; then
                    inf "  ${p}: no explicit handling, covered only by global strict mode"
                    strict_used=1
                elif [[ "$cls" == "sender" ]]; then
                    bad "template '${ref}': property '${p}' comes from the message and has NO secure-path handling"; bad_here=1
                else
                    caution "template '${ref}': property '${p}' is unrecognized and has no secure-path handling: if a sender can influence it, treat it as unsafe"; bad_here=1
                fi
            done
            if [[ $bad_here -eq 1 ]]; then unsafe=$((unsafe+1))
            elif [[ $strict_used -eq 1 ]]; then caution "template '${ref}': protected only by global strict mode: confirm with rsyslogd -N1 that your rsyslog accepts it (8.2312.0 does not), or add explicit secpath-replace"
            else ok "template '${ref}': every untrusted component is protected"; fi
        done
    fi

    step "Input and global settings"
    if [[ -n "$remote" ]]; then caution "remote or network input is configured (${remote% }): senders you do not control can reach these templates"
    else inf "no network input module found in these files (local sources such as imuxsock and imjournal can still carry attacker-chosen program names)"; fi
    [[ $strict -eq 1 ]] && inf "global(compatibility.defaults.secure=\"strict\") is set"

    step "Verdict"
    if [[ $unsafe -eq 0 ]]; then
        info "No unprotected untrusted value found in a dynaFile path (${dyn} dynaFile template(s) checked)"
        return 0
    fi
    warn "${unsafe} dynaFile template(s) are unsafe or could not be shown safe (untrusted data in a path without secure-path handling, an undefined template, or one this script cannot analyze)."
    inf "Fix each untrusted property: %HOSTNAME% becomes %HOSTNAME:::secpath-replace% (or secpath-drop); in list templates add securePath=\"replace\" to the property()."
    inf "Test the result with: rsyslogd -N1   before you restart rsyslog."
    inf "global(compatibility.defaults.secure=\"strict\") is only known to newer rsyslog; on older versions such as 8.2312.0 it is a configuration error, so test before relying on it."
    inf "Also run rsyslogd as an unprivileged user and keep its writable area to the log directories."
    inf "Advisory: https://github.com/rsyslog/rsyslog/security/advisories/GHSA-xmp9-244p-5ggv"
    return 1
}


# ---------- mitigate and rollback --------------------------------------------
SAFE_PROPS='fromhost-ip inputname timegenerated timereported timestamp now year month day hour minute pri pri-text syslogfacility syslogfacility-text syslogseverity syslogseverity-text iut $now $year $month $day $hour $minute $myhostname $now-utc $year-utc $month-utc $day-utc $hour-utc $minute-utc'

read -r -d '' AWK_FIX_COMMON <<'AWKEOF'
function lc(s) { return tolower(s) }
function secpath_expr(expr,    a, n, opts, i) {
    n = split(expr, a, ":")
    if (n == 1) return expr ":::secpath-replace"
    if (n == 2) return expr "::secpath-replace"
    if (n == 3) return expr ":secpath-replace"
    opts = a[4]; for (i = 5; i <= n; i++) opts = opts ":" a[i]
    if (lc(opts) ~ /secpath|securepath/) return expr
    if (opts == "") return expr "secpath-replace"
    return expr ",secpath-replace"
}
function fix_string(s,    out, expr, pre, a) {
    out = ""
    while (match(s, /%[^%]*%/)) {
        pre = substr(s, 1, RSTART - 1); expr = substr(s, RSTART + 1, RLENGTH - 2); s = substr(s, RSTART + RLENGTH)
        if (expr == "") { out = out pre "%%"; continue }
        split(expr, a, ":")
        if (index(" " safe " ", " " lc(a[1]) " ") > 0) out = out pre "%" expr "%"
        else out = out pre "%" secpath_expr(expr) "%"
    }
    return out s
}
AWKEOF

read -r -d '' AWK_FIX_LEGACY <<'AWKEOF'
{
    line = $0; l = lc(line)
    if (match(l, /^[ \t]*\$template[ \t]+/)) {
        m1 = RSTART + RLENGTH - 1
        rest = substr(line, m1 + 1); c = index(rest, ",")
        if (c > 0) {
            nm = substr(rest, 1, c - 1); gsub(/[ \t]/, "", nm)
            if (index(" " fix " ", " " nm " ") > 0) {
                head = substr(line, 1, m1 + c)
                r2 = substr(rest, c + 1); q1 = index(r2, "\"")
                if (q1 > 0) {
                    r3 = substr(r2, q1 + 1); q2 = 0
                    for (k = length(r3); k >= 1; k--) if (substr(r3, k, 1) == "\"") { q2 = k; break }
                    if (q2 > 0) { print head substr(r2, 1, q1) fix_string(substr(r3, 1, q2 - 1)) substr(r3, q2); next }
                }
            }
        }
    }
    print line
}
AWKEOF

read -r -d '' AWK_FIX_RS <<'AWKEOF'
function scan_close(s, start, op, cl,    i, c, depth, inq) {
    depth = 1; inq = 0
    for (i = start; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (inq) { if (c == "\\") { i++; continue } if (c == "\"") inq = 0; continue }
        if (c == "\"") { inq = 1; continue }
        if (c == op) depth++
        else if (c == cl) { depth--; if (depth == 0) return i }
    }
    return 0
}
function getattr(s, key,    re, seg, l) {
    l = lc(s); re = "(^|[ \t\n])" key "[ \t\n]*=[ \t\n]*\"[^\"]*\""
    if (match(l, re)) { seg = substr(s, RSTART, RLENGTH); sub(/^[^"]*"/, "", seg); sub(/"$/, "", seg); return seg }
    return ""
}
function fix_args_string(a,    l, q, i, c) {
    l = lc(a)
    if (!match(l, /(^|[ \t\n])string[ \t\n]*=[ \t\n]*"/)) return a
    q = RSTART + RLENGTH
    for (i = q; i <= length(a); i++) { c = substr(a, i, 1); if (c == "\\") { i++; continue } if (c == "\"") break }
    if (i > length(a)) return a
    return substr(a, 1, q - 1) fix_string(substr(a, q, i - q)) substr(a, i)
}
function fix_list(blk,    lb, bp, po, pc, pa, nm, out, lastp) {
    lb = lc(blk); bp = 1; out = ""; lastp = 1
    while (bp <= length(blk) && match(substr(lb, bp), /(^|[^a-z0-9_])property[ \t\n]*\(/)) {
        po = bp + RSTART - 1 + RLENGTH - 1
        pc = scan_close(blk, po + 1, "(", ")"); if (pc == 0) break
        pa = substr(blk, po + 1, pc - po - 1); bp = pc + 1
        nm = lc(getattr(pa, "name"))
        if (lc(pa) !~ /securepath|secpath/ && index(" " safe " ", " " nm " ") == 0) {
            out = out substr(blk, lastp, pc - lastp) " securePath=\"replace\""; lastp = pc
        }
    }
    return out substr(blk, lastp)
}
{ txt = txt $0 "\n" }
END {
    out = ""; last = 1; lt = lc(txt); pos = 1
    while (pos <= length(txt) && match(substr(lt, pos), /(^|[^a-z0-9_$])template[ \t\n]*\(/)) {
        op = pos + RSTART - 1 + RLENGTH - 1
        cl = scan_close(txt, op + 1, "(", ")"); if (cl == 0) break
        args = substr(txt, op + 1, cl - op - 1); pos = cl + 1
        nm = getattr(args, "name"); ty = lc(getattr(args, "type"))
        if (nm == "" || index(" " fix " ", " " nm " ") == 0) continue
        if (ty == "list") {
            j = cl + 1
            while (j <= length(txt) && substr(txt, j, 1) ~ /[ \t\n]/) j++
            if (substr(txt, j, 1) == "{") {
                e = scan_close(txt, j + 1, "{", "}")
                if (e > 0) {
                    out = out substr(txt, last, j - last + 1) fix_list(substr(txt, j + 1, e - j - 1))
                    last = e; pos = e + 1
                }
            }
        } else {
            out = out substr(txt, last, op - last + 1) fix_args_string(args)
            last = cl; pos = cl + 1
        }
    }
    printf "%s", out substr(txt, last)
}
AWKEOF

RS_MANIFEST=""
rs_validate() { "$1" -N1 -f "$2" >/dev/null 2>&1; }
rs_run() { if [[ "${RS_DRY:-0}" -eq 1 ]]; then echo "  would run: $*"; return 0; fi; "$@"; }
rs_backup() {
    local f="$1" b
    grep -qF "conf|${f}|" "$RS_MANIFEST" 2>/dev/null && return 0
    b="${STATE_DIR}/$(printf '%s' "$f" | sed 's#/#_#g').orig"
    cp -p "$f" "$b" || return 1
    echo "conf|${f}|${b}" >>"$RS_MANIFEST"
}
rs_restart() {
    [[ "${RS_RESTART:-0}" -eq 1 ]] || return 0
    if have systemctl && grep -q '^rsyslog' <<<"$(systemctl list-unit-files 2>/dev/null)"; then
        rs_run systemctl restart rsyslog && inf "restarted rsyslog"
    else caution "--restart given but no rsyslog systemd unit found: restart it yourself"; fi
}

cmd_mitigate() {
    local bin f t1 t2 t3 names="" nm n changed=0 rc=0 flat tmpd main_conf line
    local -a files=() touched=()
    local -A seen=()
    RS_DRY=0; RS_RESTART=0
    while [[ $# -gt 0 ]]; do
        case "$1" in --dry-run) RS_DRY=1 ;; --restart) RS_RESTART=1 ;; *) die "Unknown mitigate option: $1 (--dry-run --restart)" ;; esac
        shift
    done
    [[ $RS_DRY -eq 1 ]] || need_root "mitigate changes the host"
    bin="$(command -v rsyslogd 2>/dev/null)"; [[ -z "$bin" && -x /usr/sbin/rsyslogd ]] && bin=/usr/sbin/rsyslogd
    if [[ -z "$bin" ]]; then info "No rsyslogd found on this host: nothing to do"; return 0; fi
    while IFS= read -r f; do [[ -n "$f" ]] && files+=("$f"); done < <(config_files)
    if [[ ${#files[@]} -eq 0 ]]; then caution "no readable rsyslog configuration found: set RSYSLOG_CONF"; return 1; fi
    main_conf="${files[0]}"
    step "Checking the current configuration"
    if ! rs_validate "$bin" "$main_conf"; then bad "rsyslogd -N1 rejects the configuration as it is now: not touching it (fix that first)"; return 1; fi
    ok "rsyslogd -N1 accepts the current configuration (${#files[@]} file(s))"
    tmpd="$(mktemp -d 2>/dev/null || mktemp -d -t rsmit)" || die "no temp directory"
    # which templates does a dynaFile action use?
    for f in "${files[@]}"; do
        flat="$tmpd/flat.$$"
        sed -E 's/^[[:space:]]*#.*$//; s/\r$//' "$f" | sed -e ':a' -e '/\\$/N; s/\\\n//; ta' > "$flat"
        awk "$AWK_PARSE" "$flat" | while IFS=$'\t' read -r line_kind _file name _specs; do [[ "$line_kind" == REF ]] && echo "$name"; done
    done | sort -u > "$tmpd/refs.txt"
    while IFS= read -r nm; do [[ -n "$nm" ]] && names+="${names:+ }${nm}"; done < "$tmpd/refs.txt"
    if [[ -z "$names" ]]; then rm -rf "$tmpd"; info "No dynaFile template found: nothing here builds a path from message data"; return 0; fi
    inf "templates used by dynaFile: ${names}"
    if [[ $RS_DRY -eq 0 ]]; then
        mkdir -p "$STATE_DIR" || die "cannot create ${STATE_DIR}"
        RS_MANIFEST="${STATE_DIR}/manifest.txt"; touch "$RS_MANIFEST"
    else RS_MANIFEST=/dev/null; step "Dry run: nothing will be changed"; fi
    step "Configuration changes"
    for f in "${files[@]}"; do
        [[ -n "${seen[$f]:-}" ]] && continue; seen[$f]=1
        t1="$tmpd/t1"; t2="$tmpd/t2"; t3="$tmpd/t3"
        awk -v fix="$names" -v safe="$SAFE_PROPS" "${AWK_FIX_COMMON}"$'\n'"${AWK_FIX_LEGACY}" "$f" > "$t1" || { bad "${f}: parse failed, left alone"; rc=1; continue; }
        awk -v fix="$names" -v safe="$SAFE_PROPS" "${AWK_FIX_COMMON}"$'\n'"${AWK_FIX_RS}" "$t1" > "$t2" || { bad "${f}: parse failed, left alone"; rc=1; continue; }
        if [[ -n "$(tail -c1 "$f")" ]]; then head -c -1 "$t2" > "$t3"; else cp "$t2" "$t3"; fi
        if cmp -s "$f" "$t3"; then inf "${f}: nothing to change"; continue; fi
        n=$(diff "$f" "$t3" | grep -c '^>')
        if [[ $RS_DRY -eq 1 ]]; then
            echo "  would change ${n} line(s) in ${f}:"; diff "$f" "$t3" | grep '^>' | sed 's/^/      /'
        else
            if ! rs_backup "$f"; then bad "${f}: could not back it up, left alone"; rc=1; continue; fi
            if cat "$t3" >"$f"; then ok "${f}: changed ${n} line(s)"; touched+=("$f"); changed=1; fi
        fi
    done
    if [[ $RS_DRY -eq 0 && $changed -eq 1 ]]; then
        step "Checking the new configuration"
        if rs_validate "$bin" "$main_conf"; then ok "rsyslogd -N1 accepts the new configuration"
        else
            bad "rsyslogd -N1 REJECTS the new configuration: restoring the originals now"
            while IFS= read -r line; do
                [[ "$line" == conf\|* ]] || continue
                f="${line#conf|}"; f="${f%%|*}"; cat "${line##*|}" >"$f"
            done <"$RS_MANIFEST"
            : >"$RS_MANIFEST"; rm -rf "$tmpd"
            bad "originals restored, nothing was changed"; return 1
        fi
    fi
    rm -rf "$tmpd"
    rs_restart
    step "Result"
    if [[ $RS_DRY -eq 1 ]]; then info "Dry run finished: nothing was changed"; return "$rc"; fi
    if [[ $changed -eq 1 ]]; then
        info "Secure-path handling added in ${#touched[@]} file(s). Backups are in ${STATE_DIR}. Undo with: $0 rollback"
        [[ $RS_RESTART -eq 1 ]] || inf "restart rsyslog for it to take effect (or re-run with --restart)"
    else info "Nothing needed changing"; fi
    if cmd_audit >/dev/null 2>&1; then ok "the audit now reports no unprotected untrusted value in a dynaFile path"
    else caution "the audit still reports something: run  $0 audit  to see what (for example a template written across lines)"; rc=1; fi
    return "$rc"
}

cmd_rollback() {
    local line f b rc=0
    RS_DRY=0; RS_RESTART=0
    while [[ $# -gt 0 ]]; do
        case "$1" in --dry-run) RS_DRY=1 ;; --restart) RS_RESTART=1 ;; *) die "Unknown rollback option: $1 (--dry-run --restart)" ;; esac
        shift
    done
    RS_MANIFEST="${STATE_DIR}/manifest.txt"
    [[ -s "$RS_MANIFEST" ]] || { info "Nothing to roll back (no manifest in ${STATE_DIR})"; return 0; }
    [[ $RS_DRY -eq 1 ]] || need_root "rollback changes the host"
    step "Rolling back"
    while IFS= read -r line; do
        [[ "$line" == conf\|* ]] || continue
        f="${line#conf|}"; f="${f%%|*}"; b="${line##*|}"
        if [[ ! -r "$b" ]]; then bad "${f}: backup ${b} is missing, left alone"; rc=1; continue; fi
        if [[ $RS_DRY -eq 1 ]]; then echo "  would restore ${f} from ${b}"; else cat "$b" >"$f" && ok "restored ${f}"; fi
    done <"$RS_MANIFEST"
    if [[ $RS_DRY -eq 0 && $rc -eq 0 ]]; then
        mv "$RS_MANIFEST" "${RS_MANIFEST}.rolled-back-$(date +%s)" 2>/dev/null || true
        info "Rolled back. Restart rsyslog for the restored configuration to take effect."
    fi
    rs_restart
    return "$rc"
}

# ---------- dispatch ---------------------------------------------------------
AUDIT_TMP=""
trap 'rm -rf "${AUDIT_TMP:-}"' EXIT
main() {
    CMD="${1:-audit}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "CVE-2026-92709; no upstream release is listed as fully patched (Red Hat fixed RHEL 8.10 and 10.3); secure-path handling is the defense"
    case "$CMD" in
        audit) cmd_audit "$@" ;;
        mitigate) cmd_mitigate "$@" ;;
        rollback) cmd_rollback "$@" ;;
        *) die "Unknown command: ${CMD} (audit|mitigate|rollback|version)" ;;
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
