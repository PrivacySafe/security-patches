#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# Drupal core JSON:API access bypass, exploited: check, hunt, mitigate  (v1)
# CVE-2026-154269 (SA-CORE-2026-020), and the web services add-ons released with it
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/web-apps/drupal/
#
# The core JSON:API module can return data a caller is not allowed to see,
# with no login needed. Drupal rates it Critical and confirms attacks; CISA
# added it to its Known Exploited Vulnerabilities catalog on Dec. 17, 2026. No
# public exploit code had been seen by Dec. 18. Drupal Steward blocks only some
# of the attack paths. Sites without the jsonapi module are outside this CVE.
#
#   Affected: Drupal core before 10.6.24, 11.0.0 through 11.4.14, 11.5.0, and 12.0.0
#   Fixed:    12.0.1, 11.5.1, 11.4.15, and 10.6.24 (Dec. 16 and 17, 2026)
#   Move to:  11.4.15 or later. 11.3 and older 11.x are unsupported; Drupal 10
#             reached its end on Dec. 11, 2026, and 10.6.24 is its last
#             security release (deeply nested includes can be slow or return
#             HTTP 500 after the fix); Drupal 8 and 9 are long unsupported.
#   Workaround published by Drupal: uninstall the core JSON:API module until
#             you can update. Check first which applications rely on it.
#   The patched releases also hide meta.omitted by default. Keep jsonapi.debug
#             off in production.
#
# Six add-on advisories came out the same day. Drupal rates their exploitation
# as theoretical; each needs its own update, and most also need the core update:
#   JSON:API Resources 8.x-1.10 (CVE-2026-154272, needs the new core checks)
#   JSON:API Search API 8.x-1.1 (CVE-2026-154276)
#   GraphQL 5.3.0, 8.x-4.16, or 8.x-3.10 (CVE-2026-154271)
#   GraphQL Core Schema 1.0.32 (CVE-2026-154273)
#   Key auth 2.2.5 (CVE-2026-154274; consider rotating keys)
#   REST Log 2.3.2 (CVE-2026-154275; logged authentication headers can hold tokens)
# The installer takeovers (SA-CORE-2026-017 and 019, exploited since Nov. 19)
# have their own tool here, drupal-installer-check.sh: run it before database updates.
#
# Usage:
#   ./drupal-jsonapi-check.sh [command] [DIR ...]
#
#   check (default)  scan DIR (default /var/www /srv /opt /home) and running
#                    containers. Exit 0 = nothing exposed, 1 = an affected core
#                    with JSON:API enabled or unknown, an add-on below its fix,
#                    or a version that cannot be read.
#   hunt [LOG ...]   read web server access logs (default: the usual nginx,
#                    Apache, and httpd locations, rotated and gzipped too) for
#                    requests to /jsonapi: how many, from where, with which
#                    status, and when. A request alone does not say which data
#                    came back. Also counts requests to /core/install.php.
#   mitigate [--dir DIR] [--dry-run] [--force] [--with-dependents]   (root) Drupal's workaround:
#                    uninstall jsonapi with drush on every site whose core is
#                    affected and where the LIVE site has it enabled. drush
#                    runs as the owner of the site, never as root. A site where
#                    another enabled module depends on jsonapi is left alone
#                    unless --with-dependents, because drush would uninstall
#                    those too and their configuration would be lost. --force
#                    also uninstalls jsonapi on a core that is not affected.
#   mitigate --web auto|apache|nginx [--allow LIST] [--reload] [--dry-run] [--force]
#                    (root) a stopgap at the web server instead, for sites where
#                    drush cannot run or the module must stay installed: refuse
#                    /jsonapi to everyone, or with --allow only to loopback and
#                    the addresses or CIDRs in LIST (comma separated), such as a
#                    decoupled front end. Apache: psf-drupal-jsonapi.conf with
#                    LocationMatch, checked with configtest. nginx: a snippet and
#                    an include as the first line of every PHP-serving server
#                    block, checked with nginx -t. If the web server rejects the
#                    result, everything is undone at once. A proxy or CDN in
#                    front hides client addresses: block /jsonapi there too.
#   rollback [--dry-run] [--reload]   undo what mitigate did: reinstall jsonapi
#                    on the sites it uninstalled it from, and remove the web
#                    server rule, restoring every file it edited.
#                    Reinstalled, its settings come back at their defaults
#                    (read-only mode on): set them again if you had changed them.
#   version          print the script version.
#
# Configuration kept only in the database is not visible to a file scan. On a
# live site, run in the Drupal root:
#   drush pm:list --status=enabled --type=module --format=list | grep -x jsonapi
# On a multisite, add --uri for each site.
#
# Environment: SCAN_CONTAINERS (1, the default, also checks running docker and
# podman containers; 0 skips them), LOG_FILES (space-separated logs for hunt),
# NGINX_SNIPPET_DIR (/etc/nginx/snippets), NGINX_CONF_FILES, NGINX_MAIN_CONF,
# APACHE_CONF_AVAILABLE, APACHE_CONFD, STATE_DIR, PSF_LOCK_WAIT (seconds to wait
# for another run that changes the host).
#
# Sources: Drupal SA-CORE-2026-020 and the 12.0.1, 11.5.1, 11.4.15, and 10.6.24
# release notes; SA-CONTRIB-2026-0416 to 0421; CISA's KEV catalog; tldrcve.
# =============================================================================

# Commands run as "cmd_${CMD}", which shellcheck can't follow
# shellcheck disable=SC2317,SC2329
set -uo pipefail

SCRIPT_NAME="drupal-jsonapi-check.sh"
SCRIPT_VERSION="1.0.1"
SCRIPT_DATE="2026-12-25"
SELF="$0"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/drupal-jsonapi}"
CVE="CVE-2026-154269"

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
ver_ge() { ! ver_lt "$1" "$2"; }
is_semver() { [[ "$(norm_ver "$1")" =~ ^[0-9]+\.[0-9]+(\.[0-9]+)*$ ]]; }
read_log() { case "$1" in *.gz) gzip -dc -- "$1" 2>/dev/null ;; *) cat -- "$1" 2>/dev/null ;; esac; }

# Print the help text: everything between the first two ===== lines of this file.
print_help() { awk 'f && /^# =+$/ {exit} f {sub(/^# ?/,""); print} /^# =+$/ {f=1}' "$SELF"; }

# ---------- version rules ----------------------------------------------------
# prints: vulnerable | eol (affected, branch unsupported) | fixed | fixed_eol (patched, branch ended) | dev | out
dcore_status() {
    local raw="$1" n major minor
    [[ "$raw" == *-dev || "$raw" == *.x-dev || "$raw" == dev-* ]] && { echo dev; return; }
    n="$(norm_ver "$raw")"
    is_semver "$n" || { echo dev; return; }
    major="${n%%.*}"; minor="${n#*.}"; minor="${minor%%.*}"
    case "$major" in
        7|6|5|4|3|2|1|0) echo out ;;
        8|9) echo eol ;;
        10) if ver_lt "$raw" "10.6.24"; then echo eol; else echo fixed_eol; fi ;;
        11)
            if (( minor >= 6 )); then echo fixed
            elif (( minor == 5 )); then ver_lt "$raw" "11.5.1" && echo vulnerable || echo fixed
            elif (( minor == 4 )); then ver_lt "$raw" "11.4.15" && echo vulnerable || echo fixed
            else echo eol; fi ;;
        12)
            if (( minor >= 1 )); then echo fixed
            else ver_lt "$raw" "12.0.1" && echo vulnerable || echo fixed; fi ;;
        *) echo fixed ;;
    esac
}

core_version_from_source() {   # path to core/lib/Drupal.php
    sed -n "s/^[[:space:]]*const VERSION = '\([^']*\)'.*/\1/p" "$1" | head -n1
}

lock_pkg_version() {
    awk -v pkg="\"name\": \"$2\"" 'index($0,pkg){f=1;next} f && /"version":/{gsub(/[",]/,"",$2); print $2; exit}' "$1"
}

# module state from exported configuration: prints enabled | disabled | unknown
module_state() {   # project root, machine name
    local root="$1" m="$2" f found=0
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue
        found=1
        if grep -qE "^[[:space:]]+${m}:[[:space:]]*-?[0-9]+" "$f"; then echo enabled; return; fi
    done < <(find "$root" -maxdepth 8 -name core.extension.yml -type f \
                -not -path '*/vendor/*' -not -path '*/core/*' -not -path '*/tests/*' -not -path '*/node_modules/*' 2>/dev/null)
    if [[ $found -eq 1 ]]; then echo disabled; else echo unknown; fi
}

# ---------- the add-ons ------------------------------------------------------
# machine|name|CVE|rule. A rule is a list of "branch>fix": a version on that branch below fix is affected;
# a version on a branch not listed and below the first fix is affected too.
ADDONS=(
"jsonapi_resources|JSON:API Resources|CVE-2026-154272|1>1.10"
"jsonapi_search_api|JSON:API Search API|CVE-2026-154276|1>1.1"
"graphql|GraphQL|CVE-2026-154271|3>3.10 4>4.16 5>5.3.0"
"graphql_core_schema|GraphQL Core Schema|CVE-2026-154273|1>1.0.32"
"key_auth|Key auth|CVE-2026-154274|2>2.2.5"
"rest_log|REST Log|CVE-2026-154275|2>2.3.2"
)
addon_fix() {   # version rule -> prints the fixed version when version is below it, nothing when fixed
    local v="$1" rule="$2" r br fix major first=""
    major="${v%%.*}"
    for r in $rule; do
        br="${r%%>*}"; fix="${r#*>}"; [[ -n "$first" ]] || first="$fix"
        if [[ "$br" == "$major" ]]; then ver_lt "$v" "$fix" && echo "$fix"; return; fi
    done
    # a branch the advisory does not name: older than the oldest fixed branch is affected, newer is not
    ver_lt "$v" "$first" && echo "$first"
}
addon_check() {   # project root -> returns 1 when something needs action
    local root="$1" row m name cve rule info v lockv fix shown rc=0
    for row in "${ADDONS[@]}"; do
        IFS='|' read -r m name cve rule <<<"$row"
        info="$(find "$root" -maxdepth 8 -path "*/${m}/${m}.info.yml" -type f -not -path '*/tests/*' 2>/dev/null | head -n1)"
        [[ -n "$info" ]] || continue
        v="$(sed -n "s/^version:[[:space:]]*['\"]\{0,1\}\([^'\"]*\)['\"]\{0,1\}.*/\1/p" "$info" | head -n1)"
        if [[ -z "$v" && -r "${root}/composer.lock" ]]; then lockv="$(lock_pkg_version "${root}/composer.lock" "drupal/${m}")"; v="${lockv#v}"; fi
        shown="$v"; v="${v#8.x-}"
        if [[ -z "$v" ]]; then caution "${name} is installed at $(dirname "$info") but its version could not be read: check it (composer show drupal/${m}) against ${cve}"; rc=1; continue; fi
        if [[ "$v" == *dev* ]]; then caution "${name} ${shown} (a development version): confirm it includes the fix for ${cve}"; rc=1; continue; fi
        fix="$(addon_fix "$(norm_ver "$v")" "$rule")"
        if [[ -n "$fix" ]]; then
            bad "${name} ${shown} is affected by ${cve}: update to ${fix} or later on its branch$( [[ "$m" == key_auth ]] && echo ", and consider rotating API keys")$( [[ "$m" == rest_log ]] && echo ", filter sensitive headers, and clear logged tokens")"
            rc=1
        else ok "${name} ${shown} has the fix for ${cve}"; fi
    done
    return "$rc"
}
debug_check() {   # project root: a jsonapi.debug setting turned on
    local root="$1" hit
    hit="$(grep -rsnE 'jsonapi\.debug' "$root" --include='*.yml' --include='settings*.php' 2>/dev/null | grep -v -e '/vendor/' -e '/core/' | grep -iE 'true|1' | head -n 3)"
    [[ -n "$hit" ]] || return 0
    caution "jsonapi.debug appears to be on (it exposes meta.omitted, which can reveal resources the caller cannot see): turn it off in production"
    while IFS= read -r line; do inf "  ${line}"; done <<<"$hit"
}

cmd_check() {
    if [[ $# -eq 0 ]]; then
        stage_containers 'core/lib/Drupal.php' 'composer.lock'
        if [[ ${#STAGED_DIRS[@]} -gt 0 ]]; then
            local _d; local -a _a=()
            for _d in /var/www /srv /opt /home; do [[ -d "$_d" ]] && _a+=("$_d"); done
            set -- ${_a[@]:+"${_a[@]}"} "${STAGED_DIRS[@]}"
        fi
    fi
    local -a dirs=() existing=()
    local rc=0 found=0 d f root ver lockver lock st js
    if [[ $# -gt 0 ]]; then dirs=("$@"); else dirs=(/var/www /srv /opt /home); fi
    for d in "${dirs[@]}"; do [[ -d "$d" ]] && existing+=("$d"); done
    step "Looking for Drupal sites"
    if [[ ${#existing[@]} -eq 0 ]]; then info "None of the search directories exist"; psf_not_applicable "no search directory exists"; return 0; fi
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue
        found=$((found+1))
        ver="$(core_version_from_source "$f")"
        root="$(dirname "$(dirname "$(dirname "$f")")")"
        [[ "$(basename "$root")" == "web" || "$(basename "$root")" == "docroot" ]] && root="$(dirname "$root")"
        lockver=""; lock="${root}/composer.lock"
        [[ -r "$lock" ]] && lockver="$(lock_pkg_version "$lock" drupal/core)"
        step "Drupal ${ver:-?} at ${root}"
        addon_check "$root" || rc=1
        debug_check "$root"
        if [[ -z "$ver" ]]; then caution "version not found in ${f}; treating it as not confirmed fixed"; rc=1; continue; fi
        [[ -n "$lockver" && "$(norm_ver "$lockver")" != "$(norm_ver "$ver")" ]] \
            && inf "composer.lock says drupal/core ${lockver}; the installed core says ${ver}; using the installed copy"
        st="$(dcore_status "$ver")"
        case "$st" in
            fixed) ok "Drupal core ${ver} has the fix for ${CVE} (12.0.1, 11.5.1, 11.4.15 or newer)"; continue ;;
            fixed_eol) ok "Drupal core ${ver} has the fix for ${CVE}"
                       caution "Drupal 10 reached its end on Dec. 11, 2026 and gets no more security releases: move to 11.4.15 or later"; rc=1; continue ;;
            out)   caution "Drupal ${ver} predates the core JSON:API module and is long unsupported: not confirmed clear of other issues"; rc=1; continue ;;
            dev)   caution "development or unparseable version '${ver}': check the exact commit against SA-CORE-2026-020"; rc=1; continue ;;
            eol)   bad "Drupal core ${ver} is affected by ${CVE} and its branch is unsupported: update to 11.4.15 or later (on Drupal 10, install 10.6.24 now, then move)" ;;
            vulnerable) bad "Drupal core ${ver} is affected by ${CVE} (fixed in 12.0.1, 11.5.1, 11.4.15, and 10.6.24)" ;;
        esac
        js="$(module_state "$root" jsonapi)"
        case "$js" in
            enabled)  bad "the JSON:API module is ENABLED in exported configuration: exploited, no login needed"; rc=1 ;;
            disabled) ok "JSON:API is not enabled in exported configuration: this core flaw cannot be reached"
                      caution "update anyway: confirm on the live site with drush, and check the add-ons above"; rc=1 ;;
            *)        caution "no exported core.extension.yml, so the JSON:API state is unknown (configuration may live only in the database): treating it as exposed"
                      inf "check on the live site: drush pm:list --status=enabled --type=module --format=list | grep -x jsonapi"; rc=1 ;;
        esac
    done < <(find "${existing[@]}" -maxdepth 7 -path '*/core/lib/Drupal.php' -type f \
                -not -path '*/vendor/*' -not -path '*/node_modules/*' 2>/dev/null | sort -u)
    step "Verdict"
    if [[ $found -eq 0 ]]; then
        info "No Drupal site found under: ${existing[*]}"; psf_not_applicable "no Drupal site found"
    elif [[ $rc -eq 0 ]]; then
        info "No exposed Drupal found (${found} checked)"
    else
        warn "Action needed. Update core: composer update 'drupal/core-*' --with-all-dependencies, then drush updb and drush cr."
        inf "If anyone could reach /core/install.php since Nov. 18, run drupal-installer-check.sh before the database updates."
        inf "If you cannot update today, uninstall JSON:API (Drupal's workaround): $0 mitigate --dry-run, then $0 mitigate"
        inf "Then run '$0 hunt' and compare /jsonapi requests with what each caller was allowed to read."
        inf "Advisory: https://www.drupal.org/sa-core-2026-020"
    fi
    return "$rc"
}

# ---------- hunt ---------------------------------------------------------------
default_logs() {
    local g
    for g in /var/log/nginx/*access*log* /var/log/apache2/*access*log* /var/log/httpd/*access*log* \
             /var/log/apache2/*/*access*log* /var/log/nginx/*/*access*log* /var/log/httpd/*/*access*log*; do
        [[ -f "$g" ]] && echo "$g"
    done
}
cmd_hunt() {
    local -a logs=()
    local f n_api=0 n_inst=0 tmp
    if [[ $# -gt 0 ]]; then logs=("$@")
    elif [[ -n "${LOG_FILES:-}" ]]; then read -r -a logs <<<"$LOG_FILES"
    else mapfile -t logs < <(default_logs); fi
    step "Requests to /jsonapi in web server logs"
    if [[ ${#logs[@]} -eq 0 ]]; then caution "no access log found: pass log files as arguments (hunt /path/to/access.log ...)"; psf_not_applicable "no access log found"; return 2; fi
    tmp="$(mktemp -d)" || die "cannot make a temporary directory"
    HUNT_TMP="$tmp"; trap 'rm -rf "${HUNT_TMP:-/nonexistent}"' EXIT
    for f in "${logs[@]}"; do
        [[ -r "$f" ]] || { caution "cannot read ${f}"; continue; }
        read_log "$f" | grep -aE '"[A-Z]+ [^ "]*/jsonapi(/|\?|[ "])' >>"$tmp/api"
        read_log "$f" | grep -aE '"[A-Z]+ [^ "]*/core/install\.php' >>"$tmp/inst"
    done
    n_api="$(wc -l <"$tmp/api" 2>/dev/null || echo 0)"; n_inst="$(wc -l <"$tmp/inst" 2>/dev/null || echo 0)"
    inf "read ${#logs[@]} log file(s)"
    if [[ "$n_api" -gt 0 ]]; then
        caution "${n_api} request(s) to /jsonapi. Review them: Drupal confirms attacks, and a request alone does not show which data came back"
        inf "by status: $(awk '{for(i=1;i<NF;i++) if($i ~ /"$/ && $(i+1) ~ /^[0-9][0-9][0-9]$/){print $(i+1); break}}' "$tmp/api" | sort | uniq -c | sort -rn | awk '{printf "%s %s, ", $2, $1}' | sed 's/, $//')"
        inf "first: $(head -n1 "$tmp/api" | grep -oE '\[[^]]+\]' | head -n1)  last: $(tail -n1 "$tmp/api" | grep -oE '\[[^]]+\]' | head -n1) (in each log's own order)"
        inf "top clients:"
        awk '{print $1}' "$tmp/api" | sort | uniq -c | sort -rn | head -n 10 | while read -r c ip; do inf "  ${c}  ${ip}"; done
        inf "top paths (without query strings):"
        grep -aoE '"[A-Z]+ [^ "?]*' "$tmp/api" | sed 's/^"[A-Z]* //' | sort | uniq -c | sort -rn | head -n 10 | while read -r c p; do inf "  ${c}  ${p}"; done
        if grep -aqE '[?&](filter|sort|include|fields)' "$tmp/api"; then
            inf "$(grep -acE '[?&](filter|sort|include|fields)' "$tmp/api") of them use filter, sort, include, or fields parameters: look at these first"
        fi
    else ok "no request to /jsonapi in these logs"; fi
    if [[ "$n_inst" -gt 0 ]]; then
        caution "${n_inst} request(s) to /core/install.php: run drupal-installer-check.sh hunt (SA-CORE-2026-017 and 019, exploited since Nov. 19)"
    fi
    step "Verdict"
    if [[ "$n_api" -gt 0 || "$n_inst" -gt 0 ]]; then
        warn "Requests to review were found. Keep the logs; if the site holds data that anonymous callers must not read, treat it as exposed until you have checked."
        return 1
    fi
    info "Nothing to review in these logs"; return 0
}

# ---------- web server guard (Apache and nginx) --------------------------------
# A rule this tool writes in its own file: Apache gets WG_NAME.conf in conf-available (a2enconf) or
# conf.d, checked with configtest; nginx gets a snippet in NGINX_SNIPPET_DIR and an include as the FIRST
# line of every server block that WG_NGINX_MATCH finds (PHP-serving blocks by default), checked with
# nginx -t. If the web server rejects the result, everything is undone at once. Every file changed is
# copied to STATE_DIR first and listed in WG_MANIFEST; rollback restores them. The tool defines
# wg_apache_text and wg_nginx_text (the rule bodies) and sets WG_NAME before calling wg_apply.
WG_MANIFEST=""; WG_DRY=0; WG_RELOAD=0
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

# The rule for Drupal: /jsonapi refused, or allowed only from WG_ALLOW (and loopback)
WG_NAME="psf-drupal-jsonapi"; WG_ALLOW=""
JA_RE='^/(.+/)?jsonapi(/|$)'
wg_apache_text() {
    local a
    echo "# psf-security-patches: ${CVE} stopgap (drupal-jsonapi-check.sh mitigate --web). Remove with: rollback"
    echo "<LocationMatch \"(?i)${JA_RE}\">"
    if [[ -n "$WG_ALLOW" ]]; then
        echo "    Require local"
        for a in ${WG_ALLOW//,/ }; do echo "    Require ip ${a}"; done
    else echo "    Require all denied"; fi
    echo "</LocationMatch>"
}
wg_nginx_text() {
    local a
    echo "# psf-security-patches: ${CVE} stopgap (drupal-jsonapi-check.sh mitigate --web). Remove with: rollback"
    echo "location ~* ${JA_RE} {"
    if [[ -n "$WG_ALLOW" ]]; then
        echo "    allow 127.0.0.1;"; echo "    allow ::1;"
        for a in ${WG_ALLOW//,/ }; do echo "    allow ${a};"; done
        echo "    deny all;"
        echo "    try_files \$uri /index.php?\$query_string;"
    else echo "    return 403;"; fi
    echo "}"
}

cmd_mitigate_web() {   # web force
    local web="$1" force="$2" f ver st n=0 rc
    step "Looking for affected Drupal sites"
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue
        ver="$(core_version_from_source "$f")"; st="$(dcore_status "${ver:-x}")"
        case "$st" in vulnerable|eol) bad "Drupal core ${ver} at $(dirname "$(dirname "$(dirname "$f")")") is affected"; n=$((n+1)) ;; esac
    done < <(find "${MW_DIRS[@]}" -maxdepth 7 -path '*/core/lib/Drupal.php' -type f -not -path '*/vendor/*' -not -path '*/node_modules/*' 2>/dev/null | sort -u)
    if [[ $n -eq 0 && $force -eq 0 ]]; then info "No affected Drupal core found: nothing to do (use --force to write the rule anyway)"; return 0; fi
    [[ $WG_DRY -eq 1 ]] && step "Dry run: nothing will be changed"
    step "Web server rule: /jsonapi $( [[ -n "$WG_ALLOW" ]] && echo "only from loopback and ${WG_ALLOW}" || echo "refused for everyone")"
    wg_apply "$web"; rc=$?
    step "Result"
    if [[ $WG_DRY -eq 1 ]]; then info "Dry run finished: nothing was changed"
    elif [[ $rc -eq 0 ]]; then info "/jsonapi is refused at the web server$( [[ -n "$WG_ALLOW" ]] && echo " except from ${WG_ALLOW} and loopback"). Backups and manifest: ${STATE_DIR}. Undo with: $0 rollback"
        inf "A proxy or CDN in front hides client addresses: the rule then sees only the proxy. Block /jsonapi there too."
        inf "Check from outside: curl -s -o /dev/null -w '%{http_code}' https://your.site/jsonapi should print 403."
    fi
    inf "This is a stopgap. Update core: composer update 'drupal/core-*' --with-all-dependencies, then drush updb and drush cr."
    return "$rc"
}

# ---------- mitigate and rollback --------------------------------------------
dr_enabled_list() { dr_drush "$1" "$2" "$3" pm:list --status=enabled --type=module --format=list 2>/dev/null; }
dr_dependents() {   # docroot, enabled list -> enabled modules whose info.yml depends on jsonapi
    local docroot="$1" enabled="$2" f m
    while IFS= read -r f; do
        m="$(basename "$f" .info.yml)"
        [[ "$m" == jsonapi ]] && continue
        grep -qx "$m" <<<"$enabled" || continue
        grep -qE "^[[:space:]]*-[[:space:]]*['\"]?(drupal:|jsonapi:)?jsonapi['\"]?[[:space:]]*(\(|$)" "$f" && echo "$m"
    done < <(find "$docroot" -maxdepth 7 -name '*.info.yml' -type f -not -path '*/tests/*' -not -path '*/core/modules/jsonapi/*' 2>/dev/null)
}

cmd_mitigate() {
    local force=0 withdeps=0 web="" rc=0 f ver st root docroot owner bin did=0 found=0 d enabled deps
    local -a dirs=() existing=()
    DR_DRY=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dry-run) DR_DRY=1; WG_DRY=1 ;; --force) force=1 ;; --with-dependents) withdeps=1 ;; --reload) WG_RELOAD=1 ;;
            --web) shift; web="${1:-}"; case "$web" in auto|apache|nginx) ;; *) die "--web needs auto, apache or nginx" ;; esac ;;
            --allow) shift; wg_allow_ok "${1:-}" || die "--allow needs a comma-separated list of addresses or CIDRs"; WG_ALLOW="$1" ;;
            --dir) shift; [[ -n "${1:-}" ]] || die "--dir needs a directory"; dirs+=("$1") ;;
            *) die "Unknown mitigate option: $1 (--dir DIR --dry-run --force --with-dependents --web MODE --allow LIST --reload)" ;;
        esac
        shift
    done
    [[ $DR_DRY -eq 1 || -n "${DR_ALLOW_NONROOT:-}" ]] || need_root "mitigate changes the host"
    [[ ${#dirs[@]} -gt 0 ]] || dirs=(/var/www /srv /opt /home)
    for d in "${dirs[@]}"; do [[ -d "$d" ]] && existing+=("$d"); done
    if [[ -n "$WG_ALLOW" && -z "$web" ]]; then die "--allow goes with --web"; fi
    if [[ -n "$web" ]]; then
        [[ ${#existing[@]} -gt 0 || $force -eq 1 ]] || { info "None of the search directories exist"; return 0; }
        MW_DIRS=(${existing[@]+"${existing[@]}"}); cmd_mitigate_web "$web" "$force"; return
    fi
    step "Looking for affected Drupal sites"
    if [[ ${#existing[@]} -eq 0 ]]; then info "None of the search directories exist"; return 0; fi
    if [[ $DR_DRY -eq 0 ]]; then
        mkdir -p "$STATE_DIR" || die "cannot create ${STATE_DIR}"
        DR_MANIFEST="${STATE_DIR}/manifest.txt"; touch "$DR_MANIFEST"
    else DR_MANIFEST=/dev/null; step "Dry run: nothing will be changed"; fi
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue
        found=$((found+1))
        ver="$(core_version_from_source "$f")"
        docroot="$(dirname "$(dirname "$(dirname "$f")")")"; root="$docroot"
        [[ "$(basename "$root")" == "web" || "$(basename "$root")" == "docroot" ]] && root="$(dirname "$root")"
        step "Drupal ${ver:-?} at ${root}"
        st="$(dcore_status "${ver:-x}")"
        case "$st" in
            vulnerable|eol) bad "core ${ver} is affected by ${CVE}" ;;
            *) if [[ $force -eq 0 ]]; then ok "core ${ver:-unknown} is not in the affected range: left alone (use --force to uninstall JSON:API anyway)"; continue; fi
               caution "core ${ver:-unknown} is not affected, applying anyway because of --force" ;;
        esac
        bin=""
        if [[ -x "${root}/vendor/bin/drush" ]]; then bin="${root}/vendor/bin/drush"
        elif [[ -x "${docroot}/../vendor/bin/drush" ]]; then bin="${docroot}/../vendor/bin/drush"
        elif have drush; then bin="$(command -v drush)"; fi
        if [[ -z "$bin" ]]; then caution "no drush found (looked in ${root}/vendor/bin and PATH): uninstall JSON:API by hand with  drush pm:uninstall jsonapi"; rc=1; continue; fi
        owner="$(stat -c %U "$docroot" 2>/dev/null)"
        if [[ "${EUID:-$(id -u)}" -eq 0 && -n "$owner" && "$owner" != root ]] && ! dr_runner >/dev/null; then
            caution "cannot run drush as ${owner} (runuser not found) and it will not be run as root on that site: uninstall JSON:API by hand"; rc=1; continue
        fi
        if ! dr_drush "$owner" "$docroot" "$bin" status --field=bootstrap >/dev/null 2>&1 && [[ "${DR_SKIP_BOOTSTRAP:-0}" -ne 1 ]]; then
            caution "drush cannot bootstrap this site as ${owner:-the current user}: left alone (check the database settings, then retry)"; rc=1; continue
        fi
        enabled="$(dr_enabled_list "$owner" "$docroot" "$bin")"
        if ! grep -qx jsonapi <<<"$enabled"; then ok "JSON:API is not enabled on the live site: Drupal's workaround is already in effect"; continue; fi
        deps="$(dr_dependents "$docroot" "$enabled" | sort -u | tr '\n' ' ')"; deps="${deps% }"
        if [[ -n "$deps" && $withdeps -eq 0 ]]; then
            caution "enabled modules depend on JSON:API (${deps}): drush would uninstall them too and their configuration would be lost. Left alone; update core instead, or use --with-dependents"; rc=1; continue
        fi
        [[ -n "$deps" ]] && caution "--with-dependents: drush will also uninstall ${deps}"
        if [[ $DR_DRY -eq 1 ]]; then echo "  would run (as ${owner:-current user}): ${bin} --root=${docroot} pm:uninstall jsonapi -y"; continue; fi
        if dr_drush "$owner" "$docroot" "$bin" pm:uninstall jsonapi -y >/dev/null 2>&1 && ! grep -qx jsonapi <<<"$(dr_enabled_list "$owner" "$docroot" "$bin")"; then
            ok "JSON:API uninstalled (Drupal's workaround); the live site no longer lists it"
            echo "drupal|${docroot}|${bin}|${owner}" >>"$DR_MANIFEST"; did=1
        else bad "drush did not uninstall JSON:API: check the site by hand"; rc=1; fi
    done < <(find "${existing[@]}" -maxdepth 7 -path '*/core/lib/Drupal.php' -type f -not -path '*/vendor/*' -not -path '*/node_modules/*' 2>/dev/null | sort -u)
    step "Result"
    [[ $found -gt 0 ]] || info "No Drupal site found under: ${existing[*]}"
    if [[ $DR_DRY -eq 1 ]]; then info "Dry run finished: nothing was changed"
    elif [[ $did -eq 1 ]]; then info "JSON:API is uninstalled; applications that use the API stop working until you update core and reinstall it. Undo with: $0 rollback"
    else info "Nothing was changed"; fi
    inf "The workaround is temporary. Update core: composer update 'drupal/core-*' --with-all-dependencies, then drush updb and drush cr."
    return "$rc"
}

cmd_rollback() {
    local line rest docroot bin owner rc=0
    DR_DRY=0
    while [[ $# -gt 0 ]]; do
        case "$1" in --dry-run) DR_DRY=1 ;; --reload) WG_RELOAD=1 ;; *) die "Unknown rollback option: $1 (--dry-run --reload)" ;; esac
        shift
    done
    DR_MANIFEST="${STATE_DIR}/manifest.txt"
    if [[ ! -s "$DR_MANIFEST" && ! -s "${STATE_DIR}/web-manifest.txt" ]]; then info "Nothing to roll back (no manifest in ${STATE_DIR})"; return 0; fi
    [[ $DR_DRY -eq 1 || -n "${DR_ALLOW_NONROOT:-}" ]] || need_root "rollback changes the host"
    WG_DRY=$DR_DRY; wg_rollback || rc=1
    [[ -s "$DR_MANIFEST" ]] || return "$rc"
    step "Rolling back"
    while IFS= read -r line; do
        [[ "$line" == drupal\|* ]] || continue
        rest="${line#drupal|}"; docroot="${rest%%|*}"; rest="${rest#*|}"; bin="${rest%%|*}"; owner="${rest#*|}"
        if [[ $DR_DRY -eq 1 ]]; then echo "  would run (as ${owner:-current user}): ${bin} --root=${docroot} pm:install jsonapi -y"; continue; fi
        if dr_drush "$owner" "$docroot" "$bin" pm:install jsonapi -y >/dev/null 2>&1 && grep -qx jsonapi <<<"$(dr_enabled_list "$owner" "$docroot" "$bin")"; then
            ok "JSON:API reinstalled on ${docroot}: its settings are back at their defaults (read-only mode on)"
        else bad "could not reinstall JSON:API on ${docroot}: run  drush pm:install jsonapi  by hand"; rc=1; fi
    done <"$DR_MANIFEST"
    if [[ $DR_DRY -eq 0 && $rc -eq 0 ]]; then
        mv "$DR_MANIFEST" "${DR_MANIFEST}.rolled-back-$(date +%s)" 2>/dev/null || true
        info "Rolled back."
    fi
    return "$rc"
}

main() {
    CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "${CVE} (Drupal JSON:API, exploited); fixed in Drupal 12.0.1, 11.5.1, 11.4.15, and 10.6.24"
    case "$CMD" in
        check) cmd_check "$@" ;;
        hunt) cmd_hunt "$@" ;;
        mitigate) cmd_mitigate "$@" ;;
        rollback) cmd_rollback "$@" ;;
        *) die "Unknown command: ${CMD} (check|hunt|mitigate|rollback|version)" ;;
    esac
}

# ---------- running containers -----------------------------------------------
# An install inside a container is not on the host. For each running container, find installs by
# their marker file, copy ONLY the files this check reads into a temporary directory (one per
# install, named after the container and the path inside it, mode 0700, removed on exit), and let
# the normal checks judge it like a host install. Paths the container reports are checked before
# they are used. The check never runs anything in a container beyond "find" and "cat".
# It runs once, in the main shell (a subshell's exit would delete the copies early).
STAGE=""
declare -a STAGED_DIRS=() MW_DIRS=()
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

DR_MANIFEST=""; DR_DRY=0
dr_runner() {   # path of runuser, which usually lives in /usr/sbin and may not be on PATH
    local c
    for c in "$(command -v runuser 2>/dev/null || true)" /usr/sbin/runuser /sbin/runuser /usr/bin/runuser; do
        [[ -n "$c" && -x "$c" ]] && { echo "$c"; return 0; }
    done
    return 1
}
dr_drush() {   # owner docroot drushbin args...  (runs as the owner of the site, never as root, so no root-owned cache files appear)
    local owner="$1" docroot="$2" bin="$3" ru; shift 3
    if [[ "${EUID:-$(id -u)}" -eq 0 && -n "$owner" && "$owner" != root ]]; then
        ru="$(dr_runner)" || { echo "cannot run drush as ${owner}: runuser not found" >&2; return 126; }
        "$ru" -u "$owner" -- "$bin" --root="$docroot" "$@"
    else "$bin" --root="$docroot" "$@"; fi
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

# Assisted-by: Claude Opus 5.5
