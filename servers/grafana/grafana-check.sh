#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# Grafana open redirect to cross-site scripting, exploited: check, hunt, mitigate  (v1)
# CVE-2025-4123
# A client-side path traversal combined with an open redirect lets a link send
# a Grafana user's browser to an attacker's site, which loads JavaScript as a
# custom frontend plugin: cross-site scripting in the Grafana session. No
# editor rights are needed, and with anonymous access on, no account at all.
# With the Grafana Image Renderer plugin installed, the open redirect also
# gives a full-read server-side request forgery. Grafana rates it 7.6 High.
# CISA added it to its Known Exploited Vulnerabilities catalog on Dec. 16, 2026.
#
#   Affected: Grafana 8.0 and later before the fixed release of its line.
#   Fixed (Grafana's advisory, May 21 to 23, 2025): 10.4.18+security-01,
#   11.2.9+security-01, 11.3.6+security-01, 11.4.4+security-01,
#   11.5.4+security-01, 11.6.1+security-01, 12.0.0+security-01, and the
#   regular releases 10.4.19, 11.2.10, 11.3.7, 11.4.5, 11.5.5, 11.6.2, 12.0.1,
#   and everything after. (The CVE record lists the +security-01 builds as the
#   start of affected ranges; Grafana's advisory and download pages list them
#   as fixed, and this tool follows Grafana.) Lines before 10.4 get no fix.
#   Grafana Cloud is fixed; Amazon Managed Grafana and Azure Managed Grafana
#   are patched by their operators.
#
# Usage:
#   grafana-check.sh check                  # read-only: every Grafana, its version, CSP, anonymous access, Image Renderer
#   grafana-check.sh hunt                   # read-only: the attack's paths in Grafana and proxy logs
#   grafana-check.sh mitigate [--dry-run] [--no-anonymous] [--restart]
#                                           # turn on Grafana's default Content-Security-Policy
#   grafana-check.sh rollback [--dry-run] [--restart]
#   grafana-check.sh version | --help
#
# Exit codes: check: 0 nothing to do, 1 affected or exposed, 2 could not
# check. hunt: 0 nothing found, 1 something to look at, 2 could not check. No
# Grafana found: not applicable, exit 0.
#
# mitigate is Grafana's own workaround: under [security] in grafana.ini it
# sets content_security_policy = true, which applies Grafana's default policy
# and blocks the script. --no-anonymous also sets enabled = false under
# [auth.anonymous], which takes away the no-account path (dashboards shared
# with anonymous viewers stop working). The lines go between marker comments,
# and any line they replace is commented out with a marker; the file is copied
# first. A GF_SECURITY_CONTENT_SECURITY_POLICY or GF_AUTH_ANONYMOUS_ENABLED
# environment variable overrides the file: check reports one in the service's
# environment file and in running containers, and mitigate stops there.
# Grafana reads its configuration at start: --restart restarts grafana-server
# (or grafana). rollback removes the marked lines and restores the commented ones.
#
# Containers: check also runs "grafana server -v" (or grafana-server -v) in
# running docker and podman containers and reads their GF_ environment. For a
# container, set GF_SECURITY_CONTENT_SECURITY_POLICY=true in its environment
# and recreate it, or better, move the image to a fixed tag.
#
# Environment: GRAFANA_INI (default /etc/grafana/grafana.ini), LOG_FILES (logs
# hunt reads), SCAN_CONTAINERS, STATE_DIR, PSF_LOCK_WAIT.
#
# Sources: Grafana security advisory for CVE-2025-4123 and its release blog
# posts (May 21 and 23, 2025); CVE record (Grafana CNA); NVD; CISA KEV
# (Dec. 16, 2026).
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/servers/grafana/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="grafana-check.sh"
SCRIPT_VERSION="1.0.0"
SCRIPT_DATE="2026-12-20"
CVE="CVE-2025-4123"
GRAFANA_INI="${GRAFANA_INI:-/etc/grafana/grafana.ini}"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/grafana}"
LOG_FILES="${LOG_FILES:-}"
INI_BEGIN="; >>> psf-security-patches: grafana-check.sh mitigate ($CVE); rollback removes this block"
INI_END="; <<< psf-security-patches"
INI_CMT=";psf-grafana: "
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
root_safe() {
    local p="$1" d
    is_root || { [[ -x "$p" ]]; return; }
    [[ -x "$p" && "$(stat -c %u "$p" 2>/dev/null)" == 0 ]] || return 1
    d="$(dirname "$p")"; while [[ "$d" != "/" ]]; do [[ "$(stat -c %u "$d" 2>/dev/null)" == 0 ]] || return 1; d="$(dirname "$d")"; done
    return 0
}

# ---------- versions ----------
# 0 fixed, 1 affected with a fix on its line, 3 a line with no fix
judge() {
    local v="$1" base sec="" br fix_reg fix_sec
    base="${v%%+*}"; [[ "$v" == *+security-* ]] && sec="${v#*+security-}"
    br="$(cut -d. -f1-2 <<<"$base")"
    case "$br" in
        10.4) fix_sec=10.4.18; fix_reg=10.4.19 ;; 11.2) fix_sec=11.2.9; fix_reg=11.2.10 ;;
        11.3) fix_sec=11.3.6; fix_reg=11.3.7 ;; 11.4) fix_sec=11.4.4; fix_reg=11.4.5 ;;
        11.5) fix_sec=11.5.4; fix_reg=11.5.5 ;; 11.6) fix_sec=11.6.1; fix_reg=11.6.2 ;;
        12.0) fix_sec=12.0.0; fix_reg=12.0.1 ;;
        *) if ver_lt "$base" 8.0; then return 0; fi
           if ver_lt "$base" 10.4; then return 3; fi
           if ver_lt "$base" 11.2 && ! ver_lt "$base" 11.0; then return 3; fi
           return 0 ;;
    esac
    ver_lt "$base" "$fix_reg" || return 0
    [[ "$base" == "$fix_sec" && -n "$sec" ]] && return 0
    FIX_FOR="${fix_sec}+security-01 or ${fix_reg}"
    return 1
}
grafana_bins() {
    local p
    for p in /usr/sbin/grafana /usr/share/grafana/bin/grafana /usr/sbin/grafana-server /usr/share/grafana/bin/grafana-server /usr/local/bin/grafana /usr/local/bin/grafana-server /opt/grafana/bin/grafana /opt/grafana*/bin/grafana-server ${GRAFANA_BINS:-}; do
        [[ -f "$p" && -x "$p" ]] && readlink -f "$p"
    done | awk '!s[$0]++'
}
bin_version() {   # binary -> version
    root_safe "$1" || return 1
    local o
    if [[ "$(basename "$1")" == grafana ]]; then o="$("$1" server -v 2>/dev/null)"; else o="$("$1" -v 2>/dev/null)"; fi
    sed -nE 's/.*[Vv]ersion[[:space:]]+v?([0-9]+\.[0-9]+\.[0-9]+(\+security-[0-9]+)?).*/\1/p' <<<"$o" | head -n1
}
pkg_version() {
    if have dpkg-query; then dpkg-query -W -f='${Version}' grafana grafana-enterprise 2>/dev/null | head -c 80
    elif have rpm; then rpm -q --qf '%{VERSION}' grafana grafana-enterprise 2>/dev/null | grep -v 'not installed' | head -n1; fi
}
# ini value: section key -> value (last active line wins)
ini_get() {
    awk -v sec="$2" -v key="$3" '
        /^[[:space:]]*\[/ { s = $0; gsub(/[][[:space:]]/, "", s); next }
        s == sec && $0 ~ "^[[:space:]]*" key "[[:space:]]*=" { v = $0; sub(/^[^=]*=[[:space:]]*/, "", v); sub(/[[:space:]]*$/, "", v); val = v }
        END { if (val != "") print val }' "$1" 2>/dev/null
}
env_files() { local f; for f in /etc/default/grafana-server /etc/sysconfig/grafana-server /etc/default/grafana /etc/sysconfig/grafana; do [[ -r "$f" ]] && echo "$f"; done; }
containers_grafana() {   # "runtime<TAB>name<TAB>version<TAB>GF_ env, comma-joined"
    local rt id name v envs
    [[ "${SCAN_CONTAINERS:-1}" == 1 ]] || return 0
    for rt in docker podman; do
        have "$rt" || continue
        while read -r id name; do
            [[ -n "$id" ]] || continue
            v="$("$rt" exec "$id" sh -c 'grafana server -v 2>/dev/null || grafana-server -v 2>/dev/null' 2>/dev/null | sed -nE 's/.*[Vv]ersion[[:space:]]+v?([0-9]+\.[0-9]+\.[0-9]+(\+security-[0-9]+)?).*/\1/p' | head -n1)"
            [[ -n "$v" ]] || continue
            envs="$("$rt" inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$id" 2>/dev/null | grep -E '^GF_(SECURITY_CONTENT_SECURITY_POLICY|AUTH_ANONYMOUS_ENABLED)=' | tr '\n' ',')"
            printf '%s\t%s\t%s\t%s\n' "$rt" "${name:-$id}" "$v" "${envs%,}"
        done < <("$rt" ps --format '{{.ID}} {{.Names}}' 2>/dev/null)
    done
}
plugin_dirs() { local d; for d in /var/lib/grafana/plugins /usr/share/grafana/data/plugins "$(ini_get "$GRAFANA_INI" paths plugins)"; do [[ -n "$d" && -d "$d" ]] && echo "$d"; done; }

# ---------- check ----------
cmd_check() {
    [[ $# -eq 0 ]] || die "check takes no options"
    local rc=0 n=0 b v s pv csp anon f e c name envs
    step "Grafana on this host"
    while IFS= read -r b; do
        v="$(bin_version "$b")"; [[ -n "$v" ]] || { caution "$b: version could not be read (as root, a binary not owned by root is not run)"; rc=1; continue; }
        n=$((n+1)); judge "$v"; s=$?
        case $s in
            0) ok "Grafana $v ($b): has the fix for $CVE" ;;
            1) bad "Grafana $v ($b): affected by $CVE (exploited, on CISA's KEV list); update to ${FIX_FOR} or later"; rc=1 ;;
            3) bad "Grafana $v ($b): affected by $CVE on a line with no fix; move to 12.0.1 or later"; rc=1 ;;
        esac
    done < <(grafana_bins)
    pv="$(pkg_version)"; [[ -n "$pv" ]] && inf "package version: $pv"
    while IFS=$'\t' read -r c name v envs; do
        [[ -n "$v" ]] || continue; n=$((n+1)); judge "$v"; s=$?
        if [[ $s -eq 0 ]]; then ok "Grafana $v in container $name ($c): has the fix"
        else bad "Grafana $v in container $name ($c): affected by $CVE; move the image to a fixed tag (${FIX_FOR:-12.0.1 or later})"; rc=1
            if [[ "$envs" == *GF_SECURITY_CONTENT_SECURITY_POLICY=true* ]]; then ok "  container $name sets GF_SECURITY_CONTENT_SECURITY_POLICY=true: Grafana's workaround is on"
            else caution "  container $name: set GF_SECURITY_CONTENT_SECURITY_POLICY=true and recreate it until the image is updated"; fi
            [[ "$envs" == *GF_AUTH_ANONYMOUS_ENABLED=true* ]] && caution "  container $name allows anonymous access: the attack then needs no account"
        fi
    done < <(containers_grafana)
    [[ $n -gt 0 ]] || na_exit "no Grafana found (set GRAFANA_BINS for other locations)"

    if [[ -r "$GRAFANA_INI" ]]; then
        step "Configuration ($GRAFANA_INI)"
        csp="$(ini_get "$GRAFANA_INI" security content_security_policy)"; anon="$(ini_get "$GRAFANA_INI" auth.anonymous enabled)"
        if [[ "${csp,,}" == true ]]; then ok "content_security_policy = true: Grafana's default policy blocks the script"
        else caution "content_security_policy is ${csp:-not set (off)}: Grafana's workaround is to turn it on ($SCRIPT_NAME mitigate)"; fi
        if [[ "${anon,,}" == true ]]; then caution "anonymous access is on: the attack needs no account ($SCRIPT_NAME mitigate --no-anonymous turns it off)"; else ok "anonymous access is off"; fi
        while IFS= read -r f; do
            e="$(grep -E '^[[:space:]]*(export[[:space:]]+)?GF_(SECURITY_CONTENT_SECURITY_POLICY|AUTH_ANONYMOUS_ENABLED)=' "$f" 2>/dev/null)"
            [[ -n "$e" ]] && caution "$f sets $(tr '\n' ' ' <<<"$e"): the environment overrides grafana.ini"
        done < <(env_files)
    fi
    step "Grafana Image Renderer (turns the open redirect into server-side request forgery)"
    f="$(for d in $(plugin_dirs); do ls -d "$d"/grafana-image-renderer* 2>/dev/null; done | head -n1)"
    if [[ -n "$f" ]]; then caution "the Image Renderer plugin is installed ($f): on an affected Grafana the redirect can read internal addresses. Update Grafana first";
    else ok "no Image Renderer plugin in the plugin folders"; fi
    pgrep -f 'grafana-image-renderer|plugin_start_linux.*renderer' >/dev/null 2>&1 && caution "a remote Image Renderer service runs on this host"

    echo; echo "===== Verdict ====="
    if [[ $rc -eq 1 ]]; then bad "Update Grafana. Until then: $SCRIPT_NAME mitigate (Grafana's Content-Security-Policy), and consider --no-anonymous. Then run hunt"; return 1; fi
    ok "Nothing to do"; return 0
}

# ---------- hunt ----------
cmd_hunt() {
    [[ $# -eq 0 ]] || die "hunt takes no options"
    local f any=0 found=0 n
    local -a logs=()
    step "Grafana and proxy logs: the path traversal and redirect"
    if [[ -n "$LOG_FILES" ]]; then read -r -a logs <<<"$LOG_FILES"
    else for f in /var/log/grafana/grafana.log* /var/log/nginx/*access*log* /var/log/apache2/*access*log* /var/log/httpd/*access*log*; do [[ -f "$f" ]] && logs+=("$f"); done; fi
    for f in "${logs[@]}"; do
        [[ -r "$f" ]] || continue; any=1
        # /public/ followed by an encoded climb (..%2f, %2e%2e, ..%5c) or an encoded backslash: the shape of the attack's link
        n="$(read_log "$f" | grep -aciE '/public/[^ "?]*(\.\.|%2e%2e)(%2f|%5c|/|\\)|/public/[^ "?]*%5c|/(redirect|login)[^ "]*(%2f%2f|%5c%5c|//[a-z0-9.-]+\.[a-z]{2,})')"
        if [[ "${n:-0}" -gt 0 ]]; then
            caution "$f: $n request(s) with an encoded path climb under /public/, or a redirect to another site: $(read_log "$f" | grep -aiE '/public/[^ "?]*(\.\.|%2e%2e)(%2f|%5c|/|\\)|/public/[^ "?]*%5c' | head -n 2 | cut -c1-180 | tr '\n' ' ')"; found=1
        else ok "$f: nothing of the kind"; fi
    done
    [[ $any -eq 1 ]] || { echo; echo "===== Verdict ====="; echo "[?] Could not check: no log was readable (set LOG_FILES)."; return 2; }
    echo; echo "===== Verdict ====="
    if [[ $found -eq 1 ]]; then caution "Something to look at: which users followed those links? Check for new API keys, service accounts, data sources, and users in Grafana, and rotate data source credentials if in doubt"; return 1; fi
    ok "Nothing found in what could be read"; return 0
}

# ---------- mitigate and rollback ----------
read -r -d '' INI_AWK <<'AWKEOF'
# sets key = val under [sec], between marker comments, right after the section header; comments out
# active lines of the same key in that section; adds the section at the end if it is missing
function add() { print b; print key " = " val; print e; done = 1 }
/^[[:space:]]*\[/ { s = $0; gsub(/[][[:space:]]/, "", s); insec = (s == sec); print; if (insec && !done) add(); next }
insec && $0 ~ "^[[:space:]]*" key "[[:space:]]*=" { print c $0; next }
{ print }
END { if (!done) { print ""; print "[" sec "]"; add() } }
AWKEOF
ini_marked() { grep -qxF "$INI_BEGIN" "$GRAFANA_INI" 2>/dev/null; }
grafana_restart() {   # dry
    local u
    for u in grafana-server grafana; do
        if have systemctl && systemctl list-unit-files "${u}.service" 2>/dev/null | grep -q "^${u}\.service"; then
            if [[ "$1" -eq 1 ]]; then echo "  would run: systemctl restart $u"; else systemctl restart "$u" && ok "restarted $u"; fi; return 0
        fi
    done
    caution "no grafana-server or grafana unit found: restart Grafana yourself"; return 1
}
cmd_mitigate() {
    local dry=0 noanon=0 restart=0 tmp f e stamp
    while [[ $# -gt 0 ]]; do case "$1" in --dry-run) dry=1 ;; --no-anonymous) noanon=1 ;; --restart) restart=1 ;; *) die "Unknown mitigate option: $1 (--dry-run --no-anonymous --restart)" ;; esac; shift; done
    [[ $dry -eq 1 ]] || need_root "mitigate changes the host"
    step "Grafana's workaround: content_security_policy = true"
    [[ -f "$GRAFANA_INI" ]] || die "$GRAFANA_INI not found (set GRAFANA_INI); for a container, set GF_SECURITY_CONTENT_SECURITY_POLICY=true in its environment"
    while IFS= read -r f; do
        e="$(grep -E '^[[:space:]]*(export[[:space:]]+)?GF_(SECURITY_CONTENT_SECURITY_POLICY|AUTH_ANONYMOUS_ENABLED)=' "$f" 2>/dev/null)"
        [[ -n "$e" ]] && die "$f sets $(tr '\n' ' ' <<<"$e"), which overrides grafana.ini: change it there (GF_SECURITY_CONTENT_SECURITY_POLICY=true) and restart Grafana"
    done < <(env_files)
    if ini_marked; then ok "$GRAFANA_INI already has the settings from this tool"
    else
        tmp="$(mktemp)" || die "cannot make a temporary file"
        awk -v sec=security -v key=content_security_policy -v val=true -v b="$INI_BEGIN" -v e="$INI_END" -v c="$INI_CMT" "$INI_AWK" "$GRAFANA_INI" >"$tmp"
        if [[ $noanon -eq 1 ]]; then awk -v sec=auth.anonymous -v key=enabled -v val=false -v b="$INI_BEGIN" -v e="$INI_END" -v c="$INI_CMT" "$INI_AWK" "$tmp" >"$tmp.2" && mv "$tmp.2" "$tmp"; fi
        if [[ $dry -eq 1 ]]; then echo "  would change $GRAFANA_INI:"; diff -u "$GRAFANA_INI" "$tmp" | sed -n '3,$p' | sed 's/^/      /'; rm -f "$tmp"
        else
            mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR" || die "cannot create $STATE_DIR"
            stamp="$(date -u +%Y%m%dT%H%M%SZ)"
            cp -p -- "$GRAFANA_INI" "$STATE_DIR/grafana.ini.$stamp" || die "cannot copy $GRAFANA_INI"
            cat "$tmp" >"$GRAFANA_INI" && rm -f "$tmp" || die "cannot write $GRAFANA_INI"
            ok "set content_security_policy = true under [security]$( [[ $noanon -eq 1 ]] && echo ", and enabled = false under [auth.anonymous]") (copy: $STATE_DIR/grafana.ini.$stamp)"
        fi
    fi
    echo; echo "===== Verdict ====="
    if [[ $restart -eq 1 ]]; then grafana_restart "$dry" || return 1; fi
    [[ $dry -eq 1 ]] && { echo "[i] Dry run: nothing was changed."; return 0; }
    [[ $restart -eq 1 ]] || caution "Grafana reads its configuration at start: restart it (or use --restart)"
    ok "Grafana's Content-Security-Policy is on once Grafana restarts. Check: curl -sI https://GRAFANA/login | grep -i content-security-policy. Undo with: $SCRIPT_NAME rollback. Update Grafana: that is the fix"
    return 0
}
cmd_rollback() {
    local dry=0 restart=0 tmp
    while [[ $# -gt 0 ]]; do case "$1" in --dry-run) dry=1 ;; --restart) restart=1 ;; *) die "Unknown rollback option: $1 (--dry-run --restart)" ;; esac; shift; done
    step "Remove the settings mitigate added"
    ini_marked || { ok "$GRAFANA_INI has nothing from this tool"; return 0; }
    [[ $dry -eq 1 ]] || need_root "rollback changes the host"
    tmp="$(mktemp)" || die "cannot make a temporary file"
    awk -v b="$INI_BEGIN" -v e="$INI_END" '$0==b {s=1; next} s { if ($0==e) s=0; next } { print }' "$GRAFANA_INI" | sed "s/^${INI_CMT}//" >"$tmp"
    if [[ $dry -eq 1 ]]; then echo "  would change $GRAFANA_INI:"; diff -u "$GRAFANA_INI" "$tmp" | sed -n '3,$p' | sed 's/^/      /'; rm -f "$tmp"; return 0; fi
    mkdir -p "$STATE_DIR" && cp -p -- "$GRAFANA_INI" "$STATE_DIR/grafana.ini.before-rollback.$(date -u +%Y%m%dT%H%M%SZ)"
    cat "$tmp" >"$GRAFANA_INI" && rm -f "$tmp" && ok "removed the marked lines and restored the commented ones"
    if [[ $restart -eq 1 ]]; then grafana_restart 0; else caution "restart Grafana (or use --restart) for it to take effect"; fi
    return 0
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "Grafana open redirect to cross-site scripting ($CVE), on CISA's KEV list since Dec. 16, 2026"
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
