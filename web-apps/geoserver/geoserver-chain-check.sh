#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# GeoServer unauthenticated code execution chain: check and hunt  (v1)
# CVE-2026-129245 CVE-2026-120705 CVE-2026-129243 CVE-2026-129242 CVE-2026-129244 CVE-2026-120704
# GeoServer advisories published Nov. 23, 2026; fixed releases 3.0.2, 2.28.6
# and 2.27.7 were announced Oct. 19, 2026. Chained, the bugs let someone with
# no login run code on an unpatched GeoServer in its default setup: leak the data
# directory path (CVE-2026-129244), save a stored query without logging in
# through service=x/WFS (CVE-2026-129243), read the admin password digest and
# the remember-me key through XML injection (CVE-2026-120705), forge an admin
# cookie with that key, which shipped as "geoserver" (CVE-2026-129245), and run
# commands through an uploaded database (CVE-2026-129242), or through SQLite
# JDBC extension loading (CVE-2026-120704). A public proof of concept runs a
# command as root on the official Docker image. CISA added CVE-2026-120705 and
# CVE-2026-129243 to KEV on Nov. 27, 2026 (federal deadline Nov. 30).
#
# Affected: 2.27.6 and earlier, 2.28.0 to 2.28.5, 3.0.0 to 3.0.1. Fixed: 2.27.7,
# 2.28.6, 3.0.2. GeoServer 2.26 and older are end of life with no fix; 2.27 is
# end of life too (2.27.7 is a stopgap: move to 2.28 or 3.0).
#
# Usage:
#   geoserver-chain-check.sh check     # read-only: version, WFS, remember-me, SQLite JDBC
#   geoserver-chain-check.sh hunt      # read-only: stored queries, JDBC services, access logs
#   geoserver-chain-check.sh version
#   geoserver-chain-check.sh --help
#
# Exit codes: check: 0 nothing to do, 1 affected, 2 could not check. hunt: 0
# nothing found, 1 something to look at, 2 could not check. No GeoServer found:
# not applicable, exit 0.
#
# GeoServer's stopgaps until you update: block requests whose service parameter
# contains "/" (query string, or the service attribute of an XML request) at a
# proxy; remove rememberme from the web filter chain (Security > Authentication);
# limit /rest/resource and /rest/security to trusted networks; turn off WFS if
# unused; do not install JDBC drivers you do not need, such as SQLite. Changing
# the remember-me key alone does not help. Fixed releases make a new random
# remember-me key at every start unless GEOSERVER_REMEMBERME_KEY is set; set the
# same long value on every node of a cluster. If you suspect exposure, change
# admin passwords.
#
# Environment: GEOSERVER_ROOTS (where to look for installs), GEOSERVER_DATA_DIRS,
# ACCESS_LOGS, HUNT_SINCE (default 2026-10-19).
#
# Sources: GeoServer advisories GHSA-hgm3-wq4h-8vvq, GHSA-39mw-5chv-jh47,
# GHSA-rv5g-g2r9-58rj, GHSA-9wf2-fcgq-vxhq, GHSA-4v26-c537-jvxc,
# GHSA-wc3v-48j7-xf57; GeoServer release announcements of Oct. 19, 2026;
# CryptoCat and Eye Security write-ups; watchTowr; CISA KEV.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/web-apps/geoserver/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="geoserver-chain-check.sh"
SCRIPT_VERSION="1.0.1"
SCRIPT_DATE="2026-12-12"
GEOSERVER_ROOTS="${GEOSERVER_ROOTS:-/opt /srv /usr/share /usr/local /var/lib /var/lib/tomcat9 /var/lib/tomcat10 /home}"
ACCESS_LOGS="${ACCESS_LOGS:-/var/log/nginx/access.log /var/log/apache2/access.log /var/log/httpd/access_log /var/log/tomcat9 /var/log/tomcat10 /opt/tomcat/logs}"
HUNT_SINCE="${HUNT_SINCE:-2026-10-19}"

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
# version a < b (dotted numbers, compared field by field)
ver_lt()  { [[ "$1" != "$2" ]] && [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" == "$1" ]]; }
# a log file or a gzipped one, read without running anything found on the host
read_log() { case "$1" in *.gz) gzip -dc -- "$1" 2>/dev/null ;; *) cat -- "$1" 2>/dev/null ;; esac; }

# each install as "version<TAB>WEB-INF/lib folder", from the gs-main jar's name
find_installs() {
    local r
    for r in $GEOSERVER_ROOTS; do
        [[ -d "$r" ]] || continue
        find "$r" -xdev -maxdepth 8 -name 'gs-main-*.jar' -path '*WEB-INF/lib/*' 2>/dev/null
    done | sort -u | while IFS= read -r j; do
        printf '%s\t%s\n' "$(basename "$j" | sed -E 's/^gs-main-//; s/\.jar$//')" "$(dirname "$j")"
    done
}
# 0 fixed, 1 affected with a fixed release on its line, 3 affected with no fix (2.26 and older)
judge() {
    local v="${1%%-*}"
    case "$v" in
        3.0.*) ver_lt "$v" 3.0.2 && return 1; return 0 ;;
        2.28.*) ver_lt "$v" 2.28.6 && return 1; return 0 ;;
        2.27.*) ver_lt "$v" 2.27.7 && return 1; return 0 ;;
        *) ver_lt "$v" 2.27 && return 3; return 0 ;;
    esac
}
# data directories: given, or the conventional data_dir beside the webapp
data_dirs() {
    if [[ -n "${GEOSERVER_DATA_DIRS:-}" ]]; then echo "$GEOSERVER_DATA_DIRS" | tr ' ' '\n'; return; fi
    find_installs | cut -f2 | while IFS= read -r lib; do
        local webapp="${lib%/WEB-INF/lib}"
        [[ -d "$webapp/data" ]] && echo "$webapp/data"
    done
    local r; for r in $GEOSERVER_ROOTS; do [[ -d "$r" ]] && find "$r" -xdev -maxdepth 6 -type f -name global.xml -path '*data*' -printf '%h\n' 2>/dev/null; done
}

cmd_check() {
    [[ $# -eq 0 ]] || die "check takes no options"
    local rc=0 n=0 v lib s d
    step "GeoServer installs"
    while IFS=$'\t' read -r v lib; do
        [[ -n "$v" ]] || continue; n=$((n+1))
        judge "$v"; s=$?
        case $s in
            0) ok "GeoServer $v ($lib): fixed" ;;
            1) bad "GeoServer $v ($lib): affected by the chain; update to 3.0.2, 2.28.6, or 2.27.7"; rc=1 ;;
            3) bad "GeoServer $v ($lib): affected, and this line is end of life with no fix; move to 3.0 or 2.28"; rc=1 ;;
        esac
        if ls "$lib"/sqlite-jdbc-*.jar >/dev/null 2>&1; then caution "$lib has a SQLite JDBC driver, which the CVE-2026-120704 route uses; remove it if you do not need it"; fi
    done < <(find_installs)
    [[ $n -gt 0 ]] || na_exit "no GeoServer install was found under $GEOSERVER_ROOTS (set GEOSERVER_ROOTS)"
    step "Data directory settings"
    while IFS= read -r d; do
        [[ -n "$d" && -d "$d" ]] || continue
        if [[ -r "$d/wfs.xml" ]] && grep -q '<enabled>false</enabled>' "$d/wfs.xml"; then ok "$d: WFS is off"; else caution "$d: WFS is on (the chain starts with an anonymous WFS request)"; fi
        if [[ -r "$d/security/config.xml" ]] && grep -q 'rememberme' "$d/security/config.xml"; then caution "$d: the rememberme filter is in a filter chain (GeoServer's stopgap: remove it from the web chain)"; fi
        if [[ -d "$d/wfs/query" ]] || compgen -G "$d/workspaces/*/wfs/query" >/dev/null; then caution "$d: stored queries exist (run hunt to list them)"; fi
    done < <(data_dirs | sort -u)
    [[ -n "${GEOSERVER_REMEMBERME_KEY:-}" ]] && inf "GEOSERVER_REMEMBERME_KEY is set in this environment (fixed releases then use it, and restarts keep it)"
    echo; echo "===== Verdict ====="
    if [[ $rc -eq 1 ]]; then bad "Update GeoServer now, or apply GeoServer's stopgaps until you can: block service parameters containing '/', remove rememberme from the web chain, limit /rest/resource and /rest/security"; else ok "No affected GeoServer found"; fi
    return $rc
}

cmd_hunt() {
    [[ $# -eq 0 ]] || die "hunt takes no options"
    local found=0 d f q any=0
    step "Stored queries and JDBC user or role services"
    while IFS= read -r d; do
        [[ -n "$d" && -d "$d" ]] || continue; any=1
        while IFS= read -r q; do caution "stored query: $q (changed $(date -r "$q" +%F 2>/dev/null)); make sure you created it"; found=1; done < <(find "$d/wfs/query" "$d"/workspaces/*/wfs/query -type f 2>/dev/null)
        while IFS= read -r f; do bad "JDBC user or role service: $f; the public exploit adds one and deletes it after"; found=1; done < <(grep -lis 'jdbc' "$d"/security/usergroup/*/config.xml "$d"/security/role/*/config.xml 2>/dev/null)
        while IFS= read -r f; do caution "database file in the data directory: $f; make sure you uploaded it"; found=1; done < <(find "$d" -xdev -type f \( -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' \) -newermt "$HUNT_SINCE" 2>/dev/null)
    done < <(data_dirs | sort -u)
    step "Access logs: service parameters containing a slash"
    for f in $ACCESS_LOGS; do
        local lf; for lf in $( [[ -d "$f" ]] && find "$f" -maxdepth 1 -type f -name '*access*' || echo "$f" ); do
            [[ -r "$lf" ]] || continue; any=1
            q="$(read_log "$lf" | grep -ciE 'service=[^& ]*(/|%2f)')"
            if [[ "${q:-0}" -gt 0 ]]; then bad "$lf: $q request(s) whose service parameter contains '/' (the CVE-2026-129243 bypass)"; found=1; fi
        done
    done
    [[ $any -eq 1 ]] || { echo; echo "===== Verdict ====="; echo "[?] Could not check: no data directory or access log was readable (set GEOSERVER_DATA_DIRS and ACCESS_LOGS)."; return 2; }
    echo; echo "===== Verdict ====="
    if [[ $found -eq 1 ]]; then bad "Something to look at. A clean result proves nothing: the public exploit cleans up, and one route creates no stored query. If you find signs, change admin passwords and treat the server as taken over"; return 1; fi
    ok "Nothing found in what could be read (the public exploit removes its traces, so this is not proof)"; return 0
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "GeoServer unauthenticated code execution chain (CVE-2026-129245 and five more)"
    case "$CMD" in
        check) cmd_check "$@" ;;
        hunt) cmd_hunt "$@" ;;
        *) die "Unknown command: ${CMD} (check|hunt|version)" ;;
    esac
}
main "$@"; exit
# Assisted-by: Claude Opus 5.5
