#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# Acronis Backup plugin for cPanel & WHM and Plesk: check  (v1)
# CVE-2026-152070 and CVE-2026-152079 (CVSS 8.8 each): local privilege
# escalation in the cPanel & WHM plugin, through improper authorization in its
# system log collection (SEC-12765) and through OS command injection
# (SEC-12778). Exploited in limited, targeted attacks; CISA added both to its
# KEV list on Dec. 18, 2026 (federal deadline Jan. 1, 2027). Four more flaws
# were fixed in the same build: CVE-2026-152072, CVE-2026-152074,
# CVE-2026-152078 (8.8 each), and CVE-2026-152075 (6.5). The Plesk extension
# is not named in this batch.
# CVE-2026-87887 (CVSS 7.5): improper authorization lets attackers with no
# login read sensitive information. Acronis says it has been exploited in
# limited, targeted attacks on cPanel & WHM; CISA added it to its Known
# Exploited Vulnerabilities list on Dec. 3, 2026 (federal deadline
# Dec. 17). Acronis has not said what leaks or how, and has published no
# indicators. Also covered: CVE-2026-87886 (CVSS 7.8), a local privilege
# escalation through insecure file permissions in the same plugins, exploited
# against cPanel & WHM and in KEV since Sept. 16, 2026.
#
# Affected, on GNU/Linux:
#   cPanel & WHM plugin: before 1.9.3.1039, and every 1.9.4 build.
#   1.9.3 HF5 (build 1039, Dec. 17) is fixed; 1.9.4 has no fixed build,
#   and Acronis says to go back to 1.9.3.1039. (CVE-2026-87887 alone:
#   before 1.9.3.1031, and 1.9.4 up to 1.9.4.1022.)
#   Plesk extension: before 1.8.12-659.
#   CVE-2026-87886 alone: cPanel before 1.9.3.1021, Plesk before 1.8.11-638.
#
# check reads the installed plugin build from the package database
# (rpm, or dpkg's status file) and the Plesk extension's meta.xml. hunt
# compares the plugin's files with what the package installed, looks for
# files anyone can write (the 87886 flaw) and for scripts newer than the
# package, and counts requests to the plugin in the cPanel access log. As
# root the tool runs rpm only if root owns it and every folder above it.
#
# Usage:
#   acronis-cpanel-plugin-check.sh check   # read-only: installed builds and the fix
#   acronis-cpanel-plugin-check.sh hunt    # read-only: changed files, writable files, log summary
#   acronis-cpanel-plugin-check.sh mitigate [--dry-run]   # take write access for every user away in the plugin folders (permission flaws only)
#   acronis-cpanel-plugin-check.sh rollback [--dry-run]   # put every changed mode back
#   acronis-cpanel-plugin-check.sh version
#   acronis-cpanel-plugin-check.sh --help
#
# Exit codes: 0 fixed or not installed, 1 vulnerable or found something,
# 2 could not check.
#
# The fix:
#   cPanel & WHM on 1.9.3 or older: update to 1.9.3.1039 (needs Acronis Cyber
#   Protect Cloud and the protection agent at C26.02):
#     yum update acronis-backup-cpanel
#     apt-get install --only-upgrade acronis-backup-cpanel
#   cPanel & WHM on 1.9.4 (RPM-based servers; Acronis gives no command for
#   Ubuntu), as root:
#     rpm -Uvh --oldpackage with the 1.9.3.1039 package named in Acronis's
#     update notice UPD-2612-a721-d5bc
#   Plesk: update the extension to 1.8.12-659 (Plesk 18.0.51 or later), from
#   Extensions > Updates or with plesk bin extension -g and the package from
#   download.acronis.com/plesk-extension/.
# Updating does not undo an attack: in the Acronis console, look for changed
# protection plans and unknown pre/post commands in Backup Options, and if a
# compromise is suspected, delete the local API client and register new
# credentials.
#
# Environment: RPM_BIN, DPKG_STATUS, DPKG_INFO, CPANEL_PLUGIN_DIR,
# PLESK_MODULES, CPANEL_ACCESS_LOG; for tests CPANEL_PKG_VERSION
# (VERSION-BUILD, as rpm prints it) and CPANEL_PKG_FORMAT (rpm or deb).
#
# Sources: Acronis SEC-12765, SEC-12778, SEC-12645, and SEC-10986; Acronis
# update notice UPD-2612-a721-d5bc; Canadian cyber security advisory AV26-1281; Acronis release notes for the
# cPanel & WHM plugin and the Plesk extension; CISA KEV; the CVE record.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/web-apps/acronis/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="acronis-cpanel-plugin-check.sh"
SCRIPT_VERSION="1.1.0"
SCRIPT_DATE="2026-12-20"
RPM_BIN="${RPM_BIN:-/usr/bin/rpm}"
DPKG_STATUS="${DPKG_STATUS:-/var/lib/dpkg/status}"
DPKG_INFO="${DPKG_INFO:-/var/lib/dpkg/info}"
CPANEL_PLUGIN_DIR="${CPANEL_PLUGIN_DIR:-/usr/local/cpanel/base/3rdparty/acronisbackup}"
PLESK_MODULES="${PLESK_MODULES:-/usr/local/psa/admin/plib/modules}"
CPANEL_ACCESS_LOG="${CPANEL_ACCESS_LOG:-/usr/local/cpanel/logs/access_log}"
PKG="acronis-backup-cpanel"
DOWNGRADE_CMD="rpm -Uvh --oldpackage"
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

# root never runs a program it found unless root owns it and every folder above it
root_safe() {
    local p="$1" d
    [[ "${EUID:-$(id -u)}" -ne 0 ]] && { [[ -x "$p" ]]; return; }
    [[ -x "$p" && "$(stat -c %u "$p" 2>/dev/null)" == 0 ]] || return 1
    d="$(dirname "$p")"; while [[ "$d" != "/" ]]; do [[ "$(stat -c %u "$d" 2>/dev/null)" == 0 ]] || return 1; d="$(dirname "$d")"; done
    return 0
}

PKG_FORMAT=""
CV=""
cpanel_pkg_version() {   # sets CV to "VERSION BUILD" and PKG_FORMAT
    local out v
    if [[ -n "${CPANEL_PKG_VERSION:-}" ]]; then PKG_FORMAT="${CPANEL_PKG_FORMAT:-rpm}"; out="$CPANEL_PKG_VERSION"
    elif root_safe "$RPM_BIN" && out="$("$RPM_BIN" -q --qf '%{VERSION}-%{RELEASE}\n' "$PKG" 2>/dev/null)" && [[ "$out" != *"not installed"* && -n "$out" ]]; then PKG_FORMAT=rpm
    elif [[ -r "$DPKG_STATUS" ]]; then
        out="$(awk -v p="$PKG" 'BEGIN{RS=""; FS="\n"} { name=""; st=""; ver=""; for (i=1;i<=NF;i++) { if ($i ~ /^Package: /) name=substr($i,10); if ($i ~ /^Status: /) st=$i; if ($i ~ /^Version: /) ver=substr($i,10) } if (name==p && st ~ / installed$/) print ver }' "$DPKG_STATUS")"
        [[ -n "$out" ]] || return 1
        PKG_FORMAT=deb
    else return 1; fi
    # rpm: 1.9.3-1031.el7   deb: 1.9.3.1031 (maybe with a -N revision)
    out="${out%%$'\n'*}"
    if [[ "$out" =~ ^([0-9]+\.[0-9]+\.[0-9]+)-([0-9]+) ]]; then v="${BASH_REMATCH[1]} ${BASH_REMATCH[2]}"
    elif [[ "$out" =~ ^([0-9]+\.[0-9]+\.[0-9]+)\.([0-9]+) ]]; then v="${BASH_REMATCH[1]} ${BASH_REMATCH[2]}"
    else v="$out ?"; fi
    CV="$v"
}
plesk_meta() { local f; for f in "$PLESK_MODULES"/*acronis*/meta.xml; do [[ -r "$f" ]] && { echo "$f"; return 0; }; done; return 1; }
plesk_version() {   # prints "VERSION BUILD"
    local f="$1" v r
    v="$(sed -nE 's:.*<version>([^<]+)</version>.*:\1:p' "$f" | head -n1)"
    r="$(sed -nE 's:.*<release>([^<]+)</release>.*:\1:p' "$f" | head -n1)"
    [[ -n "$v" ]] && echo "$v ${r:-?}"
}

update_cmd() { case "$PKG_FORMAT" in deb) echo "apt-get update && apt-get install --only-upgrade $PKG" ;; *) echo "yum update $PKG" ;; esac; }

judge_cpanel() {   # version build
    local v="$1" b="$2"
    if [[ "$b" == "?" ]]; then caution "cPanel & WHM plugin $v: could not read the build number; compare it with 1.9.3.1039 in WHM"; return 1; fi
    if ver_lt "$v" 1.9.3 || { [[ "$v" == 1.9.3 ]] && (( b < 1021 )); }; then
        bad "cPanel & WHM plugin $v.$b is affected by CVE-2026-152070 and CVE-2026-152079 (local privilege escalation, exploited, in CISA KEV since Dec. 18, 2026), CVE-2026-87887 (no login, read sensitive information), and CVE-2026-87886 (local privilege escalation); all four are exploited"
        inf "update to 1.9.3.1039 (1.9.3 HF5): $(update_cmd)"
        return 1
    fi
    if [[ "$v" == 1.9.3 ]] && (( b < 1031 )); then
        bad "cPanel & WHM plugin $v.$b is affected by CVE-2026-152070 and CVE-2026-152079 (local privilege escalation) and CVE-2026-87887 (no login, read sensitive information); all exploited, in CISA KEV"
        inf "update to 1.9.3.1039 (1.9.3 HF5): $(update_cmd)"
        return 1
    fi
    if [[ "$v" == 1.9.3 ]] && (( b < 1039 )); then
        bad "cPanel & WHM plugin $v.$b is affected by CVE-2026-152070 and CVE-2026-152079: a local user can become root; exploited, in CISA KEV since Dec. 18, 2026 (federal deadline Jan. 1, 2027), with four more flaws fixed in the same build"
        inf "update to 1.9.3.1039 (1.9.3 HF5): $(update_cmd)"
        return 1
    fi
    if [[ "$v" == 1.9.3 ]]; then ok "cPanel & WHM plugin $v.$b has the fixes for CVE-2026-152070, CVE-2026-152079, the four others fixed with them, CVE-2026-87887, and CVE-2026-87886"; return 0; fi
    if [[ "$v" == 1.9.4 ]]; then
        local also=""; (( b <= 1022 )) && also=", and CVE-2026-87887"
        bad "cPanel & WHM plugin $v.$b is affected by CVE-2026-152070 and CVE-2026-152079${also}, and Acronis has no fixed 1.9.4 build: go back to 1.9.3.1039"
        if [[ "$PKG_FORMAT" == deb ]]; then inf "Acronis gives a downgrade command only for RPM-based servers; on Ubuntu, ask Acronis support for the 1.9.3.1039 package"
        else inf "as root: $DOWNGRADE_CMD, with the 1.9.3.1039 package named in Acronis's update notice UPD-2612-a721-d5bc"; fi
        return 1
    fi
    caution "cPanel & WHM plugin $v.$b is newer than the builds Acronis listed on Dec. 17: check that SEC-12765 and SEC-12778 list it as fixed"
    return 1
}
judge_plesk() {   # version build
    local v="$1" b="$2" vb
    if [[ "$b" == "?" ]]; then caution "Plesk extension $v: could not read the build; compare it with 1.8.12-659 under Extensions"; return 1; fi
    vb="$v.$b"
    if ver_lt "$vb" 1.8.11.638; then
        bad "Plesk extension $v-$b is affected by CVE-2026-87887 and CVE-2026-87886: update to 1.8.12-659 (Plesk 18.0.51 or later)"; return 1
    elif ver_lt "$vb" 1.8.12.659; then
        bad "Plesk extension $v-$b is affected by CVE-2026-87887: update to 1.8.12-659 (Plesk 18.0.51 or later). Acronis has seen no attacks on the Plesk extension"; return 1
    fi
    ok "Plesk extension $v-$b has the fixes for CVE-2026-87887 and CVE-2026-87886"; return 0
}

cmd_check() {
    [[ $# -eq 0 ]] || die "check takes no options"
    local rc=0 found=0 pm pv
    step "cPanel & WHM plugin"
    if cpanel_pkg_version; then
        found=1; judge_cpanel ${CV} || rc=1
    elif [[ -d "$CPANEL_PLUGIN_DIR" ]]; then
        found=1; caution "$CPANEL_PLUGIN_DIR exists but no $PKG package is installed: read the build in WHM > Plugins > Acronis Backup and compare it with 1.9.3.1039"; rc=1
    else inf "not installed (no $PKG package, no $CPANEL_PLUGIN_DIR)"; fi
    step "Plesk extension"
    if pm="$(plesk_meta)"; then
        found=1
        if pv="$(plesk_version "$pm")"; then judge_plesk ${pv} || rc=1
        else caution "$pm: no version in it; run: plesk bin extension -l"; rc=1; fi
    else inf "not installed (nothing under $PLESK_MODULES matching *acronis*)"; fi
    if [[ $found -eq 0 ]]; then na_exit "no Acronis Backup plugin for cPanel & WHM or extension for Plesk on this host"; fi
    if [[ $rc -eq 1 ]]; then
        step "After updating"
        inf "updating does not undo an attack: in the Acronis console, look for changed protection plans, and unknown pre/post commands in Backup Options; treat the server as compromised if you find one. Then run: $SCRIPT_NAME hunt"
        inf "the attack needs no login and goes over the network; Acronis has not said which part of the plugin is reachable, so no firewall rule is known to block it"
    fi
    echo; echo "===== Verdict ====="
    if [[ $rc -eq 1 ]]; then bad "Update the Acronis Backup plugin to 1.9.3.1039 now (see above): CVE-2026-152070 and CVE-2026-152079 are exploited, and CVE-2026-87887 needs no login. Until then: $SCRIPT_NAME mitigate (permissions only)"
    else ok "The installed Acronis Backup plugin has the fixes for CVE-2026-152070, CVE-2026-152079, and CVE-2026-87887"; fi
    return $rc
}

pkg_files_changed() {   # files whose contents differ from what the package installed
    if [[ "$PKG_FORMAT" == rpm ]] || { [[ -z "$PKG_FORMAT" ]] && root_safe "$RPM_BIN" && "$RPM_BIN" -q "$PKG" >/dev/null 2>&1; }; then
        root_safe "$RPM_BIN" || return 2
        "$RPM_BIN" -V "$PKG" 2>/dev/null | awk '$1 ~ /5/ && $2 != "c" {print $NF}'
        return 0
    fi
    local sums="$DPKG_INFO/$PKG.md5sums" sum path actual
    [[ -r "$sums" ]] || return 2
    while read -r sum path; do
        [[ -f "/$path" ]] || continue
        actual="$(md5sum -- "/$path" 2>/dev/null | awk '{print $1}')"
        [[ "$actual" == "$sum" ]] || echo "/$path"
    done <"$sums"
    return 0
}
pkg_install_time() {
    if root_safe "$RPM_BIN" && "$RPM_BIN" -q "$PKG" >/dev/null 2>&1; then "$RPM_BIN" -q --qf '%{INSTALLTIME}\n' "$PKG" 2>/dev/null | head -n1; return; fi
    [[ -f "$DPKG_INFO/$PKG.list" ]] && stat -c %Y "$DPKG_INFO/$PKG.list" 2>/dev/null
}
cmd_hunt() {
    [[ $# -eq 0 ]] || die "hunt takes no options"
    local rc=0 dirs=() d f n t changed st ww newer
    [[ -d "$CPANEL_PLUGIN_DIR" ]] && dirs+=("$CPANEL_PLUGIN_DIR")
    for d in "$PLESK_MODULES"/*acronis*; do [[ -d "$d" ]] && dirs+=("$d"); done
    [[ ${#dirs[@]} -gt 0 ]] || na_exit "no Acronis Backup plugin folders on this host"
    [[ "${EUID:-$(id -u)}" -eq 0 ]] || caution "not root: some files and the cPanel log may be unreadable"
    step "Plugin files that differ from the package"
    changed="$(pkg_files_changed)"; st=$?
    if [[ $st -eq 2 ]]; then inf "no package database to compare with (installed without rpm or dpkg)"
    elif [[ -n "$changed" ]]; then
        n="$(wc -l <<<"$changed")"
        bad "$n file(s) of $PKG differ from the package:"; while IFS= read -r f; do echo "        $f"; done <<<"$(head -n 20 <<<"$changed")"
        inf "a changed script in a backup plugin that runs as root is a sign of compromise: keep a copy for review, then reinstall the package"
        rc=1
    else ok "every file of $PKG matches the package"; fi
    step "Files and folders anyone can write (the CVE-2026-87886 flaw)"
    ww="$(find "${dirs[@]}" \( -type f -perm -0002 \) -o \( -type d -perm -0002 ! -perm -1000 \) 2>/dev/null | head -n 20)"
    if [[ -n "$ww" ]]; then caution "world-writable, so any local user could change what runs as root:"; while IFS= read -r f; do echo "        $f"; done <<<"$ww"; inf "the fixed builds set safe permissions; after updating run hunt again"; rc=1
    else ok "nothing in the plugin folders is writable by every user"; fi
    step "Scripts newer than the installed package"
    t="$(pkg_install_time)"
    if [[ -n "$t" ]]; then
        newer="$(find "${dirs[@]}" -type f \( -name '*.php' -o -name '*.cgi' -o -name '*.pl' -o -name '*.sh' -o -name '*.py' \) -newermt "@$((t + 60))" 2>/dev/null | head -n 20)"
        if [[ -n "$newer" ]]; then caution "scripts changed after the package was installed ($(date -u -d "@$t" +%F 2>/dev/null || echo "$t")):"; while IFS= read -r f; do echo "        $f"; done <<<"$newer"; rc=1
        else ok "no script in the plugin folders is newer than the package"; fi
    else inf "package install time unknown: skipped"; fi
    step "Requests to the plugin in the cPanel access log"
    if [[ -r "$CPANEL_ACCESS_LOG" ]]; then
        local top
        top="$(for f in "$CPANEL_ACCESS_LOG" "$CPANEL_ACCESS_LOG".*; do [[ -f "$f" ]] && read_log "$f"; done | grep -i 'acronisbackup' | awk '{print $1}' | sort | uniq -c | sort -rn | head -n 10)"
        if [[ -n "$top" ]]; then inf "addresses with the most requests to the plugin (attacks look like ordinary requests; compare with your admins' addresses):"; while IFS= read -r f; do echo "        $f"; done <<<"$top"
        else ok "no request to the plugin in $CPANEL_ACCESS_LOG"; fi
    else inf "$CPANEL_ACCESS_LOG not readable or not there (Plesk, or not root)"; fi
    step "In the Acronis console"
    inf "Acronis's own checks: protection plans changed without you, and unknown pre/post commands in Backup Options. A pre/post command runs with the backup; an unknown one means someone changed the setup"
    inf "If a compromise is suspected, Acronis says to delete the local API client and register new credentials"
    inf "The two December flaws make a local user root: also review accounts with shell access, new root-owned files in /tmp and the cPanel users' homes, and cron entries"
    echo; echo "===== Verdict ====="
    if [[ $rc -eq 1 ]]; then caution "Found something to look at (see above). Update the plugin first, then review"
    else ok "Nothing found on this host. Acronis has published no indicators, so also do the console checks above"; fi
    return $rc
}

# ---------- mitigate and rollback: permissions ------------------------------
# A stopgap for the permission flaws (CVE-2026-87886, CVE-2026-152072): take
# write access away from "other" on every file and folder in the plugin
# folders. It does not fix the command injection, the log collection flaw, or
# the symbolic link flaws: only 1.9.3.1039 does. Every mode changed is
# recorded, and rollback puts each one back.
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/acronis-cpanel}"
is_root() { [[ "${EUID:-$(id -u)}" -eq 0 ]]; }
SELF_CMD="$(printf '%q ' "$0" "$@")"; SELF_CMD="${SELF_CMD% }"
need_root() {
    is_root && return 0
    if have sudo; then die "${1}: run it as root, for example: sudo ${SELF_CMD}"; else die "${1}: run it as root"; fi
}
plugin_dirs() { local d; [[ -d "$CPANEL_PLUGIN_DIR" ]] && echo "$CPANEL_PLUGIN_DIR"; for d in "$PLESK_MODULES"/*acronis*; do [[ -d "$d" ]] && echo "$d"; done; return 0; }
cmd_mitigate() {
    local dry=0 f m n=0 man
    local -a dirs=()
    while [[ $# -gt 0 ]]; do case "$1" in --dry-run) dry=1 ;; *) die "Unknown mitigate option: $1 (--dry-run)" ;; esac; shift; done
    mapfile -t dirs < <(plugin_dirs)
    [[ ${#dirs[@]} -gt 0 ]] || na_exit "no Acronis Backup plugin folders on this host"
    [[ $dry -eq 1 ]] || need_root "mitigate changes the host"
    [[ $dry -eq 1 ]] && step "Dry run: nothing will be changed"
    step "Write access for every user, removed"
    man="$STATE_DIR/modes.txt"
    [[ $dry -eq 1 ]] || { mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR"; } || die "cannot create $STATE_DIR"
    while IFS= read -r -d '' f; do
        m="$(stat -c '%a' -- "$f" 2>/dev/null)" || continue
        if [[ $dry -eq 1 ]]; then inf "would run: chmod o-w $f (mode $m)"
        else printf '%s\t%s\n' "$m" "$f" >>"$man" && chmod o-w -- "$f" && ok "chmod o-w $f (was $m)"; fi
        n=$((n+1))
    done < <(find "${dirs[@]}" \( \( -type f -perm -0002 \) -o \( -type d -perm -0002 \) \) -print0 2>/dev/null)
    echo; echo "===== Verdict ====="
    if [[ $n -eq 0 ]]; then ok "Nothing in the plugin folders is writable by every user: nothing to do"; return 0; fi
    if [[ $dry -eq 1 ]]; then echo "[i] Dry run finished: $n mode(s) would change."; return 0; fi
    ok "$n mode(s) changed; recorded in $man. Undo with: $SCRIPT_NAME rollback"
    caution "This closes the permission flaws only. CVE-2026-152070 and CVE-2026-152079 need 1.9.3.1039: update now"
    return 0
}
cmd_rollback() {
    local dry=0 m f man="$STATE_DIR/modes.txt" left=0
    while [[ $# -gt 0 ]]; do case "$1" in --dry-run) dry=1 ;; *) die "Unknown rollback option: $1 (--dry-run)" ;; esac; shift; done
    [[ -s "$man" ]] || { echo "[i] Nothing to roll back (no $man)."; return 0; }
    [[ $dry -eq 1 ]] || need_root "rollback changes the host"
    while IFS=$'\t' read -r m f; do
        [[ "$m" =~ ^[0-7]{3,4}$ && -e "$f" ]] || { caution "skipped: $f"; left=1; continue; }
        if [[ $dry -eq 1 ]]; then inf "would run: chmod $m $f"; else chmod "$m" -- "$f" && ok "chmod $m $f"; fi
    done <"$man"
    [[ $dry -eq 1 ]] && { echo "[i] Dry run finished: nothing was changed."; return 0; }
    [[ $left -eq 0 ]] && mv -f -- "$man" "$man.restored-$(date -u +%Y%m%dT%H%M%SZ)"
    ok "Modes restored"; return 0
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "Acronis Backup plugin for cPanel & WHM and Plesk: CVE-2026-152070, CVE-2026-152079, CVE-2026-87887, CVE-2026-87886"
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
