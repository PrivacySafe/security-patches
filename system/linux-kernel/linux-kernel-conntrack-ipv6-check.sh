#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# Linux kernel Netfilter IPv6 fragment firewall bypass: check and mitigate  (v1)
# CVE-2026-139281
# Published Nov. 30, 2026. When Netfilter connection tracking reassembles
# IPv6 fragments, the offset of the Next Header field before the Fragment
# header is kept in a single byte; an extension header chain that puts it past
# byte 255 makes it wrap. Reassembly then overwrites the wrong byte, and
# conntrack records a different transport tuple from the one IPv6 delivers: a
# two-fragment packet can be recorded as UDP port 53 while it reaches UDP port
# 9999. A remote attacker with no account can get traffic past stateful
# IPv6 firewall rules to services they should not reach. CVSS 9.1 (kernel CNA
# and Red Hat), Red Hat Critical. No public exploit or attacks are reported in
# the sources this tool was built from. Bug present since Linux 2.6.15.
#
# Exposed only if all three hold: an unfixed kernel; IPv6 in use; IPv6
# connection tracking active (nf_defrag_ipv6, which any stateful IPv6 firewall
# rule, iptables, nftables or firewalld, brings in). A host that does not
# filter IPv6 with conntrack has no IPv6 firewall verdict to bypass.
#
# Fixed upstream in 5.10.275, 5.15.226, 6.1.193, 6.6.163, 6.12.119, 6.18.65,
# 7.3.6 and 7.4-rc1. Red Hat fixed RHEL 8.10 in 4.18.0-553.193.1.el8_10
# (RHSA-2026:107608) and RHEL 6 in 2.6.32-754.69.1.el6 (RHSA-2026:107921) on
# Dec. 3, 2026; RHEL 7 in 3.10.0-1160.173.1.el7 (RHSA-2026:108700), 8.4 in
# 4.18.0-305.223.1.el8_4 (RHSA-2026:108721) and 8.6 in 4.18.0-372.232.1.el8_6
# (RHSA-2026:108619) on Dec. 4; RHEL 10.2 in 6.12.0-211.80.1.el10_2
# (RHSA-2026:109165), 10.3 in 6.12.0-264.24.1.el10_3 (RHSA-2026:109164) and
# 10.0 in 6.12.0-55.123.1.el10_0 (RHSA-2026:109167) on Dec. 5; RHEL 9.6 in
# 5.14.0-570.162.1.el9_6 (RHSA-2026:109177) and 9.2 in 5.14.0-284.207.1.el9_2
# (RHSA-2026:109179) on Dec. 6; RHEL 9.4 in 5.14.0-427.167.1.el9_4
# (RHSA-2026:109149), 9.8 in 5.14.0-687.72.1.el9_8 (RHSA-2026:109234) and 8.8
# in 4.18.0-477.184.1.el8_8 (RHSA-2026:109150) on Dec. 7; RHEL 9.9 in
# 5.14.0-741.31.1.el9_9 (RHSA-2026:109533) on Dec. 8. Real-time kernels and
# RHEL 10 for NVIDIA (el10nv) have their own advisories.
# Any distribution kernel counts as fixed when its changelog names
# CVE-2026-139281.
#
# Usage:
#   linux-kernel-conntrack-ipv6-check.sh check     # read-only: kernel, IPv6, IPv6 conntrack
#   linux-kernel-conntrack-ipv6-check.sh mitigate [--dry-run] [--force]   # Red Hat's mitigation: turn IPv6 off
#   linux-kernel-conntrack-ipv6-check.sh rollback [--dry-run]             # turn it back on
#   linux-kernel-conntrack-ipv6-check.sh version
#   linux-kernel-conntrack-ipv6-check.sh --help
#
# Exit codes: 0 nothing to do, 1 exposed or needs an update, 2 could not check.
#
# Until you can update and reboot, Red Hat's mitigation is to disable IPv6 on
# hosts that do not need it (this turns off all IPv6 connectivity). Where IPv6
# is needed, filtering IPv6 at a separate firewall in front of the host keeps
# the host's own conntrack verdict out of the path.
#
# mitigate applies Red Hat's mitigation: it writes
# /etc/sysctl.d/90-psf-conntrack-ipv6.conf with net.ipv6.conf.all.disable_ipv6=1
# and net.ipv6.conf.default.disable_ipv6=1, applies it now, and keeps the
# values it replaced in STATE_DIR. Every IPv6 address goes away, global and
# link-local. It refuses, unless --force, when this session came in over IPv6
# (you would lose it), when the host has a global IPv6 address or an IPv6
# default route (something uses IPv6), or when the kernel is fixed. rollback
# removes the file and puts the old values back; addresses that came from
# router advertisements or DHCPv6 return on their own, static ones may need the
# network service restarted.
#
# Environment (mainly for tests): KERNEL_RELEASE, KERNEL_CHANGELOG, PROC_MODULES
# (/proc/modules), PROC_IF_INET6 (/proc/net/if_inet6), IPV6_DISABLE_FILE
# (/proc/sys/net/ipv6/conf/all/disable_ipv6), SYSCTL_CONF (the file mitigate
# writes), STATE_DIR, PSF_LOCK_WAIT.
#
# Sources: CVE record (kernel CNA); Red Hat CVE page and Bugzilla 2587230;
# Red Hat's advisories for each stream; the upstream stable commits.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/system/linux-kernel/
# =============================================================================
set -uo pipefail
SYSCTL_CONF="${SYSCTL_CONF:-/etc/sysctl.d/90-psf-conntrack-ipv6.conf}"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/linux-kernel-conntrack-ipv6}"
SELF="$0"
SCRIPT_NAME="linux-kernel-conntrack-ipv6-check.sh"
SCRIPT_VERSION="1.2.0"
SCRIPT_DATE="2026-12-20"
CVE="CVE-2026-139281"
KERNEL_RELEASE="${KERNEL_RELEASE:-$(uname -r 2>/dev/null)}"
PROC_MODULES="${PROC_MODULES:-/proc/modules}"
PROC_IF_INET6="${PROC_IF_INET6:-/proc/net/if_inet6}"
IPV6_DISABLE_FILE="${IPV6_DISABLE_FILE:-/proc/sys/net/ipv6/conf/all/disable_ipv6}"
RH_FIXED="el6:2.6.32-754.69.1 el7:3.10.0-1160.173.1 el8_4:4.18.0-305.223.1 el8_6:4.18.0-372.232.1 el8_8:4.18.0-477.184.1 el8_10:4.18.0-553.193.1 el9_2:5.14.0-284.207.1 el9_4:5.14.0-427.167.1 el9_6:5.14.0-570.162.1 el9_8:5.14.0-687.72.1 el9_9:5.14.0-741.31.1 el10_0:6.12.0-55.123.1 el10_2:6.12.0-211.80.1 el10_3:6.12.0-264.24.1"
RH_NOFIX="9 10"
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
is_root() { [[ "${EUID:-$(id -u)}" -eq 0 ]]; }
SELF_CMD="$(printf '%q ' "$0" "$@")"; SELF_CMD="${SELF_CMD% }"
need_root() {
    is_root && return 0
    if have sudo; then die "${1}: run it as root, for example: sudo ${SELF_CMD}"; else die "${1}: run it as root"; fi
}

# root never runs a program it found unless root owns it and every folder above it
root_safe() {
    local p="$1" d
    [[ "${EUID:-$(id -u)}" -ne 0 ]] && { [[ -x "$p" ]]; return; }
    [[ -x "$p" && "$(stat -c %u "$p" 2>/dev/null)" == 0 ]] || return 1
    d="$(dirname "$p")"; while [[ "$d" != "/" ]]; do [[ "$(stat -c %u "$d" 2>/dev/null)" == 0 ]] || return 1; d="$(dirname "$d")"; done
    return 0
}

upstream_of() { echo "$1" | sed -E 's/^([0-9]+\.[0-9]+(\.[0-9]+)?).*/\1/'; }

# 0 fixed by upstream release, 1 below the fix for its branch, 2 branch not judged by number
upstream_fixed() {
    local v="$1" br fix
    br="$(echo "$v" | cut -d. -f1-2)"
    case "$br" in
        5.10) fix=5.10.275 ;; 5.15) fix=5.15.226 ;; 6.1) fix=6.1.193 ;; 6.6) fix=6.6.163 ;;
        6.12) fix=6.12.119 ;; 6.18) fix=6.18.65 ;; 7.3) fix=7.3.6 ;;
        *) if ver_lt "$v" 2.6.15; then return 0; fi
           if ! ver_lt "$v" 7.4; then return 0; fi
           return 2 ;;
    esac
    [[ "$v" == "$br" ]] && v="$br.0"
    ver_lt "$v" "$fix" && return 1
    return 0
}

changelog_names_cve() {
    local f r
    for f in ${KERNEL_CHANGELOG:-/usr/share/doc/linux-image-${KERNEL_RELEASE}/changelog.Debian.gz /usr/share/doc/linux-image-${KERNEL_RELEASE%-*}/changelog.Debian.gz}; do
        [[ -r "$f" ]] && read_log "$f" | grep -q "$CVE" && return 0
    done
    [[ -n "${KERNEL_CHANGELOG:-}" ]] && return 1
    for r in /usr/bin/rpm /bin/rpm; do
        if root_safe "$r"; then
            "$r" -q --changelog "kernel-core-${KERNEL_RELEASE}" "kernel-${KERNEL_RELEASE}" 2>/dev/null | grep -q "$CVE" && return 0
            return 1
        fi
    done
    return 1
}

# Red Hat: the first fixed build of each update stream, from Red Hat's advisories. A stream not listed is
# judged by the kernel package's changelog; a major release in RH_NOFIX has no fix yet.
# 0 fixed, 1 not fixed, 2 cannot tell
rh_state() {
    local k="$1" tag base e
    [[ "$k" =~ \.(el([0-9]+)(_[0-9]+)?) ]] || return 2
    tag="${BASH_REMATCH[1]}"; base="${k%%.${tag}*}"
    for e in $RH_FIXED; do
        if [[ "${e%%:*}" == "$tag" ]]; then ver_lt "$base" "${e#*:}" && return 1; return 0; fi
    done
    changelog_names_cve && return 0
    [[ " $RH_NOFIX " == *" ${BASH_REMATCH[2]} "* ]] && return 1
    return 2
}

# 0 fixed, 1 not fixed, 2 cannot tell
kernel_state() {
    local k="$KERNEL_RELEASE"
    if [[ "$k" =~ \.el[0-9]+ ]]; then rh_state "$k"; return $?; fi
    changelog_names_cve && return 0
    upstream_fixed "$(upstream_of "$k")"; return $?
}

ipv6_in_use() {
    [[ -r "$IPV6_DISABLE_FILE" && "$(cat "$IPV6_DISABLE_FILE" 2>/dev/null)" == 1 ]] && return 1
    [[ -r "$PROC_IF_INET6" ]] || return 1
    # any address other than loopback (::1) and link-local (fe80::/10)
    awk '$1 != "00000000000000000000000000000001" && $1 !~ /^fe[89ab]/ {f=1} END {exit !f}' "$PROC_IF_INET6"
}
ipv6_conntrack() { grep -qE '^(nf_defrag_ipv6|nf_conntrack_ipv6) ' "$PROC_MODULES" 2>/dev/null; }

cmd_check() {
    [[ $# -eq 0 ]] || die "check takes no options"
    local ks exposed=0 issues=0
    step "Kernel"
    [[ -n "$KERNEL_RELEASE" ]] || die "cannot read the kernel release"
    inf "running kernel: $KERNEL_RELEASE (upstream $(upstream_of "$KERNEL_RELEASE"))"
    kernel_state; ks=$?
    case $ks in
        0) ok "this kernel carries the fix for $CVE" ;;
        1) caution "$CVE is not fixed in this kernel"; issues=1 ;;
        2) caution "cannot tell from the version whether this kernel has the fix: install the kernel update that lists $CVE and reboot"; issues=1 ;;
    esac
    step "Exposure"
    if ipv6_in_use; then caution "IPv6 is in use (an address beyond loopback and link-local)"; exposed=$((exposed+1)); else ok "IPv6 is off or has only loopback and link-local addresses"; fi
    if ipv6_conntrack; then caution "IPv6 connection tracking is active (nf_defrag_ipv6 is loaded): stateful IPv6 firewall rules depend on it"; exposed=$((exposed+1)); else ok "IPv6 connection tracking is not active (nf_defrag_ipv6 is not loaded)"; fi
    echo; echo "===== Verdict ====="
    if [[ $issues -eq 1 && $exposed -eq 2 ]]; then
        bad "$CVE: exposed. Remote IPv6 traffic may get past this host's stateful IPv6 firewall rules. Update the kernel and reboot; until then disable IPv6 if the host does not need it ($SCRIPT_NAME mitigate --dry-run), or filter IPv6 in front of the host"
        return 1
    elif [[ $issues -eq 1 ]]; then
        caution "$CVE: this kernel needs the update, though this host does not filter IPv6 with connection tracking now. Update at the next reboot window"
        return 1
    fi
    ok "$CVE: nothing to do"; return 0
}


# ---------- mitigate and rollback ----------
SYSCTL_MARK="# psf-security-patches: linux-kernel-conntrack-ipv6-check.sh mitigate (CVE-2026-139281). Remove with: rollback"
global_v6() { [[ -r "$PROC_IF_INET6" ]] && awk '$1 != "00000000000000000000000000000001" && $1 !~ /^fe[89ab]/ {f=1} END {exit !f}' "$PROC_IF_INET6"; }
v6_default_route() { [[ -r /proc/net/ipv6_route ]] && awk '$1 == "00000000000000000000000000000000" && $2 == "00" && $10 !~ /^lo$/ {f=1} END {exit !f}' /proc/net/ipv6_route; }
session_v6() { local c="${SSH_CONNECTION:-}"; [[ "$c" == *:* ]]; }
cmd_mitigate() {
    local dry=0 force=0 ks k v
    while [[ $# -gt 0 ]]; do case "$1" in --dry-run) dry=1 ;; --force) force=1 ;; *) die "Unknown mitigate option: $1 (--dry-run --force)" ;; esac; shift; done
    [[ $dry -eq 1 ]] || need_root "mitigate changes the host"
    step "Turn IPv6 off (Red Hat's mitigation)"
    kernel_state; ks=$?
    if [[ $ks -eq 0 && $force -eq 0 ]]; then ok "this kernel carries the fix: nothing to do (--force applies it anyway)"; return 0; fi
    if [[ -f "$SYSCTL_CONF" ]] && grep -qxF "$SYSCTL_MARK" "$SYSCTL_CONF"; then ok "$SYSCTL_CONF is already in place"; return 0; fi
    [[ -e "$SYSCTL_CONF" ]] && die "$SYSCTL_CONF exists and was not written by this tool: look at it first"
    if session_v6; then
        if [[ $force -eq 0 ]]; then die "this SSH session came in over IPv6 ($SSH_CONNECTION): turning IPv6 off would cut it. Connect over IPv4, or filter IPv6 in front of the host instead (--force overrides)"; fi
        caution "--force: this SSH session over IPv6 will be cut"
    fi
    if global_v6 || v6_default_route; then
        if [[ $force -eq 0 ]]; then die "this host has a global IPv6 address or an IPv6 default route, so something here uses IPv6: turning it off cuts that off. Filter IPv6 in front of the host instead, or use --force"; fi
        caution "--force: the host's IPv6 addresses and routes go away now"
    fi
    if [[ $dry -eq 1 ]]; then
        echo "  would write $SYSCTL_CONF:"; printf '      %s\n' "$SYSCTL_MARK" "net.ipv6.conf.all.disable_ipv6 = 1" "net.ipv6.conf.default.disable_ipv6 = 1"
        echo "  would run: sysctl -p $SYSCTL_CONF"; echo; echo "===== Verdict ====="; echo "[i] Dry run: nothing was changed."; return 0
    fi
    mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR" || die "cannot create $STATE_DIR"
    : >"$STATE_DIR/before.conf"
    for k in all default; do
        v="$(sysctl -n "net.ipv6.conf.$k.disable_ipv6" 2>/dev/null)"; [[ -n "$v" ]] && echo "net.ipv6.conf.$k.disable_ipv6 = $v" >>"$STATE_DIR/before.conf"
    done
    printf '%s\n%s\n%s\n' "$SYSCTL_MARK" "net.ipv6.conf.all.disable_ipv6 = 1" "net.ipv6.conf.default.disable_ipv6 = 1" >"$SYSCTL_CONF" || die "cannot write $SYSCTL_CONF"
    chmod 644 "$SYSCTL_CONF"
    if sysctl -p "$SYSCTL_CONF" >/dev/null 2>&1; then ok "wrote $SYSCTL_CONF and applied it (old values kept in $STATE_DIR/before.conf)"
    else bad "sysctl could not apply $SYSCTL_CONF: removing it"; rm -f "$SYSCTL_CONF"; return 1; fi
    echo; echo "===== Verdict ====="
    if [[ "$(cat "$IPV6_DISABLE_FILE" 2>/dev/null)" == 1 ]]; then ok "IPv6 is off, and stays off after a reboot. Update the kernel and reboot, then run: $SCRIPT_NAME rollback"; return 0; fi
    bad "the kernel still reports IPv6 on ($IPV6_DISABLE_FILE): look at it"; return 1
}
cmd_rollback() {
    local dry=0
    while [[ $# -gt 0 ]]; do case "$1" in --dry-run) dry=1 ;; *) die "Unknown rollback option: $1 (--dry-run)" ;; esac; shift; done
    step "Turn IPv6 back on"
    if ! { [[ -f "$SYSCTL_CONF" ]] && grep -qxF "$SYSCTL_MARK" "$SYSCTL_CONF"; }; then ok "no file from this tool ($SYSCTL_CONF): nothing to do"; return 0; fi
    [[ $dry -eq 1 ]] || need_root "rollback changes the host"
    if [[ $dry -eq 1 ]]; then echo "  would remove $SYSCTL_CONF and apply $( [[ -s "$STATE_DIR/before.conf" ]] && echo "$STATE_DIR/before.conf" || echo "disable_ipv6 = 0")"; return 0; fi
    rm -f "$SYSCTL_CONF" && ok "removed $SYSCTL_CONF"
    if [[ -s "$STATE_DIR/before.conf" ]]; then sysctl -p "$STATE_DIR/before.conf" >/dev/null 2>&1 && ok "put back: $(tr '\n' ';' < "$STATE_DIR/before.conf")"
    else sysctl -w net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 >/dev/null 2>&1 && ok "set disable_ipv6 = 0"; fi
    inf "addresses from router advertisements or DHCPv6 come back on their own; restart the network service for static ones"
    return 0
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "Linux kernel Netfilter IPv6 fragment firewall bypass ($CVE)"
    case "$CMD" in
        check) cmd_check "$@" ;;
        mitigate) cmd_mitigate "$@" ;;
        rollback) cmd_rollback "$@" ;;
        *) die "Unknown command: ${CMD} (check|mitigate|rollback|version)" ;;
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
