#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# Linux kernel TCP port hijack through a bind shortcut: check and hunt  (v1)
# CVE-2026-143532
# Assigned Dec. 7, 2026. To speed up binding many SO_REUSEPORT listeners, the
# kernel remembers one socket on a port that already passed the conflict check
# and lets a later SO_REUSEPORT socket from the same user that "resembles" it
# skip the check. The comparison looked only at addresses: it ignored IPv6-only
# mode and the bound interface. Any unprivileged user can bind an IPv6-only
# [::]:P socket, then a dual-stack [::]:P socket that skips the check, and, by
# binding one per interface and per CPU, receive every new connection meant for
# a service listening on 0.0.0.0:P. The service keeps running and sees no
# error; its clients talk to the attacker. CVSS 7.8 (kernel CNA). A proof of
# concept is public. No attacks reported.
#
#   Affected: every kernel from 4.11 (2017) to 7.4-rc3, whatever its settings.
#   Fixed: 6.1.194, 6.6.164, 6.12.121, 6.18.67 and 7.3.8 (Dec. 6), 7.4-rc4.
#   The 5.4, 5.10 and 5.15 lines are past their end and get no upstream fix.
#   Red Hat (Dec. 16 to 22): RHEL 8.4, 8.6, 8.8, 8.10, 9.2, 9.4, 9.6, 9.8, 9.9,
#   10.0, 10.2, and 10.3; the first fixed build of each stream is in RH_FIXED
#   below, from Red Hat's advisory list of Dec. 24. Any distribution kernel counts as fixed when its
#   changelog names CVE-2026-143532.
#
# A service that listens on 0.0.0.0 but not also on IPv6 is the one that can be
# taken over. Who can do it: anyone with a shell, a compromised web
# application, or a sandboxed app on the same host. There is no general
# mitigation besides the kernel update; having the service also listen on
# [::] closes the specific path, and a host where only trusted accounts run
# code has nothing to fear from it.
#
# Usage:
#   linux-kernel-tcp-hijack-check.sh check   # read-only: kernel, and the IPv4-only listeners at risk
#   linux-kernel-tcp-hijack-check.sh hunt    # read-only: listeners of one port held by different users
#   linux-kernel-tcp-hijack-check.sh version | --help
#
# Exit codes: 0 nothing to do, 1 exposed, a finding, or needs an update, 2 could not check.
#
# hunt reads "ss -Hltnep" (run it as root to see every process). The attack
# leaves a recognizable shape: a service on 0.0.0.0:P owned by one account,
# and dual-stack ("*:P" in ss) or interface-bound ("%eth0") listeners on the
# same port owned by another. A different account sharing a port at all is
# rare enough to report.
#
# Containers: run as root, check and hunt also read the listeners of every
# other network namespace a process runs in (containers, mostly), with nsenter
# and ss; a port there is shown as netns-of-PID(NAME):PORT. A container's
# service can be taken over by code running in that container. SCAN_CONTAINERS=0
# reads the host's namespace only.
#
# Environment (mainly for tests): KERNEL_RELEASE, KERNEL_VERSION_STRING,
# KERNEL_CHANGELOG, SS_OUTPUT (a saved "ss -Hltnep" listing), SCAN_CONTAINERS.
#
# Sources: the researcher's write-up (agus.red); the kernel CNA's CVE record and
# CVSS file; the fix, f675070191f2; Red Hat's advisories.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/system/linux-kernel/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="linux-kernel-tcp-hijack-check.sh"
SCRIPT_VERSION="1.2.0"
SCRIPT_DATE="2026-12-26"
CVE="CVE-2026-143532"
KERNEL_RELEASE="${KERNEL_RELEASE:-$(uname -r 2>/dev/null)}"
KERNEL_VERSION_STRING="${KERNEL_VERSION_STRING:-$(uname -v 2>/dev/null)}"
# RHSA-2026:117012, 116455, 119951, 119993, 120003, 120197, 120207, 120405, 120511, 120680, 120884, 121392
RH_FIXED="el8_4:4.18.0-305.228.1 el8_6:4.18.0-372.235.1 el8_8:4.18.0-477.189.1 el8_10:4.18.0-553.200.1 el9_2:5.14.0-284.212.1 el9_4:5.14.0-427.172.1 el9_6:5.14.0-570.169.1 el9_8:5.14.0-687.77.1 el9_9:5.14.0-741.36.1 el10_0:6.12.0-55.128.1 el10_2:6.12.0-211.85.1 el10_3:6.12.0-264.29.1"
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

print_help() { awk 'f && /^# =+$/ {exit} f {sub(/^# ?/,""); print} /^# =+$/ {f=1}' "$SELF"; }
ver_lt()  { [[ "$1" != "$2" ]] && [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" == "$1" ]]; }
read_log() { case "$1" in *.gz) gzip -dc -- "$1" 2>/dev/null ;; *) cat -- "$1" 2>/dev/null ;; esac; }
root_safe() {
    local p="$1" d
    [[ "${EUID:-$(id -u)}" -ne 0 ]] && { [[ -x "$p" ]]; return; }
    [[ -x "$p" && "$(stat -c %u "$p" 2>/dev/null)" == 0 ]] || return 1
    d="$(dirname "$p")"; while [[ "$d" != "/" ]]; do [[ "$(stat -c %u "$d" 2>/dev/null)" == 0 ]] || return 1; d="$(dirname "$d")"; done
    return 0
}

kernel_origin() {
    local rel="$1" ver="$2" up
    if [[ "$ver" =~ Debian[[:space:]]+([0-9]+\.[0-9]+\.[0-9]+)- ]]; then echo "debian ${BASH_REMATCH[1]}"; return; fi
    if [[ "$rel" =~ ^([0-9]+\.[0-9]+\.[0-9]+-[0-9.]+)\.(el([0-9]+)(_[0-9]+)?)(\.|$) ]]; then
        echo "rhel ${BASH_REMATCH[3]} ${BASH_REMATCH[2]} ${BASH_REMATCH[1]}"; return
    fi
    if [[ "$rel" =~ ^([0-9]+\.[0-9]+\.[0-9]+)-[0-9]+\.fc[0-9]+ ]]; then echo "stable ${BASH_REMATCH[1]}"; return; fi
    if [[ "$ver" == *Ubuntu* ]] || [[ "$rel" =~ \.(amzn|azl|oe|ael)[0-9]+ ]] \
       || [[ "$rel" =~ ^[0-9]+\.[0-9]+\.[0-9]+-[0-9]+\.[0-9]+ ]] || [[ "$rel" =~ ^[0-9]+\.[0-9]+\.0-[0-9]+ ]]; then echo vendor; return; fi
    up="${rel%%-*}"
    if [[ "$up" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then echo "stable ${up}"; else echo vendor; fi
}
changelog_names_cve() {
    local f r p
    for f in ${KERNEL_CHANGELOG:-/usr/share/doc/linux-image-${KERNEL_RELEASE}/changelog.Debian.gz /usr/share/doc/linux-image-${KERNEL_RELEASE%-*}/changelog.Debian.gz /usr/share/doc/linux-modules-${KERNEL_RELEASE}/changelog.Debian.gz}; do
        [[ -r "$f" ]] && read_log "$f" | grep -q "$CVE" && return 0
    done
    [[ -n "${KERNEL_CHANGELOG:-}" ]] && return 1
    for r in /usr/bin/rpm /bin/rpm; do
        if root_safe "$r"; then
            for p in "kernel-core-${KERNEL_RELEASE}" "kernel-${KERNEL_RELEASE}" "kernel-default-${KERNEL_RELEASE%-default}"; do
                "$r" -q --changelog "$p" 2>/dev/null | grep -q "$CVE" && return 0
            done
            return 1
        fi
    done
    return 1
}
# 0 fixed, 1 affected, 4 not affected (before 4.11)
upstream_state() {
    local v="$1" rel="$2" br fix
    if [[ "$rel" =~ ^7\.4(\.0)?-rc([0-9]+) ]]; then [[ "${BASH_REMATCH[2]}" -ge 4 ]] && return 0; return 1; fi
    ver_lt "$v" 4.11 && return 4
    br="$(echo "$v" | cut -d. -f1-2)"
    case "$br" in
        6.1) fix=6.1.194 ;; 6.6) fix=6.6.164 ;; 6.12) fix=6.12.121 ;; 6.18) fix=6.18.67 ;; 7.3) fix=7.3.8 ;;
        *) ver_lt "$v" 7.4 || return 0; return 1 ;;
    esac
    [[ "$v" == "$br" ]] && v="$br.0"
    ver_lt "$v" "$fix" && return 1
    return 0
}
# 0 fixed, 1 not fixed, 2 cannot tell, 4 not affected
kernel_state() {
    local o kind tag base e
    o="$(kernel_origin "$KERNEL_RELEASE" "$KERNEL_VERSION_STRING")"; kind="${o%% *}"
    changelog_names_cve && return 0
    case "$kind" in
        stable|debian) upstream_state "${o#* }" "$KERNEL_RELEASE"; return $? ;;
        rhel)
            tag="$(cut -d' ' -f3 <<<"$o")"; base="$(cut -d' ' -f4 <<<"$o")"
            for e in $RH_FIXED; do
                if [[ "${e%%:*}" == "$tag" ]]; then ver_lt "$base" "${e#*:}" && return 1; return 0; fi
            done
            return 2 ;;
        *) return 2 ;;
    esac
}

# network namespaces to read: the host's, and as root each other one a process runs in (containers),
# as "label<TAB>pid" (pid empty for the host's own)
netns_list() {
    [[ -n "${SS_OUTPUT:-}" ]] && { printf 'host\t\n'; return; }
    printf 'host\t\n'
    [[ "${SCAN_CONTAINERS:-1}" == 1 && ${EUID:-$(id -u)} -eq 0 ]] && command -v nsenter >/dev/null 2>&1 || return 0
    local self p ns seen=" " comm
    self="$(readlink /proc/self/ns/net 2>/dev/null)"
    for p in /proc/[0-9]*; do
        ns="$(readlink "$p/ns/net" 2>/dev/null)" || continue
        [[ -n "$ns" && "$ns" != "$self" && "$seen" != *" $ns "* ]] || continue
        seen+="$ns "; comm="$(cat "$p/comm" 2>/dev/null)"
        printf 'netns-of-%s(%s)\t%s\n' "${p#/proc/}" "${comm:-?}" "${p#/proc/}"
    done
}
ss_in() {   # pid (empty: this namespace)
    if [[ -n "${SS_OUTPUT:-}" ]]; then cat -- "$SS_OUTPUT"
    elif [[ -z "$1" ]]; then ss -Hltnep 2>/dev/null
    else nsenter -t "$1" -n ss -Hltnep 2>/dev/null; fi
}
# one line per TCP listener: "ns uid kind host dev port proc"
listeners() {
    local line addr host port dev uid proc kind label pid
    while IFS=$'\t' read -r label pid; do
        while IFS= read -r line; do
            addr="$(awk '{print $4}' <<<"$line")"; [[ -n "$addr" ]] || continue
            port="${addr##*:}"; host="${addr%:*}"; dev=""
            [[ "$host" == *%* ]] && { dev="${host#*%}"; host="${host%%%*}"; }
            uid=0; [[ "$line" =~ uid:([0-9]+) ]] && uid="${BASH_REMATCH[1]}"
            proc="?"; [[ "$line" =~ users:\(\(\"([^\"]+)\",pid=([0-9]+) ]] && proc="${BASH_REMATCH[1]}[${BASH_REMATCH[2]}]"
            case "$host" in
                '*') kind=dual ;; '[::]') kind=v6only ;; '0.0.0.0') kind=v4any ;;
                \[*) kind=v6addr ;; *) kind=v4addr ;;
            esac
            printf '%s %s %s %s %s %s %s\n' "$label" "$uid" "$kind" "$host" "${dev:--}" "$port" "$proc"
        done < <(ss_in "$pid")
    done < <(netns_list)
}

cmd_check() {
    [[ $# -eq 0 ]] || die "check takes no options"
    local ks o needs=0 at_risk="" n=0 port
    step "Kernel"
    [[ -n "$KERNEL_RELEASE" ]] || die "cannot read the kernel release"
    o="$(kernel_origin "$KERNEL_RELEASE" "$KERNEL_VERSION_STRING")"
    inf "running kernel: $KERNEL_RELEASE"
    kernel_state; ks=$?
    case $ks in
        0) ok "this kernel carries the fix for $CVE" ;;
        4) ok "this kernel is older than the shortcut that brought the bug (4.11)" ;;
        1) caution "$CVE is not fixed in this kernel"; needs=1 ;;
        2) caution "cannot tell from the version whether this kernel has the fix: install the kernel update that lists $CVE and reboot"; needs=1 ;;
    esac
    [[ "$o" == rhel\ * && $ks -eq 2 ]] && inf "Red Hat had fixed RHEL 8.4 to 10.3 by Dec. 22; a stream this tool does not list is judged by the kernel changelog"
    step "Services that can be taken over"
    if [[ -z "${SS_OUTPUT:-}" ]] && ! command -v ss >/dev/null 2>&1; then
        caution "ss not found: cannot list listeners"
    else
        # IPv4 listeners on a port that has no IPv6 or dual-stack listener
        while read -r port; do
            [[ -n "$port" ]] || continue
            n=$((n + 1)); at_risk+="${at_risk:+, }$port"
        done < <(listeners | awk '{k = ($1 == "host" ? "" : $1 ":") $6} $3 ~ /^v4/ {v4[k]=1} $3 ~ /^(dual|v6)/ {v6[k]=1} END {for (p in v4) if (!(p in v6)) print p}' | sort -t: -k2n)
        if [[ $n -gt 0 ]]; then inf "${n} TCP port(s) listen on IPv4 only: ${at_risk}"; else ok "no TCP port listens on IPv4 only"; fi
    fi
    echo; echo "===== Verdict ====="
    if [[ $needs -eq 1 && $n -gt 0 ]]; then
        bad "$CVE: exposed. Any local user can take over the IPv4-only services above and receive their connections. Update the kernel and reboot; run '$SCRIPT_NAME hunt' to see whether it happened"
        return 1
    elif [[ $needs -eq 1 ]]; then
        caution "$CVE: this kernel needs the update; no IPv4-only listener is at risk right now"
        return 1
    fi
    ok "$CVE: nothing to do"; return 0
}

cmd_hunt() {
    [[ $# -eq 0 ]] || die "hunt takes no options"
    local found=0 shared=0 line
    step "Listeners of one port held by different users"
    [[ $EUID -eq 0 || -n "${SS_OUTPUT:-}" ]] || caution "not running as root: process names of other users are hidden"
    if [[ -z "${SS_OUTPUT:-}" ]] && ! command -v ss >/dev/null 2>&1; then die "ss not found"; fi
    while IFS= read -r line; do
        case "$line" in
            HIJACK*) found=$((found + 1)); bad "${line#HIJACK }" ;;
            SHARED*) shared=$((shared + 1)); caution "${line#SHARED }" ;;
        esac
    done < <(listeners | awk '
        { k = ($1 == "host" ? "" : $1 " ") $6; n[k]++; u[k, n[k]] = $2; t[k, n[k]] = $3; d[k, n[k]] = $5; p[k, n[k]] = $7; h[k, n[k]] = $4 }
        END {
            for (k in n) {
                uids = ""; hij = 0; desc = ""
                for (i = 1; i <= n[k]; i++) {
                    desc = desc (i > 1 ? "; " : "") "uid " u[k, i] " " p[k, i] " on " h[k, i] (d[k, i] != "-" ? "%" d[k, i] : "")
                    if (index(" " uids " ", " " u[k, i] " ") == 0) uids = uids " " u[k, i]
                    for (j = 1; j <= n[k]; j++)
                        if (u[k, i] != u[k, j] && t[k, i] ~ /^v4/ && (t[k, j] == "dual" || d[k, j] != "-")) hij = 1
                }
                if (split(uids, x, " ") < 2) continue
                if (hij) print "HIJACK port " k ": an IPv4 service and a dual-stack or interface-bound listener of another user (" desc ")"
                else print "SHARED port " k ": listeners of different users (" desc ")"
            }
        }')
    echo; echo "===== Verdict ====="
    if [[ $found -gt 0 ]]; then
        bad "$CVE: ${found} port(s) show the takeover shape. Stop the other user's processes, find how they got there, and update the kernel"
        return 1
    elif [[ $shared -gt 0 ]]; then
        caution "${shared} port(s) are shared between users: confirm each is intended"
        return 1
    fi
    ok "no port is shared between users"; return 0
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "Linux kernel TCP port hijack through a bind shortcut ($CVE)"
    case "$CMD" in
        check) cmd_check "$@" ;;
        hunt) cmd_hunt "$@" ;;
        *) die "Unknown command: ${CMD} (check|hunt|version)" ;;
    esac
}
main "$@"; exit
# Assisted-by: Claude Opus 5.5
