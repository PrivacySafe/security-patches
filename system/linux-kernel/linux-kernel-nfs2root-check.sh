#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# NFS2ROOT: Linux kernel NFS server pre-auth remote root: check, hunt, mitigate  (v1)
# CVE-2026-99362
# Published Nov. 20, 2026 with fixes; write-up by OpenSec on Nov. 25.
# A heap overflow in the kernel NFS server (nfsd): an NFSv4.1 client shrinks its
# session reply cache to zero, then makes the server copy an 80-byte reply into
# it, 61 bytes past the end of a kernel heap object, 40 of them chosen by the
# client. OpenSec chained it to a root shell from one unauthenticated TCP
# connection to port 2049; its exploit stays private, and no attacks are
# reported. Not on CISA's KEV list. Severity: kernel CNA 9.8, Red Hat Critical
# (9.4), Ubuntu Critical. Introduced in Linux 3.16 (2014), commit 47ee52986472.
#
# Exposed only if all four hold: an unfixed kernel; the kernel NFS server
# (nfsd) running; NFSv4.1 or 4.2 enabled (the default); port 2049 reachable
# from hosts that are not trusted. Machines that do not serve NFS are not.
#
# Fixed upstream in 5.10.275, 5.15.226, 6.1.193, 6.6.163, 6.12.117, 6.18.61,
# 7.3.2 and 7.4-rc1. Distribution builds known fixed (Nov. 28, 2026):
# Debian 13 6.12.117-1, Debian 12 6.1.192-3 (linux-6.12 6.12.117-1~deb12u1).
# Red Hat, first fixed build per stream (advisories of Nov. 26 to
# Dec. 2, 2026): RHEL 7 3.10.0-1160.172.1; 8.4 4.18.0-305.222.1; 8.6
# 4.18.0-372.230.1; 8.8 4.18.0-477.182.1; 8.10 4.18.0-553.190.1; 9.2
# 5.14.0-284.206.1; 9.4 5.14.0-427.166.1; 9.6 5.14.0-570.161.1; 9.8
# 5.14.0-687.69.2; 9.9 5.14.0-741.29.1; 10.0 6.12.0-55.121.1; 10.2
# 6.12.0-211.78.1; 10.3 6.12.0-264.22.1. On RHEL 9.9, a live patch also fixes
# 5.14.0-741.27.1 without a reboot (kpatch-patch-5_14_0-741_27_1 1-1.el9_9,
# RHSA-2026:110569 of Dec. 8, 2026): the running kernel counts as fixed when
# that patch is installed, names the CVE and is loaded. RHEL 6 has no fix. Ubuntu lists its
# kernels as vulnerable with fixes in progress. Any other distribution kernel
# counts as fixed when its changelog names CVE-2026-99362.
#
# Usage:
#   linux-kernel-nfs2root-check.sh check     # read-only: kernel, nfsd, NFS versions, port 2049
#   linux-kernel-nfs2root-check.sh hunt      # read-only: kernel log signs of attempts
#   linux-kernel-nfs2root-check.sh mitigate [--dry-run] [--restart]   # turn off NFSv4.1 and 4.2 in nfs.conf
#   linux-kernel-nfs2root-check.sh rollback [--dry-run] [--restart]   # turn them back on
#   linux-kernel-nfs2root-check.sh version
#   linux-kernel-nfs2root-check.sh --help
#
# Exit codes: check: 0 nothing to do, 1 exposed or needs an update, 2 could not
# check. hunt: 0 nothing found, 1 signs found, 2 could not check.
#
# Until you can update and reboot: firewall TCP 2049 so only trusted hosts reach
# it (IPv4 and IPv6); or set vers4.1=n and vers4.2=n under [nfsd] in
# /etc/nfs.conf and restart nfs-server (this turns off pNFS and some 4.2
# features); or, if the machine does not share files, stop and disable
# nfs-server. Each attempt leaves a kernel warning from nfsd4_check_resp_size.
#
# mitigate does the second of these: under [nfsd] in /etc/nfs.conf it sets
# vers4.1=n and vers4.2=n between two marker comments, and comments out (with a
# marker) any vers4.1 or vers4.2 line already there; with no [nfsd] section it
# adds one inside the markers.
# The file is copied to STATE_DIR first. NFSv3 and NFSv4.0 keep working;
# clients that mount with vers=4.1 or 4.2 must move to 4.0 or 3, and pNFS stops.
# The change takes effect when nfs-server restarts: --restart does it (NFSv4
# clients lose their open state and locks and must recover them, so pick a
# quiet moment) and then reads /proc/fs/nfsd/versions to confirm. rollback
# removes the marked lines and restores the ones it commented out. On systems
# without /etc/nfs.conf (older nfs-utils, which read /etc/sysconfig/nfs),
# mitigate stops and names the setting to change instead (add
# "-N 4.1 -N 4.2" to RPCNFSDARGS).
#
# Environment (mainly for tests): KERNEL_RELEASE, KERNEL_CHANGELOG, OS_RELEASE_FILE,
# PROC_MODULES (/proc/modules), PROC_NFSD (/proc/fs/nfsd), PROC_NET_TCP
# (/proc/net/tcp and tcp6), KERNEL_LOG_FILES, LIVEPATCH_DIR (/sys/kernel/livepatch),
# NFS_CONF (/etc/nfs.conf), STATE_DIR, PSF_LOCK_WAIT.
#
# Sources: OpenSec write-up (opensec.in/blog/nfs2root-cve-2026-99362); CVE record;
# Red Hat CVE page, CVE data, and advisories (to Dec. 11, 2026); Debian
# security tracker; Ubuntu CVE page.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/system/linux-kernel/
# =============================================================================
set -uo pipefail
NFS_CONF="${NFS_CONF:-/etc/nfs.conf}"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/linux-kernel-nfs2root}"
SELF="$0"
SCRIPT_NAME="linux-kernel-nfs2root-check.sh"
SCRIPT_VERSION="1.2.0"
SCRIPT_DATE="2026-12-20"
CVE="CVE-2026-99362"
KERNEL_RELEASE="${KERNEL_RELEASE:-$(uname -r 2>/dev/null)}"
OS_RELEASE_FILE="${OS_RELEASE_FILE:-/etc/os-release}"
PROC_MODULES="${PROC_MODULES:-/proc/modules}"
PROC_NFSD="${PROC_NFSD:-/proc/fs/nfsd}"
PROC_NET_TCP="${PROC_NET_TCP:-/proc/net/tcp /proc/net/tcp6}"
LIVEPATCH_DIR="${LIVEPATCH_DIR:-/sys/kernel/livepatch}"
RH_FIXED="el7:3.10.0-1160.172.1 el8_4:4.18.0-305.222.1 el8_6:4.18.0-372.230.1 el8_8:4.18.0-477.182.1 el8_10:4.18.0-553.190.1 el9_2:5.14.0-284.206.1 el9_4:5.14.0-427.166.1 el9_6:5.14.0-570.161.1 el9_8:5.14.0-687.69.2 el9_9:5.14.0-741.29.1 el10_0:6.12.0-55.121.1 el10_2:6.12.0-211.78.1 el10_3:6.12.0-264.22.1"
RH_NOFIX="6"
KERNEL_LOG_FILES="${KERNEL_LOG_FILES:-/var/log/kern.log /var/log/kern.log.1 /var/log/messages /var/log/messages.1 /var/log/syslog /var/log/syslog.1}"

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

# the upstream release a kernel string carries: 6.12.117 from 6.12.117-1-amd64 or 6.12.0-211.78.1.el10_2
upstream_of() { echo "$1" | sed -E 's/^([0-9]+\.[0-9]+(\.[0-9]+)?).*/\1/'; }

# 0 fixed by upstream release, 1 below the fix for its branch, 2 branch not judged by number
upstream_fixed() {
    local v="$1" br fix
    br="$(echo "$v" | cut -d. -f1-2)"
    case "$br" in
        5.10) fix=5.10.275 ;; 5.15) fix=5.15.226 ;; 6.1) fix=6.1.193 ;; 6.6) fix=6.6.163 ;;
        6.12) fix=6.12.117 ;; 6.18) fix=6.18.61 ;; 7.3) fix=7.3.2 ;;
        *) if ver_lt "$v" 3.16; then return 0; fi
           if ! ver_lt "$v" 7.4; then return 0; fi
           return 2 ;;
    esac
    [[ "$v" == "$br" ]] && v="$br.0"
    ver_lt "$v" "$fix" && return 1
    return 0
}

changelog_names_cve() {
    local f
    for f in ${KERNEL_CHANGELOG:-/usr/share/doc/linux-image-${KERNEL_RELEASE}/changelog.Debian.gz /usr/share/doc/linux-image-${KERNEL_RELEASE%-*}/changelog.Debian.gz}; do
        [[ -r "$f" ]] && read_log "$f" | grep -q "$CVE" && return 0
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

# Red Hat live patches (kpatch): the package for this kernel build, kpatch-patch-5_14_0-741_27_1 for
# 5.14.0-741.27.1.el9_9, fixes it when its changelog names the CVE and its module is loaded.
# 0 installed, names the CVE and loaded; 3 installed and names the CVE but not loaded; 1 otherwise
kpatch_state() {
    local base="${KERNEL_RELEASE%%.el[0-9]*}" pkg mod d
    [[ "$KERNEL_RELEASE" =~ \.el[0-9] ]] || return 1
    pkg="kpatch-patch-${base//./_}"; mod="kpatch_${base//[.-]/_}"
    command -v rpm >/dev/null 2>&1 || return 1
    rpm -q "$pkg" >/dev/null 2>&1 || return 1
    rpm -q --changelog "$pkg" 2>/dev/null | grep -q "$CVE" || return 1
    for d in "$LIVEPATCH_DIR/$mod"*; do
        [[ -r "$d/enabled" ]] && [[ "$(cat "$d/enabled" 2>/dev/null)" == 1 ]] && { KPATCH_PKG="$(rpm -q "$pkg" 2>/dev/null | tail -n1)"; return 0; }
    done
    KPATCH_PKG="$(rpm -q "$pkg" 2>/dev/null | tail -n1)"; return 3
}

nfsd_loaded()   { [[ -d "$PROC_NFSD" && -r "$PROC_NFSD/versions" ]] || grep -qE '^nfsd ' "$PROC_MODULES" 2>/dev/null; }
v41_enabled()   { [[ -r "$PROC_NFSD/versions" ]] && grep -qE '\+4\.(1|2)' "$PROC_NFSD/versions"; }
# listeners on port 2049 (hex 0801), state 0A (LISTEN), reported as addresses
nfs_listeners() {
    local f
    for f in $PROC_NET_TCP; do
        [[ -r "$f" ]] || continue
        awk 'NR>1 && $4=="0A" { split($2,a,":"); if (a[2]=="0801") print a[1] }' "$f"
    done
}
non_loopback() { grep -vE '^(0100007F|00000000000000000000000001000000)$'; }

cmd_check() {
    [[ $# -eq 0 ]] || die "check takes no options"
    local rc=0 ks exposed=0 issues=0
    step "Kernel"
    [[ -n "$KERNEL_RELEASE" ]] || die "cannot read the kernel release"
    inf "running kernel: $KERNEL_RELEASE (upstream $(upstream_of "$KERNEL_RELEASE"))"
    kernel_state; ks=$?
    if [[ $ks -ne 0 ]]; then
        KPATCH_PKG=""; kpatch_state; case $? in
            0) ok "a live patch fixes $CVE in the running kernel: $KPATCH_PKG is loaded. Boot a fixed kernel at the next reboot window, or keep the live patch loaded"; ks=0; LIVE=1 ;;
            3) caution "$KPATCH_PKG fixes $CVE but is not loaded: run kpatch load, or reboot (kpatch loads it at boot)" ;;
        esac
    fi
    case $ks in
        0) [[ "${LIVE:-0}" == 1 ]] || ok "this kernel carries the fix for $CVE" ;;
        1) caution "$CVE is not fixed in this kernel"; issues=1 ;;
        2) caution "cannot tell from the version whether this kernel has the fix: install the kernel update that lists $CVE and reboot"; issues=1 ;;
    esac
    step "Exposure"
    if nfsd_loaded; then caution "the kernel NFS server (nfsd) is loaded"; exposed=$((exposed+1)); else ok "the kernel NFS server (nfsd) is not loaded"; fi
    if v41_enabled; then caution "NFSv4.1 or 4.2 is on ($(tr '\n' ' ' < "$PROC_NFSD/versions"))"; exposed=$((exposed+1)); elif nfsd_loaded; then ok "NFSv4.1 and 4.2 are off"; fi
    local l; l="$(nfs_listeners | sort -u | non_loopback)"
    if [[ -n "$l" ]]; then caution "port 2049 listens on an address other than loopback (allow only trusted hosts in the firewall)"; exposed=$((exposed+1)); else ok "nothing listens on port 2049 beyond loopback"; fi
    echo; echo "===== Verdict ====="
    if [[ $issues -eq 1 && $exposed -eq 3 ]]; then
        bad "$CVE: exposed. Update the kernel and reboot; until then firewall TCP 2049 to trusted hosts, or turn off NFSv4.1 and 4.2 ($SCRIPT_NAME mitigate --dry-run, then mitigate --restart)"
        rc=1
    elif [[ $issues -eq 1 ]]; then
        caution "$CVE: this kernel needs the update, though this host does not serve NFSv4.1 or later to the network now. Update at the next reboot window"
        rc=1
    else
        ok "$CVE: nothing to do"
    fi
    return $rc
}

cmd_hunt() {
    [[ $# -eq 0 ]] || die "hunt takes no options"
    local f hits=0 n read_any=0
    step "Kernel log: nfsd4_check_resp_size warnings and nfsd crashes"
    for f in $KERNEL_LOG_FILES; do
        [[ -r "$f" ]] || continue; read_any=1
        n="$(read_log "$f" | grep -cE 'nfsd4_check_resp_size|(nfsd4_|svc_|call_usermodehelper)[A-Za-z_]*\+0x' )"
        if [[ "${n:-0}" -gt 0 ]]; then bad "$f: $n line(s) naming nfsd4_check_resp_size or nfsd4_, svc_ or call_usermodehelper frames"; hits=$((hits+n)); fi
    done
    [[ $read_any -eq 1 ]] || { caution "no kernel log could be read (try as root, or journalctl -k)"; echo; echo "===== Verdict ====="; echo "[?] Could not check: no kernel log was readable."; return 2; }
    echo; echo "===== Verdict ====="
    if [[ $hits -gt 0 ]]; then bad "$hits sign(s) of attempts: every attempt leaves an nfsd4_check_resp_size warning. Look for shells started by kernel workers and bursts of short NFSv4.1 sessions from one address"; return 1; fi
    ok "no signs in the kernel logs read (the attack is valid NFS, so the network shows no signature)"; return 0
}


# ---------- mitigate and rollback ----------
NFS_BEGIN="# >>> psf-nfs2root (linux-kernel-nfs2root-check.sh mitigate; rollback removes this block)"
NFS_END="# <<< psf-nfs2root"
NFS_CMT="#psf-nfs2root: "      # starts every line mitigate commented out
read -r -d '' NFS_AWK <<'AWKEOF'
# adds vers4.1=n and vers4.2=n, between marker comments, right under [nfsd]; comments out the
# vers4.1 and vers4.2 lines already there
function add() { print b; print "vers4.1=n"; print "vers4.2=n"; print e; done = 1 }
/^[[:space:]]*\[/ { in_nfsd = ($0 ~ /^[[:space:]]*\[[[:space:]]*nfsd[[:space:]]*\]/); print; if (in_nfsd && !done) add(); next }
in_nfsd && $0 ~ /^[[:space:]]*vers4\.[12][[:space:]]*=/ { print c $0; next }
{ print }
END { if (!done) { print b; print "[nfsd]"; print "vers4.1=n"; print "vers4.2=n"; print e } }
AWKEOF
nfs_marked() { grep -qxF "$NFS_BEGIN" "$NFS_CONF" 2>/dev/null; }
nfs_unit() { local u; for u in nfs-server nfs-kernel-server; do systemctl list-unit-files "${u}.service" 2>/dev/null | grep -q "^${u}\.service" && { echo "$u"; return 0; }; done; return 1; }
nfs_restart() {   # dry -> restarts the NFS server and shows what the kernel serves now
    local u
    have systemctl || { caution "no systemctl: restart the NFS server yourself"; return 1; }
    u="$(nfs_unit)" || { caution "no nfs-server or nfs-kernel-server unit found: restart the NFS server yourself"; return 1; }
    if [[ "$1" -eq 1 ]]; then echo "  would run: systemctl restart $u"; return 0; fi
    systemctl restart "$u" || { bad "systemctl restart $u failed: look at journalctl -u $u"; return 1; }
    ok "restarted $u"
    [[ -r "$PROC_NFSD/versions" ]] && inf "the kernel now serves: $(tr '\n' ' ' < "$PROC_NFSD/versions")"
    return 0
}
cmd_mitigate() {
    local dry=0 restart=0 tmp stamp
    while [[ $# -gt 0 ]]; do
        case "$1" in --dry-run) dry=1 ;; --restart) restart=1 ;; *) die "Unknown mitigate option: $1 (--dry-run --restart)" ;; esac
        shift
    done
    [[ $dry -eq 1 ]] || need_root "mitigate changes the host"
    step "Turn off NFSv4.1 and 4.2 in $NFS_CONF"
    if [[ ! -f "$NFS_CONF" ]]; then
        if [[ -f /etc/sysconfig/nfs ]]; then
            caution "no $NFS_CONF: this nfs-utils reads /etc/sysconfig/nfs. Add -N 4.1 -N 4.2 to RPCNFSDARGS there, then restart nfs-server"; return 1
        fi
        nfsd_loaded || { ok "no NFS server here: nothing to turn off"; return 0; }
        inf "no $NFS_CONF yet: it will be created with an [nfsd] section"
    fi
    if nfs_marked; then ok "$NFS_CONF already has the setting from this tool"
    else
        tmp="$(mktemp)" || die "cannot make a temporary file"
        { [[ -f "$NFS_CONF" ]] && cat -- "$NFS_CONF"; } | awk -v b="$NFS_BEGIN" -v e="$NFS_END" -v c="$NFS_CMT" "$NFS_AWK" >"$tmp"
        if [[ $dry -eq 1 ]]; then
            echo "  would change $NFS_CONF:"; diff -u "${NFS_CONF}" "$tmp" 2>/dev/null | sed -n '3,$p' | sed 's/^/      /'
            [[ -f "$NFS_CONF" ]] || sed 's/^/      + /' "$tmp"
            rm -f "$tmp"
        else
            mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR" || die "cannot create $STATE_DIR"
            stamp="$(date -u +%Y%m%dT%H%M%SZ)"
            if [[ -f "$NFS_CONF" ]]; then cp -p -- "$NFS_CONF" "$STATE_DIR/nfs.conf.$stamp" || die "cannot copy $NFS_CONF"; else : >"$STATE_DIR/nfs.conf.created"; fi
            cat "$tmp" >"$NFS_CONF" || die "cannot write $NFS_CONF"; rm -f "$tmp"
            chmod 644 "$NFS_CONF"
            ok "set vers4.1=n and vers4.2=n under [nfsd] (copy: $STATE_DIR)"
        fi
    fi
    echo; echo "===== Verdict ====="
    if [[ $restart -eq 1 ]]; then
        nfs_restart "$dry" || return 1
        [[ $dry -eq 1 ]] && { echo "[i] Dry run: nothing was changed."; return 0; }
        if v41_enabled; then bad "the kernel still serves NFSv4.1 or 4.2 after the restart: look at $NFS_CONF (another [nfsd] section or a file in /etc/nfs.conf.d may win)"; return 1; fi
        ok "NFSv4.1 and 4.2 are off. Undo with: $SCRIPT_NAME rollback --restart. Update the kernel and reboot: that is the fix"
        return 0
    fi
    [[ $dry -eq 1 ]] && { echo "[i] Dry run: nothing was changed."; return 0; }
    caution "not in effect until the NFS server restarts (NFSv4 clients then recover their state): run again with --restart, or restart nfs-server yourself"
    return 1
}
cmd_rollback() {
    local dry=0 restart=0 tmp
    while [[ $# -gt 0 ]]; do
        case "$1" in --dry-run) dry=1 ;; --restart) restart=1 ;; *) die "Unknown rollback option: $1 (--dry-run --restart)" ;; esac
        shift
    done
    step "Turn NFSv4.1 and 4.2 back on"
    nfs_marked || { ok "$NFS_CONF has nothing from this tool"; return 0; }
    [[ $dry -eq 1 ]] || need_root "rollback changes the host"
    tmp="$(mktemp)" || die "cannot make a temporary file"
    awk -v b="$NFS_BEGIN" -v e="$NFS_END" '$0==b {s=1; next} s { if ($0==e) s=0; next } { print }' "$NFS_CONF" | sed "s/^${NFS_CMT}//" >"$tmp"
    if [[ $dry -eq 1 ]]; then echo "  would change $NFS_CONF:"; diff -u "$NFS_CONF" "$tmp" | sed -n '3,$p' | sed 's/^/      /'; rm -f "$tmp"
    else
        mkdir -p "$STATE_DIR" && cp -p -- "$NFS_CONF" "$STATE_DIR/nfs.conf.before-rollback.$(date -u +%Y%m%dT%H%M%SZ)"
        if [[ -f "$STATE_DIR/nfs.conf.created" ]] && ! grep -qvE '^[[:space:]]*$' "$tmp"; then rm -f -- "$NFS_CONF" "$STATE_DIR/nfs.conf.created"; ok "removed $NFS_CONF, which mitigate had created"
        else cat "$tmp" >"$NFS_CONF"; ok "removed the marked lines and restored the commented ones in $NFS_CONF"; fi
        rm -f "$tmp"
    fi
    if [[ $restart -eq 1 ]]; then nfs_restart "$dry"; else [[ $dry -eq 1 ]] || caution "restart the NFS server (or use --restart) for it to take effect"; fi
    return 0
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "NFS2ROOT: Linux kernel NFS server pre-auth remote root ($CVE)"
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
