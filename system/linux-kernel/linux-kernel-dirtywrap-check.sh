#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# Dirty Wrap: Linux kernel TLS (kTLS) local root: check, hunt, mitigate  (v1)
# CVE-2026-145930
# Published Dec. 16, 2026. In the kernel's TLS module (tls), a send() after a
# splice() can wrap around the record's scatter list and write into the page
# cache of a file the caller can only read. Any local user can change the
# in-memory copy of a program that runs as root (su, for one) and become root
# in under a second; the researcher's exploit is public and ran on stock
# Ubuntu, Debian, RHEL, SLES, Amazon Linux and Fedora images, with SELinux
# enforcing, and, he reports, from a default Docker container on a host that
# already had the module loaded. Nothing is written to disk: file integrity
# tools that compare stored files see nothing, and a reboot or dropping the
# page cache restores the original. CVSS 7.8 (Red Hat and SUSE, Important). No attacks reported;
# not on CISA's KEV list (as of Dec. 17).
#
#   Affected: every kernel from 4.20 (2018), and RHEL 8's 4.18 kernel, which
#   carries the code as a backport. RHEL 6 and 7 and SLES 12 SP5 are not.
#   Fixed: 6.1.195, 6.6.165, 6.12.122, 6.18.68 and 7.3.9 (Dec. 14), 7.4-rc6.
#   The 5.4, 5.10 and 5.15 lines are past their end and get no upstream fix.
#   Distributions: Debian 12 6.1.195-1 (DLA-4991-1) and Debian 13 6.12.122-1
#   fixed; Fedora 44 and 45 built 7.3.9; Red Hat fixed RHEL 8.4 to 10.3 on
#   Dec. 21 and 22 (the first fixed build of each stream is in RH_FIXED below,
#   from Red Hat's advisory list of Dec. 24), with live patches on Dec. 23.
#   Ubuntu, SUSE, Amazon Linux and the RHEL rebuilds had no fixed kernel on
#   Dec. 20. Any distribution kernel counts as fixed when
#   its changelog names CVE-2026-145930.
#
# Exposed only if the kernel is unfixed and the tls module is loaded or can be
# loaded: an ordinary user can usually get it loaded through a user namespace,
# and, the researcher says, Ubuntu 22.04 and 24.04 and SLES 16.1 on AWS load it
# on their own. A kernel built without it, or with it blocked, is not exposed.
#
# Usage:
#   linux-kernel-dirtywrap-check.sh check                   # read-only: kernel, tls module, exposure
#   linux-kernel-dirtywrap-check.sh hunt                    # read-only: compare the cached copy of setuid
#                                                           #   programs and login files with the disk
#   linux-kernel-dirtywrap-check.sh mitigate [--dry-run] [--force]
#                                   # block the tls module (install tls /bin/false) and unload it
#   linux-kernel-dirtywrap-check.sh rollback                # remove the block, once a fixed kernel runs
#   linux-kernel-dirtywrap-check.sh version | --help
#
# Exit codes: 0 nothing to do, 1 exposed, a finding, or needs an update, 2 could not check.
#
# mitigate refuses, unless --force, on a host with bonded interfaces (where
# bonding depends on tls, tls cannot be removed without bonding, and the bonded
# interfaces go down and stay down; AlmaLinux advises patching instead) and on a host where something is using kernel TLS now
# (web servers set up for kTLS, NFS over TLS). Patch those hosts instead.
# A plain "blacklist tls" line is not enough: it does not stop loads on demand.
#
# hunt reads each file twice: once through the page cache, as every program
# sees it, and once from disk with O_DIRECT (dd iflag=direct), which bypasses
# the cache. A difference means the copy in memory was changed without being
# written: Dirty Wrap, or Dirty Pipe and its relatives. Copy the file to keep
# the evidence, then reboot (or, as root, echo 3 > /proc/sys/vm/drop_caches).
# Filesystems without O_DIRECT (tmpfs, some ZFS) are reported as not compared.
#
# Environment (mainly for tests): KERNEL_RELEASE, KERNEL_VERSION_STRING,
# KERNEL_CHANGELOG, PROC_MODULES, MODULES_DIR (/lib/modules/RELEASE),
# MODPROBE_DIRS, TLS_STAT, BONDING_DIR (/proc/net/bonding), HUNT_FILES (extra
# files to compare, space-separated), PSF_MODPROBE_CONF.
#
# Sources: Linux kernel CVE announcement (Dec. 16); the researcher's write-up
# (agus.red/DirtyWrap); ThreatDefence's patching and hunting notes (Dec. 17);
# Red Hat's CVE page and advisory list; Debian's tracker.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/system/linux-kernel/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="linux-kernel-dirtywrap-check.sh"
SCRIPT_VERSION="1.1.0"
SCRIPT_DATE="2026-12-26"
# the first fixed kernel of each RHEL stream (RHSA-2026:120187, 120680, 121034, 121297, 121298, 121391,
# 121392, 121393, 121397, 121398, 121403, 121454)
RH_FIXED="el8_4:4.18.0-305.229.1 el8_6:4.18.0-372.236.1 el8_8:4.18.0-477.190.1 el8_10:4.18.0-553.201.1 el9_2:5.14.0-284.213.1 el9_4:5.14.0-427.173.1 el9_6:5.14.0-570.169.1 el9_8:5.14.0-687.78.1 el9_9:5.14.0-741.38.1 el10_0:6.12.0-55.129.1 el10_2:6.12.0-211.86.1 el10_3:6.12.0-264.29.1"
CVE="CVE-2026-145930"
KERNEL_RELEASE="${KERNEL_RELEASE:-$(uname -r 2>/dev/null)}"
KERNEL_VERSION_STRING="${KERNEL_VERSION_STRING:-$(uname -v 2>/dev/null)}"
PROC_MODULES="${PROC_MODULES:-/proc/modules}"
MODULES_DIR="${MODULES_DIR:-/lib/modules/${KERNEL_RELEASE}}"
MODPROBE_DIRS="${MODPROBE_DIRS:-/etc/modprobe.d /run/modprobe.d /usr/local/lib/modprobe.d /usr/lib/modprobe.d /lib/modprobe.d}"
TLS_STAT="${TLS_STAT:-/proc/net/tls_stat}"
BONDING_DIR="${BONDING_DIR:-/proc/net/bonding}"
CONF="${PSF_MODPROBE_CONF:-/etc/modprobe.d/psf-dirtywrap.conf}"
MARK="# PrivacySafe Security Patches: linux-kernel-dirtywrap-check.sh mitigate (CVE-2026-145930)"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/linux-kernel-dirtywrap-check}"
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

have()    { command -v "$1" >/dev/null 2>&1; }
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
tool() {   # the first root-safe copy of a program in the usual places
    local n="$1" p
    for p in "/usr/sbin/$n" "/sbin/$n" "/usr/bin/$n" "/bin/$n"; do root_safe "$p" && { echo "$p"; return 0; }; done
    return 1
}

# lock_for_change CMDS ARGS...: when a command that changes this host is asked for, and it is not a dry run,
# take a lock so that two runs cannot change the host at the same time.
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

# ---------- kernel ----------
# origin: "stable X.Y.Z", "debian X.Y.Z", "rhel elN TAG BASE", or "vendor"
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
    local f r pkg
    for f in ${KERNEL_CHANGELOG:-/usr/share/doc/linux-image-${KERNEL_RELEASE}/changelog.Debian.gz /usr/share/doc/linux-image-${KERNEL_RELEASE%-*}/changelog.Debian.gz /usr/share/doc/linux-modules-${KERNEL_RELEASE}/changelog.Debian.gz}; do
        [[ -r "$f" ]] && read_log "$f" | grep -q "$CVE" && return 0
    done
    [[ -n "${KERNEL_CHANGELOG:-}" ]] && return 1
    for r in /usr/bin/rpm /bin/rpm; do
        if root_safe "$r"; then
            pkg="$("$r" -qf "$MODULES_DIR" 2>/dev/null | head -n1)"
            for p in "$pkg" "kernel-core-${KERNEL_RELEASE}" "kernel-${KERNEL_RELEASE}"; do
                [[ -n "$p" ]] && "$r" -q --changelog "$p" 2>/dev/null | grep -q "$CVE" && return 0
            done
            return 1
        fi
    done
    return 1
}

# upstream fix by branch: 0 fixed or not affected, 1 affected, 3 branch with no upstream fix (affected unless
# the vendor backported it), 4 not affected (before 4.20)
upstream_state() {
    local v="$1" rel="$2" br fix
    if [[ "$rel" =~ ^7\.4(\.0)?-rc([0-9]+) ]]; then [[ "${BASH_REMATCH[2]}" -ge 6 ]] && return 0; return 1; fi
    ver_lt "$v" 4.20 && return 4
    br="$(echo "$v" | cut -d. -f1-2)"
    case "$br" in
        6.1) fix=6.1.195 ;; 6.6) fix=6.6.165 ;; 6.12) fix=6.12.122 ;; 6.18) fix=6.18.68 ;; 7.3) fix=7.3.9 ;;
        *) ver_lt "$v" 7.4 || return 0; return 3 ;;
    esac
    [[ "$v" == "$br" ]] && v="$br.0"
    ver_lt "$v" "$fix" && return 1
    return 0
}

# 0 fixed, 1 not fixed, 2 cannot tell, 4 not affected
kernel_state() {
    local o kind up major tag base e
    o="$(kernel_origin "$KERNEL_RELEASE" "$KERNEL_VERSION_STRING")"; kind="${o%% *}"
    case "$kind" in
        stable|debian)
            up="${o#* }"
            changelog_names_cve && return 0
            upstream_state "$up" "$KERNEL_RELEASE"; case $? in 0) return 0 ;; 4) return 4 ;; 3) return 1 ;; *) return 1 ;; esac ;;
        rhel)
            major="$(cut -d' ' -f2 <<<"$o")"
            [[ "$major" == 6 || "$major" == 7 ]] && return 4
            changelog_names_cve && return 0
            tag="$(cut -d' ' -f3 <<<"$o")"; base="$(cut -d' ' -f4 <<<"$o")"
            for e in $RH_FIXED; do
                if [[ "${e%%:*}" == "$tag" ]]; then ver_lt "$base" "${e#*:}" && return 1; return 0; fi
            done
            return 1 ;;
        *)
            changelog_names_cve && return 0
            return 2 ;;
    esac
}

# ---------- the tls module ----------
tls_loaded()   { grep -q '^tls ' "$PROC_MODULES" 2>/dev/null; }
tls_holders()  { awk '$1 == "tls" {print $4}' "$PROC_MODULES" 2>/dev/null | tr ',' ' ' | sed 's/-//g; s/ *$//'; }
tls_builtin()  { grep -qE '(^|/)tls\.ko' "$MODULES_DIR/modules.builtin" 2>/dev/null; }
tls_available() { grep -qE '(^|/)net/tls/tls\.ko[^:]*:' "$MODULES_DIR/modules.dep" 2>/dev/null || compgen -G "$MODULES_DIR/kernel/net/tls/tls.ko*" >/dev/null; }
tls_blocked()  {
    local d
    for d in $MODPROBE_DIRS; do
        [[ -d "$d" ]] || continue
        grep -hsE '^[[:space:]]*install[[:space:]]+tls[[:space:]]+(/usr)?/bin/(false|true)([[:space:]]|$)' "$d"/*.conf >/dev/null 2>&1 && return 0
    done
    return 1
}
ktls_in_use() {   # 0 if any current kernel TLS session counter is above zero
    [[ -r "$TLS_STAT" ]] || return 1
    awk '$1 ~ /^TlsCurr/ && $2 > 0 {f=1} END {exit !f}' "$TLS_STAT"
}
bonding_present() {
    grep -q '^bonding ' "$PROC_MODULES" 2>/dev/null && return 0
    [[ -d "$BONDING_DIR" ]] && compgen -G "$BONDING_DIR/*" >/dev/null && return 0
    return 1
}
userns_note() {
    local m="" a
    [[ -r /proc/sys/user/max_user_namespaces && "$(cat /proc/sys/user/max_user_namespaces)" == 0 ]] && m="user namespaces are off (user.max_user_namespaces = 0)"
    [[ -z "$m" && -r /proc/sys/kernel/unprivileged_userns_clone && "$(cat /proc/sys/kernel/unprivileged_userns_clone)" == 0 ]] && m="unprivileged user namespaces are off (kernel.unprivileged_userns_clone = 0)"
    if [[ -z "$m" && -r /proc/sys/kernel/apparmor_restrict_unprivileged_userns ]]; then
        a="$(cat /proc/sys/kernel/apparmor_restrict_unprivileged_userns)"; [[ "$a" == 1 ]] && m="AppArmor restricts unprivileged user namespaces (this does not stop Ubuntu loading tls itself)"
    fi
    echo "${m:-unprivileged users can create user namespaces, the usual way to get tls loaded}"
}

# ---------- check ----------
cmd_check() {
    [[ $# -eq 0 ]] || die "check takes no options"
    local ks o exposed=0 needs=0 mod
    step "Kernel"
    [[ -n "$KERNEL_RELEASE" ]] || die "cannot read the kernel release"
    o="$(kernel_origin "$KERNEL_RELEASE" "$KERNEL_VERSION_STRING")"
    inf "running kernel: $KERNEL_RELEASE"
    case "${o%% *}" in
        stable) inf "follows the stable series: upstream ${o#* }" ;;
        debian) inf "Debian kernel: upstream ${o#* } (from uname -v)" ;;
        rhel)   inf "Red Hat Enterprise Linux $(cut -d' ' -f2 <<<"$o") kernel (or a rebuild)" ;;
        *)      inf "a vendor kernel that backports fixes; its release string does not say which" ;;
    esac
    kernel_state; ks=$?
    case $ks in
        0) ok "this kernel carries the fix for $CVE" ;;
        4) ok "this kernel is older than the change that brought the bug (4.20; RHEL 6 and 7 are not affected)" ;;
        1) caution "$CVE is not fixed in this kernel"; needs=1
           [[ "$o" == rhel\ * ]] && inf "Red Hat has fixed kernels for RHEL 8.4 to 10.3 (Dec. 21 and 22): sudo dnf upgrade kernel, then reboot. A kpatch live patch does not change the version read here: see kpatch list"
           [[ "$o" == stable\ 5.4* || "$o" == stable\ 5.10* || "$o" == stable\ 5.15* || "$o" == debian\ 5.10* ]] && inf "the 5.4, 5.10 and 5.15 lines get no upstream fix: use your distribution's patched kernel or move to a supported line" ;;
        2) caution "cannot tell from the version whether this kernel has the fix: install the kernel update that lists $CVE and reboot (Ubuntu, SUSE and Amazon Linux had none on Dec. 20)"; needs=1 ;;
    esac
    step "The tls module"
    if tls_builtin; then mod=builtin; caution "tls is built into this kernel: it cannot be blocked, only the kernel update helps"
    elif tls_loaded; then mod=loaded; [[ $needs -eq 1 ]] || inf "tls is loaded (this kernel is fixed)"; [[ $needs -eq 1 ]] && caution "tls is loaded now$( [[ -n "$(tls_holders)" ]] && echo " (used by: $(tls_holders))")"
    elif tls_blocked; then mod=blocked; ok "tls is blocked from loading (install tls /bin/false in modprobe.d)"
    elif tls_available; then mod=loadable
        if [[ $needs -eq 1 ]]; then caution "tls is not loaded but can be loaded on demand: $(userns_note)"; else inf "tls is not loaded; it can be loaded on demand"; fi
    else mod=absent; ok "this kernel has no tls module"; fi
    if tls_loaded && tls_blocked; then inf "a block is configured but tls is still loaded: unload it (modprobe -r tls) or reboot"; fi
    if ktls_in_use; then inf "something is using kernel TLS now ($TLS_STAT has open sessions): blocking tls would break it"; fi
    bonding_present && inf "bonded interfaces are in use: where bonding depends on tls, removing tls takes them down and they stay down. Patch this host instead"
    case "$mod" in builtin|loaded|loadable) exposed=1 ;; esac
    echo; echo "===== Verdict ====="
    if [[ $needs -eq 1 && $exposed -eq 1 ]]; then
        bad "$CVE: exposed. Any local user, or code in a container, can become root. Install the fixed kernel and reboot; until then run '$SCRIPT_NAME mitigate' (not on hosts with bonded interfaces), and run '$SCRIPT_NAME hunt'"
        return 1
    elif [[ $needs -eq 1 ]]; then
        caution "$CVE: this kernel needs the update, but tls is ${mod} now, so the flaw cannot be reached. Keep it that way until the fixed kernel runs"
        return 1
    fi
    ok "$CVE: nothing to do"; return 0
}

# ---------- hunt ----------
hunt_files() {
    local d f
    for d in /usr/bin /usr/sbin /bin /sbin /usr/lib /usr/libexec /usr/local/bin /usr/local/sbin; do
        [[ -d "$d" && ! -L "$d" ]] || continue
        find "$d" -xdev -type f \( -perm -4000 -o -perm -2000 \) -user root 2>/dev/null
    done
    for f in /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/sudoers /etc/sudoers.d/* /etc/pam.d/* /etc/ld.so.preload /etc/ld.so.cache /etc/crontab /etc/ssh/sshd_config; do
        [[ -f "$f" ]] && echo "$f"
    done
    for d in /lib/x86_64-linux-gnu/security /usr/lib/x86_64-linux-gnu/security /lib64/security /usr/lib64/security /lib/security /usr/lib/aarch64-linux-gnu/security; do
        [[ -d "$d" ]] && find "$d" -maxdepth 1 -type f -name 'pam_*.so' 2>/dev/null
    done
    for f in ${HUNT_FILES:-}; do [[ -f "$f" ]] && echo "$f"; done
}
cmd_hunt() {
    [[ $# -eq 0 ]] || die "hunt takes no options"
    local dd sha f a b n=0 diff=0 skip=0 noperm=0
    dd="$(tool dd)" || die "dd not found (or, as root, not owned by root)"
    sha="$(tool sha256sum)" || die "sha256sum not found (or, as root, not owned by root)"
    step "Page cache against disk"
    inf "each file is read through the page cache and again from disk with O_DIRECT; they must match"
    [[ $EUID -eq 0 ]] || caution "not running as root: files only root can read (shadow, sudoers) are skipped"
    while IFS= read -r f; do
        [[ -r "$f" ]] || { noperm=$((noperm + 1)); continue; }
        n=$((n + 1))
        a="$("$sha" -- "$f" 2>/dev/null)" || { noperm=$((noperm + 1)); n=$((n - 1)); continue; }
        a="${a%% *}"
        # pipefail: a failed O_DIRECT read (no O_DIRECT on this filesystem) fails the whole pipeline
        if ! b="$("$dd" if="$f" iflag=direct bs=4096 status=none 2>/dev/null | "$sha")"; then skip=$((skip + 1)); continue; fi
        b="${b%% *}"
        if [[ "$a" != "$b" ]]; then
            diff=$((diff + 1))
            bad "$f: the copy in memory differs from the file on disk (page cache sha256 ${a:0:16}..., disk ${b:0:16}...)"
        fi
    done < <(hunt_files | sort -u)
    inf "compared ${n} files$( [[ $skip -gt 0 ]] && echo "; ${skip} on filesystems without O_DIRECT not compared")$( [[ $noperm -gt 0 ]] && echo "; ${noperm} not readable")"
    step "The tls module"
    if tls_loaded && ! ktls_in_use; then
        caution "tls is loaded but no kernel TLS session is open: on a host that does not use kTLS, find what loaded it (an exploit loads it through a user namespace)"
    elif tls_loaded; then inf "tls is loaded and in use by kernel TLS sessions"
    else ok "tls is not loaded"; fi
    echo; echo "===== Verdict ====="
    if [[ $diff -gt 0 ]]; then
        bad "$CVE: ${diff} file(s) changed in memory only. Treat the host as compromised: copy the files listed above (cp keeps the altered copy) for evidence, then reboot or, as root, echo 3 > /proc/sys/vm/drop_caches. Then look for what ran as root"
        return 1
    fi
    ok "no file differs between memory and disk"; return 0
}

# ---------- mitigate / rollback ----------
cmd_mitigate() {
    local dry=0 force=0 a false_bin modprobe
    for a in "$@"; do case "$a" in --dry-run) dry=1 ;; --force) force=1 ;; *) die "mitigate: unknown option $a" ;; esac; done
    [[ $EUID -eq 0 || $dry -eq 1 ]] || die "mitigate needs root"
    step "Block the tls module"
    tls_builtin && die "tls is built into this kernel and cannot be blocked: install the fixed kernel"
    if bonding_present && [[ $force -eq 0 ]]; then
        die "bonded interfaces are in use: where bonding depends on tls, removing tls takes them down and they stay down. Patch this host instead (--force overrides)"
    fi
    if ktls_in_use && [[ $force -eq 0 ]]; then
        die "something is using kernel TLS now ($TLS_STAT): blocking tls would break it. Patch this host instead (--force overrides)"
    fi
    for false_bin in /bin/false /usr/bin/false; do [[ -x "$false_bin" ]] && break; done
    if [[ -f "$CONF" ]] && grep -qxF "$MARK" "$CONF"; then
        ok "$CONF is already in place"
    else
        [[ -e "$CONF" ]] && die "$CONF exists and was not written by this tool: look at it, then remove or rename it"
        if [[ $dry -eq 1 ]]; then inf "would write $CONF: install tls $false_bin"
        else
            printf '%s\n# Remove with "%s rollback" once a fixed kernel is running.\ninstall tls %s\n' "$MARK" "$SCRIPT_NAME" "$false_bin" > "$CONF" || die "could not write $CONF"
            chmod 644 "$CONF"; ok "wrote $CONF: install tls $false_bin"
        fi
    fi
    if tls_loaded; then
        if [[ -n "$(tls_holders)" && $force -eq 0 ]]; then
            caution "tls is loaded and used by $(tls_holders): not unloaded. It stays loaded until a reboot"
        elif [[ $dry -eq 1 ]]; then inf "would unload tls (modprobe -r tls)"
        else
            modprobe="$(tool modprobe)" || die "modprobe not found (or not owned by root)"
            if "$modprobe" -r tls 2>/dev/null; then ok "unloaded tls"; else caution "could not unload tls (something holds it): it stays loaded until a reboot"; fi
        fi
    fi
    [[ $dry -eq 1 ]] && return 0
    echo; echo "===== Verdict ====="
    if tls_loaded; then caution "tls is blocked for new loads but still loaded: reboot to close the exposure"; return 1; fi
    ok "tls is blocked and not loaded. Remove the block with '$SCRIPT_NAME rollback' once the fixed kernel runs"; return 0
}
cmd_rollback() {
    [[ $# -eq 0 ]] || die "rollback takes no options"
    [[ $EUID -eq 0 ]] || die "rollback needs root"
    step "Remove the tls block"
    if [[ -f "$CONF" ]] && grep -qxF "$MARK" "$CONF"; then
        rm -f -- "$CONF" && ok "removed $CONF: tls can load again"
    elif [[ -e "$CONF" ]]; then die "$CONF was not written by this tool: left alone"
    else inf "no block from this tool ($CONF) to remove"; fi
    local ks; kernel_state; ks=$?
    [[ $ks -eq 1 || $ks -eq 2 ]] && caution "this kernel may not have the fix for $CVE: run check"
    return 0
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    lock_for_change "mitigate rollback" "$CMD" "$@"
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "Dirty Wrap: Linux kernel TLS local root ($CVE)"
    case "$CMD" in
        check) cmd_check "$@" ;;
        hunt) cmd_hunt "$@" ;;
        mitigate) cmd_mitigate "$@" ;;
        rollback) cmd_rollback "$@" ;;
        *) die "Unknown command: ${CMD} (check|hunt|mitigate|rollback|version)" ;;
    esac
}
main "$@"; exit
# Assisted-by: Claude Opus 5.5
