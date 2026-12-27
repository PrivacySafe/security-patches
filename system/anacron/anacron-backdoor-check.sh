#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# anacron backdoor: check, hunt, mitigate  (v1)
# CVE-2026-159651
# A commit to Debian's anacron in December 2025, presented as a fix that adds
# hash checking for anacron files, hid a backdoor. A local user who writes a
# 4,096-byte file named /tmp/anacron-XXXXXXX whose SHA-256 matches a digest
# hidden in an error message string gets that file run as root, through
# anacron's mail command, and the hidden job is left out of anacron's log
# messages. The payload itself is unknown. Google Security found it during an
# audit of Debian packages and reported it to Debian on Dec. 23, 2026; it was
# made public on Dec. 24. CVSS 7.0.
#
#   Affected: anacron 2.3-46 through 2.3-53 (Debian testing and unstable since
#   December 2025, Ubuntu 26.10 with 2.3-50ubuntu1, Kali rolling, Raspbian
#   testing). Fixed: 2.3-53.1 (Debian unstable on Dec. 24, 2026, Debian testing
#   and Kali rolling on Dec. 25), 2.3-50ubuntu1.1 (Ubuntu 26.10, USN-9926-1,
#   Dec. 25), and 2.3-53.1ubuntu1 (Ubuntu's next release, in development), which
#   revert the code. Debian 13 (trixie) has 2.3-43 and Ubuntu 26.04 LTS and older
#   have versions before 2.3-46: not affected.
#
# Usage:
#   anacron-backdoor-check.sh check      # read-only: the package version and the backdoor code in the binary, on the host and in containers
#   anacron-backdoor-check.sh hunt       # read-only: trigger files in /tmp, the payload's digest and marker, what anacron ran
#   anacron-backdoor-check.sh mitigate [--force] [--dry-run]
#                                        # make /usr/sbin/anacron non-executable and stop its timer and service; cron then runs cron.daily itself
#   anacron-backdoor-check.sh rollback [--dry-run]
#   anacron-backdoor-check.sh version | --help
#
# Exit codes: check: 0 nothing to do, 1 affected, 2 could not check. hunt: 0
# nothing found, 1 something to look at, 2 could not check. No anacron:
# not applicable, exit 0.
#
# check decides by the binary as well as the version: the backdoored build
# carries the hidden digest (a base64 string starting AAAAAAABKCDX8ts7Ik86X)
# and the text "Hash for anacrontab" of the fake hash feature. A version in the
# range whose binary has neither is reported as a distribution fix that keeps
# the old version number; a binary with them is affected whatever its version.
#
# hunt also reads /var/log/dpkg.log and its rotated copies for an affected
# version that was installed in the past: a host that is fixed or has no anacron
# today may have run the backdoored one since Dec. 18, 2025.
#
# mitigate removes the execute bits from /usr/sbin/anacron and stops and
# disables anacron.timer and anacron.service. Debian's /etc/crontab runs
# cron.daily, cron.weekly, and cron.monthly itself when anacron is not
# executable ("test -x /usr/sbin/anacron ||"), so scheduled jobs keep running
# on a machine that is on at those times; mitigate checks that line first. The
# old mode and unit states are recorded, and rollback restores them. Updating
# the package to a fixed version replaces the binary and ends the stopgap.
#
# Environment: ANACRON_BIN, TMP_DIRS, DPKG_LOGS, SCAN_CONTAINERS, STATE_DIR, PSF_LOCK_WAIT.
#
# Sources: Google Security on oss-security (Dec. 24, 2026); the CVE record;
# Debian's anacron 2.3-53.1 upload and package pages; Ubuntu's USN-9926-1; the
# Kali package tracker; tldrcve.com.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/system/anacron/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="anacron-backdoor-check.sh"
SCRIPT_VERSION="1.1.0"
SCRIPT_DATE="2026-12-26"
CVE="CVE-2026-159651"
ANACRON_BIN="${ANACRON_BIN:-/usr/sbin/anacron}"
TMP_DIRS="${TMP_DIRS:-/tmp /var/tmp}"
DPKG_LOGS="${DPKG_LOGS:-/var/log/dpkg.log*}"
FIXES="2.3-53.1 on Debian testing, Debian unstable, and Kali, or 2.3-50ubuntu1.1 on Ubuntu 26.10"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/anacron}"
BLOB="AAAAAAABKCDX8ts7Ik86X-Q2VTTTxku_iT9TKb6r1pjTxl-5OWTQHS91c3Ivc2Jpbi9hbmFjcm9u"
FAKE_TEXT="Hash for anacrontab"
PAYLOAD_SHA="d7f2db3b224f3a5fe4365534d3c64bbf893f5329beabd698d3c65fb93964d01d"
MARKER="Message-ID:1_LbOyJPOl_kNlU008ZLv4k_Uym-q9aY08ZfuTlk0B0="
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
read_log() { case "$1" in *.gz) gzip -dc -- "$1" 2>/dev/null ;; *) cat -- "$1" 2>/dev/null ;; esac; }
is_root() { [[ "${EUID:-$(id -u)}" -eq 0 ]]; }
SELF_CMD="$(printf '%q ' "$0" "$@")"; SELF_CMD="${SELF_CMD% }"
need_root() {
    is_root && return 0
    if have sudo; then die "${1}: run it as root, for example: sudo ${SELF_CMD}"; else die "${1}: run it as root"; fi
}
# ---------- running containers -----------------------------------------------
# An install inside a container is not on the host. For each running docker or podman container, find
# the files this check reads by name and path pattern, copy ONLY those files into a private temporary
# directory (mode 0700, removed on exit) under the same path, and let the normal checks judge the copy.
# Paths the container reports are checked before they are used, files are read with "exec cat" into regular
# files (at most 2 MB), and nothing runs in a container beyond "find" and "cat". A path shown as
# .../docker_NAME/PATH is the PATH inside the container NAME. SCAN_CONTAINERS=0 skips this.
CTR_STAGE=""; CTR_DIRS=()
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
ctr_stage() {   # <-name pattern> <-path pattern> [search roots inside the container]  -> adds staged top directories to CTR_DIRS (call it in the main shell, not in $(...))
    local name="$1" path="$2" roots="${3:-/var/www /srv /opt /home /usr/share /usr/local /app}" rt id cname list f s top
    [[ "${SCAN_CONTAINERS:-1}" == 1 ]] || return 0
    for rt in docker podman; do
        command -v "$rt" >/dev/null 2>&1 || continue
        while read -r id cname; do
            [[ -n "$id" ]] || continue
            list="$("$rt" exec "$id" sh -c "find $roots -xdev -maxdepth 9 -type f -name '$name' -path '$path' -size -2048k 2>/dev/null | head -n 50" 2>/dev/null)" || continue
            [[ -n "$list" ]] || continue
            if [[ -z "$CTR_STAGE" ]]; then
                CTR_STAGE="$(mktemp -d)" || return 0
                chmod 700 "$CTR_STAGE"
                trap 'rm -rf "${CTR_STAGE:-/nonexistent}"' EXIT
            fi
            cname="${cname:-$id}"; cname="${cname//[^A-Za-z0-9_.-]/_}"
            top="$CTR_STAGE/${rt}_${cname}"
            while IFS= read -r f; do
                [[ "$f" =~ ^/[A-Za-z0-9._/@+-]+$ && "$f" != *..* ]] || continue
                s="$top$f"; psf_ctr_cat "$rt" "$id" "$f" "$top" "$s" || continue
            done <<<"$list"
            [[ -d "$top" && " ${CTR_DIRS[*]} " != *" $top "* ]] && CTR_DIRS+=("$top")
        done < <("$rt" ps --format '{{.ID}} {{.Names}}' 2>/dev/null)
    done
}
disp() { local p="$1"; [[ -n "$CTR_STAGE" && "$p" == "$CTR_STAGE"/* ]] && p="${p#"$CTR_STAGE"/}"; echo "$p"; }

# Debian version comparison; without dpkg, sort -V on the same strings
dver_ge() { if have dpkg; then dpkg --compare-versions "$1" ge "$2"; else [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" == "$2" ]]; fi; }
in_range() {
    [[ "$1" == 2.3-50ubuntu* ]] && dver_ge "$1" "2.3-50ubuntu1.1" && return 1   # USN-9926-1
    dver_ge "$1" "2.3-46" && ! dver_ge "$1" "2.3-53.1"
}
has_backdoor() { grep -aqF "$BLOB" "$1" 2>/dev/null || grep -aqF "$FAKE_TEXT" "$1" 2>/dev/null; }
pkg_version() { have dpkg-query && dpkg-query -W -f='${Version}' anacron 2>/dev/null; }

RC=0
judge() {   # <label> <binary> <version or "">
    local label="$1" bin="$2" v="$3" bd=0
    has_backdoor "$bin" && bd=1
    if [[ $bd -eq 1 ]]; then
        PSF_KIND=backdoor bad "$label: $(disp "$bin")${v:+ (anacron $v)} carries the backdoor code ($CVE): a local user can run a payload as root. Update to $FIXES; until then: $SCRIPT_NAME mitigate, then $SCRIPT_NAME hunt"
        RC=1
    elif [[ -n "$v" ]] && in_range "$v"; then
        ok "$label: anacron $v is in the affected range, but $(disp "$bin") has none of the backdoor code: a distribution fix that kept the version number. Update anyway"
    else
        ok "$label: $(disp "$bin")${v:+ (anacron $v)} has no backdoor code"
    fi
}

cmd_check() {
    [[ $# -eq 0 ]] || die "check takes no options"
    local any=0 v d f
    step "anacron on this host"
    v="$(pkg_version)" || v=""
    if [[ -f "$ANACRON_BIN" ]]; then any=1; judge "this host" "$ANACRON_BIN" "$v"
    elif [[ -n "$v" ]]; then any=1; caution "anacron $v is installed, but $ANACRON_BIN is missing"; in_range "$v" && RC=1
    else inf "no anacron on this host"; fi
    step "Containers"
    ctr_stage 'anacron' '*/sbin/anacron' "/usr/sbin /usr/local/sbin"
    for d in ${CTR_DIRS[@]+"${CTR_DIRS[@]}"}; do
        while IFS= read -r f; do [[ -n "$f" ]] && { any=1; judge "container $(basename "$d")" "$f" ""; }; done < <(find "$d" -type f -name anacron 2>/dev/null)
    done
    [[ ${#CTR_DIRS[@]} -gt 0 ]] || inf "no running container holds anacron (or no docker or podman)"
    [[ $any -eq 1 ]] || na_exit "no anacron on this host or in running containers"
    echo; echo "===== Verdict ====="
    if [[ $RC -eq 1 ]]; then bad "Update anacron to $FIXES. Until then: $SCRIPT_NAME mitigate. Then run $SCRIPT_NAME hunt: an update does not undo a payload that already ran"; return 1; fi
    ok "Nothing to do"; return 0
}

cmd_hunt() {
    [[ $# -eq 0 ]] || die "hunt takes no options"
    local d f sz h any=0 found=0 n=0 kids
    step "Trigger files: /tmp/anacron-XXXXXXX of exactly 4,096 bytes"
    for d in $TMP_DIRS; do
        [[ -d "$d" ]] || continue; any=1
        while IFS= read -r -d '' f; do
            n=$((n+1)); sz="$(stat -c %s -- "$f" 2>/dev/null)"
            h="$(sha256sum -- "$f" 2>/dev/null | awk '{print $1}')"
            if [[ "$h" == "$PAYLOAD_SHA" ]]; then PSF_KIND=indicator bad "$f is the attacker's payload (SHA-256 $PAYLOAD_SHA). Copy it aside for analysis; treat the host as compromised"; found=1
            elif grep -aqF "$MARKER" "$f" 2>/dev/null; then PSF_KIND=indicator bad "$f carries the payload marker reported after disclosure; treat the host as compromised"; found=1
            elif [[ "$sz" == 4096 ]]; then PSF_KIND=indicator caution "$f is 4,096 bytes, the size the backdoor runs (owner $(stat -c %U -- "$f"), $(stat -c %y -- "$f" | cut -c1-16)): look at its contents"; found=1
            else inf "$f ($sz bytes): not the trigger size"; fi
        done < <(find "$d" -maxdepth 1 -name 'anacron-???????' -print0 2>/dev/null)
    done
    [[ $n -eq 0 && $any -eq 1 ]] && ok "no /tmp/anacron-XXXXXXX file now (the trigger can be deleted after use: this does not rule out past use)"
    step "Affected versions installed in the past (package log)"
    h="$(for f in $DPKG_LOGS; do [[ -r "$f" ]] && read_log "$f"; done | awk '$3 == "status" && $4 == "installed" && $5 ~ /^anacron(:|$)/ {print $1, $6}' | sort -u)"
    if [[ -n "$h" ]]; then
        while read -r d f; do
            if in_range "$f"; then PSF_KIND=indicator caution "anacron $f, an affected version, was installed on $d: the backdoor could be used from then until the update. This does not show that anyone used it"; found=1; fi
        done <<<"$h"
        [[ $found -eq 1 ]] || ok "the package log names no affected version"
    else inf "no anacron installation in $DPKG_LOGS (rotated logs may be gone: check backups and older images too)"; fi
    step "What anacron ran"
    if have journalctl; then
        any=1
        h="$(journalctl -t anacron --since '2025-12-01' --no-pager 2>/dev/null | grep -cE 'Job .* started|jobs run' || true)"
        inf "anacron log lines since Dec. 1, 2025: ${h:-0}. The backdoor's job is hidden from its own messages, so look instead for processes anacron started that are not run-parts"
    fi
    kids=""; local ap
    for ap in $(pgrep -x anacron 2>/dev/null); do kids+="$(ps -o pid=,user=,args= --ppid "$ap" 2>/dev/null | grep -vE 'run-parts|sendmail|anacron')"; done
    kids="$(head -n 5 <<<"$kids" | sed '/^$/d')"
    if [[ -n "$kids" ]]; then PSF_KIND=indicator bad "processes started by anacron that are not run-parts:"; while IFS= read -r f; do echo "        $f"; done <<<"$kids"; found=1
    else ok "no process started by anacron other than run-parts now"; fi
    step "Root-owned files changed since the backdoor shipped (December 2025), in places a stager would use"
    h="$(find /etc/cron.d /etc/systemd/system /etc/sudoers.d /root/.ssh /usr/local/bin /usr/local/sbin -xdev -type f -newermt 2025-12-01 -user root 2>/dev/null | head -n 15)"
    if [[ -n "$h" ]]; then inf "review these (updates also change some):"; while IFS= read -r f; do echo "        $f"; done <<<"$h"; fi
    echo; echo "===== Verdict ====="
    [[ $any -eq 1 ]] || { echo "[?] Could not check: no temporary folder was readable."; return 2; }
    if [[ $found -eq 1 ]]; then caution "Something to look at (above). A payload that ran had root: if the digest or marker matched, rebuild the host rather than clean it"; return 1; fi
    ok "Nothing found where this could read. The payload is unknown and the trigger file can be deleted, so a clean result on a host that ran an affected build is not proof"; return 0
}

# ---------- mitigate and rollback ---------------------------------------------
cron_fallback() { grep -qE 'test -x /usr/sbin/anacron \|\|' /etc/crontab 2>/dev/null; }
unit_state() { have systemctl && systemctl is-enabled "$1" 2>/dev/null || echo "absent"; }
cmd_mitigate() {
    local dry=0 force=0 mode u st
    while [[ $# -gt 0 ]]; do case "$1" in --dry-run) dry=1 ;; --force) force=1 ;; *) die "Unknown mitigate option: $1 (--force --dry-run)" ;; esac; shift; done
    [[ -f "$ANACRON_BIN" ]] || na_exit "no $ANACRON_BIN"
    if [[ $force -eq 0 ]] && ! has_backdoor "$ANACRON_BIN"; then ok "$ANACRON_BIN has no backdoor code: nothing to do (--force applies the stopgap anyway)"; return 0; fi
    [[ $dry -eq 1 ]] || need_root "mitigate changes the host"
    [[ -s "$STATE_DIR/state.txt" ]] && { ok "the stopgap is already in place (see $STATE_DIR/state.txt)"; return 0; }
    if cron_fallback; then ok "/etc/crontab runs cron.daily, cron.weekly, and cron.monthly itself when anacron is not executable"
    else caution "/etc/crontab has no 'test -x /usr/sbin/anacron ||' fallback: with anacron off, cron.daily, cron.weekly, and cron.monthly will not run until rollback or the update"; fi
    mode="$(stat -c %a -- "$ANACRON_BIN")"
    [[ $dry -eq 1 ]] && step "Dry run: nothing will be changed"
    step "Stopgap: anacron cannot run"
    if [[ $dry -eq 1 ]]; then
        inf "would run: chmod a-x $ANACRON_BIN (mode $mode)"
        for u in anacron.timer anacron.service; do st="$(unit_state "$u")"; [[ "$st" == absent ]] || inf "would run: systemctl disable --now $u (now $st)"; done
        echo "[i] Dry run finished: nothing was changed."; return 0
    fi
    mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR" || die "cannot create $STATE_DIR"
    { echo "mode|$ANACRON_BIN|$mode"; for u in anacron.timer anacron.service; do echo "unit|$u|$(unit_state "$u")"; done; } >"$STATE_DIR/state.txt"
    chmod a-x -- "$ANACRON_BIN" && ok "chmod a-x $ANACRON_BIN (was $mode)"
    for u in anacron.timer anacron.service; do
        st="$(unit_state "$u")"; [[ "$st" == absent ]] && continue
        systemctl disable --now "$u" >/dev/null 2>&1 && ok "systemctl disable --now $u (was $st)" || caution "could not disable $u"
    done
    echo; echo "===== Verdict ====="
    ok "anacron cannot run. Recorded in $STATE_DIR/state.txt. Undo with: $SCRIPT_NAME rollback"
    caution "Update to $FIXES (that restores a clean, executable binary), then run $SCRIPT_NAME hunt"
    return 0
}
cmd_rollback() {
    local dry=0 k a b f="$STATE_DIR/state.txt"
    while [[ $# -gt 0 ]]; do case "$1" in --dry-run) dry=1 ;; *) die "Unknown rollback option: $1 (--dry-run)" ;; esac; shift; done
    [[ -s "$f" ]] || { echo "[i] Nothing to roll back (no $f)."; return 0; }
    [[ $dry -eq 1 ]] || need_root "rollback changes the host"
    while IFS='|' read -r k a b; do
        case "$k" in
            mode) [[ "$b" =~ ^[0-7]{3,4}$ ]] || continue
                  if [[ $dry -eq 1 ]]; then inf "would run: chmod $b $a"; else chmod "$b" -- "$a" && ok "chmod $b $a"; fi ;;
            unit) case "$b" in enabled) if [[ $dry -eq 1 ]]; then inf "would run: systemctl enable --now $a"; else systemctl enable --now "$a" >/dev/null 2>&1 && ok "systemctl enable --now $a"; fi ;; esac ;;
        esac
    done <"$f"
    [[ $dry -eq 1 ]] && { echo "[i] Dry run finished: nothing was changed."; return 0; }
    mv -f -- "$f" "$f.restored-$(date -u +%Y%m%dT%H%M%SZ)"
    has_backdoor "$ANACRON_BIN" && caution "$ANACRON_BIN still carries the backdoor code: anacron can run it again"
    return 0
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "anacron backdoor ($CVE)"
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
