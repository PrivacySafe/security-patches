#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# Samba svcctl memory disclosure: check, hunt, mitigate  (v1)
# CVE-2026-125632, CVE-2026-135113, CVE-2026-151236
# Anyone who can connect to a Samba server in its default configuration can
# read up to 8 KiB of its memory per request, without logging in, through the
# QueryServiceStatusEx call of the svcctl RPC service. Reporters used it to
# steal password hashes, a domain controller's machine account password (and
# with it every hash in the domain, krbtgt included), and other users' SMB
# session keys. The flaw dates from Samba 3.4.0 (July 2009). A public exploit
# has been on GitHub since Dec. 21, 2026. The same releases fix
# CVE-2026-135113, a heap overflow in the LDAP server of Active Directory
# domain controllers that needs no login and may run code as root, and
# CVE-2026-151236, the talloc truncation behind it.
#
#   Affected: every version since 3.4.0. Fixed: Samba 4.25.4, 4.24.11, and
#   4.23.15 (Dec. 17, 2026). Debian 13: 2:4.22.11+dfsg-0+deb13u3 (DSA-6719-1).
#   Ubuntu: USN-9885-1 (26.04, 24.04, and 22.04 LTS; older releases through
#   Ubuntu Pro). No fix yet on Dec. 25, 2026: Debian 12 and Ubuntu 26.10. Red Hat:
#   libtalloc only (CVE-2026-151236), no samba update for CVE-2026-125632 in its
#   advisory list of Dec. 24.
#
# Usage:
#   samba-svcctl-check.sh check      # read-only: the version and package fix, the server role, anonymous access, listening ports, old code still running, containers
#   samba-svcctl-check.sh hunt       # read-only: crashes of the RPC process, and failed RPC logins and anonymous sessions in Samba's logs
#   samba-svcctl-check.sh mitigate [--allow CIDR[,CIDR]] [--dry-run]
#                                    # set "restrict anonymous = 2"; with --allow, also refuse the Samba ports from every other address
#   samba-svcctl-check.sh rollback [--dry-run]
#   samba-svcctl-check.sh version | --help
#
# Exit codes: check: 0 nothing to do, 1 affected, 2 could not check. hunt: 0
# nothing found, 1 something to look at, 2 could not check. No Samba server:
# not applicable, exit 0.
#
# check decides by the package as well as the version: a package changelog
# that names the CVE, or a package release at or above the distribution's fix,
# counts as fixed whatever the upstream version says. It also reports Samba
# processes that still run the code from before an update.
#
# mitigate adds "restrict anonymous = 2" to smb.conf between marker comments,
# tests the result with testparm before it is installed, and reloads Samba.
# That stops the attack without a login. Any user with an account can still
# read memory, some older clients need anonymous access to IPC$, and it does
# nothing for CVE-2026-135113, which has no workaround. --allow adds an
# nftables table (inet psf_samba) that accepts TCP 139 and 445, and on a
# domain controller the LDAP ports 389, 636, 3268, and 3269, only from
# loopback and the addresses given. The table is not saved: a reboot removes
# it. rollback undoes both.
#
# Updating does not take back what was stolen. If you suspect the flaw was
# used, change the affected passwords, including the domain controllers'
# machine accounts and, on Active Directory, krbtgt (twice).
#
# Environment: SMB_CONF, SMBD_BIN, LOG_DIRS, SCAN_CONTAINERS, STATE_DIR,
# PSF_LOCK_WAIT.
#
# Sources: Samba's advisories for the three CVEs and the 4.25.4 release notes
# (Dec. 17, 2026); Thoughtful's analysis (Dec. 23, 2026); Debian's and
# Ubuntu's trackers; Red Hat's CVE page.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/servers/samba/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="samba-svcctl-check.sh"
SCRIPT_VERSION="1.0.0"
SCRIPT_DATE="2026-12-26"
CVE="CVE-2026-125632"
CVE_LDAP="CVE-2026-135113"
SMB_CONF="${SMB_CONF:-}"
SMBD_BIN="${SMBD_BIN:-}"
LOG_DIRS="${LOG_DIRS:-/var/log/samba /usr/local/samba/var}"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/samba}"
MARK_ON="# >>> psf-security-patches samba (CVE-2026-125632)"
MARK_OFF="# <<< psf-security-patches samba"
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

find_smbd() {
    local p
    [[ -n "$SMBD_BIN" ]] && { [[ -x "$SMBD_BIN" ]] && echo "$SMBD_BIN"; return; }
    for p in "$(command -v smbd 2>/dev/null)" /usr/sbin/smbd /usr/local/samba/sbin/smbd /usr/local/sbin/smbd /opt/samba/sbin/smbd; do
        [[ -n "$p" && -x "$p" ]] && { echo "$p"; return; }
    done
}
beside() {   # <program>: from the same install as smbd where there is one, otherwise from PATH
    local d="${SMBD%/*}"
    if [[ -x "$d/$1" ]]; then echo "$d/$1"; elif [[ -x "${d%/sbin}/bin/$1" ]]; then echo "${d%/sbin}/bin/$1"; else command -v "$1" 2>/dev/null; fi
}
param() {   # <parameter> [file]: the value Samba itself reads
    local t; t="$(beside testparm)"; [[ -n "$t" ]] || return 1
    "$t" -s --parameter-name="$1" ${2:+"$2"} 2>/dev/null | tail -n1
}
conf_path() {
    [[ -n "$SMB_CONF" ]] && { echo "$SMB_CONF"; return; }
    local p; p="$("$SMBD" -b 2>/dev/null | awk '/CONFIGFILE:/ {print $2; exit}')"
    echo "${p:-/etc/samba/smb.conf}"
}
is_dc() { [[ "$(param 'server role')" == "active directory domain controller" ]]; }

# 0 fixed, 1 affected, 2 no version read: upstream numbers only
upstream_fixed() {
    [[ "$1" =~ ^([0-9]+)\.([0-9]+)(\.([0-9]+))? ]] || return 2
    local a="${BASH_REMATCH[1]}" b="${BASH_REMATCH[2]}" c="${BASH_REMATCH[4]:-0}"
    ((a > 4)) && return 0
    ((a < 4)) && return 1
    ((b > 25)) && return 0
    case "$b" in
        25) ((c >= 4)) ;;
        24) ((c >= 11)) ;;
        23) ((c >= 15)) ;;
        *) return 1 ;;
    esac
}
# the distribution releases that carry the fix under an older upstream number
deb_fixed() {
    local want=""
    case "$1" in
        2:4.22.11+dfsg-0+deb13u*)               want="2:4.22.11+dfsg-0+deb13u3" ;;
        2:4.23.6+dfsg-1ubuntu2.*)               want="2:4.23.6+dfsg-1ubuntu2.8" ;;
        2:4.19.5+dfsg-4ubuntu9.*)               want="2:4.19.5+dfsg-4ubuntu9.12" ;;
        2:4.15.13+dfsg-0ubuntu1.*)              want="2:4.15.13+dfsg-0ubuntu1.17" ;;
        2:4.15.13+dfsg-0ubuntu0.20.04.*)        want="2:4.15.13+dfsg-0ubuntu0.20.04.8+esm4" ;;
        2:4.7.6+dfsg~ubuntu-0ubuntu2.*)         want="2:4.7.6+dfsg~ubuntu-0ubuntu2.29+esm5" ;;
        2:4.3.11+dfsg-0ubuntu0.16.04.*)         want="2:4.3.11+dfsg-0ubuntu0.16.04.34+esm6" ;;
        2:4.3.11+dfsg-0ubuntu0.14.04.*)         want="2:4.3.11+dfsg-0ubuntu0.14.04.20+esm17" ;;
        *) return 1 ;;
    esac
    dver_ge "$1" "$want"
}
strip_ver() { local v="${1#*:}"; echo "${v%%[+~-]*}"; }

RC=0; UNSURE=0; HOST_FIXED=0
judge() {   # <label> <kind: deb|rpm|apk|src> <full version> <1 if the changelog names the CVE>
    local label="$1" kind="$2" v="$3" log="$4" up
    up="$(strip_ver "$v")"
    if [[ "$log" == 1 ]]; then ok "$label: Samba $v: its package changelog names $CVE, so the fix is in"; return 0; fi
    upstream_fixed "$up"
    case $? in
        0) ok "$label: Samba $v has the fix"; return 0 ;;
        2) caution "$label: could not read a Samba version from '$v'"; UNSURE=1; return 2 ;;
    esac
    if [[ "$kind" == deb ]] && deb_fixed "$v"; then ok "$label: Samba $v has your distribution's fix"; return 0; fi
    PSF_KIND=vulnerable bad "$label: Samba $v is affected ($CVE): anyone who reaches TCP 139 or 445 can read server memory, password hashes included"
    [[ "$kind" == src ]] && inf "$label: this is not a distribution package. If you applied Samba's patch by hand, the version number does not show it"
    RC=1; return 1
}

samba_pids() { pgrep -x 'smbd|samba|samba-dcerpcd|rpcd_classic|winbindd' 2>/dev/null; }
old_code() {   # a process that still maps a Samba file an update replaced
    local p
    for p in $(samba_pids); do
        grep -qE '(samba|smbd|rpcd_).*\(deleted\)' "/proc/$p/maps" 2>/dev/null && { echo "$(cat "/proc/$p/comm" 2>/dev/null) (process $p)"; return 0; }
    done
    return 1
}
listeners() { have ss && ss -ltnH 2>/dev/null | awk '$4 ~ /:(139|445)$/ {print $4}' | sort -u; }

check_containers() {
    local d v log f top
    step "Containers"
    ctr_stage 'status' '*/dpkg/status' "/var/lib/dpkg"
    ctr_stage 'installed' '*/apk/db/installed' "/lib/apk /usr/lib/apk"
    ctr_stage 'changelog.Debian.gz' '*/doc/samba/*' "/usr/share/doc/samba"
    CTR_ANY=0
    for d in ${CTR_DIRS[@]+"${CTR_DIRS[@]}"}; do
        top="$(basename "$d")"
        f="$d/var/lib/dpkg/status"
        if [[ -f "$f" ]]; then
            v="$(awk 'BEGIN {RS=""; FS="\n"} { p=""; s=0; v=""; for (i=1; i<=NF; i++) { if ($i == "Package: samba") p=1; if ($i ~ /^Status: .* installed$/) s=1; if ($i ~ /^Version: /) v=substr($i,10) } if (p && s) {print v; exit} }' "$f")"
            if [[ -n "$v" ]]; then
                CTR_ANY=1; log=0
                gzip -dc -- "$d/usr/share/doc/samba/changelog.Debian.gz" 2>/dev/null | grep -c "$CVE" >/dev/null && log=1
                judge "container $top" deb "$v" "$log"
            fi
        fi
        for f in "$d/lib/apk/db/installed" "$d/usr/lib/apk/db/installed"; do
            [[ -f "$f" ]] || continue
            v="$(awk '/^P:/ {p=substr($0,3)} /^V:/ && (p == "samba" || p == "samba-server") {print substr($0,3); exit}' "$f")"
            [[ -n "$v" ]] && { CTR_ANY=1; judge "container $top" apk "$v" 0; }
        done
    done
    [[ $CTR_ANY -eq 1 ]] || inf "no Samba server found in a running container (Debian, Ubuntu, and Alpine images are read; run this script inside any other)"
}

cmd_check() {
    [[ $# -eq 0 ]] || die "check takes no options"
    local v="" log=0 kind=src pkg any=0 l role ra p
    step "Samba server on this host"
    SMBD="$(find_smbd)"
    if [[ -n "$SMBD" ]]; then
        any=1
        if have dpkg-query && dpkg-query -S "$(readlink -f "$SMBD")" >/dev/null 2>&1; then
            kind=deb; v="$(dpkg-query -W -f='${Version}' samba 2>/dev/null)"
            gzip -dc /usr/share/doc/samba/changelog.Debian.gz 2>/dev/null | grep -c "$CVE" >/dev/null && log=1
        elif have rpm && pkg="$(rpm -qf --qf '%{NAME}\n' "$SMBD" 2>/dev/null | head -n1)" && [[ -n "$pkg" && "$pkg" != *" "* ]]; then
            kind=rpm; v="$(rpm -q --qf '%{VERSION}-%{RELEASE}\n' "$pkg" 2>/dev/null | head -n1)"
            rpm -q --changelog "$pkg" 2>/dev/null | grep -c "$CVE" >/dev/null && log=1
        fi
        [[ -n "$v" ]] || { kind=src; v="$("$SMBD" --version 2>/dev/null | awk '{print $2; exit}')"; }
        inf "$SMBD"
        judge "this host" "$kind" "$v" "$log" && HOST_FIXED=1
        if [[ "$kind" == rpm && $HOST_FIXED -eq 0 && "$v" == *.el* ]]; then inf "Red Hat's advisory list of Dec. 24, 2026 has no update for $CVE; Red Hat gives restricting the ports and 'restrict anonymous = 2' as mitigations"; fi

        step "Running processes"
        if [[ -z "$(samba_pids)" ]]; then inf "Samba is not running"
        elif p="$(old_code)"; then
            PSF_KIND=vulnerable bad "$p still runs the code from before an update: restart Samba (systemctl restart smbd, smb, or samba-ad-dc)"; RC=1
        elif is_root; then ok "no Samba process runs replaced files"
        else inf "run as root to see whether a process still runs the code from before an update"; fi

        step "Exposure"
        role="$(param 'server role')"; ra="$(param 'restrict anonymous')"
        [[ -n "$role" ]] && inf "server role: $role"
        if [[ "$ra" == 2 ]]; then ok "restrict anonymous = 2: the attack without a login is blocked. A user with any account can still use the flaw until Samba is updated"
        elif [[ -n "$ra" ]]; then
            if [[ $HOST_FIXED -eq 1 ]]; then inf "restrict anonymous = $ra (0 is the default)"
            else caution "restrict anonymous = $ra: no login is needed. Until the update: $SCRIPT_NAME mitigate"; fi
        else inf "testparm gave no answer: read 'restrict anonymous' in $(conf_path)"; fi
        if [[ "$role" == "active directory domain controller" && $HOST_FIXED -eq 0 ]]; then
            PSF_KIND=vulnerable bad "this is a domain controller: the same update fixes $CVE_LDAP, a heap overflow in its LDAP server that needs no login, may run code as root, and has no workaround"
        fi
        l="$(listeners)"
        if [[ -n "$l" ]]; then while IFS= read -r p; do case "$p" in 127.*|\[::1\]*) ok "$p: loopback only" ;; *) inf "listening on $p: allow only trusted clients, never the internet" ;; esac; done <<<"$l"
        else inf "nothing listens on TCP 139 or 445 now"; fi
    else inf "no smbd on this host (set SMBD_BIN if it is in an unusual place)"; fi
    check_containers
    [[ $any -eq 1 || $CTR_ANY -eq 1 ]] || na_exit "no Samba server on this host or in running containers"
    echo; echo "===== Verdict ====="
    if [[ $RC -eq 1 ]]; then
        bad "Update to Samba 4.25.4, 4.24.11, or 4.23.15, or your distribution's fixed package, and restart Samba. Until then: $SCRIPT_NAME mitigate, with --allow for the networks that need it. Then: $SCRIPT_NAME hunt"
        return 1
    fi
    [[ $UNSURE -eq 0 ]] || { echo "[?] Could not decide: a Samba version could not be read."; return 2; }
    ok "Nothing to update. If this server was reachable by people you do not trust before the update, stolen passwords still work: see hunt"; return 0
}

cmd_hunt() {
    [[ $# -eq 0 ]] || die "hunt takes no options"
    local d f n found=0 read=0 logs=() lvl fails anon
    SMBD="$(find_smbd)"; [[ -n "$SMBD" ]] || na_exit "no Samba server on this host"
    is_root || caution "not root: Samba's logs are usually readable only by root"
    for d in $LOG_DIRS; do
        [[ -d "$d" && -r "$d" ]] || continue
        while IFS= read -r -d '' f; do [[ -r "$f" ]] && logs+=("$f"); done < <(find "$d" -maxdepth 3 -type f \( -name 'log.*' -o -name '*.log' -o -name '*.log.*' \) -print0 2>/dev/null)
    done
    [[ ${#logs[@]} -gt 0 ]] && read=1
    step "Crashes of the RPC process (reading past the buffer can crash rpcd_classic)"
    n=0
    for f in ${logs[@]+"${logs[@]}"}; do
        case "$f" in *rpcd_classic*) grep -qE 'INTERNAL ERROR|PANIC' <(read_log "$f") && { PSF_KIND=indicator bad "$f records a crash of rpcd_classic"; n=1; found=1; } ;; esac
    done
    for d in $LOG_DIRS; do
        f="$(find "$d/cores/rpcd_classic" -type f 2>/dev/null | head -n1)"
        [[ -n "$f" ]] && { PSF_KIND=indicator bad "core file of rpcd_classic: $f"; n=1; found=1; }
    done
    if have journalctl; then
        f="$(journalctl --since 2026-12-01 --no-pager 2>/dev/null | grep -E 'rpcd_classic.*(segfault|PANIC|INTERNAL ERROR|dumped core)|(segfault|dumped core).*rpcd_classic' | head -n 3)"
        [[ -n "$f" ]] && read=1 && { PSF_KIND=indicator bad "the journal records crashes of rpcd_classic:"; while IFS= read -r d; do echo "        $d"; done <<<"$f"; n=1; found=1; }
    fi
    [[ $n -eq 1 ]] || ok "no crash of rpcd_classic in what this could read"
    step "Wrong passwords over RPC, and anonymous sessions, by address"
    lvl="$(param 'log level')"
    inf "log level: ${lvl:-unknown}. Samba writes failed logins from auth_audit level 2 and anonymous sessions only from level 5, so the default records neither"
    if [[ ${#logs[@]} -gt 0 ]]; then
        fails="$(for f in "${logs[@]}"; do read_log "$f"; done | grep -aE 'Auth: \[DCE/RPC' | grep -a 'NT_STATUS_WRONG_PASSWORD' | grep -aoE 'remote host \[ipv[46]:[0-9a-fA-F.:]+' | sed -E 's/^remote host \[ipv[46]://; s/:[0-9]+$//' | sort | uniq -c | sort -rn | head -n 10)"
        if [[ -n "$fails" ]]; then PSF_KIND=indicator caution "RPC logins with a wrong password (the attack uses one to load an account's hash into memory):"; while IFS= read -r f; do echo "        $f"; done <<<"$fails"; found=1
        else ok "no failed RPC login in the logs"; fi
        anon="$(for f in "${logs[@]}"; do read_log "$f"; done | grep -aE 'Successful AuthZ:.*ANONYMOUS LOGON' | grep -aoiE 'remote host \[ipv[46]:[0-9a-fA-F.:]+' | sed -E 's/^[^:]*://; s/:[0-9]+$//' | sort | uniq -c | sort -rn | awk '$1 >= 20' | head -n 10)"
        if [[ -n "$anon" ]]; then PSF_KIND=indicator caution "addresses with 20 or more anonymous sessions:"; while IFS= read -r f; do echo "        $f"; done <<<"$anon"; found=1; fi
    else inf "no Samba log could be read in: $LOG_DIRS (set LOG_DIRS)"; fi
    echo; echo "===== Verdict ====="
    [[ $read -eq 1 ]] || { echo "[?] Could not check: no Samba log could be read."; return 2; }
    if [[ $found -eq 1 ]]; then
        caution "Something to look at (above). If you suspect the flaw was used: update first, then change the affected passwords, including the domain controllers' machine accounts and, on Active Directory, krbtgt (twice, with the waiting period between)"
        return 1
    fi
    ok "Nothing found, which is not proof: a request that reads memory leaves no line in Samba's default logs. If untrusted people could reach an affected server, consider changing the passwords anyway"; return 0
}

# ---------- mitigate and rollback ---------------------------------------------
reload_samba() {
    local c; c="$(beside smbcontrol)"
    [[ -n "$(samba_pids)" ]] || { inf "Samba is not running: the setting applies when it starts"; return 0; }
    if [[ -n "$c" ]] && "$c" all reload-config >/dev/null 2>&1; then ok "Samba reloaded its configuration"
    else caution "could not reload Samba: restart it for the setting to apply"; fi
}
strip_block() { awk -v a="$MARK_ON" -v b="$MARK_OFF" '$0 == a {s=1; next} s && $0 == b {s=0; next} !s' "$1"; }
sha() { sha256sum -- "$1" 2>/dev/null | awk '{print $1}'; }
cmd_mitigate() {
    local dry=0 allow="" c v4="" v6="" ports="139, 445" conf tmp ra
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dry-run) dry=1 ;;
            --allow) shift; allow="${1:-}"; [[ -n "$allow" ]] || die "--allow takes addresses or networks, comma separated"
                for c in ${allow//,/ }; do
                    if [[ "$c" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?$ ]]; then v4+="${v4:+, }$c"
                    elif [[ "$c" == *:* && "$c" =~ ^[0-9A-Fa-f:]+(/[0-9]{1,3})?$ ]]; then v6+="${v6:+, }$c"
                    else die "--allow takes IPv4 or IPv6 addresses or networks: $c"; fi
                done ;;
            *) die "Unknown mitigate option: $1 (--allow CIDR[,CIDR] --dry-run)" ;;
        esac
        shift
    done
    SMBD="$(find_smbd)"; [[ -n "$SMBD" ]] || na_exit "no Samba server on this host"
    [[ $dry -eq 1 ]] || need_root "mitigate changes the host"
    [[ -n "$(beside testparm)" ]] || die "testparm was not found: it is needed to test smb.conf before changing it"
    [[ -z "$allow" ]] || have nft || die "--allow needs nft. Without it, limit TCP 139 and 445 in your own firewall, and run mitigate without --allow"
    conf="$(conf_path)"; [[ -f "$conf" ]] || die "no $conf (set SMB_CONF)"
    is_dc && ports="139, 445, 389, 636, 3268, 3269"
    [[ $dry -eq 1 ]] && step "Dry run: nothing will be changed"

    step "restrict anonymous = 2 in $conf"
    ra="$(param 'restrict anonymous' "$conf")"
    if [[ "$ra" == 2 ]]; then ok "already set"
    elif [[ $dry -eq 1 ]]; then
        printf '  would add at the end of %s:\n        %s\n        [global]\n        restrict anonymous = 2\n        %s\n' "$conf" "$MARK_ON" "$MARK_OFF"
        inf "would run: smbcontrol all reload-config"
    else
        mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR" || die "cannot create $STATE_DIR"
        tmp="$STATE_DIR/smb.conf.new"
        { strip_block "$conf"; printf '%s\n[global]\n\trestrict anonymous = 2\n%s\n' "$MARK_ON" "$MARK_OFF"; } >"$tmp" || die "cannot write $tmp"
        [[ "$(param 'restrict anonymous' "$tmp")" == 2 ]] || { rm -f -- "$tmp"; die "testparm does not read the new setting: $conf was not changed. Set 'restrict anonymous = 2' in [global] by hand"; }
        cp -p -- "$conf" "$STATE_DIR/smb.conf.before" || die "cannot back up $conf"
        cat -- "$tmp" >"$conf" || { cat -- "$STATE_DIR/smb.conf.before" >"$conf"; die "cannot write $conf: the old file was put back"; }
        rm -f -- "$tmp"
        printf 'conf|%s|%s\n' "$conf" "$(sha "$conf")" >"$STATE_DIR/conf.txt"
        ok "set, with the old file kept as $STATE_DIR/smb.conf.before"
        reload_samba
        inf "sessions that are already open keep running: restart Samba to end them"
    fi
    grep -qiE '^[[:space:]]*(guest ok|public)[[:space:]]*=[[:space:]]*(yes|true|1)' "$conf" && caution "a share here allows guests: guest access can stop working, and such a share weakens this setting"

    if [[ -n "$allow" ]]; then
        step "TCP $ports only from loopback and $allow"
        if nft list table inet psf_samba >/dev/null 2>&1; then ok "the nftables table inet psf_samba is already there (rollback first to change the addresses)"
        elif [[ $dry -eq 1 ]]; then inf "would add the nftables table inet psf_samba: accept TCP $ports from loopback and $allow, refuse the rest"
        else
            mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR" || die "cannot create $STATE_DIR"
            {
                echo "table inet psf_samba {"
                echo "  chain input {"
                echo "    type filter hook input priority -10; policy accept;"
                echo "    iifname \"lo\" accept"
                [[ -n "$v4" ]] && echo "    ip saddr { $v4 } tcp dport { $ports } accept"
                [[ -n "$v6" ]] && echo "    ip6 saddr { $v6 } tcp dport { $ports } accept"
                echo "    tcp dport { $ports } reject with tcp reset"
                echo "  }"
                echo "}"
            } | nft -f - || die "nft refused the rules: nothing was added"
            echo "nft" >"$STATE_DIR/fw.txt"
            ok "added. It is not saved: a reboot removes it"
            inf "ports published by a container do not pass this chain: limit those in the container's own settings"
        fi
    else caution "the ports stay open to every address that could reach them. Limit them to trusted clients: $SCRIPT_NAME mitigate --allow 192.0.2.0/24 (your networks)"; fi
    [[ $dry -eq 1 ]] && { echo "[i] Dry run finished: nothing was changed."; return 0; }
    echo; echo "===== Verdict ====="
    ok "The attack without a login is blocked. Undo with: $SCRIPT_NAME rollback"
    caution "Any user with an account can still read server memory: update Samba as soon as you can"
    is_dc && caution "$CVE_LDAP in this domain controller's LDAP server has no workaround: only the update fixes it"
    return 0
}
cmd_rollback() {
    local dry=0 k conf want any=0 tmp stamp
    while [[ $# -gt 0 ]]; do case "$1" in --dry-run) dry=1 ;; *) die "Unknown rollback option: $1 (--dry-run)" ;; esac; shift; done
    [[ -s "$STATE_DIR/conf.txt" || -s "$STATE_DIR/fw.txt" ]] || { echo "[i] Nothing to roll back (no record in $STATE_DIR)."; return 0; }
    [[ $dry -eq 1 ]] || need_root "rollback changes the host"
    SMBD="$(find_smbd)"; stamp="$(date -u +%Y%m%dT%H%M%SZ)"
    if [[ -s "$STATE_DIR/conf.txt" ]]; then
        any=1; IFS='|' read -r k conf want <"$STATE_DIR/conf.txt"
        if [[ "$k" != conf || ! -f "$conf" ]]; then caution "$conf is gone: nothing to restore there"
        elif [[ $dry -eq 1 ]]; then inf "would take 'restrict anonymous = 2' out of $conf and reload Samba"
        elif [[ "$(sha "$conf")" == "$want" && -f "$STATE_DIR/smb.conf.before" ]]; then
            cat -- "$STATE_DIR/smb.conf.before" >"$conf" || die "cannot write $conf"
            ok "$conf is back as it was"
        else
            tmp="$STATE_DIR/smb.conf.new"; strip_block "$conf" >"$tmp" && cat -- "$tmp" >"$conf" || die "cannot write $conf"
            rm -f -- "$tmp"; ok "$conf was edited since: only the marked block was taken out"
        fi
        if [[ $dry -eq 0 ]]; then mv -f -- "$STATE_DIR/conf.txt" "$STATE_DIR/conf.txt.restored-$stamp"; [[ -n "$SMBD" ]] && reload_samba; fi
    fi
    if [[ -s "$STATE_DIR/fw.txt" ]]; then
        any=1
        if [[ $dry -eq 1 ]]; then inf "would remove the nftables table inet psf_samba"
        else
            if nft delete table inet psf_samba 2>/dev/null; then ok "removed the nftables table inet psf_samba"; else caution "the nftables table was already gone"; fi
            mv -f -- "$STATE_DIR/fw.txt" "$STATE_DIR/fw.txt.restored-$stamp"
        fi
    fi
    [[ $dry -eq 1 ]] && { echo "[i] Dry run finished: nothing was changed."; return 0; }
    [[ $any -eq 1 ]] && caution "Anonymous access is as it was before. On a server without the update, the attack needs no login again"
    return 0
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "Samba svcctl memory disclosure ($CVE)"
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
# Assisted-by: Claude Opus 5.6
