#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# PaperCut NG/MF under targeted attack, no fix yet: check, hunt, mitigate  (v1)
# No CVE yet (PaperCut advance notice of Dec. 24, 2026)
# PaperCut reports targeted attacks on internet-facing PaperCut NG and MF
# Application Servers, chaining several flaws it has not yet named.
# Anthropic's security researchers saw the activity, reproduced potential
# exploits in a lab, and reported them to PaperCut. PaperCut will release
# NG/MF 26.0.8 and 25.0.15 at 23:00 UTC on Dec. 28, 2026 (10:00 AEDT,
# Dec. 29); 26.0.7 and 25.0.14 do not include everything in that release, and
# version 24 and earlier will get no fix (move to 26 first). PaperCut Hive,
# Pocket, Mobility Print, and Print Deploy are not affected.
#
#   Until the fix: take internet-facing servers off the internet (block inbound
#   internet access at the firewall, including through a reverse proxy; a VPN
#   for remote access); changing the port or hiding the address does not
#   protect the server. Limit access on internal networks too.
#
# Usage:
#   papercut-ngmf-check.sh check     # read-only: the install, its listening ports and addresses, the packet filter, the upgrade path
#   papercut-ngmf-check.sh hunt      # read-only: PaperCut's indicators: lib-ext plugins, server.log, restarts, outbound connections, config changes
#   papercut-ngmf-check.sh mitigate [--allow CIDR[,CIDR]] [--ports P[,P]] [--dry-run]
#                                    # refuse the Application Server's ports from every address outside private networks and --allow
#   papercut-ngmf-check.sh rollback [--dry-run]
#   papercut-ngmf-check.sh version | --help
#
# Exit codes: check: 0 nothing found to do, 1 exposed or unverifiable, 2 could
# not check. hunt: 0 nothing found, 1 something to look at, 2 could not check.
# No PaperCut NG or MF found: not applicable, exit 0.
#
# PaperCut gives no way to read the Application Server version from a file or
# command; check says where to look (About > Version info) and treats every
# version as affected until 26.0.8 or 25.0.15 is installed. It finds the
# install (PC_HOME, default /home/papercut, or the app-server process), the
# ports its Java process listens on and on which addresses, and whether an
# nftables or iptables rule already refuses them from outside.
#
# mitigate adds an nftables table of its own (inet psf_papercut), or iptables
# rules with a comment where nft is missing, that accept the Application
# Server's ports from loopback, the private ranges (10/8, 172.16/12,
# 192.168/16, 100.64/10, fc00::/7, fe80::/10), and --allow, and refuse them
# from everywhere else. It does not see through a reverse proxy or port
# forward on another machine: block those there. Not saved: a reboot removes
# it. rollback deletes it. A Windows server: use papercut-ngmf-check.ps1.
#
# Environment: PC_HOME, SCAN_CONTAINERS, STATE_DIR, PSF_LOCK_WAIT.
#
# Sources: PaperCut advance notice and urgent security message PO-1216 and
# PO-1219 (Dec. 24, 2026); PaperCut's version check article; BleepingComputer.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/servers/papercut/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="papercut-ngmf-check.sh"
SCRIPT_VERSION="1.0.1"
SCRIPT_DATE="2026-12-25"
PC_HOME="${PC_HOME:-}"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/papercut}"
DEFAULT_PORTS="9191,9192"
PRIV4="10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 127.0.0.0/8"
PRIV6="fc00::/7, fe80::/10, ::1"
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

find_home() {
    local d p
    [[ -n "$PC_HOME" && -d "$PC_HOME/server" ]] && { echo "$PC_HOME"; return 0; }
    for d in /home/papercut /opt/papercut /usr/local/papercut; do [[ -d "$d/server" ]] && { echo "$d"; return 0; }; done
    for p in $(pgrep -f 'pc-app|papercut.*server' 2>/dev/null); do
        d="$(tr '\0' '\n' </proc/"$p"/cmdline 2>/dev/null | grep -oE '/[^ ]*/server/' | head -n1)"
        [[ -n "$d" ]] && { echo "${d%/server/}"; return 0; }
    done
    return 1
}
edition() { local h="$1"; if [[ -d "$h/providers/hardware" || -n "$(ls "$h"/server/lib/*mf* 2>/dev/null | head -n1)" ]]; then echo "MF"; else echo "NG"; fi; }
# listening "addr:port" of the Application Server's Java process (owner papercut, or a cmdline under the install)
listeners() {
    have ss || return 1
    ss -ltnpH 2>/dev/null | awk '/java|pc-app/ {print $4}' | sort -u
}
public_bind() { case "$1" in 127.*|\[::1\]:*|::1:*) return 1 ;; *) return 0 ;; esac; }
filtered() {   # is there a rule of ours, or any rule naming the port, that rejects or drops it?
    local port="$1"
    { have nft && nft list ruleset 2>/dev/null | grep -E "dport .*\b$port\b.*(drop|reject)|psf_papercut" >/dev/null; } && return 0
    { have iptables && iptables -S 2>/dev/null | grep -E -- "--dport $port .*-j (DROP|REJECT)" >/dev/null; } && return 0
    return 1
}

cmd_check() {
    [[ $# -eq 0 ]] || die "check takes no options"
    local h l port any=0 pubs=0
    step "PaperCut NG or MF Application Server"
    if h="$(find_home)"; then
        any=1
        inf "install: $h ($(edition "$h") by its files; the About tab says for sure)"
        bad "PaperCut reports targeted attacks on NG and MF Application Servers, and no version is fixed yet: 26.0.8 and 25.0.15 come at 23:00 UTC on Dec. 28, 2026. Read your version in the admin interface: About > Version info"
        inf "version 24 or earlier gets no fix: plan the move to 26 now (licensing, system requirements, a tested backup; Site Servers in the same window)"

        step "Where it listens"
        while IFS= read -r l; do
            [[ -n "$l" ]] || continue
            port="${l##*:}"
            if public_bind "$l"; then
                pubs=1
                if filtered "$port"; then ok "$l: listens on every address or a network address, and a packet filter rule refuses port $port from somewhere"
                else caution "$l: listens on every address or a network address and no rule here refuses port $port: if a firewall, port forward, or reverse proxy reaches it from the internet, it is exposed. Block it there, or: $SCRIPT_NAME mitigate"; fi
            else ok "$l: loopback only"; fi
        done < <(listeners)
        [[ $pubs -eq 1 ]] || inf "no Java listener found (is the Application Server running?)"
        if [[ -d "$h/server/lib-ext" ]]; then inf "plugins folder: $h/server/lib-ext ($(find "$h/server/lib-ext" -maxdepth 1 -type f | wc -l) files); run hunt"; fi
    else inf "no PaperCut NG or MF install found (set PC_HOME)"; fi
    step "Containers"
    ctr_stage 'server.properties' '*/papercut/server/server.properties' "/home/papercut /opt/papercut"
    for l in ${CTR_DIRS[@]+"${CTR_DIRS[@]}"}; do any=1; bad "container $(basename "$l") holds PaperCut NG or MF: no version is fixed yet; keep its ports off the internet"; done
    [[ $any -eq 1 ]] || na_exit "no PaperCut NG or MF on this host or in running containers"
    echo; echo "===== Verdict ====="
    bad "Block inbound internet access to the Application Server now, including through reverse proxies and port forwards (a VPN for remote access); limit internal access; run $SCRIPT_NAME hunt; install 26.0.8 or 25.0.15 as soon as they are out (About > Check for updates)"
    return 1
}

cmd_hunt() {
    [[ $# -eq 0 ]] || die "hunt takes no options"
    local h f n found=0 sz pid
    h="$(find_home)" || na_exit "no PaperCut NG or MF install found (set PC_HOME)"
    step "Plugins in $h/server/lib-ext/ (PaperCut: files you did not install are an indicator)"
    if [[ -d "$h/server/lib-ext" ]]; then
        n=0
        while IFS= read -r -d '' f; do
            n=$((n+1))
            case "$(basename "$f")" in README*|readme*) continue ;; esac
            PSF_KIND=indicator caution "$f ($(stat -c '%s bytes, %y' -- "$f" | cut -c1-40), owner $(stat -c %U -- "$f")): confirm your team installed it"; found=1
        done < <(find "$h/server/lib-ext" -maxdepth 2 -type f -print0 2>/dev/null)
        [[ $n -eq 0 || $found -eq 0 ]] && ok "nothing but a readme in lib-ext"
    else inf "no lib-ext folder"; fi
    step "server.log (missing, cut short, or edited is an indicator)"
    f="$h/server/logs/server.log"
    if [[ ! -f "$f" ]]; then PSF_KIND=indicator bad "$f is missing"; found=1
    else
        sz="$(stat -c %s -- "$f")"
        inf "$f: $sz bytes, changed $(stat -c %y -- "$f" | cut -c1-16), first line $(head -c 40 "$f" | tr -d '\n' | cut -c1-30)"
        if [[ "$sz" -lt 2048 ]]; then PSF_KIND=indicator caution "$f is under 2 KB: cut short?"; found=1; fi
        ls "$h"/server/logs/server.log.* >/dev/null 2>&1 && inf "rotated logs: $(ls "$h"/server/logs/server.log.* 2>/dev/null | wc -l); compare their dates for a gap"
    fi
    step "Configuration changed in the last 30 days"
    while IFS= read -r f; do [[ -n "$f" ]] && { inf "$f changed $(stat -c %y -- "$f" | cut -c1-16): confirm the change was yours"; }; done < <(find "$h/server" -maxdepth 1 -name '*.properties' -mtime -30 2>/dev/null)
    step "Service restarts and outbound connections"
    if have journalctl; then
        n="$(journalctl --since '-30 days' --no-pager 2>/dev/null | grep -ciE 'pc-app-server|papercut.*(start|stop)' || true)"
        inf "journal lines about the Application Server starting or stopping in 30 days: ${n:-0}; PaperCut lists unexplained restarts as an indicator"
    fi
    if have ss; then
        for pid in $(pgrep -u papercut java 2>/dev/null; pgrep -f pc-app 2>/dev/null); do
            while IFS= read -r f; do
                [[ -n "$f" ]] || continue
                case "$f" in 10.*|192.168.*|127.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|\[::1\]*|\[f[cdc]*|\[fe80*) continue ;; esac
                PSF_KIND=indicator caution "the Application Server (process $pid) has a connection to $f: confirm it is a known service (license, updates, a cloud print service)"; found=1
            done < <(ss -tnpH state established 2>/dev/null | grep "pid=$pid," | awk '{print $4}' | sort -u)
        done
    fi
    step "Checks in the admin interface (the application log lives in the database)"
    inf "Logs > Application Log: accounts created and later deleted, unexpected changes to administrator rights"
    inf "Options > Admin Rights and Accounts: administrators and users you do not recognize"
    inf "Scan actions, Sites > Site Server List, and settings: changes your team did not make"
    echo; echo "===== Verdict ====="
    if [[ $found -eq 1 ]]; then caution "Something to look at (above). If a break-in is suspected: start incident response, secure current backups, wipe and rebuild the Application Server, and restore a clean backup from before the activity; keep public access blocked"; return 1; fi
    ok "Nothing found in the files and connections here. Do the admin interface checks above too; a clean result does not prove the server is safe"; return 0
}

# ---------- mitigate and rollback: packet filter ----------------------------
FW_COMMENT="psf-papercut-dec2026"
detect_ports() { listeners | awk -F: '{print $NF}' | grep -E '^[0-9]+$' | sort -un | paste -sd, -; }
cmd_mitigate() {
    local dry=0 allow="" ports="" c p rules4 rules6
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dry-run) dry=1 ;;
            --allow) shift; allow="${1:-}"; for c in ${allow//,/ }; do [[ "$c" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?$ ]] || die "--allow takes IPv4 addresses or networks: $c"; done ;;
            --ports) shift; ports="${1:-}"; [[ "$ports" =~ ^[0-9]+(,[0-9]+)*$ ]] || die "--ports takes port numbers, comma separated" ;;
            *) die "Unknown mitigate option: $1 (--allow CIDR[,CIDR] --ports P[,P] --dry-run)" ;;
        esac
        shift
    done
    find_home >/dev/null || [[ -n "$ports" ]] || na_exit "no PaperCut NG or MF install found (set PC_HOME, or give --ports)"
    [[ -n "$ports" ]] || ports="$(detect_ports)"; [[ -n "$ports" ]] || ports="$DEFAULT_PORTS"
    [[ $dry -eq 1 ]] || need_root "mitigate changes the packet filter"
    rules4="$PRIV4${allow:+, ${allow//,/, }}"; rules6="$PRIV6"
    step "Ports ${ports} refused from outside the private ranges${allow:+ and $allow}"
    if have nft; then
        if nft list table inet psf_papercut >/dev/null 2>&1; then ok "the nftables table inet psf_papercut is already there"; return 0; fi
        if [[ $dry -eq 1 ]]; then
            echo "  would run: nft add table inet psf_papercut; nft add chain inet psf_papercut input { type filter hook input priority -10; policy accept; }"
            echo "  would run: nft add rule inet psf_papercut input ip saddr { $rules4 } tcp dport { $ports } accept"
            echo "  would run: nft add rule inet psf_papercut input ip6 saddr { $rules6 } tcp dport { $ports } accept"
            echo "  would run: nft add rule inet psf_papercut input tcp dport { $ports } reject with tcp reset"
            echo "[i] Dry run finished: nothing was changed."; return 0
        fi
        mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR" || die "cannot create $STATE_DIR"
        if nft add table inet psf_papercut && nft add chain inet psf_papercut input '{ type filter hook input priority -10; policy accept; }' \
            && nft add rule inet psf_papercut input iifname lo accept \
            && nft add rule inet psf_papercut input ip saddr "{ $rules4 }" tcp dport "{ $ports }" accept \
            && nft add rule inet psf_papercut input ip6 saddr "{ $rules6 }" tcp dport "{ $ports }" accept \
            && nft add rule inet psf_papercut input tcp dport "{ $ports }" reject with tcp reset; then
            echo "nft" >"$STATE_DIR/fw.txt"; ok "nftables table inet psf_papercut refuses ports $ports from outside the private ranges${allow:+ and $allow}"
        else nft delete table inet psf_papercut 2>/dev/null; die "nft refused the rules: nothing was left behind"; fi
    elif have iptables; then
        if [[ $dry -eq 1 ]]; then echo "  would add iptables rules: accept ports $ports from $rules4, reject the rest (comment $FW_COMMENT)"; echo "[i] Dry run finished: nothing was changed."; return 0; fi
        mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR" || die "cannot create $STATE_DIR"
        : >"$STATE_DIR/fw.txt"
        for p in ${ports//,/ }; do
            iptables -w -I INPUT -p tcp --dport "$p" -m comment --comment "$FW_COMMENT" -j REJECT --reject-with tcp-reset && echo "ipt|$p|reject" >>"$STATE_DIR/fw.txt"
            for c in ${rules4//, / } lo; do
                if [[ "$c" == lo ]]; then iptables -w -I INPUT -i lo -p tcp --dport "$p" -m comment --comment "$FW_COMMENT" -j ACCEPT && echo "ipt|$p|lo" >>"$STATE_DIR/fw.txt"
                else iptables -w -I INPUT -s "$c" -p tcp --dport "$p" -m comment --comment "$FW_COMMENT" -j ACCEPT && echo "ipt|$p|$c" >>"$STATE_DIR/fw.txt"; fi
            done
        done
        ok "iptables rules refuse ports $ports from outside the private ranges${allow:+ and $allow} (IPv4 only; block IPv6 at the edge)"
    else die "neither nft nor iptables was found"; fi
    inf "Not saved: a reboot removes it. Undo with: $SCRIPT_NAME rollback"
    caution "A reverse proxy or port forward on another machine still reaches the server from the internet: block it there too"
    return 0
}
cmd_rollback() {
    local dry=0 f="$STATE_DIR/fw.txt" k p c
    while [[ $# -gt 0 ]]; do case "$1" in --dry-run) dry=1 ;; *) die "Unknown rollback option: $1 (--dry-run)" ;; esac; shift; done
    [[ -s "$f" ]] || { echo "[i] Nothing to roll back (no $f)."; return 0; }
    [[ $dry -eq 1 ]] || need_root "rollback changes the packet filter"
    while IFS='|' read -r k p c; do
        if [[ $dry -eq 1 ]]; then echo "  would remove: $k $p $c"; continue; fi
        case "$k" in
            nft) nft delete table inet psf_papercut 2>/dev/null && ok "removed the nftables table inet psf_papercut" || caution "the table was already gone" ;;
            ipt) case "$c" in
                    reject) iptables -w -D INPUT -p tcp --dport "$p" -m comment --comment "$FW_COMMENT" -j REJECT --reject-with tcp-reset 2>/dev/null ;;
                    lo) iptables -w -D INPUT -i lo -p tcp --dport "$p" -m comment --comment "$FW_COMMENT" -j ACCEPT 2>/dev/null ;;
                    *) iptables -w -D INPUT -s "$c" -p tcp --dport "$p" -m comment --comment "$FW_COMMENT" -j ACCEPT 2>/dev/null ;;
                 esac && ok "removed the iptables rule for $p ($c)" ;;
        esac
    done <"$f"
    [[ $dry -eq 1 ]] && { echo "[i] Dry run finished: nothing was changed."; return 0; }
    mv -f -- "$f" "$f.restored-$(date -u +%Y%m%dT%H%M%SZ)"
    caution "The Application Server's ports are open to every address again"; return 0
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "PaperCut NG/MF under targeted attack (PaperCut notice of Dec. 24, 2026; fixes due 23:00 UTC Dec. 28)"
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
