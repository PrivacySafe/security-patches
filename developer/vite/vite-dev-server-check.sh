#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# Vite dev server code execution, exploited: check, hunt, mitigate  (v1)
# CVE-2026-140097 (GHSA-p4f5-76q4-ffq7)
# One unauthenticated request to a Vite dev server reachable over the network
# reads files outside the project and runs code as the developer who started
# it. Only a dev server exposed with --host or server.host is affected; the
# default (localhost) is not. CVSS 9.1. Fixed Nov. 9, 2026; CISA added it to
# its KEV catalog on Dec. 11, 2026. Attackers use it to steal AI coding tool
# logins (Claude Code, Codex, Gemini CLI, Antigravity), cloud keys, and SSH
# keys, and to plant an in-memory backdoor that answers POST .../_sw_rpc.
#
#   Affected and fixed: vite 4.0.0 to 6.4.5 -> 6.4.6 (no 4.x or 5.x fix);
#   7.0.0 to 7.3.7 -> 7.3.8; 8.0.0 to 8.1.6 -> 8.1.7; 8.2.0 to 8.2.4 -> 8.2.5
#   (published as 8.2.6); 8.3.0 to 8.3.6 -> 8.3.7; vite-plus 1.5.0 and
#   earlier -> 1.5.1. On Vite 8 the fix is in Rolldown: 8.1.7 needs rolldown
#   1.1.7, and 8.2.5 and 8.3.7 need 1.2.17; a lockfile that keeps an older
#   rolldown is not fixed.
#
# Usage:
#   vite-dev-server-check.sh check [DIR ...]   # read-only: vite, vite-plus, rolldown; --host in scripts, configs, Dockerfiles; listening dev servers
#   vite-dev-server-check.sh hunt [--self-test] # read-only: the backdoor, its persistence, logs, and the AI tool settings it could change
#   vite-dev-server-check.sh mitigate [--allow CIDR[,CIDR]] [--dry-run]
#                                              # refuse dev server ports (5173-5199, 4173-4180) from anywhere but this machine
#   vite-dev-server-check.sh rollback [--dry-run]
#   vite-dev-server-check.sh version | --help
#
# Exit codes: check: 0 nothing to do, 1 affected, 2 could not check. hunt: 0
# nothing found, 1 something to look at, 2 could not check. No Vite project
# found: not applicable, exit 0.
#
# check reads node_modules/vite, vite-plus, and rolldown under DIR (default
# /home /root /srv /opt /var/www /workspace), and in running docker and podman
# containers; finds --host in package.json scripts, server.host in vite.config
# files, and --host or 0.0.0.0 next to vite in Dockerfiles and compose files;
# and lists node processes listening on the dev server ports on an address
# other than loopback.
#
# hunt looks for the _sw_rpc backdoor and its persistence: node processes that
# ignore SIGINT, SIGTERM, and SIGHUP together (the patched process does), the
# operator SSH key (ending IlzpWhlT3hHat) in authorized_keys files,
# /etc/sudoers.d/99-* files with NOPASSWD, POST .../_sw_rpc and the
# __vite-browser-external backtick payloads in proxy logs, and recently
# changed hooks and MCP servers in ~/.claude, ~/.codex, ~/.cursor, and
# mcp*.json files. --self-test sends the published harmless probe (return
# "alive") to each local dev server: an infected one answers RCE_B64:YWxpdmU=.
#
# mitigate adds an nftables table of its own (inet psf_vite), or iptables
# rules with a comment where nft is missing, that refuse the dev server ports
# from every interface but loopback; --allow keeps the listed IPv4 networks
# working. Not saved: a reboot removes it. rollback deletes it. The real fixes:
# update Vite, stop binding dev servers to --host, and, if hunt finds
# anything, rotate every credential the README lists.
#
# Environment: VITE_ROOTS, LOG_FILES, SCAN_CONTAINERS, STATE_DIR, PSF_LOCK_WAIT.
#
# Sources: Vite advisory GHSA-p4f5-76q4-ffq7 (Nov. 10, 2026); CISA KEV
# (Dec. 11, 2026); Lupovis and Unit 42 reports as summarized by SSD Nodes;
# StepSecurity; OX Security.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/developer/vite/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="vite-dev-server-check.sh"
SCRIPT_VERSION="1.0.1"
SCRIPT_DATE="2026-12-25"
CVE="CVE-2026-140097"
VITE_ROOTS="${VITE_ROOTS:-/home /root /srv /opt /var/www /workspace}"
LOG_FILES="${LOG_FILES:-}"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/vite}"
PORTS_NFT="5173-5199, 4173-4180"; PORTS_IPT=("5173:5199" "4173:4180")
OP_KEY="IlzpWhlT3hHat"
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
json_version() { grep -oE '"version"[[:space:]]*:[[:space:]]*"[^"]+"' "$1" 2>/dev/null | head -n1 | sed -E 's/.*"([^"]+)"$/\1/'; }

vite_fix() {   # version -> prints the fixed version and returns 1 when affected
    local v="${1%%-*}"
    ver_lt "$v" 4.0.0 && return 0
    if ver_lt "$v" 6.4.6; then echo 6.4.6; return 1; fi
    case "$v" in
        7.*) ver_lt "$v" 7.3.8 && { echo 7.3.8; return 1; } ;;
        8.0.*|8.1.*) ver_lt "$v" 8.1.7 && { echo 8.1.7; return 1; } ;;
        8.2.*) ver_lt "$v" 8.2.5 && { echo 8.2.5; return 1; } ;;
        8.3.*) ver_lt "$v" 8.3.7 && { echo 8.3.7; return 1; } ;;
    esac
    return 0
}
rolldown_need() { case "$1" in 8.0.*|8.1.*) echo 1.1.7 ;; 8.2.*|8.3.*) echo 1.2.17 ;; *) echo "" ;; esac; }

RC=0
judge_mods() {   # <node_modules dir> <label>
    local nm="$1" label="$2" v fx rd need
    if [[ -f "$nm/vite/package.json" ]]; then
        v="$(json_version "$nm/vite/package.json")"
        if fx="$(vite_fix "$v")"; then
            need="$(rolldown_need "$v")"
            if [[ -n "$need" ]]; then
                rd="$(json_version "$nm/rolldown/package.json")"
                if [[ -n "$rd" ]] && ver_lt "$rd" "$need"; then bad "$label: vite $v with rolldown $rd: the Vite 8 fix lives in rolldown $need, and the lockfile kept an older one. Update rolldown"; RC=1; return; fi
            fi
            ok "$label: vite $v"
        else
            PSF_KIND=exploited bad "$label: vite $v is affected by $CVE (exploited, CISA KEV since Dec. 11, 2026) whenever its dev server is reachable over the network. Update to $fx or later"
            RC=1
        fi
    fi
    if [[ -f "$nm/vite-plus/package.json" ]]; then
        v="$(json_version "$nm/vite-plus/package.json")"
        if ver_lt "$v" 1.5.1; then bad "$label: vite-plus $v bundles an affected Vite: update to 1.5.1 or later"; RC=1
        else ok "$label: vite-plus $v"; fi
    fi
}
exposed_settings() {   # <project dir> -> prints where --host or server.host is set
    local p="$1" f
    [[ -f "$p/package.json" ]] && grep -nE '"[^"]*"[[:space:]]*:[[:space:]]*"[^"]*\bvite\b[^"]*--host' "$p/package.json" 2>/dev/null | sed "s#^#$p/package.json:#"
    for f in "$p"/vite.config.{js,mjs,cjs,ts,mts,cts}; do
        [[ -f "$f" ]] && grep -nE "host[[:space:]]*:[[:space:]]*(true|'0\.0\.0\.0'|\"0\.0\.0\.0\"|'::'|\"::\")" "$f" 2>/dev/null | sed "s#^#$f:#"
    done
    for f in "$p"/Dockerfile* "$p"/docker-compose*.y*ml "$p"/compose*.y*ml "$p"/.devcontainer/devcontainer.json; do
        [[ -f "$f" ]] && grep -nE 'vite[^#]*(--host|0\.0\.0\.0)' "$f" 2>/dev/null | sed "s#^#$f:#"
    done
    return 0
}

cmd_check() {
    local d nm p any=0 line
    local -a roots=() mods=()
    if [[ $# -gt 0 ]]; then roots=("$@"); else read -r -a roots <<<"$VITE_ROOTS"
        ctr_stage 'package.json' '*/node_modules/vite/package.json' "/app /srv /opt /usr/src /home /workspace /root"
        ctr_stage 'package.json' '*/node_modules/vite-plus/package.json' "/app /srv /opt /usr/src /home /workspace /root"
        ctr_stage 'package.json' '*/node_modules/rolldown/package.json' "/app /srv /opt /usr/src /home /workspace /root"
        roots+=(${CTR_DIRS[@]+"${CTR_DIRS[@]}"})
    fi
    step "Vite in projects"
    mapfile -t mods < <(for d in "${roots[@]}"; do [[ -d "$d" ]] && find "$d" -xdev -maxdepth 9 \( -path '*/node_modules/vite/package.json' -o -path '*/node_modules/vite-plus/package.json' \) -not -path '*/node_modules/*/node_modules/*' 2>/dev/null; done | sed -E 's#/(vite|vite-plus)/package\.json$##' | sort -u)
    for nm in ${mods[@]+"${mods[@]}"}; do
        any=1; p="${nm%/node_modules}"
        judge_mods "$nm" "$(disp "$p")"
        while IFS= read -r line; do [[ -n "$line" ]] && caution "$(disp "$p"): the dev server is exposed to the network here: $(disp "$line" | cut -c1-160)"; done < <(exposed_settings "$p")
    done
    step "Dev servers listening now"
    if have ss; then
        while IFS= read -r line; do
            [[ -n "$line" ]] || continue; any=1
            PSF_KIND=exposed caution "a node process listens on a dev server port on every address or a network address: $line"
        done < <(ss -ltnpH 2>/dev/null | awk '$4 ~ /:(51[7-9][0-9]|4173|417[4-9]|4180)$/ && $4 !~ /^(127\.|\[::1\]|::1)/ && $0 ~ /node|vite|bun|deno/')
    else inf "ss not found: listening ports not read"; fi
    [[ $any -eq 1 ]] || na_exit "no Vite project, vite-plus, or listening dev server found under ${roots[*]}"
    echo; echo "===== Verdict ====="
    if [[ $RC -eq 1 ]]; then bad "Update Vite (above) and restart every dev server. Stop binding dev servers to --host or server.host; until the update: $SCRIPT_NAME mitigate. Then run $SCRIPT_NAME hunt"; return 1; fi
    ok "No affected Vite found"; return 0
}

cmd_hunt() {
    local selftest=0 f n pid any=0 found=0 port line
    local -a logs=()
    while [[ $# -gt 0 ]]; do case "$1" in --self-test) selftest=1 ;; *) die "Unknown hunt option: $1 (--self-test)" ;; esac; shift; done
    step "Node processes that ignore SIGINT, SIGTERM, and SIGHUP (the patched dev server does)"
    for f in /proc/[0-9]*/status; do
        pid="${f#/proc/}"; pid="${pid%/status}"
        grep -qE '^Name:[[:space:]]*(node|vite|bun)' "$f" 2>/dev/null || continue
        any=1
        n="$(awk '/^SigIgn:/{print $2}' "$f")"
        [[ -n "$n" ]] || continue
        if (( (16#$n & 0x4003) == 0x4003 )); then PSF_KIND=indicator bad "process $pid ($(tr '\0' ' ' </proc/"$pid"/cmdline 2>/dev/null | cut -c1-120)) ignores SIGINT, SIGTERM, and SIGHUP: the _sw_rpc backdoor does this. Stop it with kill -9 $pid after keeping evidence"; found=1; fi
    done
    [[ $found -eq 0 ]] && ok "no node process ignores all three signals"
    step "Persistence"
    local keys=0
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue; keys=1; any=1
        grep -qF "$OP_KEY" "$f" 2>/dev/null && { PSF_KIND=indicator bad "$f holds the operator key (ending $OP_KEY)"; found=1; }
    done < <(ls -1 /root/.ssh/authorized_keys* /home/*/.ssh/authorized_keys* 2>/dev/null)
    [[ $keys -eq 1 ]] && ! grep -qsF "$OP_KEY" /root/.ssh/authorized_keys* /home/*/.ssh/authorized_keys* && ok "no authorized_keys file holds the operator key"
    for f in /etc/sudoers.d/99-*; do
        [[ -f "$f" ]] || continue; any=1
        grep -qE 'NOPASSWD:[[:space:]]*ALL' "$f" 2>/dev/null && { PSF_KIND=indicator bad "$f gives passwordless sudo to everything ($(stat -c %y "$f" 2>/dev/null | cut -c1-16)): the backdoor writes a file of this name"; found=1; }
    done
    step "Proxy and access logs"
    if [[ -n "$LOG_FILES" ]]; then read -r -a logs <<<"$LOG_FILES"
    else for f in /var/log/nginx/*access*.log* /var/log/apache2/*access*.log* /var/log/caddy/*.log*; do [[ -f "$f" ]] && logs+=("$f"); done; fi
    for f in ${logs[@]+"${logs[@]}"}; do
        [[ -r "$f" ]] || continue; any=1
        n="$(read_log "$f" | grep -acE 'POST [^ ]*/_sw_rpc|__vite-(browser-external|optional-peer-dep):(`|%60)')"
        [[ "${n:-0}" -gt 0 ]] && { PSF_KIND=indicator bad "$f: $n request(s) with the _sw_rpc backdoor path or the __vite-browser-external payload: $(read_log "$f" | grep -aE 'POST [^ ]*/_sw_rpc|__vite-(browser-external|optional-peer-dep):(`|%60)' | head -n 2 | cut -c1-160 | tr '\n' ' ')"; found=1; }
    done
    step "AI coding tool settings the backdoor could have changed"
    local h cnt=0
    for h in /root /home/*; do
        for f in "$h/.claude/settings.json" "$h/.claude/settings.local.json" "$h/.claude.json" "$h/.codex/config.toml" "$h/.cursor/mcp.json" "$h"/.config/*/mcp*.json; do
            [[ -f "$f" ]] || continue; any=1; cnt=$((cnt+1))
            if find "$f" -newermt 2026-11-09 2>/dev/null | grep -q .; then
                if grep -qE '"(command|url)"[[:space:]]*:[[:space:]]*"[^"]*(/tmp/|/dev/shm|curl |wget |base64|\| *sh|bash -c|nc |\.sh")|^[[:space:]]*command[[:space:]]*=.*(/tmp/|curl |wget |base64)' "$f" 2>/dev/null; then
                    PSF_KIND=indicator bad "$f changed after Nov. 9, 2026 and runs a command from /tmp, a download, or base64: review its hooks and MCP servers"; found=1
                else inf "$f changed after Nov. 9, 2026: review its hooks and MCP servers"; fi
            fi
        done
    done
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue; any=1
        grep -qE '"command"[[:space:]]*:[[:space:]]*"[^"]*(/tmp/|/dev/shm|curl |wget |base64)' "$f" 2>/dev/null && { PSF_KIND=indicator bad "$f: an MCP server runs a command from /tmp, a download, or base64"; found=1; }
    done < <(for d in $VITE_ROOTS; do [[ -d "$d" ]] && find "$d" -xdev -maxdepth 6 \( -name 'mcp*.json' -o -name '.mcp.json' \) -not -path '*/node_modules/*' 2>/dev/null; done)
    inf "$cnt AI tool settings file(s) read"
    if [[ $selftest -eq 1 ]]; then
        step "Self-test of local dev servers (the published probe: return \"alive\")"
        have curl && have python3 || die "--self-test needs curl and python3"
        local body; body="$(mktemp)"; python3 -I -c 'import sys,zlib; c=zlib.compressobj(9, zlib.DEFLATED, -15); sys.stdout.buffer.write(c.compress(b"return \"alive\"")+c.flush())' >"$body"
        while IFS= read -r port; do
            [[ -n "$port" ]] || continue; any=1
            if curl -s -m 5 -X POST --data-binary @"$body" "http://127.0.0.1:$port/_sw_rpc" 2>/dev/null | grep -q 'RCE_B64:YWxpdmU='; then PSF_KIND=indicator bad "the dev server on port $port answered the probe: it runs the _sw_rpc backdoor"; found=1
            else ok "the dev server on port $port did not answer the probe (this does not rule out LILITH_VITE_V3, or an implant a restart already wiped)"; fi
        done < <(ss -ltnH 2>/dev/null | awk '{print $4}' | grep -oE ':(51[7-9][0-9])$' | tr -d : | sort -u)
        rm -f -- "$body"
    fi
    echo; echo "===== Verdict ====="
    [[ $any -eq 1 ]] || { echo "[?] Could not check: nothing was readable (run as root, set LOG_FILES)."; return 2; }
    if [[ $found -eq 1 ]]; then bad "Signs of the attack (above). Keep evidence, kill -9 the dev server, update Vite, then rotate everything the README lists: SSH keys, AI tool logins and API keys, cloud keys, kubeconfig, and .env secrets"; return 1; fi
    ok "Nothing found where this could read. A restart wipes the in-memory backdoor: a clean result does not clear a machine whose dev server was exposed while affected"; return 0
}

# ---------- mitigate and rollback: packet filter ----------------------------
FW_COMMENT="psf-vite-$CVE"
cmd_mitigate() {
    local dry=0 allow="" c rule
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dry-run) dry=1 ;;
            --allow) shift; allow="${1:-}"; for c in ${allow//,/ }; do [[ "$c" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}(/[0-9]{1,2})?$ ]] || die "--allow takes IPv4 addresses or networks, comma separated: $c"; done ;;
            *) die "Unknown mitigate option: $1 (--allow CIDR[,CIDR] --dry-run)" ;;
        esac
        shift
    done
    [[ $dry -eq 1 ]] || need_root "mitigate changes the packet filter"
    [[ $dry -eq 1 ]] && step "Dry run: nothing will be changed"
    step "Dev server ports closed to everything but this machine${allow:+ and $allow}"
    [[ $dry -eq 1 ]] || { mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR"; } || die "cannot create $STATE_DIR"
    if have nft; then
        if nft list table inet psf_vite >/dev/null 2>&1; then ok "the nftables table inet psf_vite is already there"; return 0; fi
        rule="iifname != \"lo\" tcp dport { $PORTS_NFT } reject with tcp reset"
        if [[ $dry -eq 1 ]]; then
            echo "  would run: nft add table inet psf_vite; nft add chain inet psf_vite input { type filter hook input priority -10; policy accept; }"
            [[ -n "$allow" ]] && echo "  would run: nft add rule inet psf_vite input ip saddr { $allow } tcp dport { $PORTS_NFT } accept"
            echo "  would run: nft add rule inet psf_vite input $rule"; echo "[i] Dry run finished: nothing was changed."; return 0
        fi
        if nft add table inet psf_vite && nft add chain inet psf_vite input '{ type filter hook input priority -10; policy accept; }' \
            && { [[ -z "$allow" ]] || nft add rule inet psf_vite input ip saddr "{ $allow }" tcp dport "{ $PORTS_NFT }" accept; } \
            && nft add rule inet psf_vite input iifname != '"lo"' tcp dport "{ $PORTS_NFT }" reject with tcp reset; then
            echo "nft" >"$STATE_DIR/fw.txt"; ok "nftables table inet psf_vite refuses ports $PORTS_NFT from other machines${allow:+ (except $allow)}"
        else nft delete table inet psf_vite 2>/dev/null; die "nft refused the rules: nothing was left behind"; fi
    elif have iptables; then
        local p
        if [[ $dry -eq 1 ]]; then for p in "${PORTS_IPT[@]}"; do echo "  would run: iptables -I INPUT ! -i lo -p tcp --dport $p -m comment --comment $FW_COMMENT -j REJECT (and ip6tables)"; done; echo "[i] Dry run finished: nothing was changed."; return 0; fi
        : >"$STATE_DIR/fw.txt"
        for p in "${PORTS_IPT[@]}"; do
            iptables -w -I INPUT ! -i lo -p tcp --dport "$p" -m comment --comment "$FW_COMMENT" -j REJECT --reject-with tcp-reset && echo "ipt4|$p" >>"$STATE_DIR/fw.txt"
            have ip6tables && ip6tables -w -I INPUT ! -i lo -p tcp --dport "$p" -m comment --comment "$FW_COMMENT" -j REJECT --reject-with tcp-reset && echo "ipt6|$p" >>"$STATE_DIR/fw.txt"
            for c in ${allow//,/ }; do iptables -w -I INPUT -s "$c" -p tcp --dport "$p" -m comment --comment "$FW_COMMENT" -j ACCEPT && echo "ipt4a|$p|$c" >>"$STATE_DIR/fw.txt"; done
        done
        ok "iptables rules refuse ports 5173-5199 and 4173-4180 from other machines${allow:+ (except $allow)}"
    else die "neither nft nor iptables was found"; fi
    inf "Not saved: a reboot removes it. Undo with: $SCRIPT_NAME rollback"
    caution "This closes the ports, not the flaw: update Vite, drop --host, and run $SCRIPT_NAME hunt"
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
            nft) nft delete table inet psf_vite 2>/dev/null && ok "removed the nftables table inet psf_vite" || caution "the table inet psf_vite was already gone" ;;
            ipt4) iptables -w -D INPUT ! -i lo -p tcp --dport "$p" -m comment --comment "$FW_COMMENT" -j REJECT --reject-with tcp-reset 2>/dev/null && ok "removed the iptables rule for $p" ;;
            ipt6) ip6tables -w -D INPUT ! -i lo -p tcp --dport "$p" -m comment --comment "$FW_COMMENT" -j REJECT --reject-with tcp-reset 2>/dev/null && ok "removed the ip6tables rule for $p" ;;
            ipt4a) iptables -w -D INPUT -s "$c" -p tcp --dport "$p" -m comment --comment "$FW_COMMENT" -j ACCEPT 2>/dev/null && ok "removed the allow rule for $c, $p" ;;
        esac
    done <"$f"
    [[ $dry -eq 1 ]] && { echo "[i] Dry run finished: nothing was changed."; return 0; }
    mv -f -- "$f" "$f.restored-$(date -u +%Y%m%dT%H%M%SZ)"
    return 0
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "Vite dev server code execution ($CVE), on CISA's KEV list since Dec. 11, 2026"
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
