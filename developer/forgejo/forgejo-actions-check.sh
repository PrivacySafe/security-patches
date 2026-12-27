#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# Forgejo Actions exploit warning: check, hunt, mitigate  (v1)
# No CVE assigned (Codeberg notice, Dec. 22, 2026)
# Codeberg reported that a Forgejo contributor used an exploit in Forgejo
# Actions against the Forgejo organization on Codeberg. Codeberg disabled
# Actions and recommends that public Forgejo hosts do the same until a fix is
# in place. No affected version range or fix had been published as of Dec. 23,
# 2026: 17.0.4 and 15.0.14 LTS (Dec. 17) predate the warning. From Forgejo
# 1.21, Actions is on when app.ini does not set it. Not on CISA's KEV list.
#
# Usage:
#   forgejo-actions-check.sh check            # read-only: Forgejo version, whether Actions is on (app.ini, the default, environment overrides), runners, containers
#   forgejo-actions-check.sh hunt [--days N]  # read-only: workflow file changes in hosted repositories, runners and their recent jobs
#   forgejo-actions-check.sh mitigate [--dry-run] [--restart]
#                                             # set [actions] ENABLED = false in the active app.ini (backed up first), then restart Forgejo
#   forgejo-actions-check.sh rollback [--dry-run] [--restart] [--force]
#                                             # put app.ini back byte for byte, if nothing else changed it since
#   forgejo-actions-check.sh version | --help
#
# Exit codes: check: 0 nothing to do, 1 Actions is on (or cannot be ruled
# out), 2 could not check. hunt: 0 nothing found, 1 something to look at, 2
# could not check. No Forgejo: not applicable, exit 0.
#
# check finds Forgejo by its binary (on the path, in the usual places, or
# running) and reads "forgejo --version". It reads the active app.ini (the
# --config of the running process, then the usual places), the
# FORGEJO__actions__ENABLED and GITEA__actions__ENABLED overrides in the
# running process's environment (as root), and app.ini files in running
# containers. Actions counts as on when app.ini says so or says nothing, on
# 1.21 or later. It never prints a secret or token from app.ini or a runner.
#
# mitigate edits only the ENABLED line of [actions] (adding the section if it
# is missing), keeps the original in STATE_DIR, and with --restart restarts the
# systemd unit (forgejo or gitea). A full restart is needed; Forgejo reads
# app.ini only at start. In a container, or where an environment override sets
# Actions, it prints the change to make instead: set
# FORGEJO__actions__ENABLED=false and recreate the container. Before switching
# Actions back on, wait for Forgejo's security announcement and a fixed
# release, then: forgejo-actions-check.sh rollback --restart.
#
# Environment: FORGEJO_INI (space separated files) replaces app.ini discovery,
# REPO_ROOTS (where hunt looks for repositories), SCAN_CONTAINERS, STATE_DIR,
# PSF_LOCK_WAIT.
#
# Sources: Codeberg's notice of Dec. 22, 2026; Forgejo documentation on
# Actions (default setting and how to disable it), the configuration file and
# restart requirement, workflows, job tokens, and secrets; Forgejo releases
# and security announcements; CISA KEV catalog (Dec. 22, 2026); tldrcve.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/developer/forgejo/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="forgejo-actions-check.sh"
SCRIPT_VERSION="1.0.1"
SCRIPT_DATE="2026-12-25"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/forgejo-actions}"
REPO_ROOTS="${REPO_ROOTS:-}"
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

bin_version() { timeout 10 "$1" --version 2>/dev/null | head -n1 | sed -nE 's/^[Ff]orgejo version v?([0-9][0-9.]*).*/\1/p'; }
discover_bins() {
    local b pid exe
    {
        for b in "$(command -v forgejo 2>/dev/null)" /usr/local/bin/forgejo /usr/bin/forgejo /opt/forgejo/forgejo /var/lib/forgejo/forgejo /home/git/forgejo /app/gitea/gitea; do
            [[ -n "$b" && -x "$b" && -f "$b" ]] && readlink -f "$b"
        done
        for pid in $(pgrep -f '(^|/)(forgejo|gitea)( |$)' 2>/dev/null); do
            exe="$(readlink "/proc/$pid/exe" 2>/dev/null)"
            [[ -n "$exe" && "$exe" != *"(deleted)" && -x "$exe" ]] && echo "$exe"
        done
    } | awk 'NF && !seen[$0]++'
}
proc_pids() { pgrep -f '(^|/)(forgejo|gitea) +web' 2>/dev/null; pgrep -x forgejo 2>/dev/null; }
ini_files() {
    local f pid c
    if [[ -n "${FORGEJO_INI:-}" ]]; then for f in $FORGEJO_INI; do [[ -r "$f" ]] && echo "$f"; done; return 0; fi
    {
        for pid in $(proc_pids | sort -u); do
            c="$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null | grep -oE -- '(--config|-c)[ =][^ ]+' | head -n1 | sed -E 's/^(--config|-c)[ =]//')"
            [[ -n "$c" && "$c" != /* ]] && c="$(readlink -f "/proc/$pid/cwd" 2>/dev/null)/$c"
            [[ -n "$c" ]] && echo "$c"
        done
        echo /etc/forgejo/app.ini; echo /var/lib/forgejo/custom/conf/app.ini; echo /home/git/forgejo/custom/conf/app.ini
        echo /opt/forgejo/custom/conf/app.ini; echo /data/gitea/conf/app.ini; echo /usr/local/etc/forgejo/conf/app.ini
    } | awk 'NF && !seen[$0]++' | while read -r f; do [[ -r "$f" ]] && { echo "$f"; break; }; done
}
ini_value() {   # file section key
    awk -v sec="$(tr '[:upper:]' '[:lower:]' <<<"$2")" -v key="$(tr '[:upper:]' '[:lower:]' <<<"$3")" '
        /^[[:space:]]*[;#]/ {next}
        /^[[:space:]]*\[/ {s=tolower($0); gsub(/[[:space:]\[\]]/,"",s); cur=s; next}
        cur==sec { line=$0; sub(/^[[:space:]]+/,"",line); n=index(line,"="); if(n>0){k=tolower(substr(line,1,n-1)); gsub(/[[:space:]]/,"",k)
                   if(k==key){v=substr(line,n+1); sub(/^[[:space:]]+/,"",v); sub(/[[:space:]]+$/,"",v); gsub(/["`]/,"",v); out=tolower(v)}}}
        END{print out}' "$1"
}
default_on() { local v="$1"; [[ -z "$v" ]] && return 0; [[ "${v%%.*}" == 1 ]] && ! ver_lt "$v" "1.21" && return 0; [[ "${v%%.*}" != 1 ]]; }
env_override() {   # prints "VAR=value" for an Actions override in a running process's environment
    local pid
    for pid in $(proc_pids | sort -u); do
        tr '\0' '\n' <"/proc/$pid/environ" 2>/dev/null | grep -iE '^(FORGEJO|GITEA)__actions__ENABLED=' | head -n1
    done | awk 'NF && !seen[$0]++'
}
is_false() { [[ "$1" =~ ^(false|0|no|off)$ ]]; }
is_true() { [[ "$1" =~ ^(true|1|yes|on)$ ]]; }

RC=0
judge_ini() {   # <app.ini> <version or ""> <label>
    local f="$1" v="$2" label="$3" e
    e="$(ini_value "$f" actions enabled)"
    if is_false "$e"; then ok "$label $(disp "$f"): [actions] ENABLED = false"; return 0; fi
    if is_true "$e"; then PSF_KIND=affected bad "$label $(disp "$f"): Actions is on ([actions] ENABLED = $e). Codeberg reports an exploit in Forgejo Actions and advises public hosts to turn it off until a fix is out"; RC=1; return 1; fi
    if default_on "$v"; then PSF_KIND=affected bad "$label $(disp "$f"): Actions is on by default (app.ini does not set [actions] ENABLED, and Forgejo ${v:-of this version} defaults to on from 1.21)"; RC=1; return 1; fi
    ok "$label $(disp "$f"): Actions is off by default in Forgejo $v"
}

cmd_check() {
    [[ $# -eq 0 ]] || die "check takes no options"
    local b v="" f any=0 o d n
    local -a bins=() inis=()
    ctr_stage 'app.ini' '*app.ini' "/data /etc/forgejo /etc/gitea /var/lib/forgejo /var/lib/gitea /app /opt"
    step "Forgejo on this host"
    mapfile -t bins < <(discover_bins)
    for b in ${bins[@]+"${bins[@]}"}; do
        o="$(bin_version "$b")"
        [[ -n "$o" ]] || continue
        v="$o"; any=1; inf "$b: Forgejo $v (no fixed release was named as of Dec. 23, 2026; 17.0.4 and 15.0.14 predate the warning)"
    done
    mapfile -t inis < <(ini_files)
    for f in ${inis[@]+"${inis[@]}"}; do any=1; judge_ini "$f" "$v" "app.ini"; done
    if [[ $any -eq 1 && ${#inis[@]} -eq 0 ]]; then caution "no readable app.ini (set FORGEJO_INI): with no setting, Actions is on from 1.21, so treat it as on"; RC=1; fi
    o="$(env_override)"
    if [[ -n "$o" ]]; then
        any=1
        if is_false "$(tr '[:upper:]' '[:lower:]' <<<"${o#*=}")"; then ok "the running process has ${o%%=*} = false"
        else bad "the running process has ${o%%=*} = ${o#*=}: an environment override that turns Actions on, whatever app.ini says"; RC=1; fi
    fi
    if pgrep -f 'forgejo-runner|act_runner' >/dev/null 2>&1 || have forgejo-runner; then inf "a Forgejo runner is installed or running here: stop it while Actions is paused (systemctl stop forgejo-runner)"; fi
    if [[ ${#CTR_DIRS[@]} -gt 0 ]]; then
        step "Containers"
        for d in "${CTR_DIRS[@]}"; do
            while IFS= read -r f; do
                any=1
                if grep -qi forgejo "$f" 2>/dev/null; then n="Forgejo container"; else n="Forgejo or Gitea container"; fi
                judge_ini "$f" "" "$n" || inf "  in a container, set FORGEJO__actions__ENABLED=false in its environment (compose file) and recreate it"
            done < <(find "$d" -type f -name app.ini 2>/dev/null)
        done
    fi
    [[ $any -eq 1 ]] || na_exit "no Forgejo found"
    echo; echo "===== Verdict ====="
    if [[ $RC -eq 1 ]]; then
        bad "Turn Actions off until Forgejo publishes a fix: $SCRIPT_NAME mitigate --restart (tell teams whose builds and releases depend on it). Then: $SCRIPT_NAME hunt"
        inf "On a private server, pause it too if people you do not trust can run workflows (anyone who can push to a repository, or open pull requests where forks run jobs)"
        return 1
    fi
    ok "Actions is off: nothing to do. Leave it off until Forgejo announces a fix"; return 0
}

cmd_hunt() {
    local days=30 r repo n any=0 found=0 cnt=0 f
    local -a roots=()
    while [[ $# -gt 0 ]]; do case "$1" in --days) shift; days="${1:-}"; [[ "$days" =~ ^[0-9]+$ ]] || die "--days needs a number" ;; *) die "Unknown hunt option: $1 (--days N)" ;; esac; shift; done
    if [[ -n "$REPO_ROOTS" ]]; then read -r -a roots <<<"$REPO_ROOTS"
    else
        for f in $(ini_files); do r="$(ini_value "$f" repository root)"; [[ -n "$r" && "$r" == /* ]] && roots+=("$r"); done
        roots+=(/var/lib/forgejo /data/git/repositories /home/git /srv/forgejo /opt/forgejo)
    fi
    step "Workflow file changes in the last $days days (.forgejo, .gitea, and .github workflows)"
    if have git; then
        while IFS= read -r repo; do
            [[ -f "$repo/HEAD" && -d "$repo/objects" ]] || continue
            any=1; cnt=$((cnt+1)); [[ $cnt -le 5000 ]] || break
            n="$(git -c safe.directory='*' --git-dir="$repo" log --all --since="$days days ago" --format='%h %an %ad' --date=short -- .forgejo/workflows .gitea/workflows .github/workflows 2>/dev/null | head -n 5)"
            if [[ -n "$n" ]]; then
                PSF_KIND=indicator caution "$repo: workflow changes: $(tr '\n' ';' <<<"$n" | sed 's/;$//; s/;/; /g'): confirm each was authorized"
                found=1
            fi
        done < <(for r in ${roots[@]+"${roots[@]}"}; do [[ -d "$r" ]] && find "$r" -xdev -maxdepth 4 -type d -name '*.git' 2>/dev/null; done | awk '!seen[$0]++')
        [[ $any -eq 1 ]] && inf "repositories read: $cnt"
        [[ $any -eq 1 && $found -eq 0 ]] && ok "no workflow file changed in the last $days days"
    else caution "git is not installed: repositories cannot be read"; fi
    step "Runners"
    for f in /etc/forgejo-runner/.runner /var/lib/forgejo-runner/.runner /home/*/.runner /root/.runner /opt/forgejo-runner/.runner; do
        [[ -f "$f" ]] && { any=1; inf "runner registration $f (it holds a token: if a job ran a hostile workflow on this runner, unregister it and register a new one)"; }
    done
    if have journalctl; then
        n="$(journalctl -u forgejo-runner -u act_runner --since "-${days}d" --no-pager 2>/dev/null | grep -ciE 'task [0-9]+|job')"
        [[ "${n:-0}" -gt 0 ]] && { any=1; inf "the runner logged $n job line(s) in the last $days days: compare the jobs with what your teams ran (journalctl -u forgejo-runner)"; }
    fi
    echo; echo "===== Verdict ====="
    [[ $any -eq 1 ]] || { echo "[?] Could not check: no repository or runner found (set REPO_ROOTS)."; return 2; }
    inf "Also review in the web interface: Site Administration > Actions (runners and jobs), recent releases, and job logs, including activity before Actions was turned off"
    if [[ $found -eq 1 ]]; then caution "Something to look at (above). Workflows can read stored secrets: revoke and replace any secret a job may have exposed"; return 1; fi
    ok "Nothing found where this could read"; return 0
}

unit_name() { local u; for u in forgejo gitea; do systemctl cat "$u.service" >/dev/null 2>&1 && { echo "$u"; return; }; done; }
do_restart() {
    local u; u="$(unit_name)"
    if [[ -z "$u" ]]; then caution "no forgejo or gitea systemd unit: restart Forgejo yourself (a full restart, not a reload)"; return 0; fi
    if [[ "${DRY:-0}" -eq 1 ]]; then inf "would run: systemctl restart $u"; return 0; fi
    if systemctl restart "$u"; then ok "restarted $u"; else bad "systemctl restart $u failed: see journalctl -u $u"; return 1; fi
}
cmd_mitigate() {
    local restart=0 f tmp o
    DRY=0
    while [[ $# -gt 0 ]]; do case "$1" in --dry-run) DRY=1 ;; --restart) restart=1 ;; *) die "Unknown mitigate option: $1 (--dry-run --restart)" ;; esac; shift; done
    [[ $DRY -eq 1 ]] || need_root "mitigate changes app.ini"
    f="$(ini_files | head -n1)"
    [[ -n "$f" ]] || { o="$(discover_bins | head -n1)"; [[ -n "$o" ]] && die "Forgejo found but no app.ini (set FORGEJO_INI=/path/to/app.ini)"; ok "No Forgejo here: nothing to do"; return 0; }
    [[ $DRY -eq 1 ]] && step "Dry run: nothing will be changed"
    step "app.ini: [actions] ENABLED = false"
    if is_false "$(ini_value "$f" actions enabled)"; then ok "$f already has ENABLED = false"
    else
        [[ ! -s "$STATE_DIR/manifest.txt" ]] || die "an earlier mitigate is still in place ($STATE_DIR): roll it back first"
        tmp="$(mktemp)" || die "mktemp failed"
        awk '
            BEGIN{done=0}
            /^[[:space:]]*\[/ { if(cur=="actions" && !done){print "ENABLED = false"; done=1}
                                s=tolower($0); gsub(/[[:space:]\[\]]/,"",s); cur=s; print; next }
            cur=="actions" && tolower($0) ~ /^[[:space:]]*enabled[[:space:]]*=/ { if(!done){print "ENABLED = false"; done=1}; next }
            {print}
            END{ if(cur=="actions" && !done){print "ENABLED = false"; done=1}
                 if(!done){print ""; print "[actions]"; print "; psf-security-patches: paused after the Dec. 2026 Codeberg warning (forgejo-actions-check.sh)"; print "ENABLED = false"} }' "$f" >"$tmp"
        if [[ $DRY -eq 1 ]]; then
            inf "would change $f:"; diff -u "$f" "$tmp" | sed -n '3,$p' | sed 's/^/      /'; rm -f "$tmp"
        else
            mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR" || die "cannot create $STATE_DIR"
            cp -p -- "$f" "$STATE_DIR/app.ini.orig" || die "backup failed"
            cat "$tmp" >"$f" || { cp -p -- "$STATE_DIR/app.ini.orig" "$f"; rm -f "$tmp"; die "write failed (restored)"; }
            rm -f "$tmp"
            printf 'file\t%s\nafter\t%s\n' "$f" "$(sha256sum "$f" | cut -d' ' -f1)" >"$STATE_DIR/manifest.txt"
            is_false "$(ini_value "$f" actions enabled)" || { cp -p -- "$STATE_DIR/app.ini.orig" "$f"; rm -f "$STATE_DIR/manifest.txt"; die "the edit did not read back as false (restored)"; }
            ok "$f: ENABLED = false (original kept in $STATE_DIR)"
        fi
    fi
    o="$(env_override)"
    [[ -n "$o" ]] && ! is_false "$(tr '[:upper:]' '[:lower:]' <<<"${o#*=}")" && caution "the running process has ${o%%=*} = ${o#*=}: set it to false where it is defined (unit file, compose file) too, or it overrides app.ini"
    if [[ $restart -eq 1 ]]; then do_restart || return 1; else caution "Forgejo reads app.ini only at start: restart it now (or rerun with --restart)"; fi
    pgrep -f 'forgejo-runner|act_runner' >/dev/null 2>&1 && inf "a runner is running here: stop it too (systemctl stop forgejo-runner)"
    echo; echo "===== Verdict ====="
    if [[ $DRY -eq 1 ]]; then echo "[i] Dry run finished: nothing was changed."; else ok "Actions is paused. Undo after a fix is out with: $SCRIPT_NAME rollback --restart"; fi
}
cmd_rollback() {
    local restart=0 force=0 f want
    DRY=0
    while [[ $# -gt 0 ]]; do case "$1" in --dry-run) DRY=1 ;; --restart) restart=1 ;; --force) force=1 ;; *) die "Unknown rollback option: $1 (--dry-run --restart --force)" ;; esac; shift; done
    [[ -s "$STATE_DIR/manifest.txt" ]] || { echo "[i] Nothing to roll back (no manifest in $STATE_DIR)."; return 0; }
    [[ $DRY -eq 1 ]] || need_root "rollback changes app.ini"
    f="$(awk -F'\t' '$1=="file"{print $2}' "$STATE_DIR/manifest.txt")"; want="$(awk -F'\t' '$1=="after"{print $2}' "$STATE_DIR/manifest.txt")"
    [[ -n "$f" && -f "$STATE_DIR/app.ini.orig" ]] || die "manifest or backup incomplete in $STATE_DIR"
    if [[ "$(sha256sum "$f" 2>/dev/null | cut -d' ' -f1)" != "$want" && $force -eq 0 ]]; then die "$f changed after mitigate: restoring would lose that change (compare with $STATE_DIR/app.ini.orig, or use --force)"; fi
    if [[ $DRY -eq 1 ]]; then inf "would restore $f from $STATE_DIR/app.ini.orig"; else
        cp -p -- "$STATE_DIR/app.ini.orig" "$f" || die "restore failed"
        rm -f -- "$STATE_DIR/manifest.txt" "$STATE_DIR/app.ini.orig"
        ok "restored $f byte for byte"
    fi
    [[ $restart -eq 1 ]] && do_restart
    [[ $restart -eq 1 ]] || caution "restart Forgejo for the change to take effect"
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "Forgejo Actions exploit warning (Codeberg, Dec. 22, 2026; no CVE)"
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
