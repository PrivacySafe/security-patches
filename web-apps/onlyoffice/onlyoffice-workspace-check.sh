#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# ONLYOFFICE Workspace ViewState code execution on Mono, exploited: check, hunt, mitigate  (v1)
# CVE-2026-142119, CVE-2026-142118, CVE-2026-142121
# ONLYOFFICE Workspace (CommunityServer, the ASP.NET Web Forms server of the
# self-hosted suite) shipped with ViewState message authentication turned off
# and no machineKey. Microsoft's .NET Framework ignores that setting; Mono, which
# runs Workspace on GNU/Linux, obeys it. So the sign-in page deserializes a
# __VIEWSTATE an attacker sends, and an attacker with no account runs commands
# as the ONLYOFFICE service account. CVSS 9.8 (Airbus). Found during a real
# intrusion; a Nuclei template exists. CISA added it to its KEV catalog on
# Dec. 15, 2026 (deadline Dec. 18).
#
#   CVE-2026-142118 (9.8): every install signed its sign-in tokens with the
#   same default key. CVE-2026-142121: the onlyoffice account in the Docker
#   image had broad passwordless sudo, a path from the first flaw to root in
#   the container.
#   Affected: Workspace 12.8.0 and earlier on Mono (packages
#   onlyoffice-communityserver; Docker onlyoffice/communityserver up to
#   12.8.0.1971). Fixed: 12.9.0 (Nov. 18, 2026; Docker 12.9.0.1980), which
#   turns the check on and makes a key per install in
#   /etc/onlyoffice/communityserver/web.machinekey.config. 12.9.0 needs
#   Node.js 24.22.1 or later for its bundled services; users sign in again
#   after the update. ONLYOFFICE Docs (the editors) is a different product.
#
# Usage:
#   onlyoffice-workspace-check.sh check              # read-only: version, ViewState MAC, machineKey, sudo rule, on the host and in containers
#   onlyoffice-workspace-check.sh hunt               # read-only: POST /Auth.aspx and /Wizard.aspx in the logs, processes, files, known indicators
#   onlyoffice-workspace-check.sh mitigate [--restart] [--dry-run]
#                                                    # turn ViewState MAC on with a machineKey unique to this server, in Web.config
#   onlyoffice-workspace-check.sh rollback [--restart] [--dry-run]
#   onlyoffice-workspace-check.sh version | --help
#
# Exit codes: check: 0 nothing to do, 1 affected, 2 could not check. hunt: 0
# nothing found, 1 something to look at, 2 could not check. No Workspace found:
# not applicable, exit 0.
#
# mitigate is the interim fix: in WebStudio/Web.config (and in
# ASC.Web.Upload/Web.config when present) it sets enableViewStateMac="true"
# and adds a <machineKey> with random keys made on this server (openssl rand),
# after a copy of each file; the result must be well-formed XML or the copy is
# put back at once. Changing Web.config restarts the application, which clears
# its record of requests: if a break-in is suspected, capture memory first.
# --restart also restarts monoserve. rollback puts every file back. In a
# container, update the image instead (the change is lost on recreation).
#
# Environment: OO_ROOT (default /var/www/onlyoffice), OO_ETC, LOG_FILES,
# SCAN_CONTAINERS, STATE_DIR, PSF_LOCK_WAIT.
#
# Sources: ONLYOFFICE Workspace 12.9 release post (Nov. 18, 2026) and
# CommunityServer changelog; CVE records (Airbus); CISA KEV (Dec. 15, 2026);
# Corgea's analysis of the fix and indicators.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/web-apps/onlyoffice/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="onlyoffice-workspace-check.sh"
SCRIPT_VERSION="1.0.1"
SCRIPT_DATE="2026-12-25"
CVE="CVE-2026-142119"
OO_ROOT="${OO_ROOT:-/var/www/onlyoffice}"
OO_ETC="${OO_ETC:-/etc/onlyoffice/communityserver}"
LOG_FILES="${LOG_FILES:-}"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/onlyoffice-workspace}"
IOC_IP="46.8.102.144"; IOC_FILE="/tmp/.ol219"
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

app_version() {   # web.appsettings.config -> version.number value
    sed -nE 's/.*key="version\.number"[[:space:]]+value="([0-9.]+)".*/\1/p' "$1" 2>/dev/null | head -n1
}
pkg_version() {
    if have dpkg-query; then dpkg-query -W -f='${Version}' onlyoffice-communityserver 2>/dev/null && return 0; fi
    if have rpm; then rpm -q --qf '%{VERSION}' onlyoffice-communityserver 2>/dev/null | grep -E '^[0-9]' && return 0; fi
    return 1
}
mac_off() { grep -qiE 'enableViewStateMac[[:space:]]*=[[:space:]]*"false"' "$1" 2>/dev/null; }
has_key() { grep -qiE '<machineKey[[:space:]]' "$1" 2>/dev/null; }

RC=0
judge_root() {   # <label> <WebStudio dir> [version]
    local label="$1" ws="$2" v="${3:-}" cfg key
    [[ -n "$v" ]] || v="$(app_version "$ws/web.appsettings.config")"
    cfg="$ws/Web.config"; [[ -f "$cfg" ]] || cfg="$ws/web.config"
    if [[ -z "$v" ]]; then caution "$label: ONLYOFFICE Workspace whose version could not be read"; RC=1
    elif ver_lt "$v" 12.9.0; then
        PSF_KIND=exploited bad "$label: ONLYOFFICE Workspace $v is affected by $CVE (exploited, CISA KEV since Dec. 15, 2026): anyone can run commands as the service account through the sign-in page. Also CVE-2026-142118 (shared token-signing key). Update to 12.9.0 or later"
        RC=1
    else ok "$label: ONLYOFFICE Workspace $v (12.9.0 or later)"; fi
    if [[ -f "$cfg" ]]; then
        if mac_off "$cfg"; then bad "$label: $(disp "$cfg") has enableViewStateMac=\"false\": ViewState is not checked (a leftover Web.config brings the bug back even after an update)"; RC=1
        else ok "$label: ViewState MAC is not turned off in $(disp "$cfg")"; fi
        if has_key "$cfg"; then
            key="$ws/web.machinekey.config"
            if grep -qs 'configSource' "$cfg" && [[ -f "$key" ]] && grep -qiE 'AutoGenerate' "$key"; then caution "$label: $(disp "$key") still holds the AutoGenerate placeholder: give it a random key unique to this server"; fi
        else caution "$label: no <machineKey> in $(disp "$cfg")"; fi
    else caution "$label: Web.config not found in $(disp "$ws")"; fi
}

cmd_check() {
    [[ $# -eq 0 ]] || die "check takes no options"
    local any=0 d ws v f
    step "ONLYOFFICE Workspace on this host"
    if [[ -d "$OO_ROOT/WebStudio" ]]; then
        any=1; v="$(pkg_version)" || v=""
        judge_root "this host" "$OO_ROOT/WebStudio" "$v"
        f="$OO_ROOT/ASC.Web.Upload/Web.config"; [[ -f "$f" ]] && mac_off "$f" && caution "this host: $f also has enableViewStateMac=\"false\""
        if [[ -f "$OO_ETC/web.machinekey.config" ]]; then ok "this host: a per-install key exists in $OO_ETC/web.machinekey.config"; fi
        while IFS= read -r f; do [[ -n "$f" ]] && caution "sudo rule for onlyoffice in $f: $(grep -hE '^[[:space:]]*onlyoffice' "$f" | head -n1 | cut -c1-120) (CVE-2026-142121 if it allows more than service restarts)"; done < <(grep -lsE '^[[:space:]]*onlyoffice[[:space:]].*NOPASSWD' /etc/sudoers /etc/sudoers.d/* 2>/dev/null)
    else inf "no $OO_ROOT/WebStudio on this host"; fi
    step "Containers"
    ctr_stage 'web.appsettings.config' '*/WebStudio/web.appsettings.config' "/var/www/onlyoffice"
    ctr_stage 'Web.config' '*/WebStudio/Web.config' "/var/www/onlyoffice"
    ctr_stage 'web.machinekey.config' '*' "/var/www/onlyoffice/WebStudio /etc/onlyoffice"
    ctr_stage 'onlyoffice*' '*/sudoers.d/*' "/etc/sudoers.d"
    for d in ${CTR_DIRS[@]+"${CTR_DIRS[@]}"}; do
        while IFS= read -r ws; do
            [[ -n "$ws" ]] || continue; any=1
            judge_root "container $(basename "$d")" "$ws"
        done < <(find "$d" -type d -name WebStudio 2>/dev/null)
        while IFS= read -r f; do
            grep -qE '^[[:space:]]*onlyoffice[[:space:]].*NOPASSWD:[[:space:]]*ALL' "$f" && { bad "container $(basename "$d"): $(disp "$f") gives onlyoffice passwordless sudo to everything (CVE-2026-142121): the RCE becomes root in the container"; RC=1; }
        done < <(find "$d" -path '*/sudoers.d/*' -type f 2>/dev/null)
    done
    [[ ${#CTR_DIRS[@]} -gt 0 ]] || inf "no running container holds ONLYOFFICE Workspace (or no docker or podman)"
    [[ $any -eq 1 ]] || na_exit "no ONLYOFFICE Workspace found on this host or in running containers"
    echo; echo "===== Verdict ====="
    if [[ $RC -eq 1 ]]; then
        bad "Update to ONLYOFFICE Workspace 12.9.0 or later (Docker onlyoffice/communityserver 12.9.0.1980 or later; Node.js 24.22.1 first). Until then: $SCRIPT_NAME mitigate, keep the portal behind a VPN or an address allowlist, and run $SCRIPT_NAME hunt"
        return 1
    fi
    ok "Nothing to do"; return 0
}

cmd_hunt() {
    [[ $# -eq 0 ]] || die "hunt takes no options"
    local f n e any=0 found=0
    local -a logs=()
    step "Sign-in page requests in the logs"
    if [[ -n "$LOG_FILES" ]]; then read -r -a logs <<<"$LOG_FILES"
    else for f in /var/log/onlyoffice/nginx.*.log* /var/log/onlyoffice/*/nginx.*.log* /var/log/nginx/*access*.log*; do [[ -f "$f" ]] && logs+=("$f"); done; fi
    for f in ${logs[@]+"${logs[@]}"}; do
        [[ -r "$f" ]] || continue; any=1
        e="$(read_log "$f" | grep -aciE '"POST /Auth\.aspx[^"]*" 500 ')"
        n="$(read_log "$f" | grep -aciE '"POST /Wizard\.aspx')"
        [[ "${e:-0}" -gt 0 ]] && { PSF_KIND=indicator caution "$f: $e POST /Auth.aspx answered 500 (a deserialization attempt often ends in an error), by address: $(read_log "$f" | grep -aiE '"POST /Auth\.aspx[^"]*" 500 ' | awk '{print $1}' | sort | uniq -c | sort -rn | head -n 5 | awk '{printf "%s (%s) ", $2, $1}')"; found=1; }
        [[ "${n:-0}" -gt 0 ]] && { PSF_KIND=indicator caution "$f: $n POST /Wizard.aspx (the setup page; on a portal set up long ago, nobody should post to it)"; found=1; }
        read_log "$f" | grep -aq "$IOC_IP" && { PSF_KIND=indicator bad "$f names $IOC_IP, the command server seen in one intrusion"; found=1; }
    done
    [[ $any -eq 1 && $found -eq 0 ]] && ok "no failed sign-in POST, setup POST, or known address in the logs read"
    step "Processes and files"
    if [[ -e "$IOC_FILE" ]]; then PSF_KIND=indicator bad "$IOC_FILE exists: the implant path seen in one intrusion"; found=1; else ok "no $IOC_FILE"; fi
    if have ss && ss -tnp 2>/dev/null | grep -q "$IOC_IP"; then PSF_KIND=indicator bad "a connection to $IOC_IP now: $(ss -tnp 2>/dev/null | grep "$IOC_IP" | head -n1)"; found=1; fi
    local kids
    kids="$(ps -eo user=,pid=,ppid=,args= 2>/dev/null | awk '$1=="onlyoffice" && $4 ~ /(^|\/)(sh|bash|dash|env|curl|wget|perl|python3?|nc|ncat|socat)$/' | head -n 10)"
    if [[ -n "$kids" ]]; then PSF_KIND=indicator caution "shells or download tools running as onlyoffice (normal for some service scripts; check each parent):"; while IFS= read -r f; do echo "        $f"; done <<<"$kids"; found=1
    else ok "no shell or download tool running as onlyoffice now"; fi
    if [[ -d "$OO_ROOT" ]]; then
        any=1
        n="$(find "$OO_ROOT" -xdev -type f \( -iname 'web.config' -o -name '*.aspx' -o -name '*.ashx' -o -name '*.dll' \) -newermt "2026-10-01" 2>/dev/null | head -n 20)"
        if [[ -n "$n" ]]; then caution "pages, handlers, configs, and DLLs under $OO_ROOT changed since Oct. 1, 2026 (an update also changes them; compare with dpkg -V or rpm -V):"; while IFS= read -r f; do echo "        $f"; done <<<"$n"; found=1
        else ok "nothing under $OO_ROOT changed since Oct. 1, 2026"; fi
    fi
    echo; echo "===== Verdict ====="
    [[ $any -eq 1 ]] || { echo "[?] Could not check: no log or install was readable (set LOG_FILES and OO_ROOT)."; return 2; }
    if [[ $found -eq 1 ]]; then caution "Something to look at (above). If it was a break-in: capture memory before changing Web.config, then rotate the database credentials in web.connections.config, LDAP bind accounts, mail and integration credentials, and the ViewState key; rebuild a container from a fresh image"; return 1; fi
    ok "Nothing found in what could be read; in Docker, also read docker diff for the container"; return 0
}

# ---------- mitigate and rollback: ViewState MAC with a key of this server -----
MANIFEST=""
cmd_mitigate() {
    local dry=0 restart=0 f vk dk tmp n=0
    local -a files=()
    while [[ $# -gt 0 ]]; do case "$1" in --dry-run) dry=1 ;; --restart) restart=1 ;; *) die "Unknown mitigate option: $1 (--restart --dry-run)" ;; esac; shift; done
    for f in "$OO_ROOT/WebStudio/Web.config" "$OO_ROOT/ASC.Web.Upload/Web.config"; do [[ -f "$f" ]] && files+=("$f"); done
    [[ ${#files[@]} -gt 0 ]] || na_exit "no ONLYOFFICE Workspace Web.config under $OO_ROOT"
    [[ $dry -eq 1 ]] || need_root "mitigate changes the host"
    have openssl || die "openssl is needed to make the keys"
    have python3 || have xmllint || die "python3 or xmllint is needed to check the XML"
    [[ $dry -eq 1 ]] && step "Dry run: nothing will be changed"
    step "ViewState MAC on, with a machineKey unique to this server"
    vk="$(openssl rand -hex 64)"; dk="$(openssl rand -hex 32)"
    [[ $dry -eq 1 ]] || { mkdir -p "$STATE_DIR/backup" && chmod 700 "$STATE_DIR"; } || die "cannot create $STATE_DIR"
    MANIFEST="$STATE_DIR/manifest.txt"
    for f in "${files[@]}"; do
        if ! mac_off "$f" && has_key "$f"; then ok "$f: already has the check on and a machineKey"; continue; fi
        if [[ $dry -eq 1 ]]; then inf "would set enableViewStateMac=\"true\"$(has_key "$f" || echo ' and add a machineKey') in $f"; n=$((n+1)); continue; fi
        tmp="$(mktemp "$f.psf.XXXXXX")" || die "cannot write next to $f"
        VK="$vk" DK="$dk" python3 -I - "$f" "$tmp" <<'PYX' || { rm -f -- "$tmp"; die "could not edit $f"; }
import os, re, sys
src, dst = sys.argv[1], sys.argv[2]
t = open(src, encoding="utf-8-sig").read()
t = re.sub(r'(enableViewStateMac\s*=\s*")false(")', r'\1true\2', t, flags=re.I)
if not re.search(r'<machineKey\s', t, re.I):
    key = '<machineKey validationKey="%s" decryptionKey="%s" validation="HMACSHA256" decryption="AES" /><!-- psf-security-patches CVE-2026-142119 -->' % (os.environ["VK"].upper(), os.environ["DK"].upper())
    t, k = re.subn(r'(<system\.web(?:\s[^>]*)?>)', r'\1' + key, t, count=1)
    if k != 1:
        sys.exit("no <system.web> element")
open(dst, "w", encoding="utf-8").write(t)
import xml.dom.minidom
xml.dom.minidom.parse(dst)
PYX
        cp -p -- "$f" "$STATE_DIR/backup/$(echo "$f" | tr '/' '_')" || { rm -f -- "$tmp"; die "cannot back up $f"; }
        chmod --reference="$f" "$tmp" 2>/dev/null; chown --reference="$f" "$tmp" 2>/dev/null
        mv -f -- "$tmp" "$f" && printf '%s\t%s\n' "$f" "$STATE_DIR/backup/$(echo "$f" | tr '/' '_')" >>"$MANIFEST"
        ok "$f: enableViewStateMac=\"true\" and a machineKey made on this server (copy in $STATE_DIR/backup)"; n=$((n+1))
    done
    echo; echo "===== Verdict ====="
    if [[ $dry -eq 1 ]]; then echo "[i] Dry run finished: $n file(s) would change."; return 0; fi
    [[ $n -gt 0 ]] || { ok "Nothing needed changing"; return 0; }
    if [[ $restart -eq 1 ]]; then
        if have systemctl && systemctl restart monoserve 2>/dev/null; then ok "monoserve restarted"; else caution "could not restart monoserve: restart it, or the whole server"; fi
    else inf "ASP.NET picks up a changed Web.config by itself; --restart also restarts monoserve"; fi
    ok "Undo with: $SCRIPT_NAME rollback. Users may need to sign in again"
    caution "This closes the ViewState path only; CVE-2026-142118 (shared token key) needs 12.9.0. Update, and keep the portal behind a VPN or allowlist until then"
    return 0
}
cmd_rollback() {
    local dry=0 restart=0 f b man="$STATE_DIR/manifest.txt" rc=0
    while [[ $# -gt 0 ]]; do case "$1" in --dry-run) dry=1 ;; --restart) restart=1 ;; *) die "Unknown rollback option: $1 (--restart --dry-run)" ;; esac; shift; done
    [[ -s "$man" ]] || { echo "[i] Nothing to roll back (no $man)."; return 0; }
    [[ $dry -eq 1 ]] || need_root "rollback changes the host"
    while IFS=$'\t' read -r f b; do
        [[ -f "$b" ]] || { caution "backup missing for $f"; rc=1; continue; }
        if [[ $dry -eq 1 ]]; then inf "would restore $f"; continue; fi
        cp -p -- "$b" "$f" && ok "restored $f" || { bad "could not restore $f"; rc=1; }
    done <"$man"
    [[ $dry -eq 1 ]] && { echo "[i] Dry run finished: nothing was changed."; return 0; }
    [[ $rc -eq 0 ]] && mv -f -- "$man" "$man.restored-$(date -u +%Y%m%dT%H%M%SZ)"
    [[ $restart -eq 1 ]] && { have systemctl && systemctl restart monoserve 2>/dev/null && ok "monoserve restarted"; }
    caution "ViewState is unchecked again: the portal is exposed until the update"
    return "$rc"
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "ONLYOFFICE Workspace ViewState code execution on Mono ($CVE), on CISA's KEV list since Dec. 15, 2026"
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
