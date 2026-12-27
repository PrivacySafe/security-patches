#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# ExifTool runs Perl code hidden in image metadata: check, hunt, mitigate  (v1)
# CVE-2026-151084
# ExifTool 13.20 through 13.67 can take a JSON object in an image's metadata
# for one of its own Perl expressions and run it, with the rights of whatever
# process handles the image: for a web app, usually one that can read .env,
# the database password, and API keys. Fixed in 13.68 (Dec. 10, 2026);
# announced by the CPAN Security Group on Dec. 13. Ubuntu rates it 9.8. Not on
# CISA's KEV list as of Dec. 18, 2026.
#
#   Exposure needs ExifTool to copy metadata with -tagsFromFile (even from an
#   image to itself, as metadata stripping does) or to read with the Struct
#   option on. exiftool-vendored (npm) reads with struct=1 by default, so an
#   app that only reads the date taken is exposed, and npm audit reports nothing.
#
#   ExifTool: 13.20 to 13.67 affected; 13.68 fixed. Debian 13 (trixie) ships
#   13.25, Ubuntu 26.04 13.50, Alpine 3.22 13.30, Alpine 3.23 on ARM 13.55;
#   Ubuntu 22.04 and 24.04 carry 12.x (not affected). Debian's tracker also
#   lists Debian 12's 12.57, unlike the upstream advisory: reported for review.
#   GitLab self-managed: 18.7.0 to 19.4.12, 19.5.0 to 19.5.10, and 19.6.0 to
#   19.6.3; fixed in 19.4.13, 19.5.11, and 19.6.4 (Dec. 15, 2026).
#   exiftool-vendored (npm): 29.2.0 to 39.5.x; fixed in 39.6.0 (Dec. 16, 2026,
#   with ExifTool 13.69; needs Node.js 22 or later). Immich 3.4.3 pins 39.0.1;
#   Immich 4.0.0 has 39.6.0.
#
# Usage:
#   exiftool-check.sh check [DIR ...]   # read-only: exiftool, Image::ExifTool, GitLab, exiftool-vendored, on the host and in containers
#   exiftool-check.sh hunt              # read-only: Perl eval errors from ExifTool in GitLab and app logs, and what to review
#   exiftool-check.sh mitigate --gitlab-signup [--container NAME] [--dry-run]
#                                       # GitLab: turn off open sign-up until the update (records the old value)
#   exiftool-check.sh rollback [--container NAME] [--dry-run]
#   exiftool-check.sh version | --help
#
# Exit codes: check: 0 nothing to do, 1 affected, 2 could not check. hunt: 0
# nothing found, 1 something to look at, 2 could not check. Nothing found:
# not applicable, exit 0.
#
# check reads every exiftool on PATH (exiftool -ver), every Image/ExifTool.pm
# (the module the exiftool script and the bundled copies load) under the Perl
# folders and DIR (default /srv /opt /var/www /home /usr/local), the package
# and its changelog (a distribution backport shows there), a GitLab Omnibus
# install (its VERSION and the embedded exiftool), and every
# node_modules/exiftool-vendored. Running docker and podman containers are
# checked by the same files (SCAN_CONTAINERS=1, the default).
#
# mitigate --gitlab-signup turns off GitLab's open sign-up with gitlab-rails
# (or docker exec NAME gitlab-rails with --container), so strangers cannot get
# an account and upload an image; the old value is recorded and rollback puts
# it back. For apps, the stopgap is in the README: if only stripping metadata
# is needed, re-encode with sharp instead, and run ExifTool in a container that
# cannot read the app's secrets.
#
# Environment: EXIF_ROOTS, GITLAB_ROOT, LOG_FILES, SCAN_CONTAINERS, STATE_DIR,
# PSF_LOCK_WAIT.
#
# Sources: CPAN Security Group advisory (Dec. 13, 2026); ExifTool version
# history (13.68); GitLab critical patch release 19.6.4, 19.5.11, 19.4.13
# (Dec. 15, 2026); exiftool-vendored 39.6.0 release; Ubuntu and Debian
# trackers.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/system/exiftool/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="exiftool-check.sh"
SCRIPT_VERSION="1.0.1"
SCRIPT_DATE="2026-12-25"
CVE="CVE-2026-151084"
EXIF_ROOTS="${EXIF_ROOTS:-/srv /opt /var/www /home /usr/local}"
GITLAB_ROOT="${GITLAB_ROOT:-/opt/gitlab}"
LOG_FILES="${LOG_FILES:-}"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/exiftool}"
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

# ExifTool versions are NN.NN: compare as hundredths. 0 fixed or older, 1 affected, 2 unreadable
exif_state() {
    local v="$1" n
    [[ "$v" =~ ^([0-9]+)\.([0-9]{2}) ]] || return 2
    n=$(( 10#${BASH_REMATCH[1]} * 100 + 10#${BASH_REMATCH[2]} ))
    (( n >= 1320 && n <= 1367 )) && return 1
    return 0
}
pm_version() { sed -nE "s/^[[:space:]]*\\\$VERSION[[:space:]]*=[[:space:]]*'([0-9]+\\.[0-9]+)'.*/\\1/p" "$1" 2>/dev/null | head -n1; }
json_version() { grep -oE '"version"[[:space:]]*:[[:space:]]*"[^"]+"' "$1" 2>/dev/null | head -n1 | sed -E 's/.*"([^"]+)"$/\1/'; }
# GitLab: 0 fixed or before 18.7, 1 affected (FIX set)
gitlab_state() {
    local v="${1%%-*}"
    ver_lt "$v" 18.7.0 && return 0
    if ver_lt "$v" 19.4.13; then FIX=19.4.13; return 1; fi
    case "$v" in
        19.5.*) ver_lt "$v" 19.5.11 && { FIX=19.5.11; return 1; } ;;
        19.6.*) ver_lt "$v" 19.6.4 && { FIX=19.6.4; return 1; } ;;
    esac
    return 0
}
pkg_backport() {   # 0 the changelog names the CVE, 1 packaged without it, 2 not packaged
    local log
    log=/usr/share/doc/libimage-exiftool-perl/changelog.Debian.gz
    if [[ -f "$log" ]]; then
        PKG="libimage-exiftool-perl $(dpkg-query -W -f='${Version}' libimage-exiftool-perl 2>/dev/null)"
        gzip -dc "$log" 2>/dev/null | grep -c "$CVE" >/dev/null && return 0
        return 1
    fi
    if have rpm && rpm -q perl-Image-ExifTool >/dev/null 2>&1; then
        PKG="$(rpm -q perl-Image-ExifTool | head -n1)"
        rpm -q --changelog perl-Image-ExifTool 2>/dev/null | grep -c "$CVE" >/dev/null && return 0
        return 1
    fi
    return 2
}

RC=0
judge_exif() {   # <label> <version> [packaged:1]
    local label="$1" v="$2" st
    exif_state "$v"; st=$?
    case $st in
        0) if [[ "$v" =~ ^12\.57 ]]; then caution "$label: ExifTool $v (Debian 12): the upstream advisory starts at 13.20, but Debian's tracker lists 12.57 as affected; watch for a Debian update"
           else ok "$label: ExifTool $v, outside 13.20 to 13.67"; fi ;;
        1) if [[ "${3:-0}" == 1 ]] && pkg_backport; then ok "$label: ExifTool $v, and $PKG names $CVE in its changelog: the fix is backported"
           else bad "$label: ExifTool $v is affected by $CVE: an image can run Perl code when its metadata is copied (-tagsFromFile, stripping) or read with Struct on. Update to 13.68 or later"; RC=1; fi ;;
        *) caution "$label: ExifTool version could not be read"; [[ $RC -eq 0 ]] && RC=2 ;;
    esac
}
judge_vendored() {   # <label> <version>
    local label="$1" v="$2"
    if [[ -z "$v" ]]; then caution "$label: exiftool-vendored whose version could not be read"; [[ $RC -eq 0 ]] && RC=2; return; fi
    if ! ver_lt "$v" 29.2.0 && ver_lt "$v" 39.6.0; then
        bad "$label: exiftool-vendored $v bundles an affected ExifTool and reads with struct=1 by default: any image the app reads can run code. npm install exiftool-vendored@latest (39.6.0 or later; Node.js 22 or later). npm update stays on the same major"; RC=1
    else ok "$label: exiftool-vendored $v"; fi
}

cmd_check() {
    local b v f d any=0 gv ev
    local -a roots=() pms=()
    if [[ $# -gt 0 ]]; then roots=("$@"); else read -r -a roots <<<"$EXIF_ROOTS"; fi
    step "exiftool commands"
    while IFS= read -r b; do
        [[ -n "$b" ]] || continue; any=1
        v="$("$b" -ver 2>/dev/null | head -n1)"
        local pk=0; case "$b" in /usr/bin/*|/bin/*) pk=1 ;; esac
        judge_exif "$b" "$v" "$pk"
    done < <(type -a -P exiftool 2>/dev/null | sort -u)
    [[ $any -eq 1 ]] || inf "no exiftool on PATH"
    step "Image::ExifTool copies (the module every exiftool loads, bundled copies included)"
    mapfile -t pms < <( { for d in /usr/share/perl5 /usr/share/perl /usr/lib/perl5 /usr/lib64/perl5 /usr/local/share/perl /usr/local/lib/perl5; do [[ -d "$d" ]] && find "$d" -maxdepth 6 -path '*/Image/ExifTool.pm' 2>/dev/null; done
        for d in "${roots[@]}"; do [[ -d "$d" ]] && find "$d" -xdev -maxdepth 12 -path '*/Image/ExifTool.pm' -not -path "$GITLAB_ROOT/*" 2>/dev/null; done; } | sort -u)
    for f in ${pms[@]+"${pms[@]}"}; do
        any=1; v="$(pm_version "$f")"
        local pk=0; case "$f" in /usr/share/perl*|/usr/lib/perl5/*|/usr/lib64/perl5/*) pk=1 ;; esac
        judge_exif "$f" "$v" "$pk"
    done
    [[ ${#pms[@]} -gt 0 ]] || inf "no Image/ExifTool.pm found"
    step "GitLab self-managed"
    if [[ -f "$GITLAB_ROOT/embedded/service/gitlab-rails/VERSION" ]]; then
        any=1; gv="$(head -n1 "$GITLAB_ROOT/embedded/service/gitlab-rails/VERSION")"
        ev="$("$GITLAB_ROOT/embedded/bin/exiftool" -ver 2>/dev/null | head -n1)"
        if gitlab_state "$gv"; then ok "GitLab $gv (embedded ExifTool ${ev:-?}): fixed or not affected"
        else bad "GitLab $gv (embedded ExifTool ${ev:-?}) is affected by $CVE (GitLab rates it Critical): update to $FIX or later. Until then: $SCRIPT_NAME mitigate --gitlab-signup, and keep strangers from uploading images"; RC=1; fi
    else inf "no GitLab Omnibus install at $GITLAB_ROOT"; fi
    step "exiftool-vendored (npm)"
    local nv=0
    while IFS= read -r f; do
        [[ -n "$f" ]] || continue; any=1; nv=1
        judge_vendored "${f%/node_modules/exiftool-vendored/package.json}" "$(json_version "$f")"
    done < <(for d in "${roots[@]}"; do [[ -d "$d" ]] && find "$d" -xdev -maxdepth 10 -path '*/node_modules/exiftool-vendored/package.json' 2>/dev/null; done | sort -u)
    [[ $nv -eq 1 ]] || inf "no exiftool-vendored found under ${roots[*]}"
    step "Containers"
    if [[ $# -eq 0 ]]; then
        ctr_stage 'ExifTool.pm' '*/Image/ExifTool.pm' "/usr/share /usr/lib /usr/local /opt /app /srv /home"
        ctr_stage 'package.json' '*/node_modules/exiftool-vendored/package.json' "/app /srv /opt /usr/src /home /usr/local/lib"
        ctr_stage 'VERSION' '*/gitlab-rails/VERSION' "/opt/gitlab/embedded/service"
        for d in ${CTR_DIRS[@]+"${CTR_DIRS[@]}"}; do
            any=1
            while IFS= read -r f; do [[ -n "$f" ]] && judge_exif "$(disp "$f")" "$(pm_version "$f")"; done < <(find "$d" -path '*/Image/ExifTool.pm' 2>/dev/null)
            while IFS= read -r f; do [[ -n "$f" ]] && judge_vendored "$(disp "${f%/node_modules/exiftool-vendored/package.json}")" "$(json_version "$f")"; done < <(find "$d" -path '*/node_modules/exiftool-vendored/package.json' 2>/dev/null)
            while IFS= read -r f; do
                [[ -n "$f" ]] || continue; gv="$(head -n1 "$f")"
                if gitlab_state "$gv"; then ok "$(disp "$f"): GitLab $gv, fixed or not affected"
                else bad "$(disp "$f"): GitLab $gv is affected by $CVE: update the image to $FIX or later. Until then: $SCRIPT_NAME mitigate --gitlab-signup --container NAME"; RC=1; fi
            done < <(find "$d" -path '*/gitlab-rails/VERSION' 2>/dev/null)
        done
        [[ ${#CTR_DIRS[@]} -gt 0 ]] || inf "no running container holds ExifTool, exiftool-vendored, or GitLab (or no docker or podman)"
    fi
    [[ $any -eq 1 ]] || na_exit "no ExifTool, GitLab, or exiftool-vendored found"
    echo; echo "===== Verdict ====="
    case $RC in
        1) bad "Update every affected copy (above), restart what uses it, and rebuild images; a host update does not change the copy in node_modules or in a container. Then run: $SCRIPT_NAME hunt"; return 1 ;;
        2) caution "Some copies could not be judged (above)"; return 2 ;;
    esac
    ok "Nothing to do"; return 0
}

cmd_hunt() {
    [[ $# -eq 0 ]] || die "hunt takes no options"
    local f n any=0 found=0
    local -a logs=()
    step "Perl errors from ExifTool in the logs"
    if [[ -n "$LOG_FILES" ]]; then read -r -a logs <<<"$LOG_FILES"
    else
        for f in /var/log/gitlab/gitlab-rails/exceptions_json.log* /var/log/gitlab/gitlab-rails/production_json.log* /var/log/gitlab/sidekiq/current /var/log/gitlab/gitlab-workhorse/current /var/log/syslog* /var/log/messages*; do [[ -f "$f" ]] && logs+=("$f"); done
    fi
    for f in ${logs[@]+"${logs[@]}"}; do
        [[ -r "$f" ]] || continue; any=1
        n="$(read_log "$f" | grep -aiE 'exiftool' | grep -aciE 'at \(eval [0-9]+\)|syntax error|Can.t locate object method|Global symbol')"
        if [[ "${n:-0}" -gt 0 ]]; then PSF_KIND=indicator caution "$f: $n ExifTool line(s) with a Perl evaluation error, what metadata taken for code leaves behind: $(read_log "$f" | grep -aiE 'exiftool' | grep -aiE 'at \(eval [0-9]+\)|syntax error' | head -n 2 | cut -c1-180 | tr '\n' ' ')"; found=1; fi
    done
    [[ $any -eq 1 ]] && [[ $found -eq 0 ]] && ok "no ExifTool Perl evaluation error in the logs read"
    step "Processes"
    local pl
    pl="$(ps -eo pid=,ppid=,user=,args= 2>/dev/null | awk '$4 ~ /exiftool/ || $5 ~ /exiftool/' | head -n 5)"
    if [[ -n "$pl" ]]; then inf "exiftool running now (a long-lived one is normal for exiftool-vendored, which keeps a -stay_open process):"; while IFS= read -r f; do echo "        $f"; done <<<"$pl"
        while read -r n _; do [[ -n "$n" ]] || continue
            local kids; kids="$(ps -eo ppid=,args= 2>/dev/null | awk -v p="$n" '$1==p {sub(/^[ ]*[0-9]+ /,""); print}' | grep -vE 'exiftool|perl' | head -n 3)"
            [[ -n "$kids" ]] && { PSF_KIND=indicator bad "exiftool process $n has children that are not ExifTool: $(tr '\n' ';' <<<"$kids")"; found=1; }
        done <<<"$pl"
    else ok "no exiftool process running now"; fi
    step "What to review on a host that took images from strangers while affected"
    inf "new or unknown processes, cron entries, systemd units, and SSH keys in authorized_keys files"
    inf "keep any suspicious image: copy it aside, do not delete it; it is the only record of what ran"
    inf "rotate what the image process could read: database passwords, API keys, deploy tokens; on GitLab also CI/CD variables and runner tokens"
    echo; echo "===== Verdict ====="
    [[ $any -eq 1 ]] || { echo "[?] Could not check: no log was readable (set LOG_FILES)."; return 2; }
    if [[ $found -eq 1 ]]; then caution "Something to look at (above): treat the host as compromised until the review says otherwise"; return 1; fi
    ok "Nothing found in what could be read. GitLab's advisory includes its own detection pattern; run it too"; return 0
}

# ---------- mitigate and rollback: GitLab sign-up -----------------------------
GL_CTR=""
gl_rails() {   # ruby -> output
    if [[ -n "$GL_CTR" ]]; then
        local rt; for rt in docker podman; do have "$rt" && { "$rt" exec "$GL_CTR" gitlab-rails runner "$1" 2>/dev/null; return; }; done; return 1
    fi
    have gitlab-rails || return 1
    gitlab-rails runner "$1" 2>/dev/null
}
cmd_mitigate() {
    local dry=0 want=0 cur
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --gitlab-signup) want=1 ;; --dry-run) dry=1 ;;
            --container) shift; GL_CTR="${1:-}"; [[ "$GL_CTR" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || die "--container needs a container name" ;;
            *) die "Unknown mitigate option: $1 (--gitlab-signup --container NAME --dry-run)" ;;
        esac
        shift
    done
    [[ $want -eq 1 ]] || die "mitigate needs --gitlab-signup (the only change it makes; for apps, see the README)"
    [[ $dry -eq 1 ]] || need_root "mitigate changes GitLab's settings"
    step "GitLab open sign-up${GL_CTR:+ (container $GL_CTR)}"
    cur="$(gl_rails 'puts Gitlab::CurrentSettings.signup_enabled' | tail -n1)"
    case "$cur" in
        true) ;;
        false) ok "Sign-up is already off: nothing to do"; return 0 ;;
        *) die "could not read GitLab's settings with gitlab-rails${GL_CTR:+ in $GL_CTR} (is GitLab running?)" ;;
    esac
    if [[ $dry -eq 1 ]]; then inf "would run: gitlab-rails runner 'Gitlab::CurrentSettings.current_application_settings.update!(signup_enabled: false)'"; echo "[i] Dry run finished: nothing was changed."; return 0; fi
    mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR" || die "cannot create $STATE_DIR"
    printf 'signup_enabled=%s\ncontainer=%s\n' "$cur" "$GL_CTR" >"$STATE_DIR/gitlab-signup.txt"
    gl_rails 'Gitlab::CurrentSettings.current_application_settings.update!(signup_enabled: false); puts "psf-ok"' | grep -q psf-ok || { rm -f -- "$STATE_DIR/gitlab-signup.txt"; die "GitLab refused the change"; }
    ok "Open sign-up is off. Recorded in $STATE_DIR/gitlab-signup.txt. Undo with: $SCRIPT_NAME rollback${GL_CTR:+ --container $GL_CTR}"
    caution "Existing accounts can still upload images: review who has accounts, and update GitLab"
    return 0
}
cmd_rollback() {
    local dry=0 f="$STATE_DIR/gitlab-signup.txt" old
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dry-run) dry=1 ;;
            --container) shift; GL_CTR="${1:-}"; [[ "$GL_CTR" =~ ^[A-Za-z0-9][A-Za-z0-9_.-]*$ ]] || die "--container needs a container name" ;;
            *) die "Unknown rollback option: $1 (--container NAME --dry-run)" ;;
        esac
        shift
    done
    [[ -s "$f" ]] || { echo "[i] Nothing to roll back (no $f)."; return 0; }
    old="$(sed -n 's/^signup_enabled=//p' "$f")"
    [[ -n "$GL_CTR" ]] || GL_CTR="$(sed -n 's/^container=//p' "$f")"
    [[ "$old" == true ]] || { echo "[i] Sign-up was off before mitigate: nothing to put back."; return 0; }
    if [[ $dry -eq 1 ]]; then inf "would turn GitLab's open sign-up back on${GL_CTR:+ in $GL_CTR}"; echo "[i] Dry run finished: nothing was changed."; return 0; fi
    need_root "rollback changes GitLab's settings"
    gl_rails 'Gitlab::CurrentSettings.current_application_settings.update!(signup_enabled: true); puts "psf-ok"' | grep -q psf-ok || die "GitLab refused the change"
    mv -f -- "$f" "$f.restored-$(date -u +%Y%m%dT%H%M%SZ)"
    ok "Open sign-up is back on"; return 0
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "ExifTool runs Perl code hidden in image metadata ($CVE)"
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
