#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# TYPO3 Form Framework upload folder leak: check, hunt, stopgap  (v1)
# CVE-2026-125160 CVE-2026-125163
# When saving a form upload fails, for example because the file name is too
# long, the TYPO3 Form Framework (typo3/cms-form) showed the raw error with the
# "unguessable" folder the file went to, so an attacker can find files they
# upload (CVE-2026-125160, Medium, 6.3). Together with CVE-2026-125163, where an
# upload field with no file types set accepted any file except PHP-related
# ones, HTML, and SVG included, that becomes stored cross-site scripting on the
# site's own domain. No login is needed. TYPO3 calls CVE-2026-125160 actively
# exploited; CISA added it to KEV on Nov. 30, 2026 (federal deadline
# Dec. 14). No public exploit is reported.
#
# Exposed to the XSS only if all hold: an affected typo3/cms-form; a public
# form with a FileUpload or ImageUpload field; a field that accepts files a
# browser runs (HTML, SVG), which includes a field with no allowed types before
# the fix; and an upload folder served without TYPO3's restrictive
# Content-Security-Policy. The folder leak itself needs only the first two.
#
# Affected: 10.0.0 to 10.4.62, 11.0.0 to 11.5.56, 12.0.0 to 12.4.51, 13.0.0 to
# 13.4.39, 14.0.0 to 14.3.11. Fixed: 14.3.12 and 13.4.40 (free LTS), 12.4.52,
# 11.5.57 and 10.4.63 (paid ELTS: without ELTS, move to 13.4 or 14.3). TYPO3 9.5
# and older are not in TYPO3's list.
#
# The same releases fix eight other flaws, among them CVE-2026-119623
# (TYPO3-CORE-SA-2026-027), a Critical flaw that could let the TYPO3 installer
# be re-enabled. TYPO3 does not call it exploited. TYPO3's core packages share
# one version, so the version check covers it too.
#
# The feature toggle security.form.allowUnrestrictedFileUploadMimeTypes brings
# back the old behavior, where a field with no allowed types accepts any file
# except PHP-related ones. TYPO3 offers it and does not recommend it; check
# flags it when it is turned on.
#
# Usage:
#   typo3-form-upload-check.sh check     # read-only: version, upload fields, CSP on fileadmin
#   typo3-form-upload-check.sh hunt      # read-only: HTML and SVG files in the upload folder
#   typo3-form-upload-check.sh mitigate [--web auto|apache|nginx] [--dry-run] [--reload] [--force]
#                                        # send a restrictive CSP on fileadmin from Apache or nginx
#   typo3-form-upload-check.sh rollback [--dry-run] [--reload]
#   typo3-form-upload-check.sh version
#   typo3-form-upload-check.sh --help
#
# Exit codes: check: 0 nothing to do, 1 affected or exposed, 2 could not check.
# hunt: 0 nothing found, 1 something to look at, 2 could not check. No TYPO3
# with the Form Framework found: not applicable, exit 0.
#
# Until you can update: give every FileUpload and ImageUpload field explicit
# allowed types that browsers do not run; send TYPO3's Content-Security-Policy
# on fileadmin (the fileadmin/.htaccess TYPO3's installer writes does this on
# Apache with mod_headers; on nginx and other servers add it by hand). After
# the update, a field with no allowed types refuses all uploads, so set at
# least one type on each. Updating does not remove files already uploaded.
#
# mitigate sends a restrictive Content-Security-Policy on every path under
# /fileadmin/ from the web server, for sites where TYPO3's own fileadmin
# .htaccess does not apply (nginx) or was removed. The policy is this project's,
# modeled on TYPO3's: default-src 'self'; script-src 'none'; style-src 'self'
# 'unsafe-inline'; object-src 'none'; sandbox. A browser then runs no script
# from an uploaded HTML or SVG file. Apache: psf-typo3-fileadmin-csp.conf
# (LocationMatch and Header, which needs mod_headers), checked with
# configtest. nginx: a snippet with a location for /fileadmin/ that adds the
# header and still refuses dotfiles and PHP there, and an include as the first
# line of every PHP-serving server block, checked with nginx -t. In nginx a
# location with its own add_header drops the server's add_header lines for
# those responses (HSTS, for one): repeat them in the snippet if you rely on
# them. If the web server rejects the result, everything is undone at once;
# every file changed is copied first and rollback puts it back. It acts only
# when an affected TYPO3 is found (--force overrides).
#
# Containers: check reads the composer.lock, version file, form definitions,
# and fileadmin/.htaccess of sites inside running docker and podman
# containers (SCAN_CONTAINERS=1, the default; 0 skips them). Settings files,
# which hold passwords, are not copied. A path shown as .../docker_NAME/PATH is
# the PATH inside the container NAME.
#
# Environment: TYPO3_ROOTS (where to look for installs), HUNT_SINCE (default
# 2026-11-17), SCAN_CONTAINERS, STATE_DIR (backups and manifest, default
# /var/lib/psf-security-patches/typo3-form-upload), NGINX_SNIPPET_DIR,
# NGINX_CONF_FILES, NGINX_MAIN_CONF, APACHE_CONF_AVAILABLE, APACHE_CONFD,
# PSF_LOCK_WAIT.
#
# Sources: TYPO3-CORE-SA-2026-029, TYPO3-CORE-SA-2026-032, and
# TYPO3-CORE-SA-2026-027; CVE records
# (TYPO3 CNA); TYPO3 release news of Nov. 17, 2026; CISA KEV; TYPO3 source.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/web-apps/typo3/
# =============================================================================
set -uo pipefail
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/typo3-form-upload}"
SELF="$0"
SCRIPT_NAME="typo3-form-upload-check.sh"
SCRIPT_VERSION="1.2.1"
SCRIPT_DATE="2026-12-25"
TYPO3_ROOTS="${TYPO3_ROOTS:-/var/www /srv /home /opt}"
HUNT_SINCE="${HUNT_SINCE:-2026-11-17}"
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
stage_sites() {
    ctr_stage 'composer.lock' '*'
    ctr_stage 'Typo3Version.php' '*/typo3/sysext/core/Classes/Information/*'
    ctr_stage 'ext_emconf.php' '*/typo3/sysext/form/*'
    ctr_stage '*.y*ml' '*/fileadmin/form_definitions/*'
    ctr_stage '.htaccess' '*/fileadmin/.htaccess'
    [[ ${#CTR_DIRS[@]} -gt 0 ]] && TYPO3_ROOTS="$TYPO3_ROOTS ${CTR_DIRS[*]}"
    return 0
}
csp_rule_on() { [[ -f "${NGINX_SNIPPET_DIR:-/etc/nginx/snippets}/psf-typo3-fileadmin-csp.conf" || -f "${APACHE_CONF_AVAILABLE:-/etc/apache2/conf-available}/psf-typo3-fileadmin-csp.conf" || -f "${APACHE_CONFD:-/etc/httpd/conf.d}/psf-typo3-fileadmin-csp.conf" ]]; }

# installs as "version<TAB>site root<TAB>how found", read from files only
find_installs() {
    local r f v
    for r in $TYPO3_ROOTS; do
        [[ -d "$r" ]] || continue
        find "$r" -xdev -maxdepth 6 -type f -name composer.lock 2>/dev/null | while IFS= read -r f; do
            v="$(awk '/"name": "typo3\/cms-form"/ {f=1} f && /"version":/ {gsub(/[",v ]/, "", $2); print $2; exit}' "$f" 2>/dev/null)"
            [[ -n "$v" ]] && printf '%s\t%s\t%s\n' "$v" "$(dirname "$f")" "composer.lock"
        done
        find "$r" -xdev -maxdepth 7 -type f -path '*typo3/sysext/core/Classes/Information/Typo3Version.php' 2>/dev/null | while IFS= read -r f; do
            local site="${f%/typo3/sysext/core/Classes/Information/Typo3Version.php}"
            [[ -d "$site/typo3/sysext/form" ]] || continue
            [[ -f "$site/composer.lock" || -f "$(dirname "$site")/composer.lock" ]] && continue
            v="$(grep -oE "VERSION = '[0-9]+\.[0-9]+\.[0-9]+'" "$f" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)"
            [[ -n "$v" ]] && printf '%s\t%s\t%s\n' "$v" "$site" "Typo3Version.php"
        done
    done | sort -u
}
fileadmin_of() { local s="$1"; for d in "$s/public/fileadmin" "$s/web/fileadmin" "$s/fileadmin" "$s/htdocs/fileadmin"; do [[ -d "$d" ]] && { echo "$d"; return; }; done; }
# 0 fixed, 1 affected on a free LTS line, 2 affected on a paid ELTS line, 4 not in TYPO3's list
judge() {
    local v="${1#v}"
    case "$v" in
        14.*) ver_lt "$v" 14.3.12 && return 1; return 0 ;;
        13.*) ver_lt "$v" 13.4.40 && return 1; return 0 ;;
        12.*) ver_lt "$v" 12.4.52 && return 2; return 0 ;;
        11.*) ver_lt "$v" 11.5.57 && return 2; return 0 ;;
        10.*) ver_lt "$v" 10.4.63 && return 2; return 0 ;;
    esac
    ver_lt "$v" 10 && return 4
    return 0
}

cmd_check() {
    [[ $# -eq 0 ]] || die "check takes no options"
    local rc=0 n=0 v site how s fa f forms
    stage_sites
    while IFS=$'\t' read -r v site how; do
        [[ -n "$v" ]] || continue; n=$((n+1))
        step "TYPO3 Form Framework $v ($(disp "$site"), from $how)"
        judge "$v"; s=$?
        case $s in
            0) ok "typo3/cms-form $v: fixed" ;;
            1) bad "typo3/cms-form $v: affected by CVE-2026-125160 (exploited, in KEV) and CVE-2026-125163, and by CVE-2026-119623 (Critical, the installer) fixed in the same releases; update to 14.3.12 or 13.4.40"; rc=1 ;;
            2) bad "typo3/cms-form $v: affected, also by CVE-2026-119623 (Critical, the installer); the fix for this line is a paid ELTS release (12.4.52, 11.5.57, 10.4.63). Without ELTS, move to 13.4 or 14.3"; rc=1 ;;
            4) caution "TYPO3 $v is not in TYPO3's list for these CVEs, and gets no free fixes: move to 13.4 or 14.3" ;;
        esac
        for f in "$site"/config/system/settings.php "$site"/config/system/additional.php "$site"/typo3conf/LocalConfiguration.php "$site"/typo3conf/AdditionalConfiguration.php "$site"/public/typo3conf/LocalConfiguration.php "$site"/public/typo3conf/AdditionalConfiguration.php; do
            [[ -r "$f" ]] || continue
            if grep -qE "allowUnrestrictedFileUploadMimeTypes['\"]\]?[[:space:]]*=>?[[:space:]]*(true|1)" "$f"; then
                caution "$(disp "$f") turns on security.form.allowUnrestrictedFileUploadMimeTypes: an upload field with no allowed types accepts any file except PHP-related ones again (CVE-2026-125163). TYPO3 does not recommend it: remove it and set allowed types on each field"; rc=1
            fi
        done
        fa="$(fileadmin_of "$site")"
        if [[ -z "$fa" ]]; then inf "no fileadmin folder found beside $(disp "$site"): check the forms and the CSP by hand"; continue; fi
        forms=0
        while IFS= read -r f; do
            grep -qE 'type: .?(File|Image)Upload' "$f" || continue
            forms=$((forms+1))
            if ! grep -q 'allowedMimeTypes' "$f"; then
                caution "$(disp "$f"): an upload field with no allowed types: before the fix it accepted HTML and SVG files (CVE-2026-125163); after it, it refuses every upload until you set a type"; [[ $s -ne 0 ]] && rc=1
            elif grep -qiE 'text/html|image/svg|xhtml|text/xml|application/xml' "$f"; then
                caution "$(disp "$f"): an upload field accepts a type browsers run (HTML, SVG, or XML): stored XSS where the upload folder lacks TYPO3's CSP"; rc=1
            else
                ok "$(disp "$f"): upload fields name their allowed types"
            fi
        done < <(find "$fa/form_definitions" -type f \( -name '*.yaml' -o -name '*.yml' \) 2>/dev/null)
        [[ $forms -eq 0 ]] && inf "no form with an upload field in $fa/form_definitions (forms shipped inside extensions live elsewhere: check those by hand)"
        if [[ -r "$fa/.htaccess" ]] && grep -qi 'Content-Security-Policy' "$fa/.htaccess" && grep -qi 'sandbox' "$fa/.htaccess"; then
            ok "$(disp "$fa")/.htaccess sends TYPO3's restrictive CSP (on Apache with mod_headers)"
        elif [[ "$fa" != "${CTR_STAGE:-/nonexistent}"/* ]] && csp_rule_on; then
            ok "the web server rule from '$SCRIPT_NAME mitigate' sends a restrictive CSP on /fileadmin/ (reload the server if you have not)"
        else
            caution "$(disp "$fa")/.htaccess does not send TYPO3's CSP: on Apache restore TYPO3's file, or run '$SCRIPT_NAME mitigate' (Apache or nginx); on other servers add the header by hand, then check one upload with: curl -sI https://SITE/fileadmin/user_upload/FILE | grep -i content-security-policy"
        fi
    done < <(find_installs)
    [[ $n -gt 0 ]] || na_exit "no TYPO3 with the Form Framework was found under $TYPO3_ROOTS (set TYPO3_ROOTS)"
    echo; echo "===== Verdict ====="
    if [[ $rc -eq 1 ]]; then bad "Update TYPO3, set allowed types on every upload field, and send TYPO3's CSP on fileadmin; then run hunt for files already planted"; else ok "Nothing to do"; fi
    return $rc
}

cmd_hunt() {
    [[ $# -eq 0 ]] || die "hunt takes no options"
    local v site how fa p any=0 found=0 rel rn
    stage_sites
    step "HTML, SVG, and XML files in the upload folders"
    while IFS=$'\t' read -r v site how; do
        fa="$(fileadmin_of "$site")"; [[ -n "$fa" && -d "$fa" ]] || continue
        if [[ -n "$CTR_STAGE" && "$fa" == "$CTR_STAGE"/* ]]; then
            rel="${fa#"$CTR_STAGE"/}"; rn="${rel%%/*}"
            inf "$(disp "$fa") is inside a container: list its HTML and SVG uploads with: ${rn%%_*} exec ${rn#*_} find /${rel#*/}/user_upload /${rel#*/}/_temp_ -type f \\( -iname '*.htm*' -o -iname '*.svg' -o -iname '*.xml' \\)"
            continue
        fi
        any=1
        while IFS= read -r p; do caution "$p (changed $(date -r "$p" +%F 2>/dev/null)): make sure someone on your side put it there"; found=1; done < <(find "$fa/user_upload" "$fa/_temp_" -type f \( -iname '*.htm*' -o -iname '*.svg' -o -iname '*.xhtml' -o -iname '*.xml' \) 2>/dev/null | head -n 100)
    done < <(find_installs)
    [[ $any -eq 1 ]] || { echo; echo "===== Verdict ====="; echo "[?] Could not check: no TYPO3 upload folder was readable (set TYPO3_ROOTS)."; return 2; }
    echo; echo "===== Verdict ====="
    if [[ $found -eq 1 ]]; then bad "Files a browser runs are in the upload folder. Delete the ones nobody on your side expected: updating TYPO3 does not remove them"; return 1; fi
    ok "No HTML, SVG or XML files in the upload folders"; return 0
}

# ---------- web server guard (Apache and nginx) --------------------------------
# A rule this tool writes in its own file: Apache gets WG_NAME.conf in conf-available (a2enconf) or
# conf.d, checked with configtest; nginx gets a snippet in NGINX_SNIPPET_DIR and an include as the FIRST
# line of every server block that WG_NGINX_MATCH finds (PHP-serving blocks by default), checked with
# nginx -t. If the web server rejects the result, everything is undone at once. Every file changed is
# copied to STATE_DIR first and listed in WG_MANIFEST; rollback restores them. The tool defines
# wg_apache_text and wg_nginx_text (the rule bodies) and sets WG_NAME before calling wg_apply.
WG_MANIFEST=""; WG_DRY="${WG_DRY:-0}"; WG_RELOAD="${WG_RELOAD:-0}"
WG_NGINX_MATCH="${WG_NGINX_MATCH:-fastcgi_pass|fastcgi_param|\\.php}"
wg_note() { [[ "$WG_DRY" -eq 1 ]] || echo "$1" >>"$WG_MANIFEST"; }
wg_backup() {
    local f="$1" b
    grep -qF "conf|${f}|" "$WG_MANIFEST" 2>/dev/null && return 0
    b="${STATE_DIR}/$(printf '%s' "$f" | sed 's#/#_#g').orig"
    cp -p "$f" "$b" || return 1
    echo "conf|${f}|${b}" >>"$WG_MANIFEST"
}
wg_apache_ctl() { local c; for c in apache2ctl apachectl httpd; do have "$c" && { echo "$c"; return 0; }; done; return 1; }
wg_apache_apply() {   # -> 0 ok, 1 failed (and undone), 2 no Apache
    local ctl avail enabled confd target
    ctl="$(wg_apache_ctl)" || return 2
    avail="${APACHE_CONF_AVAILABLE:-/etc/apache2/conf-available}"; enabled="${APACHE_CONF_ENABLED:-/etc/apache2/conf-enabled}"
    confd="${APACHE_CONFD:-/etc/httpd/conf.d}"
    if [[ -d "$avail" ]]; then target="${avail}/${WG_NAME}.conf"
    elif [[ -d "$confd" ]]; then target="${confd}/${WG_NAME}.conf"
    else caution "Apache found but neither ${avail} nor ${confd} exists: add the rule by hand (see the README)"; return 1; fi
    if [[ -e "$target" ]] && ! grep -q 'psf-security-patches' "$target" 2>/dev/null; then
        caution "${target} exists and was not written by this tool: left alone"; return 1
    fi
    if [[ "$WG_DRY" -eq 1 ]]; then
        echo "  would write ${target}:"; wg_apache_text | sed 's/^/      /'
        [[ "$target" == "${avail}/"* ]] && echo "  would run: a2enconf ${WG_NAME}"
        echo "  would run: ${ctl} configtest"; return 0
    fi
    wg_apache_text >"$target" || return 1
    wg_note "file|${target}"
    if [[ "$target" == "${avail}/"* ]]; then
        if have a2enconf; then a2enconf "$WG_NAME" >/dev/null 2>&1 || true
        else mkdir -p "$enabled" && ln -sf "$target" "${enabled}/${WG_NAME}.conf"; fi
        wg_note "a2conf|${WG_NAME}|${enabled}"
    fi
    if "$ctl" configtest >/dev/null 2>&1; then ok "Apache: ${target} written and ${ctl} configtest accepts it"; return 0; fi
    bad "Apache: configtest REJECTS the new rule${WG_APACHE_HINT:+ (${WG_APACHE_HINT})}: removing it"
    have a2disconf && a2disconf "$WG_NAME" >/dev/null 2>&1 || true
    rm -f "${enabled}/${WG_NAME}.conf" "$target"; return 1
}
wg_nginx_files() {
    local f
    if [[ -n "${NGINX_CONF_FILES:-}" ]]; then for f in $NGINX_CONF_FILES; do [[ -r "$f" ]] && echo "$f"; done; return 0; fi
    { nginx -T 2>/dev/null | sed -n 's/^# configuration file \(.*\):$/\1/p'
      echo /etc/nginx/nginx.conf; ls /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/* 2>/dev/null; } | while IFS= read -r f; do [[ -f "$f" && -r "$f" ]] && echo "$f"; done | awk '!s[$0]++'
}
read -r -d '' WG_AWK_NGINX <<'AWKEOF'
function flush(   i) {
    for (i = 1; i <= n; i++) {
        print buf[i]
        if (i == 1 && hit && !has) print "    include " snip ";"
    }
    n = 0; hit = 0; has = 0
}
{
    raw = $0; code = raw; sub(/#.*/, "", code)
    o = gsub(/\{/, "{", code); c = gsub(/\}/, "}", code)
    if (!inserv) {
        if (raw ~ /^[ \t]*server[ \t]*\{/) {
            inserv = 1; sdepth = depth; buf[++n] = raw; depth += o - c
            if (code ~ match_re) hit = 1
            if (depth <= sdepth) { flush(); inserv = 0 }
        } else { print raw; depth += o - c }
    } else {
        buf[++n] = raw
        if (code ~ match_re) hit = 1
        if (index(raw, snip)) has = 1
        depth += o - c
        if (depth <= sdepth) { flush(); inserv = 0 }
    }
}
END { if (n > 0) flush() }
AWKEOF
wg_nginx_test() { if [[ -n "${NGINX_MAIN_CONF:-}" ]]; then nginx -t -c "$NGINX_MAIN_CONF" >/dev/null 2>&1; else nginx -t >/dev/null 2>&1; fi; }
wg_nginx_apply() {   # -> 0 ok, 1 failed (and undone), 2 no nginx
    local snipdir snip f tmp n changed=0 line
    local -a files=()
    have nginx || return 2
    snipdir="${NGINX_SNIPPET_DIR:-/etc/nginx/snippets}"; snip="${snipdir}/${WG_NAME}.conf"
    while IFS= read -r f; do [[ -n "$f" ]] && files+=("$f"); done < <(wg_nginx_files)
    if [[ ${#files[@]} -eq 0 ]]; then caution "nginx found but no readable configuration file: add the rule by hand (see the README)"; return 1; fi
    if [[ "$WG_DRY" -eq 0 ]]; then
        mkdir -p "$snipdir" || return 1
        wg_nginx_text >"$snip" || return 1
        wg_note "file|${snip}"
    else echo "  would write ${snip}:"; wg_nginx_text | sed 's/^/      /'; fi
    tmp="$(mktemp "${TMPDIR:-/tmp}/wgng.XXXXXX")" || return 1
    for f in "${files[@]}"; do
        awk -v snip="$snip" -v match_re="$WG_NGINX_MATCH" "$WG_AWK_NGINX" "$f" >"$tmp" || continue
        cmp -s "$f" "$tmp" && continue
        n=$(diff "$f" "$tmp" | grep -c '^>')
        if [[ "$WG_DRY" -eq 1 ]]; then echo "  would add ${n} include line(s) to ${f}"
        else wg_backup "$f" && cat "$tmp" >"$f" && { ok "nginx: added the include to ${n} server block(s) in ${f}"; changed=1; }; fi
    done
    rm -f "$tmp"
    if [[ "$WG_DRY" -eq 1 ]]; then echo "  would run: nginx -t"; return 0; fi
    [[ $changed -eq 1 ]] || inf "nginx: no matching server block needed the include"
    if wg_nginx_test; then ok "nginx: nginx -t accepts the new configuration"; return 0; fi
    bad "nginx: nginx -t REJECTS the new configuration: restoring the originals now"
    while IFS= read -r line; do
        [[ "$line" == conf\|* ]] || continue
        f="${line#conf|}"; f="${f%%|*}"; cat "${line##*|}" >"$f"
    done <"$WG_MANIFEST"
    rm -f "$snip"; : >"$WG_MANIFEST"; return 1
}
wg_reload() {
    [[ "${WG_RELOAD:-0}" -eq 1 && "$WG_DRY" -eq 0 ]] || return 0
    local u did=0 ctl
    for u in "$@"; do
        if have systemctl && systemctl is-active --quiet "$u" 2>/dev/null; then
            systemctl reload "$u" && { inf "reloaded ${u} (graceful)"; did=1; }
        fi
    done
    if [[ $did -eq 0 ]]; then   # no systemd unit running: ask the servers directly
        if [[ " $* " == *" nginx "* ]] && have nginx && pgrep -x nginx >/dev/null 2>&1; then
            if [[ -n "${NGINX_MAIN_CONF:-}" ]]; then nginx -c "$NGINX_MAIN_CONF" -s reload; else nginx -s reload; fi && { inf "reloaded nginx (nginx -s reload)"; did=1; }
        fi
        if [[ " $* " == *" apache2 "* || " $* " == *" httpd "* ]] && ctl="$(wg_apache_ctl)" && pgrep -x 'apache2|httpd' >/dev/null 2>&1; then
            "$ctl" graceful && { inf "reloaded Apache (${ctl} graceful)"; did=1; }
        fi
    fi
    [[ $did -eq 1 ]] || caution "--reload given but no running web server could be reloaded: reload it yourself"
}
wg_apply() {   # web(auto|apache|nginx) -> 0 a rule is in place, 1 failed or nothing to put it in
    local web="$1" r any=0 rc=0
    local -a units=()
    if [[ "$WG_DRY" -eq 0 ]]; then
        mkdir -p "$STATE_DIR" || die "cannot create ${STATE_DIR}"
        WG_MANIFEST="${STATE_DIR}/web-manifest.txt"; touch "$WG_MANIFEST"
    else WG_MANIFEST=/dev/null; fi
    if [[ "$web" == auto || "$web" == apache ]]; then
        wg_apache_apply; r=$?
        case $r in 0) any=1; units+=(apache2 httpd) ;; 1) rc=1 ;; 2) [[ "$web" == apache ]] && { caution "no Apache found"; rc=1; } ;; esac
    fi
    if [[ "$web" == auto || "$web" == nginx ]]; then
        wg_nginx_apply; r=$?
        case $r in 0) any=1; units+=(nginx) ;; 1) rc=1 ;; 2) [[ "$web" == nginx ]] && { caution "no nginx found"; rc=1; } ;; esac
    fi
    if [[ $any -eq 0 && $rc -eq 0 ]]; then caution "no Apache or nginx found: put the rule in your proxy or WAF by hand (see the README)"; return 1; fi
    [[ $any -eq 1 ]] && wg_reload "${units[@]}"
    [[ $any -eq 1 && "$WG_DRY" -eq 0 && "$WG_RELOAD" -eq 0 ]] && inf "reload the web server for the rule to take effect (or re-run with --reload)"
    [[ $any -eq 1 ]] && return "$rc"
    return 1
}
wg_rollback() {   # -> 0 done or nothing to do, 1 something left
    local line f b kind rc=0 name enabled
    WG_MANIFEST="${STATE_DIR}/web-manifest.txt"
    [[ -s "$WG_MANIFEST" ]] || return 0
    step "Removing the web server rule"
    while IFS= read -r line; do
        kind="${line%%|*}"
        case "$kind" in
            conf) f="${line#conf|}"; f="${f%%|*}"; b="${line##*|}"
                  if [[ ! -r "$b" ]]; then bad "${f}: backup ${b} is missing, left alone"; rc=1; continue; fi
                  if [[ "$WG_DRY" -eq 1 ]]; then echo "  would restore ${f} from ${b}"; else cat "$b" >"$f" && ok "restored ${f}"; fi ;;
            a2conf) name="${line#a2conf|}"; enabled="${name#*|}"; name="${name%%|*}"
                  if [[ "$WG_DRY" -eq 1 ]]; then echo "  would disable ${name}"; else { have a2disconf && a2disconf "$name" >/dev/null 2>&1; rm -f "${enabled}/${name}.conf"; } || true; ok "disabled ${name}"; fi ;;
            file) f="${line#file|}"
                  if [[ "$WG_DRY" -eq 1 ]]; then echo "  would remove ${f}"; else rm -f "$f" && ok "removed ${f}"; fi ;;
        esac
    done <"$WG_MANIFEST"
    if [[ "$WG_DRY" -eq 0 && $rc -eq 0 ]]; then
        mv "$WG_MANIFEST" "${WG_MANIFEST}.rolled-back-$(date +%s)" 2>/dev/null || true
        if have nginx && ! wg_nginx_test; then caution "nginx -t does not accept the configuration after rollback: look at it before reloading"; rc=1; fi
        wg_reload apache2 httpd nginx
        [[ "$WG_RELOAD" -eq 1 ]] || inf "reload the web server for the removal to take effect"
    fi
    return "$rc"
}
wg_allow_ok() {   # validate a comma-separated list of addresses or CIDRs
    local a
    [[ -n "$1" ]] || return 1
    for a in ${1//,/ }; do [[ "$a" =~ ^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$ ]] || return 1; done
}

WG_NAME="psf-typo3-fileadmin-csp"; WG_APACHE_HINT="it needs mod_headers: run a2enmod headers, then mitigate again"
T3_CSP="default-src 'self'; script-src 'none'; style-src 'self' 'unsafe-inline'; object-src 'none'; sandbox"
wg_apache_text() {
    echo "# psf-security-patches: CVE-2026-125160 and CVE-2026-125163 stopgap (typo3-form-upload-check.sh mitigate). Needs mod_headers. Remove with: rollback"
    echo "<LocationMatch \"(?i)^/(.+/)?fileadmin/\">"
    echo "    Header always set Content-Security-Policy \"${T3_CSP}\""
    echo "</LocationMatch>"
}
wg_nginx_text() {
    echo "# psf-security-patches: CVE-2026-125160 and CVE-2026-125163 stopgap (typo3-form-upload-check.sh mitigate). Remove with: rollback"
    echo "# This location's add_header replaces the server's add_header lines for /fileadmin/: repeat any you need (HSTS) here."
    echo "location ^~ /fileadmin/ {"
    echo "    add_header Content-Security-Policy \"${T3_CSP}\" always;"
    echo "    location ~ /\\. { deny all; }"
    echo "    location ~* \\.(php[0-9]?|phtml|phar|pht)\$ { return 403; }"
    echo "}"
}
cmd_mitigate() {
    local web=auto force=0 v site how s n=0 rc
    WG_DRY=0; WG_RELOAD=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dry-run) WG_DRY=1 ;; --reload) WG_RELOAD=1 ;; --force) force=1 ;;
            --web) shift; web="${1:-}"; case "$web" in auto|apache|nginx) ;; *) die "--web needs auto, apache or nginx" ;; esac ;;
            *) die "Unknown mitigate option: $1 (--web --dry-run --reload --force)" ;;
        esac
        shift
    done
    [[ $WG_DRY -eq 1 ]] || need_root "mitigate changes the host"
    step "TYPO3 sites on this host"
    while IFS=$'\t' read -r v site how; do
        [[ -n "$v" ]] || continue
        judge "$v"; s=$?
        if [[ $s -eq 1 || $s -eq 2 ]]; then caution "typo3/cms-form $v ($site): affected"; n=$((n+1)); else ok "typo3/cms-form $v ($site): not affected"; fi
    done < <(find_installs)
    if [[ $n -eq 0 && $force -eq 0 ]]; then ok "No affected TYPO3 found on this host: nothing to do (use --force to write the rule anyway)"; return 0; fi
    [[ $WG_DRY -eq 1 ]] && step "Dry run: nothing will be changed"
    step "Web server rule: a restrictive Content-Security-Policy on /fileadmin/"
    wg_apply "$web"; rc=$?
    echo; echo "===== Verdict ====="
    if [[ $WG_DRY -eq 1 ]]; then echo "[i] Dry run finished: nothing was changed."
    elif [[ $rc -eq 0 ]]; then
        ok "The CSP is sent on /fileadmin/. Backups and manifest: ${STATE_DIR}. Undo with: $SCRIPT_NAME rollback"
        inf "Check one upload: curl -sI https://SITE/fileadmin/user_upload/FILE | grep -i content-security-policy"
        inf "With sandbox, some browsers will not show PDF files inline from fileadmin; they still download."
        caution "This stops scripts in uploaded HTML and SVG from running; it does not stop the folder leak. Update TYPO3 and set allowed types on every upload field"
    fi
    return "$rc"
}
cmd_rollback() {
    while [[ $# -gt 0 ]]; do
        case "$1" in --dry-run) WG_DRY=1 ;; --reload) WG_RELOAD=1 ;; *) die "Unknown rollback option: $1 (--dry-run --reload)" ;; esac
        shift
    done
    [[ -s "${STATE_DIR}/web-manifest.txt" ]] || { echo "[i] Nothing to roll back (no manifest in ${STATE_DIR})."; return 0; }
    [[ "${WG_DRY:-0}" -eq 1 ]] || need_root "rollback changes the host"
    wg_rollback
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "TYPO3 Form Framework upload folder leak (CVE-2026-125160, CVE-2026-125163)"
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
