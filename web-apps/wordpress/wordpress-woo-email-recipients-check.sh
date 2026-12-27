#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# WooCommerce Multiple Email Recipients account takeover: check, hunt, mitigate  (v1)
# CVE-2026-144413
# Barn2's WooCommerce Multiple Email Recipients plugin allows extra recipients
# on password reset emails by default. For an account with no extra recipient
# details saved, a stranger can get a copy of the reset link and use it to set
# a new password: customer and administrator accounts alike, with no login and
# nothing for the owner to click. Disclosed Dec. 22, 2026 (Wordfence, credit
# YC_Infosec); CVE record Dec. 23. No public exploit or attacks found as of
# Dec. 23, 2026. Not on CISA's KEV list.
#
#   Affected: 1.2.16 and earlier (Wordfence, Patchstack; WPScan says anything
#   below 1.3.0). Fixed: 1.3.0 (Patchstack, WPScan). WooCommerce alone is not
#   affected.
#
# Usage:
#   wordpress-woo-email-recipients-check.sh check [DIR ...]   # read-only: the plugin and its version in every WordPress found, on the host and in containers
#   wordpress-woo-email-recipients-check.sh hunt [DIR ...]    # read-only: reset requests in access logs; pending resets, new administrators, and administrator sessions in the database
#   wordpress-woo-email-recipients-check.sh mitigate [--block-resets] [--web auto|apache|nginx] [--dry-run] [--reload] [DIR ...]
#                                             # deactivate the plugin with WP-CLI (recorded); --block-resets also refuses password reset requests at the web server
#   wordpress-woo-email-recipients-check.sh rollback [--dry-run] [--reload]
#   wordpress-woo-email-recipients-check.sh version | --help
#
# Exit codes: check: 0 nothing to do, 1 affected, 2 could not check. hunt: 0
# nothing found, 1 something to look at, 2 could not check. No WordPress with
# this plugin: not applicable, exit 0.
#
# check finds WordPress installs under DIR (default /var/www /srv /home /opt
# /usr/share/wordpress) and in running containers, and finds the plugin by its
# Plugin Name header, whatever its folder is called.
#
# mitigate deactivates the plugin with WP-CLI as the site's owner, as the
# advisories advise when the update cannot be installed; rollback reactivates
# it. On multisite, a network-active plugin is deactivated network-wide.
# --block-resets is for a site that cannot lose the plugin: a web server rule
# answers 403 to POST requests to WooCommerce's lost-password endpoint and to
# wp-login.php?action=lostpassword, so nobody can request a reset (an
# administrator can still set a password in Users). A renamed lost-password
# endpoint is not covered. Apache must accept the rule (configtest), and nginx
# too (nginx -t), or it is undone at once.
#
# After an update or deactivation, if an affected version ran: check the mail
# provider's delivery logs for extra recipients on reset emails, the Users
# screen for changed email addresses and roles, and, if someone got in,
# replace the secret keys in wp-config.php (this ends every session) and have
# users reset their passwords.
#
# Environment: WP_DIRS, LOG_FILES, HUNT_DAYS, WP_CLI, SCAN_CONTAINERS,
# STATE_DIR, NGINX_SNIPPET_DIR, NGINX_CONF_FILES, NGINX_MAIN_CONF,
# APACHE_CONF_AVAILABLE, APACHE_CONFD, PSF_LOCK_WAIT.
#
# Sources: Wordfence vulnerability record; Patchstack and WPScan entries; the
# CVE record for CVE-2026-144413; WordPress documentation on secret keys and
# password resets; CISA KEV catalog (Dec. 22, 2026); tldrcve.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/web-apps/wordpress/#wordpress-woo-email-recipients-check
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="wordpress-woo-email-recipients-check.sh"
SCRIPT_VERSION="1.0.1"
SCRIPT_DATE="2026-12-25"
CVE="CVE-2026-144413"
FIXED="1.3.0"
PNAME="WooCommerce Multiple Email Recipients"
WP_DIRS="${WP_DIRS:-/var/www /srv /home /opt /usr/share/wordpress}"
LOG_FILES="${LOG_FILES:-}"
HUNT_DAYS="${HUNT_DAYS:-30}"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/wp-woo-email-recipients}"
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

discover_wp() { find "$@" -maxdepth 7 -type d -path '*/wp-content/plugins' 2>/dev/null | sed 's#/wp-content/plugins$##' | sort -u; }
wp_define() { sed -nE "s/^[[:space:]]*define\([[:space:]]*['\"]$2['\"][[:space:]]*,[[:space:]]*['\"]([^'\"]*)['\"].*/\1/p" "$1" | head -n1; }
wp_prefix() { sed -nE "s/^[[:space:]]*\\\$table_prefix[[:space:]]*=[[:space:]]*['\"]([A-Za-z0-9_]*)['\"].*/\1/p" "$1" | head -n1; }
db_query() {   # wp-config.php, SQL -> rows; 1 if the query could not run
    local cfg="$1" sql="$2" host user pass name port="" sock="" h
    host="$(wp_define "$cfg" DB_HOST)"; user="$(wp_define "$cfg" DB_USER)"
    pass="$(wp_define "$cfg" DB_PASSWORD)"; name="$(wp_define "$cfg" DB_NAME)"
    [[ -n "$user" && -n "$name" ]] || return 1
    have mysql || return 1
    h="${host:-localhost}"
    if [[ "$h" == *:/* ]]; then sock="${h#*:}"; h="${h%%:*}"
    elif [[ "$h" == *:* ]]; then port="${h#*:}"; h="${h%%:*}"; fi
    MYSQL_PWD="$pass" mysql --batch --skip-column-names -h "$h" ${port:+-P "$port"} ${sock:+-S "$sock"} -u "$user" "$name" -e "$sql" 2>/dev/null
}
# the plugin in one WordPress root as "slug|version" (found by its Plugin Name header)
plugin_in() {
    local root="$1" f v
    for f in "$root"/wp-content/plugins/*/*.php; do
        [[ -r "$f" ]] || continue
        head -n 40 "$f" | grep -qiE "Plugin Name:[[:space:]]*${PNAME}[[:space:]]*$" || continue
        v="$(head -n 40 "$f" | grep -m1 -iE '^[[:space:]/*#@]*Version:' | sed -E 's/^.*[Vv]ersion:[[:space:]]*([0-9][0-9A-Za-z._-]*).*$/\1/' | tr -d '\r')"
        f="${f%/*}"; printf '%s|%s\n' "${f##*/}" "${v:-?}"
    done
}
affected() { [[ "$1" == "?" ]] || ver_lt "$1" "$FIXED"; }

cmd_check() {
    local root slug v rc=0 n=0
    local -a dirs=() roots=()
    if [[ $# -gt 0 ]]; then dirs=("$@"); else read -r -a dirs <<<"$WP_DIRS"
        ctr_stage '*.php' '*/wp-content/plugins/*multiple-email-recipients*/*.php' "/var/www /srv /home /opt /usr/src /app"
        dirs+=(${CTR_DIRS[@]+"${CTR_DIRS[@]}"})
    fi
    mapfile -t roots < <(discover_wp "${dirs[@]}")
    step "$PNAME"
    for root in ${roots[@]+"${roots[@]}"}; do
        while IFS='|' read -r slug v; do
            [[ -n "$slug" ]] || continue; n=$((n+1))
            if [[ "$v" == "?" ]]; then caution "$(disp "$root"): $PNAME ($slug) with no readable version: compare it with $FIXED in the Plugins screen"; rc=1
            elif affected "$v"; then PSF_KIND=affected bad "$(disp "$root"): $PNAME $v is affected by $CVE: a stranger can get a copy of any account's password reset link, administrators included. Update to $FIXED or later, or deactivate it: $SCRIPT_NAME mitigate"; rc=1
            else ok "$(disp "$root"): $PNAME $v ($FIXED or later)"; fi
        done < <(plugin_in "$root")
    done
    [[ $n -gt 0 ]] || na_exit "no WordPress with $PNAME under ${dirs[*]}"
    echo; echo "===== Verdict ====="
    if [[ $rc -eq 1 ]]; then bad "Back up, then update the plugin to $FIXED or deactivate it (above). Then run $SCRIPT_NAME hunt, and check the mail provider's delivery logs for extra recipients on reset emails"; return 1; fi
    ok "Nothing to do. If an affected version ran before, run $SCRIPT_NAME hunt"; return 0
}

cmd_hunt() {
    local root cfg p out f n any=0 found=0 sql u ips
    local -a dirs=() roots=() logs=()
    if [[ $# -gt 0 ]]; then dirs=("$@"); else read -r -a dirs <<<"$WP_DIRS"; fi
    [[ "$HUNT_DAYS" =~ ^[0-9]+$ ]] || die "HUNT_DAYS must be a number of days"
    step "Access logs: password reset requests"
    if [[ -n "$LOG_FILES" ]]; then read -r -a logs <<<"$LOG_FILES"
    else for f in /var/log/apache2/*access*.log* /var/log/httpd/*access_log* /var/log/nginx/*access*.log*; do [[ -f "$f" ]] && logs+=("$f"); done; fi
    for f in ${logs[@]+"${logs[@]}"}; do
        [[ -r "$f" ]] || continue; any=1
        out="$(read_log "$f" | grep -aE '"POST [^"]*(lost-password|wp-login\.php\?([^" ]*&)?action=(lostpassword|retrievepassword))' | awk '{print $1}' | sort | uniq -c | sort -rn)"
        [[ -n "$out" ]] || continue
        n="$(awk '{s+=$1} END{print s}' <<<"$out")"
        inf "$f: $n reset request(s), by address: $(head -n 5 <<<"$out" | awk '{printf "%s (%s) ", $2, $1}')"
        if awk '$1>=5 {f=1} END{exit !f}' <<<"$out"; then PSF_KIND=indicator caution "  an address asked for 5 or more resets: compare with the accounts that changed password or email"; found=1; fi
    done
    [[ $any -eq 1 ]] && inf "a reset request alone does not prove a takeover; the copy of the link went by email, so the mail provider's delivery log is the record that shows extra recipients"
    mapfile -t roots < <(discover_wp "${dirs[@]}")
    for root in ${roots[@]+"${roots[@]}"}; do
        [[ -n "$(plugin_in "$root")" ]] || continue
        cfg="$root/wp-config.php"; [[ -r "$cfg" ]] || cfg="$(dirname "$root")/wp-config.php"
        step "Database of $root"
        [[ -r "$cfg" ]] || { caution "wp-config.php not readable: run as root"; continue; }
        p="$(wp_prefix "$cfg")"; p="${p:-wp_}"
        sql="SELECT u.ID, u.user_login, u.user_email, u.user_registered FROM ${p}users u JOIN ${p}usermeta m ON m.user_id=u.ID AND m.meta_key='${p}capabilities' WHERE m.meta_value LIKE '%\"administrator\"%' AND u.user_registered >= DATE_SUB(NOW(), INTERVAL ${HUNT_DAYS} DAY) ORDER BY u.user_registered DESC"
        if out="$(db_query "$cfg" "$sql")"; then
            any=1
            if [[ -n "$out" ]]; then caution "administrators registered in the last $HUNT_DAYS days: confirm each one"; while IFS= read -r f; do echo "        $f"; done <<<"$out"; found=1
            else ok "no administrator registered in the last $HUNT_DAYS days"; fi
            sql="SELECT u.user_login, FROM_UNIXTIME(SUBSTRING_INDEX(u.user_activation_key, ':', 1)) FROM ${p}users u JOIN ${p}usermeta m ON m.user_id=u.ID AND m.meta_key='${p}capabilities' WHERE m.meta_value LIKE '%\"administrator\"%' AND u.user_activation_key LIKE '%:%' AND SUBSTRING_INDEX(u.user_activation_key, ':', 1) >= UNIX_TIMESTAMP(DATE_SUB(NOW(), INTERVAL ${HUNT_DAYS} DAY))"
            out="$(db_query "$cfg" "$sql")"
            if [[ -n "$out" ]]; then PSF_KIND=indicator caution "administrators with a reset requested in the last $HUNT_DAYS days and not yet used (a used link leaves no trace here): ask each whether they asked"; while IFS= read -r f; do echo "        $f"; done <<<"$out"; found=1
            else ok "no administrator has a recent unused reset request"; fi
            sql="SELECT u.user_login, m2.meta_value FROM ${p}users u JOIN ${p}usermeta m ON m.user_id=u.ID AND m.meta_key='${p}capabilities' JOIN ${p}usermeta m2 ON m2.user_id=u.ID AND m2.meta_key='session_tokens' WHERE m.meta_value LIKE '%\"administrator\"%'"
            out="$(db_query "$cfg" "$sql")"
            if [[ -n "$out" ]]; then
                inf "addresses of active administrator sessions (confirm each is known):"
                while IFS=$'\t' read -r u f; do
                    ips="$(grep -oE 's:2:"ip";s:[0-9]+:"[^"]*"' <<<"$f" | sed -E 's/.*:"([^"]*)"$/\1/' | sort -u | tr '\n' ' ')"
                    echo "        $u: ${ips:-none recorded}"
                done <<<"$out"
            fi
        else caution "could not query the database (mysql client, or the settings in wp-config.php): look in Users for unfamiliar accounts, email addresses, and roles"; fi
    done
    echo; echo "===== Verdict ====="
    [[ $any -eq 1 ]] || { echo "[?] Could not check: no log or database was readable (set LOG_FILES, run as root)."; return 2; }
    if [[ $found -eq 1 ]]; then caution "Something to look at (above). If someone got in: save the logs, replace the secret keys in wp-config.php (ends every session), have users reset their passwords after the plugin is fixed or off, and look for other changes"; return 1; fi
    ok "Nothing found in what could be read. A clean result cannot rule out a copied link: check the mail delivery logs"; return 0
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
WG_NAME="psf-wp-woo-resets"
wg_apache_text() {
    echo "# psf-security-patches: $CVE stopgap (wordpress-woo-email-recipients-check.sh mitigate --block-resets). Remove with: rollback"
    echo "<If \"%{REQUEST_METHOD} == 'POST' && (%{REQUEST_URI} =~ m#/lost-password# || (%{REQUEST_URI} =~ m#wp-login\\.php# && %{QUERY_STRING} =~ /(^|&)action=(lostpassword|retrievepassword)/))\">"
    echo "    Require all denied"
    echo "</If>"
}
wg_nginx_text() {
    echo "# psf-security-patches: $CVE stopgap (wordpress-woo-email-recipients-check.sh mitigate --block-resets). Remove with: rollback"
    echo "set \$psf_woo_reset \"\";"
    echo "if (\$request_method = POST) { set \$psf_woo_reset \"P\"; }"
    echo "if (\$request_uri ~* \"(/lost-password|wp-login\\.php\\?([^ ]*&)?action=(lostpassword|retrievepassword))\") { set \$psf_woo_reset \"\${psf_woo_reset}U\"; }"
    echo "if (\$psf_woo_reset = \"PU\") { return 403; }"
}
wpm_owner() { stat -c '%U' -- "$1/wp-config.php" 2>/dev/null; }
wpm_wp() {   # OWNER ROOT args... : WP-CLI as the site's owner, never as root on a site root does not own
    local owner="$1" root="$2" ru; shift 2
    if [[ "$(id -u)" -eq 0 && -n "$owner" && "$owner" != root ]]; then
        for ru in "$(command -v runuser 2>/dev/null)" /usr/sbin/runuser /sbin/runuser; do [[ -n "$ru" && -x "$ru" ]] && break; ru=""; done
        [[ -n "$ru" ]] || return 126
        "$ru" -u "$owner" -- "$WPM_BIN" --path="$root" --skip-plugins --skip-themes "$@"
    else "$WPM_BIN" --path="$root" --skip-plugins --skip-themes "$@"; fi
}
cmd_mitigate() {
    local web=auto block=0 rc=0 n=0 root slug v owner net
    local -a dirs=() roots=() hits=()
    WG_DRY=0; WG_RELOAD=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dry-run) WG_DRY=1 ;; --reload) WG_RELOAD=1 ;; --block-resets) block=1 ;;
            --web) shift; web="${1:-}"; case "$web" in auto|apache|nginx) ;; *) die "--web needs auto, apache or nginx" ;; esac ;;
            -*) die "Unknown mitigate option: $1 (--block-resets --web --dry-run --reload)" ;;
            *) dirs+=("$1") ;;
        esac
        shift
    done
    [[ $WG_DRY -eq 1 ]] || need_root "mitigate changes the host"
    [[ ${#dirs[@]} -gt 0 ]] || read -r -a dirs <<<"$WP_DIRS"
    mapfile -t roots < <(discover_wp "${dirs[@]}")
    step "Affected copies of $PNAME"
    for root in ${roots[@]+"${roots[@]}"}; do
        while IFS='|' read -r slug v; do
            [[ -n "$slug" ]] && affected "$v" || continue
            n=$((n+1)); hits+=("$root|$slug"); caution "$root: $PNAME $v ($slug)"
        done < <(plugin_in "$root")
    done
    [[ $n -gt 0 ]] || { ok "No affected copy found: nothing to do"; return 0; }
    [[ $WG_DRY -eq 1 ]] && step "Dry run: nothing will be changed"
    step "Deactivating the plugin (WP-CLI)"
    WPM_BIN="${WP_CLI:-$(command -v wp 2>/dev/null || true)}"
    if [[ -z "$WPM_BIN" ]]; then caution "no WP-CLI (wp): deactivate $PNAME from the Plugins screen (Network Admin if it is network active)"; rc=1
    else
        for v in "${hits[@]}"; do
            root="${v%%|*}"; slug="${v#*|}"; owner="$(wpm_owner "$root")"; net=""
            wpm_wp "$owner" "$root" plugin is-active "$slug" --network >/dev/null 2>&1 && net="--network"
            if [[ -z "$net" ]] && ! wpm_wp "$owner" "$root" plugin is-active "$slug" >/dev/null 2>&1; then ok "$root: $slug is not active"; continue; fi
            if [[ $WG_DRY -eq 1 ]]; then echo "  would run (as ${owner:-the current user}): wp --path=$root plugin deactivate $slug $net"; continue; fi
            if wpm_wp "$owner" "$root" plugin deactivate "$slug" ${net:+"$net"} >/dev/null 2>&1; then
                ok "$root: $slug deactivated${net:+ network-wide}"; mkdir -p "$STATE_DIR"; echo "wp|$root|$slug|$owner|${net:-site}|$WPM_BIN" >>"$STATE_DIR/wp-manifest.txt"
            else bad "$root: WP-CLI could not deactivate $slug: do it from the Plugins screen"; rc=1; fi
        done
    fi
    if [[ $block -eq 1 ]]; then
        step "Web server rule: refuse password reset requests"
        wg_apply "$web" || rc=1
    fi
    echo; echo "===== Verdict ====="
    if [[ $WG_DRY -eq 1 ]]; then echo "[i] Dry run finished: nothing was changed."; return 0; fi
    if [[ $rc -eq 0 ]]; then
        ok "Done. Keep the plugin off until $FIXED or later is installed; undo with: $SCRIPT_NAME rollback"
        [[ $block -eq 1 ]] && caution "Nobody can request a password reset until rollback; set passwords for locked-out users in Users"
        inf "Then run: $SCRIPT_NAME hunt"
    fi
    return "$rc"
}
cmd_rollback() {
    local line root slug owner scope rest rc=0
    while [[ $# -gt 0 ]]; do
        case "$1" in --dry-run) WG_DRY=1 ;; --reload) WG_RELOAD=1 ;; *) die "Unknown rollback option: $1 (--dry-run --reload)" ;; esac
        shift
    done
    if [[ ! -s "${STATE_DIR}/web-manifest.txt" && ! -s "${STATE_DIR}/wp-manifest.txt" ]]; then echo "[i] Nothing to roll back (no manifest in ${STATE_DIR})."; return 0; fi
    [[ "${WG_DRY:-0}" -eq 1 ]] || need_root "rollback changes the host"
    [[ -s "${STATE_DIR}/web-manifest.txt" ]] && { wg_rollback || rc=1; }
    if [[ -s "${STATE_DIR}/wp-manifest.txt" ]]; then
        while IFS= read -r line; do
            [[ "$line" == wp\|* ]] || continue
            rest="${line#wp|}"; root="${rest%%|*}"; rest="${rest#*|}"; slug="${rest%%|*}"; rest="${rest#*|}"; owner="${rest%%|*}"; rest="${rest#*|}"; scope="${rest%%|*}"; WPM_BIN="${rest#*|}"
            [[ "$scope" == --network ]] || scope=""
            if [[ "${WG_DRY:-0}" -eq 1 ]]; then echo "  would run: wp --path=$root plugin activate $slug $scope"; continue; fi
            if wpm_wp "$owner" "$root" plugin activate "$slug" ${scope:+"$scope"} >/dev/null 2>&1; then ok "reactivated $slug at $root"; else bad "could not reactivate $slug at $root: do it from the Plugins screen"; rc=1; fi
        done <"${STATE_DIR}/wp-manifest.txt"
        [[ "${WG_DRY:-0}" -eq 0 && $rc -eq 0 ]] && mv -f -- "${STATE_DIR}/wp-manifest.txt" "${STATE_DIR}/wp-manifest.txt.rolled-back-$(date -u +%Y%m%dT%H%M%SZ)"
    fi
    return "$rc"
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "$PNAME account takeover ($CVE)"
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
