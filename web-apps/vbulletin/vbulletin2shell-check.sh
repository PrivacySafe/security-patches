#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# vBulletin2Shell: vBulletin no-login code execution: check and hunt  (v1)
# CVE-2026-137330 CVE-2026-137328 CVE-2026-137329
# One guest request to /ajax/render/contententry_editor, with no login, can
# hand vBulletin's BBCode parser fake attachment settings that reach PHP's
# unserialize() with no class restriction; classes bundled with vBulletin turn
# that into running any command as the web server user (CVE-2026-137330, CVSS
# 9.8). The same patch of Nov. 19, 2026 fixes two no-login leaks of private
# messages and search results (CVE-2026-137328, CVE-2026-137329). A working
# exploit has been public since Dec. 1, 2026; no attacks were reported as of
# Dec. 3, and it is not on CISA's KEV list. vBulletin Cloud is patched by
# vBulletin and safe.
#
# Affected: every self-hosted version before 6.2.2 Patch Level 1, and 6.2.3
# and 6.2.4 before their own Patch Level 1. Fixed: 6.2.2, 6.2.3, and 6.2.4
# Patch Level 1. 6.2.1 and older, 6.1.x included, get no patch for this bug:
# upgrade to 6.2.4 Patch Level 1.
#
# A separate, earlier no-login code execution through the same ajax/render
# route, CVE-2026-61511, was fixed in 6.2.2, with a patch for 6.2.1, 6.2.0, and
# 6.1.6. vBulletin's older ajax/render bugs, CVE-2019-16759 and CVE-2020-17496,
# are on CISA's KEV list. Upgrading to 6.2.4 Patch Level 1 covers them all.
#
# The files show the version but not the patch level. On 6.2.2, 6.2.3 or 6.2.4
# this tool asks you to confirm the patch level in the AdminCP; set
# VB_PATCHED=1 once you have, and the check reports those versions as fixed.
# check --url URL also reads the generator tag of a forum's home page, a
# quick look at the version from outside; it shows the version, not the
# patch level, and a forum can hide or change it.
#
# Usage:
#   vbulletin2shell-check.sh check     # read-only: installs and their versions
#   vbulletin2shell-check.sh check --url https://forum.example.com   # also the home page's generator tag
#   vbulletin2shell-check.sh hunt      # read-only: access logs for the exploited route, new PHP files
#   vbulletin2shell-check.sh version
#   vbulletin2shell-check.sh --help
#
# Exit codes: check: 0 nothing to do, 1 affected, or patch level unconfirmed,
# 2 could not check. hunt: 0 nothing found, 1 something to look at, 2 could not
# check. No vBulletin found: not applicable, exit 0.
#
# Until you can patch: block POST requests to /ajax/render/contententry_editor
# at your WAF or reverse proxy, and block routestring=ajax/render/contententry_editor
# in the query string and the request body too. This is a stopgap, not a fix.
# Patching does not undo an attack: the exploit can read the forum's config
# file and through it the database; if you find signs, treat the server as
# compromised and change the database password.
#
# Environment: VB_ROOTS (where to look for installs), VB_PATCHED, ACCESS_LOGS,
# HUNT_SINCE (default 2026-12-01).
#
# Sources: CVE records (VulnCheck); VulnCheck advisory; researcher write-up
# (vbulletin2shell.com); vBulletin announcement of the patch; Ostorlab; CISA KEV;
# CVE record for CVE-2026-61511.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/web-apps/vbulletin/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="vbulletin2shell-check.sh"
SCRIPT_VERSION="1.1.0"
SCRIPT_DATE="2026-12-14"
VB_ROOTS="${VB_ROOTS:-/var/www /srv /home /opt /usr/share/nginx /usr/local/www}"
ACCESS_LOGS="${ACCESS_LOGS:-/var/log/nginx /var/log/apache2 /var/log/httpd /var/log/litespeed}"
HUNT_SINCE="${HUNT_SINCE:-2026-12-01}"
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

# installs as "version<TAB>forum root", from the version file vBulletin ships
find_installs() {
    local r
    for r in $VB_ROOTS; do
        [[ -d "$r" ]] || continue
        find "$r" -xdev -maxdepth 7 -type f -name 'version_vbulletin.php' -path '*includes/*' 2>/dev/null
    done | sort -u | while IFS= read -r f; do
        local v root
        v="$(grep -oE "FILE_VERSION_VBULLETIN'?\"?[[:space:]]*,[[:space:]]*['\"][0-9][0-9.a-zA-Z ]*['\"]" "$f" 2>/dev/null | grep -oE "[0-9]+(\.[0-9]+)+" | head -n1)"
        root="${f%/includes/version_vbulletin.php}"; root="${root%/core}"
        [[ -n "$v" ]] && printf '%s\t%s\n' "$v" "$root"
    done
}
# 0 fixed, 1 patchable but patch level unknown, 3 no patch for this version
judge() {
    local v="$1"
    case "$v" in
        6.2.2|6.2.3|6.2.4) [[ "${VB_PATCHED:-0}" == 1 ]] && return 0; return 1 ;;
    esac
    ver_lt "$v" 6.2.2 && return 3
    return 0
}

# the vBulletin version a forum's home page names in its generator tag, or nothing
generator_version() {
    have curl || return 1
    curl -fsSL --max-time 20 --proto '=http,https' -- "$1" 2>/dev/null \
        | grep -oiE '<meta[^>]+name="generator"[^>]*>' | grep -oiE 'vBulletin[^"]*' | grep -oE '[0-9]+(\.[0-9]+)+' | head -n1
}

cmd_check() {
    local rc=0 n=0 v root s url=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --url) [[ $# -ge 2 ]] || die "--url needs an address"; url="$2"; shift 2 ;;
            --url=*) url="${1#--url=}"; shift ;;
            *) die "check takes only --url URL" ;;
        esac
    done
    if [[ -n "$url" ]]; then
        [[ "$url" == http://* || "$url" == https://* ]] || die "--url must start with http:// or https://"
        step "Generator tag on $url"
        have curl || die "--url needs curl"
        v="$(generator_version "$url")"
        if [[ -z "$v" ]]; then
            caution "$url: no vBulletin version in the home page's generator tag (the page did not load, or the forum hides it): check the version in the AdminCP"
        else
            n=$((n+1)); judge "$v"; s=$?
            case $s in
                0) ok "$url: the generator tag names vBulletin $v, newer than the affected versions" ;;
                1) caution "$url: the generator tag names vBulletin $v, fixed only with Patch Level 1, which the tag does not show: confirm the patch level in the AdminCP"; rc=1 ;;
                3) bad "$url: the generator tag names vBulletin $v: affected by CVE-2026-137330, and by CVE-2026-61511 unless the earlier patch is in; upgrade to 6.2.4 Patch Level 1"; rc=1 ;;
            esac
        fi
    fi
    step "vBulletin installs"
    while IFS=$'\t' read -r v root; do
        [[ -n "$v" ]] || continue; n=$((n+1))
        judge "$v"; s=$?
        case $s in
            0) if [[ "$v" == 6.2.[234] ]]; then ok "vBulletin $v ($root): Patch Level 1 confirmed (VB_PATCHED=1)"; else ok "vBulletin $v ($root): newer than the affected versions"; fi ;;
            1) caution "vBulletin $v ($root): fixed only with Patch Level 1, which the files do not show. Confirm the patch level in the AdminCP, or apply the patch from members.vbulletin.com/patches.php; then run again with VB_PATCHED=1"; rc=1 ;;
            3) bad "vBulletin $v ($root): affected by CVE-2026-137330 (no-login code execution, public exploit) and this version gets no patch; before 6.2.2 also by CVE-2026-61511 unless its earlier patch is in: upgrade to 6.2.4 Patch Level 1"; rc=1 ;;
        esac
    done < <(find_installs)
    [[ $n -gt 0 ]] || na_exit "no self-hosted vBulletin install was found under $VB_ROOTS (set VB_ROOTS)"
    echo; echo "===== Verdict ====="
    if [[ $rc -eq 1 ]]; then bad "Patch or upgrade; until then block POST /ajax/render/contententry_editor and routestring=ajax/render/contententry_editor at your WAF or reverse proxy"; else ok "Nothing to do"; fi
    return $rc
}

cmd_hunt() {
    [[ $# -eq 0 ]] || die "hunt takes no options"
    local f lf n any=0 found=0 v root p
    step "Access logs: requests to the exploited route"
    for f in $ACCESS_LOGS; do
        for lf in $( [[ -d "$f" ]] && find "$f" -maxdepth 1 -type f -name '*access*' 2>/dev/null || echo "$f" ); do
            [[ -r "$lf" ]] || continue; any=1
            n="$(read_log "$lf" | grep -ciE 'ajax(/|%2f)render(/|%2f)contententry_editor')"
            if [[ "${n:-0}" -gt 0 ]]; then bad "$lf: $n request(s) naming ajax/render/contententry_editor; check where they came from"; found=1; fi
        done
    done
    step "PHP files added to forum folders since $HUNT_SINCE"
    while IFS=$'\t' read -r v root; do
        [[ -n "$root" ]] || continue; any=1
        while IFS= read -r p; do caution "$p changed $(date -r "$p" +%F 2>/dev/null): make sure you or a patch put it there"; found=1; done < <(find "$root" -xdev -type f -name '*.php' -newermt "$HUNT_SINCE" 2>/dev/null | head -n 50)
    done < <(find_installs)
    [[ $any -eq 1 ]] || { echo; echo "===== Verdict ====="; echo "[?] Could not check: no access log or forum folder was readable (set ACCESS_LOGS and VB_ROOTS)."; return 2; }
    echo; echo "===== Verdict ====="
    if [[ $found -eq 1 ]]; then bad "Something to look at. Files the patch itself replaced will show here too. If a request from an unknown address reached the route or a file is unexplained, treat the server as compromised and change the database password"; return 1; fi
    ok "Nothing found in what could be read"; return 0
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "vBulletin2Shell: vBulletin no-login code execution (CVE-2026-137330, CVE-2026-137328, CVE-2026-137329)"
    case "$CMD" in
        check) cmd_check "$@" ;;
        hunt) cmd_hunt "$@" ;;
        *) die "Unknown command: ${CMD} (check|hunt|version)" ;;
    esac
}
main "$@"; exit
# Assisted-by: Claude Opus 5.5
