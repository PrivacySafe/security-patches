#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# PHP December 2026 security release (15 CVEs): check, hunt, mitigate, update  (v1)
# CVE-2026-151113 CVE-2026-150630 CVE-2026-128988 CVE-2026-151070 CVE-2026-150691
# CVE-2024-8928 CVE-2026-150185 CVE-2026-150739 CVE-2026-150387 CVE-2026-150690
# CVE-2026-151056 CVE-2026-151055 CVE-2026-151083 CVE-2026-151112 CVE-2026-150728
# PHP released 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1 on Dec. 17, 2026,
# fixing 15 advisories: five Critical, three High, seven Medium. PHP showed
# command execution in tests on Apache with mod_php (no public code, no
# attacks reported, none on CISA's KEV list as of Dec. 18):
#   CVE-2026-151113  mod_php: an internal redirect to a PHP ErrorDocument (400,
#                    or 500 with specific application behavior) frees memory
#                    the first request still uses. No login needed.
#   CVE-2026-150630  mod_php: an interrupted include through virtual() or SSI.
#   CVE-2026-128988  escapeshellcmd() and the fifth argument of mail() fail
#                    under GBK, Shift_JIS, and other legacy multibyte locales.
#   CVE-2026-151070  mysqlnd with a gb18030 connection: escaping, PDO::quote(),
#                    and emulated prepares (PDO MySQL's default) can be bypassed.
#   CVE-2026-150691  OPcache JIT, several processes sharing the cache: an
#                    interrupted compilation leaves bad data that keeps crashing workers.
# High: CVE-2024-8928 (aborted requests leave upload and body temp files that
# can fill the disk on CGI, PHP-FPM, and LiteSpeed), CVE-2026-150185 (thread
# hang, thread-safe builds), CVE-2026-150739 (DateTimeZone::getTransitions()
# exhausts CPU or memory). Medium: CVE-2026-150387 (the PHP-FPM sample
# status.html runs scripts in an operator's browser: replace copies you
# serve), and SOAP, mysqlnd, Firebird, OPcache, and session flaws.
#
#   Fixed: 8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1. PHP 8.2 security support ends
#   Dec. 31, 2026; 8.1 and older get no upstream fixes. A distribution package
#   counts as fixed when its changelog names these CVEs (Red Hat shipped
#   backports from Dec. 17, among them php 8.0.30 for RHEL 9, php:8.2 and
#   php:7.4 module streams for RHEL 8, and php 5.4.16-48.el7_9.4 for RHEL 7).
#   Ondřej Surý's Ubuntu PPA (ppa:ondrej/php) is frozen: its packages now come
#   from packages.sury.org/php, and a host still on the PPA gets no fixes.
#
# Usage:
#   php-dec2026-check.sh check                 # read-only: every PHP, mod_php, ErrorDocument, SSI, JIT, gb18030, status.html, the PPA
#   php-dec2026-check.sh hunt                  # read-only: abandoned temp files, worker crashes in the logs
#   php-dec2026-check.sh mitigate [--dry-run] [--jit] [--mail] [--restart]
#                                              # turn JIT off; with --mail fix mail()'s extra parameters
#   php-dec2026-check.sh rollback [--dry-run] [--restart]
#   php-dec2026-check.sh migrate-ppa [--dry-run]   # Ubuntu: move from the frozen PPA to packages.sury.org
#   php-dec2026-check.sh update [--dry-run] [--restart]   # upgrade the installed PHP packages
#   php-dec2026-check.sh version | --help
#
# Exit codes: 0 nothing to do, 1 affected, exposed, or a finding, 2 could not
# check. No PHP found: not applicable, exit 0.
#
# mitigate writes 99-psf-php-dec2026.ini into every PHP configuration scan
# directory it finds (Debian's /etc/php/X/*/conf.d, /etc/php.d, Remi's and
# cPanel's): --jit (the default) sets opcache.jit=disable and
# opcache.jit_buffer_size=0, PHP's own advice for CVE-2026-150691 before the
# update. --mail also sets mail.force_extra_parameters to "-i", which replaces
# any fifth argument an application passes to mail() (CVE-2026-128988); an
# application that sets the envelope sender that way loses it, so it is not
# the default. Nothing else in the release has a setting: for mod_php use
# static error pages and avoid virtual() and SSI, or move to PHP-FPM; for
# gb18030 connections use utf8mb4, or set PDO::ATTR_EMULATE_PREPARES to false;
# keep a C or UTF-8 locale. The change takes effect when PHP restarts:
# --restart reloads the PHP-FPM units and Apache it finds. rollback removes the
# files mitigate wrote. migrate-ppa runs Ondřej Surý's published steps: apt
# install debsuryorg-repository-php, then add-apt-repository --remove
# ppa:ondrej/php; nothing is removed or downgraded. update runs the package
# manager for the PHP packages installed, then shows the versions again.
#
# Containers: check also runs "php -v" in running docker and podman containers
# that have PHP (SCAN_CONTAINERS=1, the default; 0 skips them) and judges the
# version; a container's package changelog is not read, so a distribution
# image with a backport shows as unconfirmed. Rebuild images after the update.
#
# Environment: PHP_BINS (extra PHP binaries), WEB_ROOTS (where check looks for
# gb18030 settings, virtual() calls, and status.html copies; default /var/www
# /srv /home), LOG_FILES (logs hunt reads), SCAN_CONTAINERS, STATE_DIR,
# PSF_LOCK_WAIT.
#
# Sources: PHP 8.2.37 to 8.6.1 release announcements and ChangeLog (Dec. 17,
# 2026); PHP security advisories for the 15 CVEs; PHP's advance notice (Dec.
# 16); tldrcve's roundup (Dec. 20); Red Hat's advisories RHSA-2026:118078 to
# 119053; Ondřej Surý's PPA page; CISA's KEV catalog.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/runtimes/php/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="php-dec2026-check.sh"
SCRIPT_VERSION="1.0.0"
SCRIPT_DATE="2026-12-20"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/php-dec2026}"
WEB_ROOTS="${WEB_ROOTS:-/var/www /srv /home}"
LOG_FILES="${LOG_FILES:-}"
INI_NAME="99-psf-php-dec2026.ini"
INI_MARK="; psf-security-patches: php-dec2026-check.sh mitigate (CVE-2026-150691, CVE-2026-128988). Remove with: rollback"
KEY_CVE="CVE-2026-151113"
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
# root runs a binary only if root owns it and every folder above it
root_safe() {
    local p="$1" d
    is_root || { [[ -x "$p" ]]; return; }
    [[ -x "$p" && "$(stat -c %u "$p" 2>/dev/null)" == 0 ]] || return 1
    d="$(dirname "$p")"; while [[ "$d" != "/" ]]; do [[ "$(stat -c %u "$d" 2>/dev/null)" == 0 ]] || return 1; d="$(dirname "$d")"; done
    return 0
}

# ---------- what is installed ----------
# PHP binaries (CLI and FPM), resolved and deduplicated
php_bins() {
    local p
    {
        for p in /usr/bin/php /usr/bin/php[5-8]* /usr/local/bin/php /usr/sbin/php-fpm* /usr/sbin/php[5-8]*-fpm* \
                 /opt/remi/php*/root/usr/bin/php /opt/remi/php*/root/usr/sbin/php-fpm /opt/cpanel/ea-php*/root/usr/bin/php \
                 /opt/cpanel/ea-php*/root/usr/sbin/php-fpm /opt/plesk/php/*/bin/php /opt/plesk/php/*/sbin/php-fpm \
                 /usr/local/php*/bin/php /usr/local/lsws/lsphp*/bin/lsphp ${PHP_BINS:-}; do
            [[ -f "$p" && -x "$p" ]] && readlink -f "$p"
        done
    } | awk '!s[$0]++' | while IFS= read -r p; do
        [[ "$(basename "$p")" =~ ^(php|php[0-9.]+|php-fpm[0-9.]*|php[0-9.]+-fpm|lsphp)$ ]] && echo "$p"
    done
}
# "8.3.6" from a PHP binary (php -v or php-fpm -v)
php_ver() { root_safe "$1" || return 1; "$1" -v 2>/dev/null | sed -nE '1s/^PHP ([0-9]+\.[0-9]+\.[0-9]+).*/\1/p'; }
# the package that owns a file, and whether its changelog names the CVEs
owner_pkg() {
    if have dpkg-query; then dpkg-query -S "$1" 2>/dev/null | head -n1 | cut -d: -f1
    elif have rpm; then rpm -qf "$1" 2>/dev/null | head -n1; fi
}
pkg_names_cve() {
    local pkg="$1" f
    [[ -n "$pkg" ]] || return 1
    if have rpm && rpm -q "$pkg" >/dev/null 2>&1; then rpm -q --changelog "$pkg" 2>/dev/null | grep -qE "$KEY_CVE|CVE-2026-128988|CVE-2026-150691"; return; fi
    for f in "/usr/share/doc/$pkg/changelog.Debian.gz" "/usr/share/doc/${pkg%%-*}-common/changelog.Debian.gz"; do
        [[ -r "$f" ]] && read_log "$f" | grep -qE "$KEY_CVE|CVE-2026-128988|CVE-2026-150691" && return 0
    done
    return 1
}
# 0 fixed, 1 affected with a fixed release on its branch, 3 branch with no upstream fix, 4 too old to judge
judge() {
    local v="$1" br fix
    br="${v%.*}"
    case "$br" in
        8.2) fix=8.2.37 ;; 8.3) fix=8.3.38 ;; 8.4) fix=8.4.29 ;; 8.5) fix=8.5.14 ;; 8.6) fix=8.6.1 ;;
        *) if ver_lt "$v" 8.2; then return 3; fi; return 0 ;;
    esac
    ver_lt "$v" "$fix" && { JUDGE_FIX="$fix"; return 1; }
    return 0
}
fixed_for() { case "${1%.*}" in 8.2) echo 8.2.37 ;; 8.3) echo 8.3.38 ;; 8.4) echo 8.4.29 ;; 8.5) echo 8.5.14 ;; 8.6) echo 8.6.1 ;; *) echo "a supported branch" ;; esac; }

apache_ctl() { local c; for c in apache2ctl apachectl httpd; do have "$c" && { echo "$c"; return 0; }; done; return 1; }
apache_conf_dirs() { local d; for d in /etc/apache2 /etc/httpd /usr/local/apache2/conf /etc/apache2/sites-enabled; do [[ -d "$d" ]] && echo "$d"; done; }
mod_php_loaded() {
    local c; c="$(apache_ctl)" || return 1
    "$c" -M 2>/dev/null | grep -qE 'php[0-9]*_module'
}
# PHP configuration scan directories (where mitigate writes its .ini)
ini_dirs() {
    local d
    for d in /etc/php/*/*/conf.d /etc/php.d /etc/opt/remi/php*/php.d /opt/cpanel/ea-php*/root/etc/php.d /opt/plesk/php/*/etc/php.d /usr/local/etc/php/conf.d /usr/local/lsws/lsphp*/etc/php/*/mods-available; do
        [[ -d "$d" ]] && echo "$d"
    done
}
# the effective value of an ini setting for a PHP binary
ini_get() { root_safe "$1" || return 1; "$1" -r "echo ini_get('$2');" 2>/dev/null; }

containers_php() {   # "runtime<TAB>name<TAB>version"
    local rt id name v
    [[ "${SCAN_CONTAINERS:-1}" == 1 ]] || return 0
    for rt in docker podman; do
        have "$rt" || continue
        while read -r id name; do
            [[ -n "$id" ]] || continue
            v="$("$rt" exec "$id" sh -c 'php -v 2>/dev/null || php-fpm -v 2>/dev/null' 2>/dev/null | sed -nE '1s/^PHP ([0-9]+\.[0-9]+\.[0-9]+).*/\1/p')"
            [[ -n "$v" ]] && printf '%s\t%s\t%s\n' "$rt" "${name:-$id}" "$v"
        done < <("$rt" ps --format '{{.ID}} {{.Names}}' 2>/dev/null)
    done
}

# ---------- check ----------
cmd_check() {
    [[ $# -eq 0 ]] || die "check takes no options"
    local rc=0 n=0 b v pkg s any_old=0 c f l jit buf; local -a acd=()
    step "PHP builds"
    while IFS= read -r b; do
        [[ -n "$b" ]] || continue
        v="$(php_ver "$b")"
        if [[ -z "$v" ]]; then caution "$b: version could not be read (as root, a binary not owned by root is not run)"; rc=1; continue; fi
        n=$((n+1)); pkg="$(owner_pkg "$b")"
        judge "$v"; s=$?
        case $s in
            0) ok "PHP $v ($b): has the December fixes" ;;
            1) if pkg_names_cve "$pkg"; then ok "PHP $v ($b, package $pkg): the package changelog names the December CVEs, a backport"
               else bad "PHP $v ($b${pkg:+, package $pkg}): lacks the December fixes; update to $JUDGE_FIX or later"; rc=1; fi ;;
            3) if pkg_names_cve "$pkg"; then ok "PHP $v ($b, package $pkg): an old branch, but the package changelog names the December CVEs (a vendor backport)"
               else bad "PHP $v ($b${pkg:+, package $pkg}): a branch PHP no longer fixes, and its package names none of the December CVEs. Move to 8.4 or later, or to a vendor build that carries the fixes"; rc=1; any_old=1; fi ;;
        esac
        [[ "${v%.*}" == 8.2 ]] && inf "PHP 8.2 gets security fixes only until Dec. 31, 2026: plan the move to 8.4 or later"
    done < <(php_bins)
    while IFS=$'\t' read -r c b v; do
        [[ -n "$v" ]] || continue; n=$((n+1))
        judge "$v"; s=$?
        case $s in
            0) ok "PHP $v in container $b ($c): has the December fixes" ;;
            *) caution "PHP $v in container $b ($c): $( [[ $s -eq 1 ]] && echo "older than $(fixed_for "$v")" || echo "a branch PHP no longer fixes"); unless its image carries a backport, rebuild it on a fixed PHP"; rc=1 ;;
        esac
    done < <(containers_php)
    [[ $n -gt 0 ]] || na_exit "no PHP found (set PHP_BINS for other locations)"

    step "Apache with mod_php (CVE-2026-151113, CVE-2026-150630)"
    mapfile -t acd < <(apache_conf_dirs)
    if mod_php_loaded; then
        caution "Apache loads PHP as a module (mod_php): the two Critical Apache flaws apply until PHP is updated"; rc=1
        while IFS= read -r l; do caution "  $l: an ErrorDocument that runs PHP; use a static page until PHP is updated"; done < <(grep -rsnE '^[[:space:]]*ErrorDocument[[:space:]]+(400|500)[[:space:]]+[^[:space:]]*\.php' "${acd[@]}" 2>/dev/null | head -n 10)
        if "$(apache_ctl)" -M 2>/dev/null | grep -q 'include_module' && grep -rsqE '^[[:space:]]*Options[^#]*\+?Includes([[:space:]]|$)' "${acd[@]}" 2>/dev/null; then caution "server-side includes (Options Includes) are on somewhere in the Apache configuration: avoid nested PHP through SSI until PHP is updated"; fi
        l="$(for r in $WEB_ROOTS; do [[ -d "$r" ]] && grep -rlsE --include='*.php' '(^|[^a-zA-Z_>:])virtual[[:space:]]*\(' "$r" 2>/dev/null; done | head -n 5)"
        [[ -n "$l" ]] && caution "PHP files call virtual(), which nests a PHP request inside another: $(tr '\n' ' ' <<<"$l")"
        inf "moving to PHP-FPM avoids both Apache flaws"
    elif apache_ctl >/dev/null; then ok "Apache does not load mod_php"
    else ok "no Apache found"; fi

    step "OPcache JIT (CVE-2026-150691)"
    while IFS= read -r b; do
        [[ "$(basename "$b")" == php* && "$(basename "$b")" != *fpm* ]] || continue
        jit="$(ini_get "$b" opcache.jit)"; buf="$(ini_get "$b" opcache.jit_buffer_size)"
        if [[ -n "$buf" && "$buf" != 0 && "$buf" != "0" && "${jit,,}" != disable && "${jit,,}" != off && "$jit" != 0 ]]; then
            caution "$b: JIT looks on (opcache.jit=${jit:-default}, opcache.jit_buffer_size=$buf) for the CLI; check the FPM and Apache settings too. Turn it off until PHP is updated: $SCRIPT_NAME mitigate"; rc=1
        else ok "$b: JIT is off for the CLI (opcache.jit=${jit:-?}, buffer ${buf:-?})"; fi
    done < <(php_bins)
    l="$(grep -rslE '^[[:space:]]*opcache\.jit_buffer_size[[:space:]]*=[[:space:]]*[1-9]' /etc/php* /etc/opt/remi /opt/cpanel/ea-php*/root/etc 2>/dev/null | while IFS= read -r f; do [[ -f "$(dirname "$f")/$INI_NAME" ]] || echo "$f"; done | head -n 3)"
    if [[ -n "$l" ]]; then caution "a PHP configuration file sets opcache.jit_buffer_size above 0, so JIT is on for some SAPI: $(tr '\n' ' ' <<<"$l")"; rc=1; fi

    for f in $(ini_dirs); do [[ -f "$f/$INI_NAME" ]] && { ok "the mitigate file is in place: $f/$INI_NAME"; break; }; done

    step "gb18030 connections, shell locales, mail() (CVE-2026-151070, CVE-2026-128988)"
    l="$(for r in $WEB_ROOTS; do [[ -d "$r" ]] && grep -rlsiE --include='*.php' --include='*.env' --include='*.ini' --include='*.yml' --include='*.yaml' --include='*.json' 'charset[[:space:]]*[=:>"'"'"' ]*gb18030|set[[:space:]]+names[[:space:]]+gb18030|gb18030' "$r" 2>/dev/null; done | grep -v '/vendor/' | head -n 5)"
    if [[ -n "$l" ]]; then caution "files name gb18030 (a MySQL connection in gb18030 can be injected through escaping and emulated prepares): $(tr '\n' ' ' <<<"$l")"; inf "use utf8mb4, or set PDO::ATTR_EMULATE_PREPARES to false and use server-side prepared statements"; rc=1
    else ok "no gb18030 setting found under $WEB_ROOTS"; fi
    l="$(locale 2>/dev/null | grep -iE 'gbk|gb2312|gb18030|big5|sjis|shift_jis|euc-?kr|euc-?jp' | head -n2)"
    [[ -n "$l" ]] && { caution "this shell uses a legacy multibyte locale ($(tr '\n' ' ' <<<"$l")): use C or UTF-8 for PHP and the shell"; rc=1; }
    while IFS= read -r b; do
        [[ "$(basename "$b")" == php* && "$(basename "$b")" != *fpm* ]] || continue
        f="$(ini_get "$b" mail.force_extra_parameters)"
        [[ -n "$f" ]] && ok "$b: mail.force_extra_parameters is set ($f): the fifth argument of mail() is ignored"
    done < <(php_bins)

    step "PHP-FPM status page copies (CVE-2026-150387)"
    l="$(for r in $WEB_ROOTS /usr/share/nginx /var/www/html; do [[ -d "$r" ]] && find "$r" -xdev -maxdepth 6 -type f -name 'status.html' 2>/dev/null; done | sort -u | while IFS= read -r f; do grep -qiE 'php-fpm|fpm status|pool' "$f" 2>/dev/null && echo "$f"; done | head -n 5)"
    if [[ -n "$l" ]]; then caution "copies of PHP-FPM's status.html are served from web folders: replace them with the page from the fixed release, or remove them: $(tr '\n' ' ' <<<"$l")"; rc=1
    else ok "no copied PHP-FPM status.html under the web folders"; fi

    step "Package sources"
    l="$(grep -rlsE 'ppa\.launchpad(content)?\.net/ondrej/php' /etc/apt/sources.list /etc/apt/sources.list.d 2>/dev/null | head -n3)"
    if [[ -n "$l" ]]; then
        if grep -rqsE 'packages\.sury\.org/php' /etc/apt/sources.list /etc/apt/sources.list.d 2>/dev/null; then caution "both the frozen ppa:ondrej/php and packages.sury.org are configured: remove the PPA ($SCRIPT_NAME migrate-ppa)"
        else bad "this host gets PHP from ppa:ondrej/php, which is frozen and gets no fixes: $SCRIPT_NAME migrate-ppa --dry-run, then migrate-ppa"; fi; rc=1
    elif grep -rqsE 'packages\.sury\.org/php' /etc/apt/sources.list /etc/apt/sources.list.d 2>/dev/null; then ok "PHP comes from packages.sury.org"
    else ok "no Ondřej Surý PPA configured"; fi

    echo; echo "===== Verdict ====="
    if [[ $rc -eq 1 ]]; then
        bad "Update PHP to 8.2.37, 8.3.38, 8.4.29, 8.5.14, or 8.6.1 (or your vendor's package that names these CVEs) and restart every PHP worker; rebuild container images. Until then: $SCRIPT_NAME mitigate, static error pages with mod_php, no gb18030 connections. Then run hunt"
        [[ $any_old -eq 1 ]] && inf "PHP 8.1 and older get no upstream fixes: plan the move"
        return 1
    fi
    ok "Nothing to do"; return 0
}

# ---------- hunt ----------
default_logs() {
    local g
    for g in /var/log/apache2/error.log* /var/log/httpd/error_log* /var/log/php*-fpm.log* /var/log/php-fpm/*.log* /var/log/nginx/error.log* /var/log/syslog* /var/log/messages*; do
        [[ -f "$g" ]] && echo "$g"
    done
}
cmd_hunt() {
    [[ $# -eq 0 ]] || die "hunt takes no options"
    local found=0 any=0 d b t f n tmpdirs=() logs=()
    step "Abandoned PHP temporary files (CVE-2024-8928)"
    tmpdirs=(/tmp /var/tmp)
    while IFS= read -r b; do
        [[ "$(basename "$b")" == php* && "$(basename "$b")" != *fpm* ]] || continue
        t="$(ini_get "$b" upload_tmp_dir)"; [[ -n "$t" && -d "$t" ]] && tmpdirs+=("$t")
    done < <(php_bins)
    for d in $(printf '%s\n' "${tmpdirs[@]}" | sort -u); do
        [[ -d "$d" ]] || continue; any=1
        n="$(find "$d" -xdev -maxdepth 1 -type f -name 'php[A-Za-z0-9]*' -mmin +60 2>/dev/null | wc -l)"
        if [[ "$n" -gt 0 ]]; then
            caution "$d: $n PHP temporary file(s) older than an hour ($(find "$d" -xdev -maxdepth 1 -type f -name 'php[A-Za-z0-9]*' -mmin +60 -printf '%s\n' 2>/dev/null | awk '{s+=$1} END {printf "%.1f MB", s/1048576}')): abandoned uploads or request bodies. Remove the old ones (check owner and age first), and watch disk space"; found=1
        else ok "$d: no PHP temporary files older than an hour"; fi
        inf "$d: $(df -h --output=pcent,avail "$d" 2>/dev/null | tail -n1 | awk '{print $1 " used, " $2 " free"}')"
    done
    step "Worker crashes in the logs (the Critical flaws crash workers first)"
    if [[ -n "$LOG_FILES" ]]; then read -r -a logs <<<"$LOG_FILES"; else mapfile -t logs < <(default_logs); fi
    for f in "${logs[@]}"; do
        [[ -r "$f" ]] || continue; any=1
        n="$(read_log "$f" | grep -cE 'exited on signal (11|6|7)|exit signal Segmentation fault|AH00052|zend_mm_heap corrupted|Bus error|php.*segfault at')"
        if [[ "${n:-0}" -gt 0 ]]; then caution "$f: $n line(s) reporting PHP or Apache workers crashing (SIGSEGV, SIGABRT, heap corruption). Crashes after Dec. 17 on an unpatched PHP deserve a look: what request came just before?"; found=1; fi
    done
    [[ $any -eq 1 ]] || { echo; echo "===== Verdict ====="; echo "[?] Could not check: no temporary folder or log was readable (set LOG_FILES)."; return 2; }
    echo; echo "===== Verdict ====="
    if [[ $found -eq 1 ]]; then caution "Something to look at. No attacks on these flaws were reported as of Dec. 20; crashes and leftover files have ordinary causes too"; return 1; fi
    ok "Nothing found in what could be read"; return 0
}

# ---------- mitigate, rollback, migrate-ppa, update ----------
restart_php() {   # dry
    local u did=0 units="" c
    have systemctl && units="$(systemctl list-units --type=service --state=running --no-legend 2>/dev/null | awk '{print $1}' | grep -E '^(php[0-9.]*-fpm|php-fpm|ea-php[0-9]+-php-fpm|lsws|apache2|httpd)\.service$')"
    for u in $units; do
        if [[ "$1" -eq 1 ]]; then echo "  would run: systemctl reload-or-restart $u"; else systemctl reload-or-restart "$u" && ok "reloaded $u"; fi; did=1
    done
    if [[ $did -eq 0 ]]; then   # no systemd units running: ask the servers directly
        if pgrep -x 'apache2|httpd' >/dev/null 2>&1 && c="$(apache_ctl)"; then
            if [[ "$1" -eq 1 ]]; then echo "  would run: $c graceful"; else "$c" graceful && ok "reloaded Apache ($c graceful)"; fi; did=1
        fi
        if pgrep -f 'php-fpm: master' >/dev/null 2>&1; then
            if [[ "$1" -eq 1 ]]; then echo "  would send SIGUSR2 (graceful reload) to each php-fpm master"; else pkill -USR2 -f 'php-fpm: master' && ok "reloaded the php-fpm masters (SIGUSR2)"; fi; did=1
        fi
    fi
    [[ $did -eq 1 ]] || caution "no running PHP-FPM or Apache found to reload: restart PHP yourself"
}
cmd_mitigate() {
    local dry=0 jit=1 mail=0 restart=0 d any=0 f
    while [[ $# -gt 0 ]]; do
        case "$1" in --dry-run) dry=1 ;; --jit) jit=1 ;; --mail) mail=1 ;; --restart) restart=1 ;; *) die "Unknown mitigate option: $1 (--dry-run --jit --mail --restart)" ;; esac
        shift
    done
    [[ $dry -eq 1 ]] || need_root "mitigate changes the host"
    step "PHP settings until the update"
    while IFS= read -r d; do
        any=1; f="$d/$INI_NAME"
        if [[ -e "$f" ]] && ! grep -qxF "$INI_MARK" "$f"; then caution "$f exists and was not written by this tool: left alone"; continue; fi
        if [[ $dry -eq 1 ]]; then echo "  would write $f:"; mitigate_ini "$jit" "$mail" | sed 's/^/      /'; continue; fi
        mitigate_ini "$jit" "$mail" >"$f" && chmod 644 "$f" && ok "wrote $f"
    done < <(ini_dirs)
    [[ $any -eq 1 ]] || { caution "no PHP configuration scan directory found: add the settings to php.ini by hand (see --help)"; return 1; }
    [[ $restart -eq 1 ]] && restart_php "$dry"
    echo; echo "===== Verdict ====="
    if [[ $dry -eq 1 ]]; then echo "[i] Dry run: nothing was changed."; return 0; fi
    [[ $restart -eq 1 ]] || caution "the settings take effect when PHP restarts: run again with --restart, or reload PHP-FPM and Apache yourself"
    ok "JIT is off for every PHP that reads these folders$( [[ $mail -eq 1 ]] && echo ", and mail() ignores its fifth argument"). Undo with: $SCRIPT_NAME rollback. This is a stopgap: update PHP"
    return 0
}
mitigate_ini() {   # jit mail
    echo "$INI_MARK"
    if [[ "$1" -eq 1 ]]; then echo "opcache.jit=disable"; echo "opcache.jit_buffer_size=0"; fi
    if [[ "$2" -eq 1 ]]; then echo "mail.force_extra_parameters=\"-i\""; fi
}
cmd_rollback() {
    local dry=0 restart=0 d f n=0
    while [[ $# -gt 0 ]]; do case "$1" in --dry-run) dry=1 ;; --restart) restart=1 ;; *) die "Unknown rollback option: $1 (--dry-run --restart)" ;; esac; shift; done
    step "Remove the settings mitigate wrote"
    while IFS= read -r d; do
        f="$d/$INI_NAME"; [[ -f "$f" ]] && grep -qxF "$INI_MARK" "$f" || continue
        [[ $dry -eq 1 ]] || need_root "rollback changes the host"
        n=$((n+1)); if [[ $dry -eq 1 ]]; then echo "  would remove $f"; else rm -f -- "$f" && ok "removed $f"; fi
    done < <(ini_dirs)
    [[ $n -gt 0 ]] || { ok "nothing from this tool to remove"; return 0; }
    if [[ $restart -eq 1 ]]; then restart_php "$dry"; else [[ $dry -eq 1 ]] || caution "restart PHP (or use --restart) for it to take effect"; fi
    return 0
}
cmd_migrate_ppa() {
    local dry=0
    while [[ $# -gt 0 ]]; do case "$1" in --dry-run) dry=1 ;; *) die "Unknown migrate-ppa option: $1 (--dry-run)" ;; esac; shift; done
    step "Move from the frozen ppa:ondrej/php to packages.sury.org"
    grep -rqsE 'ppa\.launchpad(content)?\.net/ondrej/php' /etc/apt/sources.list /etc/apt/sources.list.d 2>/dev/null || { ok "ppa:ondrej/php is not configured: nothing to do"; return 0; }
    grep -qsE '^ID=ubuntu' /etc/os-release || { caution "this is not Ubuntu: Ondřej Surý's migration steps are for Ubuntu Jammy and Noble"; return 1; }
    [[ $dry -eq 1 ]] || need_root "migrate-ppa changes the host"
    local -a steps=("apt-get update" "apt-get install -y debsuryorg-repository-php" "add-apt-repository -y --remove ppa:ondrej/php" "apt-get update")
    local s
    for s in "${steps[@]}"; do
        if [[ $dry -eq 1 ]]; then echo "  would run: $s"; continue; fi
        inf "running: $s"
        # shellcheck disable=SC2086
        $s || { bad "'$s' failed: stopped here; nothing else was changed"; return 1; }
    done
    echo; echo "===== Verdict ====="
    [[ $dry -eq 1 ]] && { echo "[i] Dry run: nothing was changed."; return 0; }
    ok "PHP packages now come from packages.sury.org; nothing was removed or downgraded. Next: $SCRIPT_NAME update"
}
cmd_update() {
    local dry=0 restart=0 pk
    while [[ $# -gt 0 ]]; do case "$1" in --dry-run) dry=1 ;; --restart) restart=1 ;; *) die "Unknown update option: $1 (--dry-run --restart)" ;; esac; shift; done
    [[ $dry -eq 1 ]] || need_root "update changes the host"
    step "Upgrade the installed PHP packages"
    if have apt-get; then
        pk="$(dpkg-query -W -f='${binary:Package} ${Status}\n' 'php*' 'libapache2-mod-php*' 2>/dev/null | awk '$4=="installed"{print $1}' | tr '\n' ' ')"
        [[ -n "$pk" ]] || { ok "no PHP packages installed with apt"; return 0; }
        if [[ $dry -eq 1 ]]; then echo "  would run: apt-get update && apt-get install --only-upgrade -y $pk"
        else apt-get update -q && apt-get install --only-upgrade -y $pk || { bad "apt-get failed"; return 1; }; fi
    elif have dnf || have yum; then
        local m; m="$(command -v dnf || command -v yum)"
        pk="$(rpm -qa --qf '%{NAME}\n' 'php*' 'ea-php*' 2>/dev/null | sort -u | tr '\n' ' ')"
        [[ -n "$pk" ]] || { ok "no PHP packages installed with rpm"; return 0; }
        if [[ $dry -eq 1 ]]; then echo "  would run: $m upgrade -y $pk"; else "$m" upgrade -y $pk || { bad "$m failed"; return 1; }; fi
    else caution "no apt, dnf or yum: update PHP with your platform's tools"; return 1; fi
    [[ $restart -eq 1 ]] && restart_php "$dry"
    [[ $dry -eq 1 ]] && { echo; echo "===== Verdict ====="; echo "[i] Dry run: nothing was changed."; return 0; }
    step "Versions now"
    local b; while IFS= read -r b; do inf "$b: PHP $(php_ver "$b")"; done < <(php_bins)
    [[ $restart -eq 1 ]] || caution "restart PHP-FPM and Apache (or use --restart): running workers keep the old PHP loaded"
    return 0
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "PHP December 2026 security release (15 CVEs); fixed in 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1"
    case "$CMD" in
        check) cmd_check "$@" ;;
        hunt) cmd_hunt "$@" ;;
        mitigate) cmd_mitigate "$@" ;;
        rollback) cmd_rollback "$@" ;;
        migrate-ppa) cmd_migrate_ppa "$@" ;;
        update) cmd_update "$@" ;;
        *) die "Unknown command: ${CMD} (check|hunt|mitigate|rollback|migrate-ppa|update|version)" ;;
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
lock_for_change "mitigate rollback migrate-ppa update" "$@"

main "$@"; exit
# Assisted-by: Claude Opus 5.5
