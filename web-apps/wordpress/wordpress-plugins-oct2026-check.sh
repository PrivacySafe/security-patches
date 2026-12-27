#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# =============================================================================
# WordPress plugin checks, October 2026: eight plugins  (v6)
# CVE-2026-113500 (LiteSpeed Cache before 7.9.2, unauthenticated stored XSS)
# CVE-2026-111862 (Rank Math SEO PRO 3.0.123, supply-chain malware, CVSS 9.8)
# CVE-2026-110372 (OttoKit 1.1.40 and earlier, unauthenticated privilege escalation, CVSS 9.8)
# CVE-2026-112241 (SureCart 4.9.5 and earlier, authentication bypass by spoofing, CVSS 9.8)
# CVE-2026-110653 (LatePoint 5.7.4 and earlier, unauthenticated OTP authentication bypass, CVSS 9.1)
# CVE-2026-112327 (Amelia 2.4.11 and earlier, SQL injection, CVSS 9.3)
# CVE-2026-112242 (Profile Builder 4.0.4 and earlier, privilege escalation, CVSS 8.8)
# CVE-2026-85097 (Bricksforge 3.1.8.9 and earlier, unauthenticated file upload to code execution,
#                 CVSS 10.0, exploited since Oct. 7, 2026)
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/web-apps/wordpress/
#
# CVE-2026-113500  The LiteSpeed Cache plugin before 7.9.2 has an HTML
#                  optimization routine that is not limited to stylesheet
#                  content. It can delete the markup that closes an attribute in
#                  the rendered page. Combined with unescaped comment author
#                  output, an unauthenticated visitor whose comment is published
#                  can inject event-handler attributes that run JavaScript for
#                  any visitor, including a logged-in administrator.
#                  Fixed: 7.9.2.
# CVE-2026-111862  Some copies of Rank Math SEO PRO 3.0.123 contained malware.
#                  Per Rank Math, the affected copies were downloaded or
#                  updated between Oct. 15, 2026 20:02 UTC and Oct. 16, 2026
#                  07:12 UTC. The genuine 3.0.123 is dated Oct. 7. Rank Math
#                  removed the files and shipped 3.0.124. The free Rank Math SEO
#                  plugin from WordPress.org is not part of the incident. The
#                  malware reportedly does nothing until the plugin is activated,
#                  then contacts a command server, plants PHP backdoors that
#                  rebuild themselves, creates administrator accounts, adds cron
#                  jobs and can add SSH keys. Updating to 3.0.124 does not
#                  remove any of that. Treat an activated tainted copy as a
#                  full compromise.
# CVE-2026-110372  OttoKit (the plugin formerly called SureTriggers, folder
#                  suretriggers) up to and including 1.1.40 assigns privileges
#                  incorrectly, which lets an unauthenticated visitor escalate
#                  privileges (CWE-266), in practice to administrator. A Nuclei
#                  template for it exists and is tagged as known-exploited by
#                  VulnCheck's list; another tracker says no public proof of
#                  concept exists, so treat exploitation as plausible.
#                  Fixed: 1.1.41.
# CVE-2026-112241  SureCart (the e-commerce plugin from the same vendor, folder
#                  surecart) up to and including 4.9.5 has an authentication
#                  bypass by spoofing (CWE-290): an attacker can present identity
#                  markers that the plugin trusts and be treated as another user,
#                  with no valid credentials. CVSS 9.8. Patchstack rates it high
#                  priority and expects mass exploitation; we found no report of
#                  exploitation. SureCart has had a run of authentication and
#                  account-takeover fixes this autumn, so keep it current.
#                  Fixed: 4.9.6.
# CVE-2026-110653  LatePoint (appointment booking, folder latepoint) up to and
#                  including 5.7.4. The one-time-password check increments its
#                  attempts counter with a stale value and no conditional guard
#                  or row lock, so concurrent requests slip past the 10-attempt
#                  lockout and an unauthenticated visitor can brute-force the
#                  code and log in as a customer. CVSS 9.1. No exploitation has
#                  been reported. The advisory references the 5.7.5 code for the
#                  fixed helper, so 5.7.5 is the first fixed release; the advisory
#                  does not say "fixed in" in so many words.
# CVE-2026-112327  Amelia (booking, folder ameliabooking) up to and including
#                  2.4.11: SQL injection, CVSS 9.3 (a score that implies no
#                  privileges are needed; the advisory does not state the
#                  required role). Patchstack's solution: 2.4.12 or later.
# CVE-2026-112242  Profile Builder (user registration forms and profiles, folder
#                  profile-builder) up to and including 4.0.4: incorrect
#                  privilege assignment (CWE-266), CVSS 8.8. The score implies a
#                  low-privilege account is enough (privileges required: low), so a
#                  registered user may be able to gain a higher role, in the worst
#                  case administrator. Fixed: 4.0.5. Only the free plugin folder
#                  profile-builder is checked; the paid add-on ships separately.
#
# "check" and "hunt" are read-only. "mitigate" and "rollback" are the only commands that change a site.
#
# CVE-2026-85097   Bricksforge (an add-on for the Bricks site builder, about 6,000 sites)
#                  up to and including 3.1.8.9 trusts file metadata that arrives with a
#                  form submission. An unauthenticated visitor gets a form nonce, uploads
#                  a file that passes the image type check but also holds PHP code, then
#                  submits the form naming a .php file, and the code runs. Patchstack saw
#                  the first attempts on Oct. 7, 2026 at 21:47 UTC, before the advisory
#                  of Oct. 8, from 63 addresses within days. Attackers used the route
#                  /wp-json/bricksforge/v1/form_submit and filenames matching
#                  login_admin_*.php, sometimes placed straight in the uploads directories.
#                  Sites with Pro Forms active are affected even when no form has an upload
#                  field. CVSS 10.0 (9.8 in one report). Fixed: 3.1.8.10 for the 3.x line.
#                  The vendor changelog says 4.0.0 also has the fix; Patchstack names 4.0.1,
#                  so this script treats 4.0.0 as unconfirmed and 4.0.1 or later as fixed.
#
# Usage:
#   ./wordpress-plugins-oct2026-check.sh [command] [DIR ...]
#
#   check (default)  scan DIR (default /var/www /srv /home /opt
#                    /usr/share/wordpress) for WordPress installs and report the
#                    version of LiteSpeed Cache, Rank Math PRO, OttoKit, SureCart, LatePoint,
#                    Amelia, Profile Builder, and Bricksforge. For
#                    Rank Math PRO 3.0.123 it compares file change times with the
#                    incident window. Exit 0 = nothing affected, 1 = affected or
#                    to review.
#   mitigate (--plugin SLUG[,SLUG] | --all-affected) [--dry-run] [DIR ...]   (root, or the
#                    site's own user) changes the site. Deactivates a plugin that is
#                    below its fixed version with WP-CLI, as the owner of the site and
#                    with --skip-plugins and --skip-themes so the vulnerable code is not
#                    loaded to switch it off. An inactive plugin registers no routes. You
#                    must choose, because deactivating turns the plugin's features off
#                    (forms, bookings, checkout, login pages). Plugins it will act on:
#                    OttoKit (suretriggers) below 1.1.41, SureCart (surecart) below
#                    4.9.6, LatePoint (latepoint) below 5.7.5, Amelia (ameliabooking)
#                    below 2.4.12, Profile Builder (profile-builder) below 4.0.5 and
#                    Bricksforge below 3.1.8.10 (found by its Plugin Name, whatever its
#                    folder is called; Patchstack reports deactivation as the
#                    mitigation). A plugin at or above its fixed version, one that is
#                    already inactive and one that is network-activated are left alone.
#                    LiteSpeed Cache (the measure there is to hold comments for
#                    moderation) and Rank Math PRO (follow the vendor notice) are not
#                    touched. It needs wp (WP-CLI) on PATH, or WP_CLI=/path/to/wp.
#                    The fix is to update the plugin. An update does not remove
#                    accounts or files an attacker already created: run hunt.
#   rollback [--dry-run]   reactivate the plugins mitigate deactivated.
#   hunt             search each WordPress install, and this server, for the
#                    published indicators of the Rank Math PRO malware, and for
#                    signs of OttoKit abuse (new administrator accounts and
#                    requests to its REST routes), for LatePoint OTP requests, and for
#                    Bricksforge upload attacks (login_admin_*.php files, PHP files in the
#                    uploads directories, requests to its form route). Exit 0 = none found,
#                    1 = at least one indicator found.
#   version          print the script version.
#
# The hunt reads database credentials from wp-config.php and runs two SELECT
# queries with the mysql client. It does not use wp-cli, because wp-cli would
# load the site's PHP, and a backdoor could run when it does. If the mysql
# client is missing, the queries are printed for you to run by hand.
#
# Indicators come from public reports of the incident (Rank Math, Wordfence and
# Patchstack, as relayed by several write-ups). A clean hunt does not prove a
# site is clean. If a tainted copy was activated, restore from a backup taken
# before Oct. 15, 2026 20:02 UTC and rotate every credential the server held.
#
# Environment (for testing or unusual layouts):
#   HUNT_CRON_PATHS  default: /var/spool/cron /etc/cron.d /etc/crontab
#   HUNT_LOG_DIRS    default: /var/log
#   HUNT_SSH_DIRS    default: /root/.ssh /home
#   HUNT_WEB_LOGS    extra web server access log paths for the OttoKit request count
#   HUNT_ADMIN_SINCE default: 2026-10-01, administrators created since then are listed
# Containers: with no argument the check also looks in running docker and podman containers
# (SCAN_CONTAINERS=1, the default; 0 skips them). A read-only probe copies only the Plugin Name and
# Version header lines of each covered plugin's main file, and its modification time, into a private
# temporary directory, and this script runs once per container in isolation against that copy. For
# Rank Math PRO 3.0.123 only the modification time is available inside a container, and the output
# says so. The hunt command does not look inside containers. Paths shown as .../docker_NAME/... are
# inside the container NAME.
#      PSF_LOCK_WAIT    seconds a run that changes the host waits for another one that is already
#                       changing it (default 30), then stops with exit 2; the lock is STATE_DIR/.lock
# =============================================================================

# Commands run as "cmd_${CMD}", which shellcheck can't follow
# shellcheck disable=SC2317,SC2329
set -uo pipefail

SCRIPT_NAME="wordpress-plugins-oct2026-check.sh"
SCRIPT_VERSION="6.1.3"
SCRIPT_DATE="2026-12-25"
SELF="$0"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/wordpress-plugins}"

# ---------- common helpers (the same block is used in every check script) ----
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
[[ -t 1 ]] || { RED=''; GREEN=''; YELLOW=''; CYAN=''; NC=''; }
info()    { echo -e "${GREEN}[+]${NC} $*"; }
warn()    { echo -e "${YELLOW}[!]${NC} $*"; }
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
have()    { command -v "$1" >/dev/null 2>&1; }
is_root() { [[ "${EUID:-$(id -u)}" -eq 0 ]]; }
SELF_CMD="$(printf '%q ' "$0" "$@")"; SELF_CMD="${SELF_CMD% }"
# need_root WHAT [HOW]: stop unless root, and name the sudo command to run instead. HOW ends the
# message (default: offer --dry-run); pass "" for a command that has no dry run.
need_root() {
    local how="${2-, or add --dry-run to see what it would do}" msg
    if is_root; then root_note; return 0; fi
    if command -v sudo >/dev/null 2>&1; then msg="${1}: run it as root, for example: sudo ${SELF_CMD}${how}"
    else msg="${1}: run it as root (sudo is not installed here)${how}"; fi
    die "$msg"
}
# root_note: one line, never a stop, for someone logged in as the root account itself while sudo is
# available. Shown once, only on a terminal, not under sudo or in a container. PSF_NO_ROOT_NOTE=1 hides it.
ROOT_NOTED=0
root_note() {
    [[ $ROOT_NOTED -eq 0 ]] || return 0
    ROOT_NOTED=1
    [[ -z "${PSF_NO_ROOT_NOTE:-}" && -z "${SUDO_USER:-}" && -t 2 && ! -f /.dockerenv ]] || return 0
    command -v sudo >/dev/null 2>&1 && [[ "$(logname 2>/dev/null || true)" == root ]] || return 0
    echo "[!] You are logged in as the root account. Prefer a named admin account and sudo, which records who made the change (PSF_NO_ROOT_NOTE=1 hides this note)." >&2
}

# Version helpers: strip a leading v and any -prerelease or +build suffix, then compare with
# sort -V. A pre-release of the boundary itself (6.3.0-rc2 against 6.3.0) is below it, as in
# semantic versioning, so a pre-release of a fixed release is never reported as the release.
norm_ver() { local v="${1#v}"; v="${v%%[-+]*}"; echo "$v"; }
ver_lt() {
    local a b
    a="$(norm_ver "$1")"; b="$(norm_ver "$2")"
    if [[ "$a" == "$b" ]]; then [[ "${1#v}" =~ ^[0-9][0-9.]*-(alpha|beta|rc|dev|pre) ]]; return; fi
    [[ "$(printf '%s\n%s\n' "$a" "$b" | sort -V | head -n1)" == "$a" ]]
}
ver_ge() { ! ver_lt "$1" "$2"; }


# Print the help text: everything between the first two ===== lines of this file.
print_help() { awk 'f && /^# =+$/ {exit} f {sub(/^# ?/,""); print} /^# =+$/ {f=1}' "$SELF"; }

# ---------- constants --------------------------------------------------------
WINDOW_START_UTC="2026-10-15 20:02:00"
WINDOW_END_UTC="2026-10-16 07:12:00"

# ---------- helpers ----------------------------------------------------------
plugin_version() {   # plugin directory -> Version header of its main file
    local dir="$1" f v
    for f in "$dir"/*.php; do
        [[ -r "$f" ]] || continue
        head -n 60 "$f" | grep -iE 'Plugin Name:' >/dev/null || continue
        v="$(head -n 60 "$f" | grep -m1 -iE '^[[:space:]/*#@]*Version:' \
             | sed -E 's/^.*[Vv]ersion:[[:space:]]*([0-9][0-9A-Za-z._-]*).*$/\1/' | tr -d '\r')"
        [[ -n "$v" ]] && { echo "$v"; return; }
    done
    return 0
}

main_php() {         # plugin directory -> the file whose header holds Plugin Name
    local dir="$1" f
    for f in "$dir"/*.php; do
        [[ -r "$f" ]] || continue
        head -n 60 "$f" | grep -iE 'Plugin Name:' >/dev/null && { echo "$f"; return; }
    done
    return 0
}

fmt_time() { date -u -d "@$1" '+%Y-%m-%d %H:%M:%S UTC'; }

# classify_arrival MTIME CTIME WINDOW_START WINDOW_END (all epoch seconds)
#   inside: either time falls in the incident window
#   before: both times are earlier than the window
#   after:  anything else (arrived later, or times were reset by a restore)
classify_arrival() {
    local mt="$1" ct="$2" ws="$3" we="$4"
    if (( (ct >= ws && ct <= we) || (mt >= ws && mt <= we) )); then echo inside
    elif (( ct < ws && mt < ws )); then echo before
    else echo after; fi
}

discover_wp() {      # directories -> WordPress roots (the parent of wp-content)
    find "$@" -maxdepth 7 -type d -path '*/wp-content/plugins' 2>/dev/null \
        | sed 's#/wp-content/plugins$##' | sort -u
}

default_dirs() { echo "/var/www /srv /home /opt /usr/share/wordpress"; }

# ---------- check ------------------------------------------------------------
check_rankmath() {   # plugin dir -> prints findings, returns 1 if affected or to review
    local dir="$1" ver mf mt ct ws we rc=0
    ver="$(plugin_version "$dir")"
    if [[ -z "$ver" ]]; then caution "Rank Math PRO folder found but no version header: ${dir}"; return 0; fi
    inf "Rank Math PRO ${ver} at ${dir}"
    if ver_lt "$ver" "3.0.123"; then
        ok "version ${ver} predates the tainted 3.0.123: update to 3.0.124 in the normal way"; return 0
    fi
    if ver_ge "$ver" "3.0.124"; then
        ok "version ${ver} is the clean replacement or newer"
        inf "if this site ever ran 3.0.123, run: $0 hunt   (an update does not remove what the malware left behind)"
        return 0
    fi
    # exactly 3.0.123: the version alone does not decide; the arrival time does
    mf="$(main_php "$dir")"
    mt="$(stat -c %Y "$mf" 2>/dev/null || echo 0)"
    ct="$(stat -c %Z "$mf" 2>/dev/null || echo 0)"
    # inside a container only the modification time is known: the inode change time of the copy is just
    # the moment it was copied, so it must not be used
    [[ -z "${PSF_CONTAINER_COPY:-}" ]] || { ct="$mt"; inf "read from a container: only the modification time is available"; }
    ws="$(date -u -d "$WINDOW_START_UTC" +%s)"; we="$(date -u -d "$WINDOW_END_UTC" +%s)"
    inf "main file modified $(fmt_time "$mt"), inode changed $(fmt_time "$ct")"
    inf "incident window: ${WINDOW_START_UTC} to ${WINDOW_END_UTC} UTC"
    case "$(classify_arrival "$mt" "$ct" "$ws" "$we")" in
        inside)
            bad "3.0.123 whose files changed INSIDE the incident window: this is likely the tainted package"
            rc=1 ;;
        before)
            ok "3.0.123 that arrived before the window opened: not the tainted package (confirm with Rank Math's notice)" ;;
        *)
            caution "3.0.123 that arrived after the window: Rank Math pulled the bad files, so this is probably clean, but restores and rsync change these times. Update to 3.0.124 and run the hunt."
            rc=1 ;;
    esac
    inf "file times are circumstantial: also check the plugin update history, your backup log and the email Rank Math sent to affected accounts"
    return "$rc"
}

# ---------- running containers -----------------------------------------------
# A project inside a container is not on the host. For each running container, a small read-only
# probe (find, grep, test; nothing is modified or started) lists what this check needs, and those
# are copied into a private temporary directory (mode 0700, removed on exit) that the normal
# checks then judge like a host directory. Each probe line is one of:
#   F <path>          copy this file
#   D <path>          create this directory (its existence is what the check looks at)
#   E <path>          create an empty file (only its name matters, no content leaves the container)
#   L <path> <text>   write one short sanitized line of text
#   M <path> <epoch>  set the modification time of a staged file (a copy would otherwise carry the copy time)
#   B <path> <base64> write a decoded blob (size-capped): captured command output, or a configuration
#                     file with its secrets already redacted INSIDE the container
# Paths the container reports are validated before use, each file is read with "exec cat" into a regular
# file (never "docker cp", which would bring links and whole directories along), and the number of
# copied files is capped. It runs once, in the main shell (a subshell's exit would delete the copies).
STAGE=""
declare -a STAGED_DIRS=()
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
stage_probe() {   # <probe script, run with sh -s inside each running container>
    local probe="$1" rt id name out kind p rest s nf
    [[ "${SCAN_CONTAINERS:-1}" == 1 ]] || return 0
    for rt in docker podman; do
        command -v "$rt" >/dev/null 2>&1 || continue
        while read -r id name; do
            [[ -n "$id" ]] || continue
            out="$(printf '%s\n' "$probe" | "$rt" exec -i "$id" sh -s 2>/dev/null | head -n 6000)" || continue
            [[ -n "$out" ]] || continue
            s=""; nf=0
            while read -r kind p rest; do
                [[ "$p" =~ ^/[]A-Za-z0-9._/@+[-]+$ && "$p" != *..* ]] || continue
                if [[ -z "$s" ]]; then
                    if [[ -z "$STAGE" ]]; then STAGE="$(mktemp -d)" || return 0; trap 'rm -rf "${STAGE:-}"' EXIT; fi
                    s="$STAGE/${rt}_${name:-$id}"; mkdir -p "$s"
                fi
                case "$kind" in
                    F) nf=$((nf + 1)); [[ $nf -le 400 ]] || continue
                       psf_ctr_cat "$rt" "$id" "$p" "$s" "$s$p" || true ;;
                    D) psf_stage_mk "$s" "$s$p/.d" && mkdir -p -- "$s$p" ;;
                    E) psf_stage_mk "$s" "$s$p" && : > "$s$p" ;;
                    L) [[ "$rest" =~ ^[A-Za-z0-9_=.,:/@-]{0,120}$ ]] || continue
                       psf_stage_mk "$s" "$s$p" || continue; printf '%s\n' "$rest" > "$s$p" ;;
                    B) [[ ${#rest} -le 200000 && "$rest" != *[!A-Za-z0-9+/=]* ]] || continue
                       psf_stage_mk "$s" "$s$p" || continue
                       printf '%s' "$rest" | base64 -d > "$s$p" 2>/dev/null || rm -f "$s$p" ;;
                    M) [[ "$rest" =~ ^[0-9]{1,12}$ && -e "$s$p" ]] && touch -d "@$rest" "$s$p" 2>/dev/null ;;
                esac
            done <<<"$out"
            [[ -z "$s" ]] || STAGED_DIRS+=("$s")
        done < <("$rt" ps --format '{{.ID}} {{.Names}}' 2>/dev/null)
    done
}

WPPLUGINS_PROBE="$(cat <<'EOS'
find /var/www /srv /home /opt /usr/share/wordpress -xdev -maxdepth 7 -type d -path "*/wp-content/plugins" 2>/dev/null | head -n 40 | while read -r pd; do
  echo "D $pd"
  for slug in ameliabooking latepoint litespeed-cache profile-builder surecart suretriggers seo-by-rank-math-pro rank-math-pro; do
    [ -d "$pd/$slug" ] || continue
    echo "D $pd/$slug"
    for f in "$pd/$slug"/*.php; do
      [ -f "$f" ] || continue
      head -n 60 "$f" | grep -qiE "Plugin Name:" || continue
      echo "B $f $(head -n 60 "$f" | grep -iE "Plugin Name:|^[[:space:]/*#@]*Version:" | base64 | tr -d '\n')"
      echo "M $f $(stat -c %Y "$f" 2>/dev/null || echo 0)"
    done
  done
done
exit 0
EOS
)"

container_run() {   # <staged directory> : the WordPress plugins in one container, judged by this script run in isolation
    local s="$1" out rc
    [[ -n "$(find "$s" -mindepth 1 -maxdepth 1 2>/dev/null | head -n1)" ]] || return 0
    step "WordPress plugins in a container (${s##*/})"
    out="$(SCAN_CONTAINERS=0 PSF_CONTAINER_COPY=1 bash "$SELF" check "$s" 2>&1)"; rc=$?
    tail -n +3 <<<"$out"
    return "$rc"
}

# shellcheck disable=SC2120
cmd_check() {
    local rc=0 crc=0 _s
    if [[ $# -eq 0 && "${SCAN_CONTAINERS:-1}" == 1 ]]; then
        stage_probe "$WPPLUGINS_PROBE"
        for _s in ${STAGED_DIRS[@]:+"${STAGED_DIRS[@]}"}; do
            container_run "$_s" || crc=1
        done
    fi
    cmd_check_host "$@" || rc=$?
    if [[ $crc -eq 1 && $rc -eq 0 ]]; then rc=1; fi
    return "$rc"
}

cmd_check_host() {
    local -a dirs=() roots=()
    local rc=0 found=0 root p ver have_rm=0 bfd bff
    if [[ $# -gt 0 ]]; then dirs=("$@"); else read -r -a dirs <<<"$(default_dirs)"; fi
    local -a existing=()
    for p in "${dirs[@]}"; do [[ -d "$p" ]] && existing+=("$p"); done
    step "Looking for WordPress installs"
    if [[ ${#existing[@]} -eq 0 ]]; then info "None of the search directories exist"; return 0; fi
    while IFS= read -r root; do [[ -n "$root" ]] && roots+=("$root"); done < <(discover_wp "${existing[@]}")
    if [[ ${#roots[@]} -eq 0 ]]; then info "No WordPress install found under: ${existing[*]}"; return 0; fi
    for root in "${roots[@]}"; do
        found=$((found+1))
        step "WordPress at ${root}"
        local plug="${root}/wp-content/plugins" seen=0
        if [[ -d "${plug}/litespeed-cache" ]]; then
            seen=1
            ver="$(plugin_version "${plug}/litespeed-cache")"
            if [[ -z "$ver" ]]; then caution "LiteSpeed Cache: no version header found"
            elif ver_lt "$ver" "7.9.2"; then
                bad "LiteSpeed Cache ${ver} is affected by CVE-2026-113500 (fixed in 7.9.2)"
                inf "exposure needs the HTML optimization feature on and comments from unauthenticated visitors being published"
                inf "PrivacySafe recommendation, derived from the description: hold every comment for moderation (Settings > Discussion) until you update"
                rc=1
            else ok "LiteSpeed Cache ${ver} has the fix (7.9.2 or newer)"; fi
        fi
        if [[ -d "${plug}/suretriggers" ]]; then
            seen=1
            ver="$(plugin_version "${plug}/suretriggers")"
            if [[ -z "$ver" ]]; then caution "OttoKit (suretriggers): no version header found"
            elif ver_lt "$ver" "1.1.41"; then
                bad "OttoKit ${ver} is affected by CVE-2026-110372 (fixed in 1.1.41): unauthenticated privilege escalation"
                inf "attackers use this to create administrator accounts: after updating, run: $0 hunt   and review every administrator"
                inf "if you cannot update today, deactivate the plugin: an inactive plugin registers no routes"
                rc=1
            else
                ok "OttoKit ${ver} has the fix (1.1.41 or newer)"
                inf "if this site ran 1.1.40 or earlier in October, run: $0 hunt   (an update does not remove accounts already created)"
            fi
        fi
        if [[ -d "${plug}/surecart" ]]; then
            seen=1
            ver="$(plugin_version "${plug}/surecart")"
            if [[ -z "$ver" ]]; then caution "SureCart: no version header found"
            elif ver_lt "$ver" "4.9.6"; then
                bad "SureCart ${ver} is affected by CVE-2026-112241 (fixed in 4.9.6): authentication bypass by spoofing"
                inf "an attacker can be treated as another user without credentials: after updating, reset administrator passwords and end all sessions (change the AUTH_KEY and SECURE_AUTH_KEY salts in wp-config.php), then run: $0 hunt"
                inf "if you cannot update today, deactivate the plugin: an inactive plugin registers no routes"
                rc=1
            else
                ok "SureCart ${ver} has the fix (4.9.6 or newer)"
                inf "if this site ran 4.9.5 or earlier in October, run: $0 hunt   (an update does not undo account takeovers)"
            fi
        fi
        if [[ -d "${plug}/latepoint" ]]; then
            seen=1
            ver="$(plugin_version "${plug}/latepoint")"
            if [[ -z "$ver" ]]; then caution "LatePoint: no version header found"
            elif ver_lt "$ver" "5.7.5"; then
                bad "LatePoint ${ver} is affected by CVE-2026-110653 (fixed in 5.7.5): unauthenticated OTP authentication bypass"
                inf "an attacker can brute-force the one-time code and log in as a customer: after updating, review recent customer logins and bookings"
                inf "if you cannot update today, deactivate the plugin: an inactive plugin registers no routes"
                rc=1
            else
                ok "LatePoint ${ver} has the fix (5.7.5 or newer)"
            fi
        fi
        if [[ -d "${plug}/ameliabooking" ]]; then
            seen=1
            ver="$(plugin_version "${plug}/ameliabooking")"
            if [[ -z "$ver" ]]; then caution "Amelia: no version header found"
            elif ver_lt "$ver" "2.4.12"; then
                bad "Amelia ${ver} is affected by CVE-2026-112327 (fixed in 2.4.12): SQL injection"
                inf "an SQL injection can expose the whole database, including user password hashes: after updating, rotate administrator passwords and the keys and salts in wp-config.php, then run: $0 hunt"
                inf "if you cannot update today, deactivate the plugin: an inactive plugin registers no routes"
                rc=1
            else
                ok "Amelia ${ver} has the fix (2.4.12 or newer)"
            fi
        fi
        if [[ -d "${plug}/profile-builder" ]]; then
            seen=1
            ver="$(plugin_version "${plug}/profile-builder")"
            if [[ -z "$ver" ]]; then caution "Profile Builder: no version header found"
            elif ver_lt "$ver" "4.0.5"; then
                bad "Profile Builder ${ver} is affected by CVE-2026-112242 (fixed in 4.0.5): privilege escalation by a low-privilege account"
                inf "a registered user may be able to gain a higher role: after updating, review administrator and editor accounts with: $0 hunt"
                inf "if you cannot update today, deactivate the plugin and close public registration: an inactive plugin registers no routes"
                rc=1
            else
                ok "Profile Builder ${ver} has the fix (4.0.5 or newer)"
            fi
        fi
        # Bricksforge: found by the Plugin Name in its main file, whatever its folder is called
        for bfd in "${plug}"/*/; do
            [[ -d "$bfd" ]] || continue
            bff="$(main_php "${bfd%/}")"; [[ -n "$bff" ]] || continue
            head -n 60 "$bff" | grep -iE 'Plugin Name:[[:space:]]*Bricksforge' >/dev/null || continue
            seen=1
            ver="$(plugin_version "${bfd%/}")"
            if [[ -z "$ver" ]]; then caution "Bricksforge: no version header found (affected is 3.1.8.9 and earlier, fixed is 3.1.8.10 or 4.0.1)"; rc=1
            elif ver_lt "$ver" "3.1.8.10"; then
                bad "Bricksforge ${ver} is affected by CVE-2026-85097 (fixed in 3.1.8.10 for 3.x, and in 4.0.1): unauthenticated file upload that runs PHP, exploited since Oct. 7, 2026"
                inf "an attacker uploads a PHP file disguised as an image, then submits a form that names it: after updating, run: $0 hunt   and treat the site as possibly compromised if it was reachable"
                inf "if you cannot update today, deactivate Pro Forms or the whole plugin (the mitigation reported by Patchstack); an inactive plugin registers no routes"
                rc=1
            elif ver_lt "$ver" "4.0.0"; then ok "Bricksforge ${ver} has the fix for the 3.x line (3.1.8.10 or newer)"
            elif ver_lt "$ver" "4.0.1"; then
                caution "Bricksforge ${ver}: the vendor changelog says 4.0.0 has the fix, Patchstack names 4.0.1. Update to 4.0.1 or later to be sure"; rc=1
            else ok "Bricksforge ${ver} has the fix (4.0.1 or newer)"; fi
        done
        for p in seo-by-rank-math-pro rank-math-pro; do
            if [[ -d "${plug}/${p}" ]]; then
                seen=1; have_rm=1
                check_rankmath "${plug}/${p}" || rc=1
            fi
        done
        [[ $seen -eq 0 ]] && inf "none of LiteSpeed Cache, Rank Math PRO, OttoKit, SureCart, LatePoint, Amelia, Profile Builder, or Bricksforge is installed here"
    done
    step "Verdict"
    if [[ $rc -eq 0 ]]; then
        info "No affected plugin found (${found} WordPress install(s) checked)"
    else
        warn "Affected plugin found, or one whose version could not be read."
        inf "LiteSpeed Cache: update to 7.9.2 or later."
        inf "OttoKit: update to 1.1.41 or later."
        inf "SureCart: update to 4.9.6 or later."
        inf "LatePoint: update to 5.7.5 or later."
        inf "Amelia: update to 2.4.12 or later."
        inf "Profile Builder: update to 4.0.5 or later."
        inf "Bricksforge: update to 3.1.8.10 (3.x) or 4.0.1 or later, then run: $0 hunt"
        inf "Rank Math PRO: see the vendor notice https://rankmath.com/kb/pro-3-0-123-security-incident/ and run: $0 hunt"
    fi
    [[ $have_rm -eq 1 ]] && inf "Rank Math PRO is present: the hunt is quick, run it even when the check above is clean"
    return "$rc"
}

# ---------- hunt -------------------------------------------------------------
wp_define() {        # wp-config.php NAME -> string value
    sed -nE "s/^[[:space:]]*define\([[:space:]]*['\"]$2['\"][[:space:]]*,[[:space:]]*['\"]([^'\"]*)['\"].*/\1/p" "$1" | head -n1
}
wp_prefix() {
    sed -nE "s/^[[:space:]]*\\\$table_prefix[[:space:]]*=[[:space:]]*['\"]([^'\"]*)['\"].*/\1/p" "$1" | head -n1
}

db_query() {         # wp-config.php, SQL -> rows on stdout, return 1 if the query could not run
    local cfg="$1" sql="$2" host user pass name port="" sock="" h
    host="$(wp_define "$cfg" DB_HOST)"; user="$(wp_define "$cfg" DB_USER)"
    pass="$(wp_define "$cfg" DB_PASSWORD)"; name="$(wp_define "$cfg" DB_NAME)"
    [[ -n "$user" && -n "$name" ]] || return 1
    have mysql || return 1
    h="${host:-localhost}"
    if [[ "$h" == *:/* ]]; then sock="${h#*:}"; h="${h%%:*}"
    elif [[ "$h" == *:* ]]; then port="${h#*:}"; h="${h%%:*}"; fi
    MYSQL_PWD="$pass" mysql --batch --skip-column-names -h "$h" ${port:+-P "$port"} ${sock:+-S "$sock"} \
        -u "$user" "$name" -e "$sql" 2>/dev/null
}

hunt_site() {        # WordPress root -> returns 1 if any indicator was found
    local root="$1" rc=0 cfg p out f sql1 sql2 qok
    step "Indicators in WordPress at ${root}"

    if [[ -e "${root}/wp-includes/class-wp-cache-util.php" ]]; then
        bad "wp-includes/class-wp-cache-util.php exists (not a real WordPress file)"; rc=1
    else ok "no wp-includes/class-wp-cache-util.php"; fi

    out="$(find "$root" -xdev -name '*.cache' -type f -size -5M 2>/dev/null | while read -r f; do grep -lI '<?php' "$f" 2>/dev/null; done | head -n10)"
    if [[ -n "$out" ]]; then bad ".cache files that contain PHP:"; sed 's/^/        /' <<<"$out"; rc=1
    else ok "no .cache file contains PHP"; fi

    out="$(find "$root" -xdev -name .htaccess -type f 2>/dev/null | while read -r f; do
              awk -v F="$f" '/\.cache/ && /[Pp][Hh][Pp]|[Hh]andler/ {print F ": " $0}' "$f"; done | head -n10)"
    if [[ -n "$out" ]]; then bad ".htaccess rules that mention .cache together with PHP or a handler:"; sed 's/^/        /' <<<"$out"; rc=1
    else ok "no .htaccess rule lets .cache files run as PHP"; fi

    out="$(grep -rIl --include='*.php' --include='*.cache' -e 'xmmqhn' -e 'rank1cdn' \
             "${root}/wp-content" "${root}/wp-includes" 2>/dev/null | head -n10)"
    if [[ -n "$out" ]]; then bad "files containing the key xmmqhn or the domain rank1cdn:"; sed 's/^/        /' <<<"$out"; rc=1
    else ok "no file contains the key xmmqhn or the command server name"; fi

    out="$(find "${root}/wp-content/mu-plugins" -maxdepth 2 -name '*.php' -type f 2>/dev/null | head -n10)"
    if [[ -n "$out" ]]; then caution "PHP in wp-content/mu-plugins (review each, mu-plugins load without being activated):"; sed 's/^/        /' <<<"$out"
    else ok "no PHP in wp-content/mu-plugins"; fi
    out="$(find "${root}/wp-content/uploads" -name '*.php' -type f 2>/dev/null | head -n10)"
    if [[ -n "$out" ]]; then caution "PHP files under wp-content/uploads (normally none):"; sed 's/^/        /' <<<"$out"
    else ok "no PHP under wp-content/uploads"; fi

    cfg="${root}/wp-config.php"; [[ -r "$cfg" ]] || cfg="$(dirname "$root")/wp-config.php"
    p="wp_"
    if [[ -r "$cfg" ]]; then p="$(wp_prefix "$cfg")"; p="${p:-wp_}"; fi
    sql1="SELECT option_name FROM ${p}options WHERE option_name IN ('_uf6qdn2hmm','t8krdk990phb','_np5pvf754c');"
    sql2="SELECT user_login, user_email FROM ${p}users WHERE user_login LIKE 'wpsupport\\_%' OR user_email LIKE '%@wp-mail.net';"
    sql3="SELECT u.user_login, u.user_email, u.user_registered FROM ${p}users u JOIN ${p}usermeta m ON m.user_id=u.ID WHERE m.meta_key='${p}capabilities' AND m.meta_value LIKE '%administrator%' AND u.user_registered >= '${HUNT_ADMIN_SINCE:-2026-10-01}' ORDER BY u.user_registered;"
    qok=0
    if [[ -r "$cfg" ]]; then
        if out="$(db_query "$cfg" "$sql1")"; then
            qok=1
            if [[ -n "$out" ]]; then bad "wp_options rows from the malware are present:"; sed 's/^/        /' <<<"$out"; rc=1
            else ok "none of the three indicator rows is in ${p}options"; fi
            out="$(db_query "$cfg" "$sql2")"
            if [[ -n "$out" ]]; then bad "rogue accounts (wpsupport_ names or @wp-mail.net addresses):"; sed 's/^/        /' <<<"$out"; rc=1
            else ok "no wpsupport_ account and no @wp-mail.net address"; fi
            out="$(db_query "$cfg" "$sql3")"
            if [[ -n "$out" ]]; then
                caution "administrator accounts created since ${HUNT_ADMIN_SINCE:-2026-10-01} (confirm each one is yours; OttoKit abuse creates administrators):"
                sed 's/^/        /' <<<"$out"
                rc=1
            else ok "no administrator account was created since ${HUNT_ADMIN_SINCE:-2026-10-01}"; fi
        fi
    fi
    if [[ $qok -eq 0 ]]; then
        caution "database not checked (no readable wp-config.php, no mysql client, or login failed). Run these by hand:"
        inf "$sql1"
        inf "$sql2"
        inf "$sql3"
    fi

    # Bricksforge CVE-2026-85097: the attack leaves a PHP file in the uploads tree, sometimes named
    # login_admin_*.php. WordPress uploads should hold no PHP apart from the empty index.php stubs
    # some plugins write, which are not counted.
    out="$(find "${root}/wp-content" -xdev -type f -name 'login_admin_*.php' 2>/dev/null | head -n10)"
    if [[ -n "$out" ]]; then bad "files named login_admin_*.php (the name used in the Bricksforge attacks):"; sed 's/^/        /' <<<"$out"; rc=1
    else ok "no login_admin_*.php file under wp-content"; fi
    out="$(find "${root}/wp-content/uploads" -xdev -type f \( -name '*.php' -o -name '*.phtml' -o -name '*.phar' \) ! -name 'index.php' 2>/dev/null | head -n10)"
    if [[ -n "$out" ]]; then bad "PHP files in the uploads directories (WordPress uploads should hold none):"; sed 's/^/        /' <<<"$out"; rc=1
    else ok "no PHP file in wp-content/uploads"; fi
    return "$rc"
}

hunt_server() {      # checks that are not tied to one WordPress root
    local rc=0 out f dir
    local cron_paths="${HUNT_CRON_PATHS:-/var/spool/cron /etc/cron.d /etc/crontab}"
    local log_dirs="${HUNT_LOG_DIRS:-/var/log}"
    local ssh_dirs="${HUNT_SSH_DIRS:-/root/.ssh /home}"
    step "Indicators on this server"

    out=""
    for f in $cron_paths; do [[ -e "$f" ]] && out+="$(grep -rsH 'ms6v46' "$f" 2>/dev/null)"$'\n'; done
    out="$(sed '/^$/d' <<<"$out")"
    if [[ -n "$out" ]]; then bad "cron entries tagged #ms6v46:"; sed 's/^/        /' <<<"$out"; rc=1
    else ok "no cron entry tagged ms6v46 in the readable crontabs"; fi

    out=""
    for dir in $log_dirs; do
        [[ -d "$dir" ]] && out+="$(grep -rIl --exclude='*.gz' --exclude='*.xz' -e 'rank1cdn' "$dir" 2>/dev/null | head -n10)"$'\n'
    done
    out="$(sed '/^$/d' <<<"$out")"
    if [[ -n "$out" ]]; then bad "log files that mention the command server rank1cdn:"; sed 's/^/        /' <<<"$out"; rc=1
    else ok "no readable log mentions rank1cdn"; fi

    # OttoKit: requests to its REST namespace. OttoKit's own cloud also calls this
    # namespace, so a count alone is not an alarm; unfamiliar source addresses are the lead.
    local -a wl=()
    shopt -s nullglob
    for f in /var/log/apache2/*access*.log /var/log/nginx/*access*.log /var/log/httpd/*access*log \
             /var/log/apache2/other_vhosts_access.log ${HUNT_WEB_LOGS:-}; do
        [[ -r "$f" && -f "$f" ]] && wl+=("$f")
    done
    shopt -u nullglob
    if [[ ${#wl[@]} -gt 0 ]]; then
        out="$(grep -hE 'sure-triggers' "${wl[@]}" 2>/dev/null | awk '{print $1}' | sort | uniq -c | sort -rn | head -n5)"
        if [[ -n "$out" ]]; then
            caution "requests to OttoKit's REST routes (count and source address; confirm the addresses are OttoKit's service or yours):"
            sed 's/^/        /' <<<"$out"
        else ok "no request to OttoKit's REST routes in the readable web logs"; fi
        out="$(grep -hE 'auth__verify_otp' "${wl[@]}" 2>/dev/null | awk '{print $1}' | sort | uniq -c | sort -rn | head -n5)"
        if [[ -n "$out" ]]; then
            caution "requests naming LatePoint's OTP route auth__verify_otp (count and source address). Many from one address is a brute-force lead. POST bodies are not normally logged, so a POST-only attack may not show here:"
            sed 's/^/        /' <<<"$out"
        else ok "no request naming LatePoint's OTP route in the readable web logs"; fi
        out="$(grep -hE 'bricksforge/v1/form_submit|bricksforge%2[Ff]v1%2[Ff]form_submit' "${wl[@]}" 2>/dev/null | awk '{print $1}' | sort | uniq -c | sort -rn | head -n5)"
        if [[ -n "$out" ]]; then
            caution "requests to Bricksforge's form route (count and source address). Real visitors use this route too, so look for addresses you do not know and for many requests from one address. POST bodies are not normally logged:"
            sed 's/^/        /' <<<"$out"
        else ok "no request to Bricksforge's form route in the readable web logs"; fi
    else
        inf "no readable web access logs, so OttoKit REST requests were not counted"
    fi

    out=""
    for dir in $ssh_dirs; do
        [[ -d "$dir" ]] && out+="$(find "$dir" -maxdepth 3 -name 'authorized_keys*' -type f -newermt '2026-10-15 00:00:00' 2>/dev/null)"$'\n'
    done
    out="$(sed '/^$/d' <<<"$out")"
    if [[ -n "$out" ]]; then caution "authorized_keys files changed since Oct. 15, 2026 (confirm every key is yours):"; sed 's/^/        /' <<<"$out"
    else ok "no authorized_keys file changed since Oct. 15, 2026"; fi
    return "$rc"
}

cmd_hunt() {
    local -a dirs=() roots=() existing=()
    local rc=0 p root
    if [[ $# -gt 0 ]]; then dirs=("$@"); else read -r -a dirs <<<"$(default_dirs)"; fi
    for p in "${dirs[@]}"; do [[ -d "$p" ]] && existing+=("$p"); done
    step "Hunting for the Rank Math PRO 3.0.123 malware, OttoKit abuse and Bricksforge uploads"
    if [[ ${#existing[@]} -gt 0 ]]; then
        while IFS= read -r root; do [[ -n "$root" ]] && roots+=("$root"); done < <(discover_wp "${existing[@]}")
    fi
    if [[ ${#roots[@]} -eq 0 ]]; then inf "no WordPress install found under: ${dirs[*]}"; fi
    for root in "${roots[@]:-}"; do
        [[ -n "$root" ]] || continue
        hunt_site "$root" || rc=1
    done
    hunt_server || rc=1
    step "Verdict"
    if [[ $rc -eq 0 ]]; then
        info "No indicator of the Rank Math PRO malware or of OttoKit abuse found"
        inf "A clean result means none of the published indicators were found."
    else
        warn "Indicators found. Treat the server as compromised:"
        inf "  1. delete the whole plugin folder first (deactivating does not stop it), then the database rows"
        inf "  2. block outgoing traffic to rank1cdn[.]com"
        inf "  3. restore files and database from a backup taken before Oct. 15, 2026 20:02 UTC"
        inf "  4. rotate WordPress, database, API, payment, SMTP, hosting and SSH credentials"
        inf "  5. only then install Rank Math PRO 3.0.124, downloaded by typing rankmath.com yourself"
        inf "For OttoKit: update to 1.1.41, remove administrators you did not create, rotate those users' passwords, and the site's salts."
    fi
    return "$rc"
}

# ---------- dispatch ---------------------------------------------------------

# ---------- mitigate and rollback --------------------------------------------
WPM_MANIFEST=""; WPM_DRY=0; WPM_BIN=""
# slug|name|first fixed version, for the plugins mitigate may deactivate (Bricksforge is found by its header)
WPM_TABLE=("suretriggers|OttoKit|1.1.41" "surecart|SureCart|4.9.6" "latepoint|LatePoint|5.7.5" "ameliabooking|Amelia|2.4.12" "profile-builder|Profile Builder|4.0.5")
wpm_owner() { ls -ld "$1/wp-config.php" 2>/dev/null | awk '{print $3}'; }
wpm_runner() {   # path of runuser, which usually lives in /usr/sbin and may not be on PATH
    local c
    for c in "$(command -v runuser 2>/dev/null || true)" /usr/sbin/runuser /sbin/runuser /usr/bin/runuser; do
        [[ -n "$c" && -x "$c" ]] && { echo "$c"; return 0; }
    done
    return 1
}
wpm_wp() {   # OWNER ROOT args... : WP-CLI as the site's owner, without loading plugins or themes. Never falls back to root.
    local owner="$1" root="$2" ru; shift 2
    if [[ "$(id -u)" -eq 0 && -n "$owner" && "$owner" != root ]]; then
        ru="$(wpm_runner)" || { echo "cannot run WP-CLI as ${owner}: runuser not found" >&2; return 126; }
        "$ru" -u "$owner" -- "$WPM_BIN" --path="$root" --skip-plugins --skip-themes "$@"
    else "$WPM_BIN" --path="$root" --skip-plugins --skip-themes "$@"; fi
}
wpm_known() {   # slug -> 0 if mitigate knows it
    local e; for e in "${WPM_TABLE[@]}"; do [[ "${e%%|*}" == "$1" ]] && return 0; done
    [[ "$1" == bricksforge ]]
}

cmd_mitigate() {
    local all=0 rc=0 root slug name fixed e d bff ver owner chosen="" x did=0 found=0
    local -a plugins=() dirs=() roots=() existing=() cands=()
    WPM_DRY=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --dry-run) WPM_DRY=1 ;;
            --all-affected) all=1 ;;
            --plugin) shift; [[ -n "${1:-}" ]] || die "--plugin needs a comma separated list of plugin folder names"; chosen="$1" ;;
            -*) die "Unknown mitigate option: $1 (--plugin LIST --all-affected --dry-run)" ;;
            *) dirs+=("$1") ;;
        esac
        shift
    done
    [[ $all -eq 1 || -n "$chosen" ]] || die "mitigate needs --plugin SLUG[,SLUG] or --all-affected, because deactivating turns a plugin's features off (see --help). Nothing was changed."
    if [[ -n "$chosen" ]]; then
        for x in ${chosen//,/ }; do
            wpm_known "$x" || die "not a plugin this tool deactivates: ${x} (suretriggers, surecart, latepoint, ameliabooking, profile-builder, bricksforge)"
            plugins+=("$x")
        done
    fi
    [[ $WPM_DRY -eq 1 || -n "${WPM_ALLOW_NONROOT:-}" ]] || need_root "mitigate changes a site" ", as the site's own user, or add --dry-run to see what it would do"
    WPM_BIN="${WP_CLI:-$(command -v wp 2>/dev/null || true)}"
    [[ ${#dirs[@]} -gt 0 ]] || read -r -a dirs <<<"$(default_dirs)"
    for d in "${dirs[@]}"; do [[ -d "$d" ]] && existing+=("$d"); done
    step "Looking for WordPress installs"
    if [[ ${#existing[@]} -eq 0 ]]; then info "None of the search directories exist"; return 0; fi
    while IFS= read -r root; do [[ -n "$root" ]] && roots+=("$root"); done < <(discover_wp "${existing[@]}")
    if [[ ${#roots[@]} -eq 0 ]]; then info "No WordPress install found under: ${existing[*]}"; return 0; fi
    if [[ $WPM_DRY -eq 0 ]]; then
        mkdir -p "$STATE_DIR" || die "cannot create ${STATE_DIR}"
        WPM_MANIFEST="${STATE_DIR}/manifest.txt"; touch "$WPM_MANIFEST"
    else WPM_MANIFEST=/dev/null; step "Dry run: nothing will be changed"; fi
    caution "deactivating a plugin turns its features off (forms, bookings, checkout, login pages) until you update and reactivate it"
    for root in "${roots[@]}"; do
        step "WordPress at ${root}"
        cands=()
        for e in "${WPM_TABLE[@]}"; do
            slug="${e%%|*}"; fixed="${e##*|}"; name="${e#*|}"; name="${name%%|*}"
            [[ -d "${root}/wp-content/plugins/${slug}" ]] && cands+=("${slug}|${name}|${fixed}")
        done
        for d in "${root}/wp-content/plugins"/*/; do
            [[ -d "$d" ]] || continue
            bff="$(main_php "${d%/}")"; [[ -n "$bff" ]] || continue
            head -n 60 "$bff" | grep -iE 'Plugin Name:[[:space:]]*Bricksforge' >/dev/null || continue
            cands+=("$(basename "${d%/}")|Bricksforge|3.1.8.10")
        done
        if [[ ${#cands[@]} -eq 0 ]]; then inf "none of the plugins this tool deactivates is installed here"; continue; fi
        for e in "${cands[@]}"; do
            slug="${e%%|*}"; fixed="${e##*|}"; name="${e#*|}"; name="${name%%|*}"
            if [[ $all -eq 0 ]]; then
                x=0; for d in "${plugins[@]}"; do [[ "$d" == "$slug" || ( "$d" == bricksforge && "$name" == Bricksforge ) ]] && x=1; done
                [[ $x -eq 1 ]] || { inf "${name} (${slug}): not chosen, left alone"; continue; }
            fi
            found=$((found + 1))
            ver="$(plugin_version "${root}/wp-content/plugins/${slug}")"
            if [[ -z "$ver" ]]; then caution "${name}: no version header found, left alone"; rc=1; continue; fi
            if ! ver_lt "$ver" "$fixed"; then ok "${name} ${ver} has the fix (${fixed} or newer): left alone"; continue; fi
            bad "${name} ${ver} is below the fixed version ${fixed}"
            if [[ -z "$WPM_BIN" ]]; then
                caution "no WP-CLI (wp) found: deactivate ${name} from the Plugins screen, or install WP-CLI and run this again"; rc=1; continue
            fi
            owner="$(wpm_owner "$root")"
            if [[ "$(id -u)" -ne 0 && -n "$owner" && "$owner" != "$(id -un)" ]]; then
                caution "${root} belongs to ${owner}: run this as root or as ${owner}"; rc=1; continue
            fi
            if [[ "$(id -u)" -eq 0 && -n "$owner" && "$owner" != root ]] && ! wpm_runner >/dev/null; then
                caution "cannot run WP-CLI as ${owner} (runuser not found) and it will not be run as root on that site: deactivate ${name} from the Plugins screen"; rc=1; continue
            fi
            if wpm_wp "$owner" "$root" plugin is-active "$slug" --network >/dev/null 2>&1; then
                caution "${name} is network-activated: deactivate it from the Network Admin plugins screen"; rc=1; continue
            fi
            if ! wpm_wp "$owner" "$root" plugin is-active "$slug" >/dev/null 2>&1; then ok "${name} is already inactive"; continue; fi
            if [[ $WPM_DRY -eq 1 ]]; then
                echo "  would run (as ${owner:-the current user}): wp --path=${root} --skip-plugins --skip-themes plugin deactivate ${slug}"; continue
            fi
            if wpm_wp "$owner" "$root" plugin deactivate "$slug" >/dev/null 2>&1 && ! wpm_wp "$owner" "$root" plugin is-active "$slug" >/dev/null 2>&1; then
                ok "${name} deactivated (an inactive plugin registers no routes)"
                echo "wp|${root}|${slug}|${owner}|${WPM_BIN}" >>"$WPM_MANIFEST"; did=1
            else bad "${name}: WP-CLI could not deactivate it (check the database settings in wp-config.php): deactivate it from the Plugins screen"; rc=1; fi
        done
    done
    step "Result"
    if [[ $WPM_DRY -eq 1 ]]; then info "Dry run finished: nothing was changed"
    elif [[ $did -eq 1 ]]; then info "Done. Undo with: $0 rollback"
    else info "Nothing needed changing"; fi
    inf "Update the plugin to its fixed version, then reactivate it. An update does not remove accounts or files an attacker already created: run $0 hunt."
    return "$rc"
}

cmd_rollback() {
    local line rest root slug owner bin rc=0
    WPM_DRY=0
    while [[ $# -gt 0 ]]; do
        case "$1" in --dry-run) WPM_DRY=1 ;; *) die "Unknown rollback option: $1 (--dry-run)" ;; esac
        shift
    done
    WPM_MANIFEST="${STATE_DIR}/manifest.txt"
    [[ -s "$WPM_MANIFEST" ]] || { info "Nothing to roll back (no manifest in ${STATE_DIR})"; return 0; }
    [[ $WPM_DRY -eq 1 || -n "${WPM_ALLOW_NONROOT:-}" ]] || need_root "rollback changes a site" ", as the site's own user, or add --dry-run to see what it would do"
    step "Rolling back"
    while IFS= read -r line; do
        [[ "$line" == wp\|* ]] || continue
        rest="${line#wp|}"; root="${rest%%|*}"; rest="${rest#*|}"; slug="${rest%%|*}"; rest="${rest#*|}"; owner="${rest%%|*}"; bin="${rest#*|}"
        WPM_BIN="$bin"
        if [[ $WPM_DRY -eq 1 ]]; then echo "  would run (as ${owner:-the current user}): wp --path=${root} --skip-plugins --skip-themes plugin activate ${slug}"; continue; fi
        if wpm_wp "$owner" "$root" plugin activate "$slug" >/dev/null 2>&1; then ok "reactivated ${slug} at ${root}"
        else bad "could not reactivate ${slug} at ${root}: do it from the Plugins screen"; rc=1; fi
    done <"$WPM_MANIFEST"
    if [[ $WPM_DRY -eq 0 && $rc -eq 0 ]]; then
        mv "$WPM_MANIFEST" "${WPM_MANIFEST}.rolled-back-$(date +%s)" 2>/dev/null || true
        info "Rolled back."
    fi
    return "$rc"
}

main() {
    CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "CVE-2026-113500, -111862, -110372, -112241, -110653, -112327, -112242, -85097; fixed in LiteSpeed 7.9.2, Rank Math PRO 3.0.124, OttoKit 1.1.41, SureCart 4.9.6, LatePoint 5.7.5, Amelia 2.4.12, Profile Builder 4.0.5, Bricksforge 3.1.8.10, or 4.0.1"
    case "$CMD" in
        check|hunt|mitigate|rollback) "cmd_${CMD}" "$@" ;;
        *) die "Unknown command: ${CMD} (check|hunt|mitigate|rollback|version)" ;;
    esac
}
# ---------- one change at a time ---------------------------------------------------------------------
# lock_for_change CMDS ARGS...: when a command that changes this host is asked for, and it is not a dry run
# (a * in CMDS stands for the default command, for a tool whose default changes the host),
# run the script again under flock(1), so two runs cannot interleave their changes. The second run waits
# PSF_LOCK_WAIT seconds (default 30) and then stops with exit 2. flock -o leaves the lock with the waiting
# flock process, so a service this script starts does not inherit it and hold it. The lock file is
# STATE_DIR/.lock, or /var/lib/psf-security-patches/<script>/.lock. Without flock (macOS) nothing is locked.
# PSF_LOCK_HELD marks the re-run so it does not lock again: the script sets it, leave it unset.
lock_for_change() {
    [[ -z "${PSF_LOCK_HELD:-}" ]] || return 0
    local lk_cmds=" $1 " lk_arg lk_hit=0 lk_words=0 lk_dir lk_rc; shift
    for lk_arg in "$@"; do
        case "$lk_arg" in --dry-run|-h|--help|help|-V|--version|version) return 0 ;; esac
        [[ "$lk_cmds" == *" $lk_arg "* ]] && lk_hit=1
        case "$lk_arg" in -*) ;; *) lk_words=$((lk_words + 1)) ;; esac
    done
    [[ $lk_words -eq 0 && "$lk_cmds" == *" * "* ]] && lk_hit=1      # no command named, and the default command changes the host
    [[ $lk_hit -eq 1 ]] || return 0
    psf_refuse_change "lock_for_change"
    command -v flock >/dev/null 2>&1 || return 0
    lk_dir="${STATE_DIR:-/var/lib/psf-security-patches/${SCRIPT_NAME%.sh}}"
    { mkdir -p "$lk_dir" && [[ -w "$lk_dir" ]]; } 2>/dev/null || return 0
    if [[ "${_PSF_FMT:-}" == jsonl ]]; then   # --output jsonl: take the lock in this run, so its records are kept
        { exec {lk_rc}>>"$lk_dir/.lock" && flock -w "${PSF_LOCK_WAIT:-30}" "$lk_rc"; } 2>/dev/null || die "another run of ${SCRIPT_NAME} that changes this host is still in progress after ${PSF_LOCK_WAIT:-30} seconds (lock: $lk_dir/.lock): wait for it to finish, then run it again"
        PSF_LOCK_HELD=1; return 0
    fi
    lk_rc=0; PSF_LOCK_HELD=1 flock -o -E 99 -w "${PSF_LOCK_WAIT:-30}" "$lk_dir/.lock" "${BASH:-bash}" "$0" "$@" || lk_rc=$?   # || keeps set -e from stopping here
    [[ $lk_rc -eq 99 ]] && die "another run of ${SCRIPT_NAME} that changes this host is still in progress after ${PSF_LOCK_WAIT:-30} seconds (lock: $lk_dir/.lock): wait for it to finish, then run it again"
    exit "$lk_rc"
}
lock_for_change "mitigate rollback" "$@"

main "$@"; exit

# Assisted-by: Claude Sonnet 5.5
