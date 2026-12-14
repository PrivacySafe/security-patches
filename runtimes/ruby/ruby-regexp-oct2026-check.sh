#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# =============================================================================
# Ruby Regexp and String case conversion fixes, October+November 2026:
# read-only checker  (v2)
#
# October 2026: GitLab CVE-2026-89078, CVE-2026-93577, CVE-2026-97229,
# CVE-2026-110264. Fixed in Ruby 4.0.9, 3.4.12 and 3.3.13 (Oct. 23, 2026) and in
# GitLab 18.11.13, 19.0.10, 19.1.9, 19.2.9, 19.3.6, 19.4.3 and 19.5.1.
#
# November 2026: seven more flaws in the same two areas, reported to Ruby
# directly rather than through GitLab, so none has a CVE yet (one has been
# requested for each; Ruby's advisory says to track them by GHSA ID until
# then): GHSA-34m4-m9fh-gqp5 and GHSA-87fm-7w84-j2px (case conversion, one a
# one-byte overflow, the other an integer overflow when the converted string
# exceeds 4 GiB); GHSA-7x2q-68qv-6p8x (double free compiling a character
# class intersection), GHSA-3p8q-wmhx-vm2w (compiled-program size overflow),
# GHSA-7whj-cfh7-xgm4 (Regexp#to_s), GHSA-wpqw-5qxg-m68r and
# GHSA-pvgc-g7gj-pv6h (case-insensitive matching and backreferences, both
# out-of-bounds reads). Three are rated critical, three high, one moderate;
# Ruby says it has seen working proof-of-concept code reaching remote code
# execution for six of the seven (every one except the backreference read,
# which only discloses memory or crashes the process). Fixed in Ruby 4.0.10,
# 3.4.13 and 3.3.14 (Nov. 18, 2026). A few trackers have started calling this
# batch "Ruby2Shell"; that name is not Ruby's own and this script does not
# rely on it. As of Nov. 19, 2026, CVE-2026-132825 has been assigned to
# GHSA-34m4-m9fh-gqp5 specifically (the one-byte case-conversion overflow);
# the other six GHSAs in this batch have no CVE yet. The CVE number is
# tracked alongside the GHSA below purely for anyone searching by it; it
# does not change which builds are affected or what this script checks.
#
# This batch is broader than October's: the case-conversion half is reached
# by String#upcase/downcase/capitalize/swapcase (and their bang forms) on an
# attacker-influenced string, something far more common in ordinary code
# than compiling a user-supplied pattern, and the GHSA-34m4 overflow is
# listed as reachable over the network with no authentication. Treat an
# unfixed Ruby as exposed by default; the regex-compilation half is still the
# one this script's 'scan' command can usefully narrow down.
#
# Self-hosted software that bundles its own Ruby needs that product's own
# update, on its own schedule, not just a system Ruby upgrade. As of Nov. 19
# 2026, public tracking (https://verialabs.com/ruby2shell/) showed the
# current release of each of these still running an unfixed Ruby: GitLab
# (19.6.0, Ruby 3.3.13), GitHub Enterprise Server (3.22.5, Ruby 4.0.9),
# Mastodon (4.7.5, Ruby 4.0.9), OpenProject (17.9.7, Ruby 4.0.9), Discourse
# (2026.10.1, Ruby 3.4.7) and Chatwoot (4.20.0, Ruby 3.4.4). This script
# checks GitLab's and Discourse's bundled Ruby directly against the new
# thresholds, since neither's own version number says anything about the
# November fix yet; it has no install detection for GitHub Enterprise
# Server, Mastodon, OpenProject, or Chatwoot, so check those directly against
# their own vendor's advisory.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/runtimes/ruby/
#
# Usage:
#   ./ruby-regexp-oct2026-check.sh [command]
#
#   check (default)  every Ruby runtime on the host (system packages, rbenv,
#                    rvm, chruby, asdf, mise, vendor-bundled Rubies under /opt),
#                    every running Ruby process (Puma, Sidekiq, Unicorn...),
#                    GitLab (Omnibus, source, and container installs) and
#                    Discourse (Docker launcher and bare-metal installs),
#                    with whether each is fixed for the October batch, the
#                    November batch, both, or neither. Root optional (root
#                    sees every process). Exit 0 = nothing exposed, 1 =
#                    something unfixed is running or a bundled app is
#                    unfixed, 2 = something couldn't be read.
#   scan             application code that compiles regexps from strings:
#                    Regexp.new / Regexp.compile / Regexp.union and
#                    interpolated regexp literals, graded by whether the
#                    pattern is a literal, escaped, or worth reviewing.
#                    Exit 0 = nothing to review, 1 = findings, 2 = none of the
#                    scan paths exist, so nothing was scanned.
#   hunt             the journal and Ruby and GitLab logs for Ruby crash
#                    reports, Onigmo frames in backtraces, heap corruption
#                    aborts and services killed by a crash signal.
#                    Exit 0 = clean, 1 = findings, 2 = no journal or log could
#                    be read, so nothing was searched.
#   version          print the script version.
#
# Everything here is read-only. Ruby has no in-process switch that blocks
# these bugs: Regexp.timeout doesn't, length limits don't, and interpolated
# literals compile without passing through any method a guard could wrap.
# The fix is the upgrade.
#
# This script never executes a Ruby binary. Versions are read from the
# binary's contents or from the libruby it links.
#
# Env overrides:
#   RUBY_FIXED_33=3.3.14 RUBY_FIXED_34=3.4.13 RUBY_FIXED_40=4.0.10   (fixes both batches)
#   RUBY_OCT_FIXED_33=3.3.13 RUBY_OCT_FIXED_34=3.4.12 RUBY_OCT_FIXED_40=4.0.9   (October only)
#   FIXED_BUILDS="3.3.8-2ubuntu1.2"    distro builds known to carry the fixes
#   GITLAB_FIXED="18.11.13 19.0.10 19.1.9 19.2.9 19.3.6 19.4.3 19.5.1"
#   DISCOURSE_ROOT="/var/discourse"   where the Docker launcher lives
#   DISCOURSE_APP="/var/www/discourse"  where a bare-metal checkout lives
#   SCAN_PATHS="/srv /opt /var/www /home /usr/local/lib"
#   SCAN_DEPTH=10                      how deep scan descends
#   SCAN_GEMS=0                        1 = also scan installed gems and
#                                      vendor/bundle (noisy, slow)
#   SCAN_SHOW=5                        findings printed per app and grade
#   HUNT_SINCE="2026-09-01"            how far back hunt reads the journal
#   HUNT_LOGS="/srv/app/log/*.log"     extra log globs for hunt
# =============================================================================

# Commands run as "cmd_${CMD}", which shellcheck can't follow
# shellcheck disable=SC2317,SC2329
set -euo pipefail

# ---------- config -----------------------------------------------------------
OCT_CVES=(CVE-2026-89078 CVE-2026-93577 CVE-2026-97229 CVE-2026-110264)
NOV_GHSAS=(GHSA-34m4-m9fh-gqp5 GHSA-7x2q-68qv-6p8x GHSA-87fm-7w84-j2px GHSA-wpqw-5qxg-m68r GHSA-3p8q-wmhx-vm2w GHSA-7whj-cfh7-xgm4 GHSA-pvgc-g7gj-pv6h)
CVES=("${OCT_CVES[@]}" "${NOV_GHSAS[@]}")   # kept for scripts/output that expect one combined list
declare -A RUBY_FIXED_DEFAULT=([3.3]=3.3.14 [3.4]=3.4.13 [4.0]=4.0.10)       # fixes October AND November
declare -A RUBY_OCT_FIXED_DEFAULT=([3.3]=3.3.13 [3.4]=3.4.12 [4.0]=4.0.9)   # October only
ruby_fixed_for() { local n="RUBY_FIXED_${1//./}"; echo "${!n:-${RUBY_FIXED_DEFAULT[$1]:-}}"; }
ruby_oct_fixed_for() { local n="RUBY_OCT_FIXED_${1//./}"; echo "${!n:-${RUBY_OCT_FIXED_DEFAULT[$1]:-}}"; }
FIXED_BUILDS="${FIXED_BUILDS:-}"
GITLAB_FIXED="${GITLAB_FIXED:-18.11.13 19.0.10 19.1.9 19.2.9 19.3.6 19.4.3 19.5.1}"
SCAN_PATHS="${SCAN_PATHS:-/srv /opt /var/www /home /usr/local/lib}"
SCAN_DEPTH="${SCAN_DEPTH:-10}"
SCAN_GEMS="${SCAN_GEMS:-0}"
SCAN_SHOW="${SCAN_SHOW:-5}"
HUNT_SINCE="${HUNT_SINCE:-2026-09-01}"
HUNT_LOGS="${HUNT_LOGS:-}"
GITLAB_ROOT="${GITLAB_ROOT:-/opt/gitlab}"
DISCOURSE_ROOT="${DISCOURSE_ROOT:-/var/discourse}"
DISCOURSE_APP="${DISCOURSE_APP:-/var/www/discourse}"
SCRIPT_NAME="ruby-regexp-oct2026-check.sh"
SCRIPT_VERSION="2.1.2"
SCRIPT_DATE="2026-12-12"
SELF="$0"
RUBY_ADVISORY="https://www.ruby-lang.org/en/news/2026/10/23/regexp-fixes-for-gitlab-cves/"
RUBY_ADVISORY_NOV="https://www.ruby-lang.org/en/news/2026/11/18/multiple-vulnerabilities-in-regexp-and-string/"

# ---------- output -----------------------------------------------------------
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
[[ -t 1 ]] || { RED=''; GREEN=''; YELLOW=''; CYAN=''; NC=''; }
info()    { echo -e "${GREEN}[+]${NC} $*"; }
warn()    { echo -e "${YELLOW}[!]${NC} $*"; }
step()    { echo -e "\n${CYAN}=====${NC} $* ${CYAN}=====${NC}"; }
die()     { echo -e "${RED}[-] FATAL:${NC} $*" >&2; exit 2; }
ok()      { echo -e "  ${GREEN}✓${NC} $*"; }
bad()     { echo -e "  ${RED}✗${NC} $*"; }
inf()     { echo -e "  • $*"; }
caution() { echo -e "  ${YELLOW}!${NC} $*"; }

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

is_root() { [[ $EUID -eq 0 ]]; }
have() { command -v "$1" >/dev/null 2>&1; }
is_root() { [[ "${EUID:-$(id -u)}" -eq 0 ]]; }
SELF_CMD="$(printf '%q ' "$0" "$@")"; SELF_CMD="${SELF_CMD% }"
# limited_view WHAT: a hunt run without root sees only what this account can read. Say so where a reader
# would otherwise take "none" for a clean result. Says nothing when running as root. Always returns 0,
# so it is safe under set -e.
limited_view() {
    is_root && return 0
    if command -v sudo >/dev/null 2>&1; then caution "not running as root: ${1:-files and logs} that belong to other users or to system services may not be readable, so a clean result covers only what this account can see. Run it with sudo: sudo ${SELF_CMD}"
    else caution "not running as root: ${1:-files and logs} that belong to other users or to system services may not be readable, so a clean result covers only what this account can see. Run it as root."; fi
}
ver_ge() { [[ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -1)" == "$2" ]]; }
state_word() { case "$1" in 0) echo -e "${GREEN}fixed${NC}" ;; 1) echo -e "${RED}NOT fixed${NC}" ;; *) echo -e "${YELLOW}unknown${NC}" ;; esac; }

# ---------- Ruby versions ----------------------------------------------------
# Ruby compiles its description ("ruby 3.4.11 (2026-07-14 revision ...)")
# into the binary or into libruby, so reading it runs nothing.
desc_version() {
    local v
    v="$(grep -aoE -m1 'ruby [0-9]+\.[0-9]+\.[0-9]+(p[0-9]+)? \([0-9]{4}-[0-9]{2}-[0-9]{2}' "$1" 2>/dev/null | head -1 || true)"
    [[ -n "$v" ]] || return 0
    v="${v#ruby }"; v="${v%% *}"; echo "${v%%p*}"
}

# A shared build keeps the description in libruby. Find the library the
# binary names, next to it first, then in the system library paths.
libruby_for() {
    local bin="$1" so d c
    so="$(grep -aoE -m1 'libruby[-.0-9a-z]*\.so(\.[0-9]+)*' "$bin" 2>/dev/null | head -1 || true)"
    [[ -n "$so" ]] || return 0
    d="$(dirname "$(readlink -f "$bin")")"
    shopt -s nullglob
    for c in "$d/../lib/$so"* "$d/../lib64/$so"* /usr/lib/*/"$so"* /usr/lib/"$so"* /usr/lib64/"$so"* /usr/local/lib/"$so"*; do
        [[ -f "$c" ]] && { shopt -u nullglob; readlink -f "$c"; return 0; }
    done
    shopt -u nullglob
}

ruby_version() {   # <binary> -> X.Y.Z or empty
    local v lib
    v="$(desc_version "$1")"
    if [[ -z "$v" ]]; then
        lib="$(libruby_for "$1")"
        [[ -n "$lib" ]] && v="$(desc_version "$lib")"
    fi
    echo "$v"
}

# The dpkg package that owns a path, if any
owner_pkg() { have dpkg-query || return 0; dpkg -S "$(readlink -f "$1")" 2>/dev/null | head -1 | cut -d: -f1 || true; }

# "<rc>|<explanation>": rc 0 = fixed, 1 = not fixed, 2 = unknown
ruby_state() {   # <X.Y.Z> [binary] [libruby]
    local v="$1" bin="${2:-}" lib="${3:-}" mm fixed oct_fixed pkg full f cl p
    [[ -n "$v" ]] || { echo "2|version unreadable"; return; }
    mm="${v%.*}"; fixed="$(ruby_fixed_for "$mm")"; oct_fixed="$(ruby_oct_fixed_for "$mm")"

    # A distro package can carry the fixes under the old upstream version, so
    # a dpkg-owned Ruby is judged on its package first. Debian ships the
    # interpreter as rubyX.Y and the engine (Onigmo included) in librubyX.Y.
    # A changelog naming a November GHSA implies October's fix too, since
    # upstream's November release is built on top of October's. One naming
    # only an October CVE is fixed for October but not November.
    for p in "$bin" "$lib"; do
        [[ -n "$p" ]] || continue
        pkg="$(owner_pkg "$p")"; [[ -n "$pkg" ]] || continue
        full="$(dpkg-query -W -f='${Version}' "$pkg" 2>/dev/null || true)"
        for f in $FIXED_BUILDS; do
            if [[ -n "$full" ]] && dpkg --compare-versions "$full" ge "$f" 2>/dev/null \
               && [[ "${f%%[-+~]*}" == "${full%%[-+~]*}" ]]; then
                echo "0|${pkg} ${full} >= fixed build ${f}"; return
            fi
        done
        shopt -s nullglob
        for cl in "/usr/share/doc/${pkg}/changelog.Debian.gz" /usr/share/doc/libruby"${mm}"/changelog.Debian.gz; do
            [[ -f "$cl" ]] || continue
            # Only trust a changelog whose newest entry is the installed build
            [[ "$(zcat "$cl" 2>/dev/null | head -1)" == *"(${full})"* ]] || continue
            local c
            for c in "${NOV_GHSAS[@]}"; do
                if zgrep -q "$c" "$cl"; then shopt -u nullglob; echo "0|${pkg} ${full}: changelog lists ${c}"; return; fi
            done
            for c in "${OCT_CVES[@]}"; do
                if zgrep -q "$c" "$cl"; then shopt -u nullglob; echo "1|${pkg} ${full}: changelog lists ${c} (October) but names no November GHSA, so it is not fixed for the November batch"; return; fi
            done
        done
        shopt -u nullglob
        break
    done

    if [[ -n "$fixed" ]]; then
        if ver_ge "$v" "$fixed"; then echo "0|${v} >= ${fixed}"
        elif [[ -n "$oct_fixed" ]] && ver_ge "$v" "$oct_fixed"; then echo "1|${v}: fixed for October (>= ${oct_fixed}) but < ${fixed}, so still exposed to the November Regexp and case-conversion batch${pkg:+ (${pkg} ${full}, changelog does not name a November GHSA)}"
        else echo "1|${v} < ${fixed}: exposed to both batches${pkg:+ (${pkg} ${full}, changelog does not name the GitLab CVEs or a November GHSA)}"; fi
        return
    fi
    if ver_ge "$v" "4.1.0"; then
        echo "2|${v} is newer than the Nov. 18 releases: check the build includes both the October and November fixes"
    elif [[ -n "${pkg:-}" ]]; then
        echo "1|${v} (${pkg} ${full}): Ruby ${mm} is an older line and the changelog doesn't name the GitLab CVEs or a November GHSA"
    else
        echo "1|${v}: Ruby ${mm} is an older line, before either fix. Move to 3.3.14, 3.4.13, or 4.0.10"
    fi
}

# Rubies bundled into a vendor's /opt tree get their fixes from that vendor,
# whatever version number they report. GitLab says it patched the Ruby it
# ships, so its embedded Ruby is judged by the GitLab version instead.
vendor_of() {
    case "$1" in
        "${GITLAB_ROOT}"/embedded/*) echo gitlab ;;
        /opt/*/embedded/*|/opt/puppetlabs/*) echo vendor ;;
        *) echo "" ;;
    esac
}

# ---------- discovery --------------------------------------------------------
find_runtimes() {
    local c
    {
        type -a -P ruby 2>/dev/null || true
        shopt -s nullglob
        for c in /usr/bin/ruby /usr/bin/ruby[0-9]* /usr/local/bin/ruby \
                 /opt/*/embedded/bin/ruby /opt/puppetlabs/puppet/bin/ruby \
                 /opt/rubies/*/bin/ruby /usr/local/rvm/rubies/*/bin/ruby \
                 /root/.rubies/*/bin/ruby /home/*/.rubies/*/bin/ruby \
                 /root/.rbenv/versions/*/bin/ruby /home/*/.rbenv/versions/*/bin/ruby \
                 /root/.rvm/rubies/*/bin/ruby /home/*/.rvm/rubies/*/bin/ruby \
                 /root/.asdf/installs/ruby/*/bin/ruby /home/*/.asdf/installs/ruby/*/bin/ruby \
                 /root/.local/share/mise/installs/ruby/*/bin/ruby /home/*/.local/share/mise/installs/ruby/*/bin/ruby; do
            echo "$c"
        done
        shopt -u nullglob
    } | while read -r c; do [[ -x "$c" && ! -d "$c" ]] && readlink -f "$c"; done | sort -u
}

# Running Ruby processes: "pid|exe|libruby|user|unit|stale|name"
find_procs() {
    local p pid exe base lib user unit stale name maps
    for p in /proc/[0-9]*; do
        pid="${p#/proc/}"
        exe="$(readlink "$p/exe" 2>/dev/null)" || continue
        base="$(basename "${exe% (deleted)}")"
        maps="$(grep -m1 'libruby' "$p/maps" 2>/dev/null || true)"
        [[ "$base" =~ ^ruby[0-9.]*$ || -n "$maps" ]] || continue
        lib=""; stale=0
        if [[ -n "$maps" ]]; then
            lib="${maps##* }"
            [[ "$maps" == *"(deleted)"* ]] && { stale=1; lib="$(awk '{print $6}' <<<"$maps")"; }
        fi
        [[ "$exe" == *"(deleted)" ]] && stale=1
        user="$(stat -c %U "$p" 2>/dev/null || echo '?')"
        unit="$(grep -oE '[^/]+\.(service|scope)' "$p/cgroup" 2>/dev/null | tail -1 || true)"
        name="$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null | cut -c1-60 || true)"
        echo "${pid}|${exe}|${lib}|${user}|${unit}|${stale}|${name}"
    done
}

# GitLab installs: "kind|where|version"
gitlab_installs() {
    local f v
    for f in "${GITLAB_ROOT}/embedded/service/gitlab-rails/VERSION" /home/git/gitlab/VERSION; do
        [[ -r "$f" ]] || continue
        v="$(grep -oE '^[0-9]+\.[0-9]+\.[0-9]+' "$f" | head -1 || true)"
        case "$f" in "${GITLAB_ROOT}"/*) echo "omnibus|${GITLAB_ROOT}|${v}" ;; *) echo "source|$(dirname "$f")|${v}" ;; esac
    done
    if [[ ! -r "${GITLAB_ROOT}/embedded/service/gitlab-rails/VERSION" && -r "${GITLAB_ROOT}/version-manifest.txt" ]]; then
        v="$(head -1 "${GITLAB_ROOT}/version-manifest.txt" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
        echo "omnibus|${GITLAB_ROOT}|${v}"
    fi
    local rt img
    for rt in docker podman; do
        have "$rt" || continue
        "$rt" image ls --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -E '(^|/)gitlab/gitlab-(ce|ee):' | sort -u | while read -r img; do
            v="$(grep -oE ':[0-9]+\.[0-9]+\.[0-9]+' <<<"$img" | tr -d ':' || true)"
            echo "${rt} image|${img}|${v}"
        done
    done
}

gitlab_state() {   # <X.Y.Z> -> "<rc>|<explanation>"
    local v="$1" mm f newest=""
    [[ -n "$v" ]] || { echo "2|version unreadable (a 'latest' tag, or no permission)"; return; }
    mm="${v%.*}"
    for f in $GITLAB_FIXED; do
        newest="$f"
        if [[ "${f%.*}" == "$mm" ]]; then
            if ver_ge "$v" "$f"; then echo "0|${v} >= ${f}"; else echo "1|${v} < ${f}"; fi
            return
        fi
    done
    # Lines newer than every fixed release shipped after the fixes
    if ver_ge "$mm.0" "${newest%.*}.1"; then echo "0|${v} is newer than ${newest}"; return; fi
    echo "1|${v}: GitLab ${mm} is an older line. CVE-2026-110264 affects every version from 7.0: move to a fixed line"
}

# Discourse installs: "kind|where|version|ruby"
# Discourse has published no Discourse-version fix for these Ruby CVEs: the
# fix is the Ruby it runs. So each install reports the Ruby that judges it,
# never a Discourse cutoff this script doesn't have.
#   docker   the launcher at DISCOURSE_ROOT. The app and its Ruby live inside
#            the web container, out of reach from the host, so ruby is left
#            empty and the running-process step judges it instead.
#   source   a bare-metal checkout at DISCOURSE_APP, judged by the Ruby in
#            its .ruby-version, or the system ruby if none is pinned.
discourse_installs() {
    local v rv
    if [[ -x "${DISCOURSE_ROOT}/launcher" || -d "${DISCOURSE_ROOT}/containers" ]]; then
        v=""
        [[ -r "${DISCOURSE_ROOT}/version" ]] && v="$(grep -oE '[0-9a-f]{7,40}|v?[0-9]+\.[0-9]+\.[0-9]+' "${DISCOURSE_ROOT}/version" | head -1 || true)"
        echo "docker|${DISCOURSE_ROOT}|${v}|"
    fi
    local app f
    for app in "$DISCOURSE_APP" /home/*/discourse /srv/discourse; do
        f="${app}/lib/version.rb"
        [[ -r "$f" || -r "${app}/VERSION" ]] || continue
        v=""
        [[ -r "$f" ]] && v="$(grep -oE 'STRING *= *"[0-9.]+(\.beta[0-9]*)?"' "$f" | sed -E 's/.*"([^"]+)".*/\1/' | head -1 || true)"
        [[ -z "$v" && -r "${app}/VERSION" ]] && v="$(grep -oE '[0-9]+\.[0-9]+\.[0-9]+' "${app}/VERSION" | head -1 || true)"
        rv=""
        [[ -r "${app}/.ruby-version" ]] && rv="$(grep -oE '[0-9]+\.[0-9]+\.[0-9]+' "${app}/.ruby-version" | head -1 || true)"
        echo "source|${app}|${v}|${rv}"
    done
    local rt img
    for rt in docker podman; do
        have "$rt" || continue
        "$rt" image ls --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -E '(^|/)discourse/(discourse|base):' | sort -u | while read -r img; do
            echo "${rt} image|${img}||"
        done
    done
}

# ---------- check ------------------------------------------------------------
cmd_check() {
    local rc=0 bin v lib ps how vendor gl_bad=0 gl_ruby_bad=0 exposed=0

    step "GitLab"
    local kind where gv any=0
    while IFS='|' read -r kind where gv; do
        [[ -n "$kind" ]] || continue
        any=1
        IFS='|' read -r ps how <<<"$(gitlab_state "$gv")"
        case $ps in
            0) ok "${kind} ${where}  ${gv}  $(state_word 0)  (${how})" ;;
            1) bad "${kind} ${where}  ${gv}  $(state_word 1)  (${how})"
               echo "      CVE-2026-110264 and CVE-2026-97229 need no login. Upgrade now; there is no setting that turns this off"
               gl_bad=1 ;;
            *) caution "${kind} ${where}  $(state_word 2)  (${how})"; [[ $rc -eq 0 ]] && rc=2 ;;
        esac
    done < <(gitlab_installs)
    [[ $any -eq 1 ]] || inf "no GitLab install found (Omnibus under ${GITLAB_ROOT}, source under /home/git/gitlab, or gitlab/gitlab-ce|ee images)"

    step "Discourse"
    local dkind dwhere dv drv dps dhow
    any=0
    while IFS='|' read -r dkind dwhere dv drv; do
        [[ -n "$dkind" ]] || continue
        any=1
        if [[ -n "$drv" ]]; then
            IFS='|' read -r dps dhow <<<"$(ruby_state "$drv")"
            case $dps in
                0) ok "${dkind} ${dwhere}${dv:+  Discourse ${dv}}  Ruby ${drv}  $(state_word 0)  (${dhow})" ;;
                1) bad "${dkind} ${dwhere}${dv:+  Discourse ${dv}}  Ruby ${drv}  $(state_word 1)  (${dhow})"; exposed=1 ;;
                *) caution "${dkind} ${dwhere}${dv:+  Discourse ${dv}}  Ruby ${drv}  $(state_word 2)  (${dhow})"; [[ $rc -eq 0 ]] && rc=2 ;;
            esac
        else
            case "$dkind" in
                docker)   caution "${dkind} ${dwhere}${dv:+  ${dv}}: app Ruby runs inside the web container. Judged by the running process below, or run this script inside it: ${DISCOURSE_ROOT}/launcher enter app" ;;
                *" image") caution "${dkind} ${dwhere}: rebuild on a base image whose Ruby is 3.3.14, 3.4.13, 4.0.10 or later" ;;
                *)        caution "${dkind} ${dwhere}${dv:+  Discourse ${dv}}: no pinned Ruby found; judged by the system Ruby above and the running process below" ;;
            esac
        fi
    done < <(discourse_installs)
    if [[ $any -eq 1 ]]; then
        [[ $exposed -eq 1 ]] && inf "Discourse compiles patterns from admin and user input (watched words, search, theme, and automation settings), so an unfixed Ruby is reachable. Upgrade the Ruby it runs, then restart it"
        inf "Note: this is the Ruby Regexp issue, not the separate Discourse libheif/ImageMagick image-upload RCE. For that, rebuild the container (${DISCOURSE_ROOT}/launcher rebuild app)"
    else
        inf "no Discourse install found (Docker launcher under ${DISCOURSE_ROOT}, checkout under ${DISCOURSE_APP}, or discourse/discourse|base images)"
    fi

    step "Ruby runtimes on disk"
    is_root || caution "not root: other users' version managers and processes may be hidden"
    local found=0 disk_bad=0
    while read -r bin; do
        [[ -n "$bin" ]] || continue
        found=1
        v="$(ruby_version "$bin")"; lib="$(libruby_for "$bin")"; vendor="$(vendor_of "$bin")"
        if [[ -z "$v" ]]; then caution "${bin}: version unreadable"; [[ $rc -eq 0 ]] && rc=2; continue; fi
        if [[ "$vendor" == vendor ]]; then
            caution "${bin}  ${v}  bundled by a vendor: its fix comes from that vendor's update, not from Ruby's version number"; continue
        fi
        IFS='|' read -r ps how <<<"$(ruby_state "$v" "$bin" "$lib")"
        if [[ "$vendor" == gitlab ]]; then
            # GitLab's own CVE-2026-110264 state is judged above by GitLab's product
            # version (GitLab's own fix for that one). This directly checks the Ruby
            # binary GitLab bundles against the November thresholds too, since no
            # GitLab release has bundled that fix yet as of this script's writing,
            # and GITLAB_FIXED only ever tracked the October CVEs.
            case $ps in
                0) ok "${bin}  ${v}  GitLab's own Ruby  $(state_word 0)  (${how})" ;;
                1) bad "${bin}  ${v}  GitLab's own Ruby  $(state_word 1)  (${how}). GitLab's own CVE-2026-110264 fix (above) is separate from this; GitLab has not yet shipped a release bundling the November Ruby fix"; gl_ruby_bad=1 ;;
                *) caution "${bin}  ${v}  GitLab's own Ruby  $(state_word 2)  (${how})"; [[ $rc -eq 0 ]] && rc=2 ;;
            esac
            continue
        fi
        case $ps in
            0) ok "${bin}  ${v}  $(state_word 0)  (${how})" ;;
            1) bad "${bin}  ${v}  $(state_word 1)  (${how})"; disk_bad=$((disk_bad + 1)) ;;
            *) caution "${bin}  ${v}  $(state_word 2)  (${how})" ;;
        esac
    done < <(find_runtimes)
    [[ $found -eq 1 ]] || inf "no Ruby runtime found in the usual places"

    step "Running Ruby processes"
    local pid exe user unit stale name running=0 where
    while IFS='|' read -r pid exe lib user unit stale name; do
        [[ -n "$pid" ]] || continue
        running=1
        where="pid ${pid} (${user}${unit:+, ${unit}}) ${name}"
        vendor="$(vendor_of "${exe% (deleted)}")"
        v="$(desc_version "/proc/${pid}/exe")"
        [[ -z "$v" && -n "$lib" && -r "$lib" ]] && v="$(desc_version "$lib")"
        if [[ "$vendor" == gitlab && $stale -eq 1 ]]; then
            caution "${where}  GitLab, running code replaced on disk since start: gitlab-ctl restart"; continue
        fi
        if [[ "$vendor" == vendor ]]; then caution "${where}  ${v:-?}  vendor-bundled Ruby: check that vendor's update"; continue; fi
        IFS='|' read -r ps how <<<"$(ruby_state "$v" "${exe% (deleted)}" "$lib")"
        if [[ "$vendor" == gitlab ]]; then
            case $ps in
                0) ok "${where}  ${v}  GitLab's own Ruby  $(state_word 0)" ;;
                1) bad "${where}  ${v}  GitLab's own Ruby  $(state_word 1)  (${how}). GitLab's own CVE-2026-110264 fix (above) is separate; GitLab has not yet shipped a release bundling the November Ruby fix"; gl_ruby_bad=1 ;;
                *) caution "${where}  ${v:-?}  GitLab's own Ruby  $(state_word 2)  (${how})"; [[ $rc -eq 0 ]] && rc=2 ;;
            esac
            continue
        fi
        if [[ $stale -eq 1 ]]; then
            caution "${where}  Ruby replaced on disk since start: restart it to run the new code${unit:+ (systemctl restart ${unit})}"
            exposed=1
        elif [[ $ps -eq 0 ]]; then
            ok "${where}  ${v}  $(state_word 0)"
        elif [[ $ps -eq 1 ]]; then
            bad "${where}  ${v}  $(state_word 1)  (${how})"; exposed=1
        else
            caution "${where}  ${v:-?}  $(state_word 2)  (${how})"
        fi
    done < <(find_procs)
    [[ $running -eq 1 ]] || inf "no running Ruby processes"

    step "What this check can't see"
    inf "Rubies inside containers: each image carries its own. Rebuild on ruby:3.3.14, 3.4.13, 4.0.10 or later"
    inf "Whether an app compiles attacker-controlled patterns at all: run '${SELF} scan'. This narrows down the regex-compilation half only; the case-conversion half (String#upcase/downcase/capitalize/swapcase) is reached by code far more ordinary than pattern compilation, and this script treats any unfixed Ruby as exposed to it by default"
    inf "GitHub Enterprise Server, Mastodon, OpenProject, and Chatwoot: each bundles its own Ruby the same way GitLab and Discourse do, but this script has no install detection for them. Check that product's own advisory, and as of Nov. 19, 2026, public tracking (https://verialabs.com/ruby2shell/) showed the current release of each still running an unfixed Ruby"
    inf "The October fixes had no Ruby CVE of their own, tracked instead by GitLab's four CVEs; the November fixes have none yet either, tracked by their GHSA IDs until Ruby requests CVEs for them. A scanner keyed only on CVE numbers will show nothing for either batch"

    step "Verdict"
    [[ $exposed -eq 1 || $gl_bad -eq 1 || $gl_ruby_bad -eq 1 ]] && rc=1
    case $rc in
        0) info "Nothing running is exposed to the October or November Ruby Regexp/case-conversion fixes (${CVES[*]})"
           [[ $disk_bad -eq 0 ]] || warn "...but ${disk_bad} installed Ruby runtime(s) are unfixed for one or both batches. Upgrade them before something starts them" ;;
        1) [[ $gl_bad -eq 1 ]] && warn "GitLab is unfixed for its own CVE-2026-110264: upgrade it first, it is reachable without a login"
           [[ $gl_ruby_bad -eq 1 ]] && warn "GitLab's own bundled Ruby is unfixed for the November batch. GitLab has not yet shipped a release with the fix; track GitLab's advisories"
           [[ $exposed -eq 1 ]] && warn "Unfixed Ruby is running. The case-conversion half is exposed by default; the regex-compilation half matters if the app compiles patterns from user input: see '${SELF} scan'" ;;
        *) warn "Some versions couldn't be read; rerun as root" ;;
    esac
    return "$rc"
}

# ---------- scan -------------------------------------------------------------
# Grades, per matched line:
#   review   the pattern comes from a variable or expression: find where it
#            comes from. If a user can set it, that app is exposed until Ruby
#            is upgraded.
#   escaped  the dynamic part goes through Regexp.escape/quote, or is a
#            Regexp.union of strings (union escapes strings). Far smaller
#            surface, still compiled, still worth a look.
# Literal patterns are skipped.
# Regexes live in variables: inside [[ =~ ]] quotes and braces get mangled
RX_LIT="('[^']*'|\"[^\"#]*\"|/[^/#]*/|%r\{[^}#]*\})"
RX_NEW="Regexp\.(new|compile)[[:space:](]+"
RX_NEW_LIT="${RX_NEW}${RX_LIT}[[:space:]]*[,)]"
RX_UNION_LIT="Regexp\.union[[:space:](]*\[?[[:space:]]*${RX_LIT}([[:space:]]*,[[:space:]]*${RX_LIT})*[[:space:]]*\]?[[:space:]]*\)?[[:space:]]*$"
RX_ESC='Regexp\.(escape|quote)'
RX_COMMENT='^[[:space:]]*#'
grade_line() {   # <code line> -> review|escaped|skip
    local l="$1"
    [[ "$l" =~ $RX_COMMENT ]] && { echo skip; return; }
    if [[ "$l" =~ $RX_NEW ]]; then
        [[ "$l" =~ $RX_NEW_LIT ]] && { echo skip; return; }
        if [[ "$l" =~ $RX_ESC ]]; then echo escaped; else echo review; fi
        return
    fi
    if [[ "$l" == *Regexp.union* ]]; then
        [[ "$l" =~ $RX_UNION_LIT ]] && { echo skip; return; }
        echo escaped; return
    fi
    # Interpolated literal: /...#{...}/ or %r{...#{...}}
    if [[ "$l" == *'#{'* ]]; then
        if [[ "$l" =~ $RX_ESC ]]; then echo escaped; else echo review; fi
        return
    fi
    echo skip
}

app_root() {   # nearest directory up from a file holding a Gemfile
    local d; d="$(dirname "$1")"
    while [[ "$d" != / && "$d" != . ]]; do
        [[ -f "$d/Gemfile" || -f "$d/gems.rb" ]] && { echo "$d"; return; }
        d="$(dirname "$d")"
    done
    dirname "$1"
}

cmd_scan() {
    step "Ruby code that compiles regexps from strings"
    local -a roots=() prune=()
    local p
    for p in $SCAN_PATHS; do [[ -d "$p" ]] && roots+=("$p"); done
    [[ ${#roots[@]} -gt 0 ]] || { warn "none of SCAN_PATHS exist (${SCAN_PATHS}): nothing was scanned, which is not a clean result"; return 2; }
    # GitLab's own tree is judged by its version; gems are opt-in
    prune=( -path "${GITLAB_ROOT}" -o -name .git -o -name node_modules -o -name tmp -o -name log )
    [[ "$SCAN_GEMS" == 1 ]] || prune+=( -o -path '*/vendor/bundle' -o -path '*/gems/*' -o -path '*/.gem' -o -path '*/.rbenv' -o -path '*/.rvm' -o -path '*/.asdf' -o -path '*/.local/share/mise' )
    local list; list="$(mktemp)"; local hits; hits="$(mktemp)"
    # shellcheck disable=SC2064
    trap "rm -f '$list' '$hits'" RETURN
    find "${roots[@]}" -maxdepth "$SCAN_DEPTH" \( "${prune[@]}" \) -prune -o -type f \
         \( -name '*.rb' -o -name '*.rake' -o -name '*.erb' -o -name '*.haml' -o -name '*.slim' -o -name '*.ru' \) -print 2>/dev/null >"$list" || true
    [[ -s "$list" ]] || { inf "no Ruby source under ${roots[*]}"; return 0; }
    inf "$(wc -l <"$list") Ruby files under ${roots[*]}$([[ "$SCAN_GEMS" == 1 ]] || echo ', gems skipped (SCAN_GEMS=1 to include)')"

    local f ln code g
    while IFS= read -r f; do
        { grep -nE 'Regexp\.(new|compile|union)|/[^/]*#\{[^}]+\}[^/]*/|%r[{(<\[|!].*#\{' "$f" 2>/dev/null || true; } | while IFS= read -r ln; do
            code="${ln#*:}"
            g="$(grade_line "$code")"
            [[ "$g" == skip ]] && continue
            printf '%s\t%s\t%s:%s\n' "$(app_root "$f")" "$g" "$f" "$(cut -c1-160 <<<"$ln")"
        done
    done <"$list" >"$hits"

    if [[ ! -s "$hits" ]]; then ok "no dynamic regexp compilation found"; return 0; fi
    local app n_r n_e
    cut -f1 "$hits" | sort -u | while read -r app; do
        n_r="$(awk -F'\t' -v a="$app" '$1==a && $2=="review"' "$hits" | wc -l)"
        n_e="$(awk -F'\t' -v a="$app" '$1==a && $2=="escaped"' "$hits" | wc -l)"
        local rv=""; [[ -f "$app/.ruby-version" ]] && rv=" (.ruby-version $(head -1 "$app/.ruby-version"))"
        echo
        if [[ $n_r -gt 0 ]]; then bad "${app}${rv}: ${n_r} to review, ${n_e} escaped"
        else caution "${app}${rv}: ${n_e} escaped, none to review"; fi
        awk -F'\t' -v a="$app" '$1==a && $2=="review"' "$hits" | head -n "$SCAN_SHOW" | cut -f3 | sed 's/^/      review   /'
        awk -F'\t' -v a="$app" '$1==a && $2=="escaped"' "$hits" | head -n "$SCAN_SHOW" | cut -f3 | sed 's/^/      escaped  /'
    done
    echo
    echo "  For each 'review' line, trace where the pattern comes from. If a user can supply it"
    echo "  (params, CI config, saved filters, webhooks, search syntax), that app is exposed until"
    echo "  its Ruby is fixed. The protective fix is in the app: stop compiling the user's text, or"
    echo "  pass it through Regexp.escape so it is matched literally. This is a grep: it misses"
    echo "  patterns built across several lines and can flag interpolated strings that aren't regexps."
    grep -q $'\treview\t' "$hits" && return 1
    return 0
}

# ---------- hunt -------------------------------------------------------------
cmd_hunt() {
    step "Hunting for Ruby crashes since ${HUNT_SINCE}"
    limited_view
    local jr; jr="$(mktemp)"
    # shellcheck disable=SC2064
    trap "rm -f '$jr'" RETURN
    if have journalctl; then journalctl --since "$HUNT_SINCE" --no-pager -o short-iso 2>/dev/null >"$jr" || true; fi
    local -a files=()
    [[ -s "$jr" ]] && files+=("$jr")
    local g f
    shopt -s nullglob
    # shellcheck disable=SC2086
    for g in /var/log/syslog /var/log/syslog.1 /var/log/kern.log /var/log/kern.log.1 /var/log/messages \
             /var/log/gitlab/puma/current /var/log/gitlab/puma/puma_stderr.log /var/log/gitlab/sidekiq/current \
             /var/log/gitlab/gitlab-rails/exceptions_json.log /var/log/gitlab/gitlab-rails/production.log \
             /srv/*/log/*.log /srv/*/shared/log/*.log /var/www/*/log/*.log /var/www/*/shared/log/*.log \
             $HUNT_LOGS; do
        for f in $g; do [[ -r "$f" && -f "$f" ]] && files+=("$f"); done
    done
    shopt -u nullglob
    [[ ${#files[@]} -gt 0 ]] || { warn "No readable journal or logs (try as root, or set HUNT_LOGS): nothing was read, which is not a clean result"; return 2; }
    inf "reading ${#files[@]} source(s)"

    local found=0 name re c n
    local -a checks=(
        "Ruby crash report ([BUG])|\[BUG\] (Segmentation fault|Bus Error|Illegal instruction|Aborted|.*corrupt)"
        "Onigmo or Regexp frames in a backtrace|(onig_compile|onig_new|onig_reg_init|onig_search|rb_reg_initialize|rb_reg_new_str|rb_reg_prepare_re|regparse\.c|regcomp\.c|parse_exp|compile_tree)"
        "heap corruption abort|(double free or corruption|free\(\): invalid (pointer|size)|malloc\(\): (corrupted|unaligned)|corrupted size vs\. prev_size)"
        "kernel: Ruby process segfault/GPF|(ruby|puma|sidekiq|unicorn|bundle|rails)[^:]*\[[0-9]+\]: (segfault at|general protection|trap invalid opcode)"
        "unit killed by SIGSEGV/SIGABRT (any service; check which run Ruby)|code=dumped, status=(11/SEGV|6/ABRT|7/BUS)"
        "RegexpError in app or GitLab logs (pattern probing leaves these)|RegexpError"
    )
    for c in "${checks[@]}"; do
        name="${c%%|*}"; re="${c#*|}"
        n="$( { grep -hcE "$re" "${files[@]}" 2>/dev/null || true; } | awk '{s+=$1} END{print s+0}')"
        if [[ "${n:-0}" -gt 0 ]]; then
            found=1
            caution "${name}: ${n}"
            { grep -hE "$re" "${files[@]}" 2>/dev/null || true; } | tail -3 | cut -c1-220 | sed 's/^/      /'
        else
            ok "${name}: none"
        fi
    done
    echo
    echo "  A hit tells you where to look: native gems crash Ruby too, and RegexpError is ordinary when"
    echo "  users type bad patterns. A crash with Onigmo frames on an unfixed Ruby, or a burst of"
    echo "  RegexpError from one source before a worker died, is worth treating as an incident:"
    echo "  check what the process could reach (secrets, database credentials, tokens, GitLab runner"
    echo "  registration and CI variables) and rotate them."
    return "$found"
}

# ---------- dispatch ---------------------------------------------------------
main() {
CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
case "$CMD" in -h|--help) awk 'f && /^# =+$/ {exit} f {sub(/^# ?/, ""); print} /^# =+$/ {f=1}' "$SELF"; exit 0 ;; esac
[[ $# -eq 0 ]] || die "Unknown option: $1"
echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
echo "advisories: ${RUBY_ADVISORY} ; ${RUBY_ADVISORY_NOV}"
case "$CMD" in
    check|scan|hunt) "cmd_${CMD}" ;;
    *) die "Unknown command: $CMD (check|scan|hunt|version)" ;;
esac
}
main "$@"; exit

# Assisted-by: Claude Opus 5.5
