#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: hunt
# =============================================================================
# GitHub fake fixes: hunt this computer, scan a repository's issues, block the domain  (v1)
# No CVE: an incident. Attackers reply to GitHub bug reports, within minutes
# and quoting the exact error and version, with a command that "fixes" the bug
# by downloading and running malware. They targeted users of Codex and Claude
# Code among others. BleepingComputer (Dec. 19, 2026) counted 50 such comments
# from 36 accounts across 45 repositories, among them Audacity (issue 13144),
# Bambu Studio, and v2rayN, and tied the command to the domain syslog[.]sbs and
# a download that starts runtime.exe. The commands seen were PowerShell, for
# Windows: fake-fix-check.ps1 hunts there. This script hunts GNU/Linux and
# macOS computers for the same pattern, and lets a maintainer find and hide
# such replies in a repository's issues.
#
# Usage:
#   fake-fix-check.sh hunt                        # read-only: shell histories, hosts file, logs, runtime.exe, AI tool folders
#   fake-fix-check.sh scan-repo OWNER/REPO [--days N]
#                                                 # read-only: issue comments that tell readers to download and run code (needs gh)
#   fake-fix-check.sh scan-repo OWNER/REPO --minimize [--yes]
#                                                 # hide the flagged comments as spam (needs gh with write access)
#   fake-fix-check.sh mitigate [--dry-run]        # block syslog.sbs in /etc/hosts
#   fake-fix-check.sh rollback [--dry-run]
#   fake-fix-check.sh version | --help
#
# Exit codes: hunt and scan-repo: 0 nothing found, 1 something to look at, 2
# could not check. mitigate and rollback: 0 done, 1 a step failed, 2 bad
# arguments or no rights.
#
# hunt reads every user's bash, zsh, and fish history for syslog.sbs and for
# commands that fetch code and run it (curl or wget piped into a shell,
# PowerShell's iwr or irm piped into iex, base64 piped into a shell, -enc);
# /etc/hosts and the journal for syslog.sbs; home folders for runtime.exe (Wine
# and Proton prefixes too); and lists the AI coding tools whose tokens to
# replace if a fake fix ran.
#
# scan-repo reads the issue comments of the last N days (default 30) through
# the GitHub API with gh, flags those that name syslog.sbs or tell readers to
# run a download-and-run command, and shows each one's link, author, and the
# author account's age (the accounts were new or taken over). With --minimize
# it hides each flagged comment as spam (GitHub's minimizeComment) after
# showing it; --yes skips the question. Report the accounts to GitHub too.
#
# If a fake fix ran: disconnect the computer from the network; on a work
# computer, call the security team from another device with the issue link and
# the time. Keep the evidence. From a clean device, change the GitHub password,
# replace every token and SSH key the computer could use, and review GitHub's
# security log, authorized apps, and recent commits.
#
# Environment: HOME_ROOTS (where to look for home folders, default
# "/root /home /Users"), HOSTS_FILE (/etc/hosts), STATE_DIR, PSF_LOCK_WAIT.
#
# Sources: BleepingComputer (Dec. 19, 2026); Audacity issue 13144; tldrcve,
# "GitHub fake fixes" (Dec. 20, 2026); GitHub documentation on reporting and
# hiding comments; CISA and NCSC guidance on isolating and recovering an
# infected computer.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/threats/github-fake-fixes/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="fake-fix-check.sh"
SCRIPT_VERSION="1.0.0"
SCRIPT_DATE="2026-12-20"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/github-fake-fixes}"
HOME_ROOTS="${HOME_ROOTS:-/root /home /Users}"
HOSTS_FILE="${HOSTS_FILE:-/etc/hosts}"
DOMAIN_RE='syslog\.sbs|syslog\[\.\]sbs'
# a command that fetches code and runs it: the shape of every fake fix
RUN_RE='(curl|wget)[^|;]*\|[[:space:]]*(sudo[[:space:]]+)?(ba|z|da)?sh\b|(iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring)[^|]*\|[[:space:]]*(iex|invoke-expression)|base64[[:space:]]+(-d|--decode)[^|]*\|[[:space:]]*(ba|z)?sh|(pwsh|powershell)(\.exe)?[[:space:]].*-e(nc|ncodedcommand)?[[:space:]]+[A-Za-z0-9+/=]{40,}|bash[[:space:]]+<\(curl'
HOSTS_MARK="# psf-security-patches: fake-fix-check.sh mitigate (GitHub fake fixes). Remove with: rollback"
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

have()    { command -v "$1" >/dev/null 2>&1; }
print_help() { awk 'f && /^# =+$/ {exit} f {sub(/^# ?/,""); print} /^# =+$/ {f=1}' "$SELF"; }
short()   { local s="${1//$'\n'/ }"; s="${s//$'\r'/}"; [[ ${#s} -gt 160 ]] && s="${s:0:160}..."; printf '%s' "$s"; }
is_root() { [[ "${EUID:-$(id -u)}" -eq 0 ]]; }
homes()   { local r d; for r in $HOME_ROOTS; do [[ -d "$r" ]] || continue; if [[ "$r" == /root ]]; then echo /root; else for d in "$r"/*/; do [[ -d "$d" && "$d" != */Shared/ ]] && echo "${d%/}"; done; fi; done; }

# ---------- hunt ----------
cmd_hunt() {
    [[ $# -eq 0 ]] || die "hunt takes no options"
    local found=0 any=0 h f l n t
    is_root || caution "not running as root: other users' histories and the journal may be unreadable"
    step "Shell histories"
    while IFS= read -r h; do
        for f in "$h/.bash_history" "$h/.zsh_history" "$h/.local/share/fish/fish_history" "$h/.local/share/powershell/PSReadLine/ConsoleHost_history.txt" "$h/.histfile"; do
            [[ -r "$f" ]] || continue; any=1; n=0
            while IFS= read -r l; do
                if grep -qiE "$DOMAIN_RE" <<<"$l"; then PSF_KIND=compromise bad "$f: names syslog.sbs: $(short "$l")"; found=1
                else caution "$f: a command that downloads and runs code: $(short "$l"). Was it pasted from a GitHub reply?"; found=1; fi
                n=$((n+1)); [[ $n -ge 10 ]] && { inf "$f: more lines like these"; break; }
            done < <(grep -aiE "$DOMAIN_RE|$RUN_RE" "$f" 2>/dev/null)
            [[ $n -eq 0 ]] && ok "$f: nothing of the kind"
        done
    done < <(homes)
    [[ $any -eq 1 ]] || inf "no shell history could be read"

    step "Hosts file and logs"
    if [[ -r "$HOSTS_FILE" ]]; then
        any=1
        l="$(grep -iE "$DOMAIN_RE" "$HOSTS_FILE" | grep -vE '^[[:space:]]*#')"
        if [[ -z "$l" ]]; then inf "$HOSTS_FILE does not name syslog.sbs ($SCRIPT_NAME mitigate blocks it)"
        elif grep -qvE '^[[:space:]]*(0\.0\.0\.0|127\.0\.0\.1|::1?)[[:space:]]' <<<"$l"; then PSF_KIND=compromise bad "$HOSTS_FILE points syslog.sbs at an address: $(short "$l")"; found=1
        else ok "$HOSTS_FILE blocks syslog.sbs"; fi
    fi
    if have journalctl; then
        n="$(journalctl --since "2026-12-01" --no-pager -o cat 2>/dev/null | grep -ciE "$DOMAIN_RE")"
        if [[ "${n:-0}" -gt 0 ]]; then bad "the journal names syslog.sbs ${n} time(s) since Dec. 1 (DNS lookups, proxies, or firewalls): $(journalctl --since 2026-12-01 --no-pager -o short-iso 2>/dev/null | grep -iE "$DOMAIN_RE" | tail -n 2 | cut -c1-160 | tr '\n' ' ')"; found=1
        else ok "the journal does not name syslog.sbs since Dec. 1"; fi
    fi
    for f in /var/log/syslog /var/log/messages /var/log/squid/access.log /var/log/dnsmasq.log; do
        [[ -r "$f" ]] || continue
        n="$(grep -ciE "$DOMAIN_RE" "$f")"
        [[ "${n:-0}" -gt 0 ]] && { bad "$f names syslog.sbs ${n} time(s)"; found=1; }
    done

    step "runtime.exe in home folders (Wine and Proton prefixes too)"
    n=0
    while IFS= read -r h; do
        while IFS= read -r f; do
            n=$((n+1)); caution "$f ($(date -r "$f" '+%F %R' 2>/dev/null), $(stat -c %s "$f" 2>/dev/null || stat -f %z "$f" 2>/dev/null) bytes, SHA-256 $(sha256sum "$f" 2>/dev/null | cut -c1-64 || shasum -a 256 "$f" | cut -c1-64)): many programs ship a runtime.exe; one written since early December deserves a look"; found=1
        done < <(find "$h" -xdev -maxdepth 8 -type f -iname 'runtime.exe' -newermt 2026-12-01 2>/dev/null | head -n 20)
    done < <(homes)
    [[ $n -eq 0 ]] && ok "no runtime.exe written since Dec. 1 in home folders"

    step "AI coding tools (the targets)"
    while IFS= read -r h; do
        t=""; for f in .claude .codex .cursor .gemini .config/claude .config/github-copilot; do [[ -e "$h/$f" ]] && t+="$f "; done
        [[ -n "$t" ]] && inf "$h: ${t% }. If a fake fix ran in this account, replace the tokens these tools keep"
    done < <(homes)

    echo; echo "===== Verdict ====="
    if [[ $found -eq 1 ]]; then bad "Something to look at. If a fake fix ran: disconnect, keep the evidence, and from a clean device change the GitHub password and replace every token and SSH key this computer could use"; return 1; fi
    [[ $any -eq 1 ]] || { echo "[?] Could not check: nothing was readable (run as root)."; return 2; }
    ok "Nothing found. The indicators come from one report; other campaigns use other names. Never run a command a stranger posts in a bug report"; return 0
}

# ---------- scan-repo ----------
cmd_scan_repo() {
    local repo="" days=30 minimize=0 yes=0 since tmp n=0 hits=0 id url who at body age created
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --days) days="${2:?--days needs a number}"; shift 2 ;;
            --minimize) minimize=1; shift ;; --yes) yes=1; shift ;;
            -*) die "Unknown scan-repo option: $1 (--days N --minimize --yes)" ;;
            *) [[ -z "$repo" ]] || die "scan-repo takes one OWNER/REPO"; repo="$1"; shift ;;
        esac
    done
    [[ "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "scan-repo needs OWNER/REPO"
    [[ "$days" =~ ^[0-9]+$ ]] || die "--days needs a number"
    have gh || die "scan-repo needs the GitHub CLI (gh), signed in: gh auth login"
    have python3 || die "scan-repo needs python3 to read the API's JSON"
    [[ $minimize -eq 1 ]] && psf_refuse_change "scan-repo --minimize"
    since="$(date -u -d "-${days} days" +%FT%TZ 2>/dev/null || date -u -v-"${days}"d +%FT%TZ)"
    step "Issue comments in $repo since $since"
    tmp="$(mktemp)" || die "cannot make a temporary file"
    SCAN_TMP="$tmp"; trap 'rm -f "${SCAN_TMP:-/nonexistent}"' EXIT
    if ! gh api --paginate "repos/$repo/issues/comments?since=$since&per_page=100" >"$tmp" 2>"$tmp.err"; then
        caution "the API refused: $(head -c 300 "$tmp.err")"; rm -f "$tmp.err"; echo; echo "===== Verdict ====="; echo "[?] Could not check $repo."; return 2
    fi
    rm -f "$tmp.err"
    while IFS=$'\t' read -r id url who at body; do
        [[ -n "$id" ]] || { continue; }
        if [[ "$id" == COUNT ]]; then n="$url"; continue; fi
        hits=$((hits+1))
        created="$(gh api "users/$who" --jq .created_at 2>/dev/null)"; age=""
        [[ -n "$created" ]] && age=" (account created ${created%%T*})"
        if grep -qiE "$DOMAIN_RE" <<<"$body"; then PSF_KIND=compromise bad "$url by $who$age at $at: names syslog.sbs: $(short "$body")"
        else caution "$url by $who$age at $at: tells readers to download and run code: $(short "$body")"; fi
        if [[ $minimize -eq 1 ]]; then
            if [[ $yes -eq 0 ]]; then
                read -r -p "      hide this comment as spam? [y/N] " a </dev/tty || a=n
                [[ "$a" == [yY]* ]] || { inf "left as it is"; continue; }
            fi
            if gh api graphql -f query='mutation($id:ID!){minimizeComment(input:{subjectId:$id,classifier:SPAM}){minimizedComment{isMinimized}}}' -f id="$id" --jq .data.minimizeComment.minimizedComment.isMinimized 2>/dev/null | grep -q true; then ok "hidden as spam"
            else caution "could not hide it (needs write access to $repo): hide it from the comment's menu"; fi
        fi
    done < <(python3 -I -c '
import json, re, sys
dom = re.compile(sys.argv[2], re.I); run = re.compile(sys.argv[3].replace("[[:space:]]", r"\s"), re.I)
text = open(sys.argv[1]).read()
items = []
dec = json.JSONDecoder(); i = 0
while i < len(text):
    while i < len(text) and text[i] in " \r\n\t": i += 1
    if i >= len(text): break
    obj, i = dec.raw_decode(text, i)
    items += obj if isinstance(obj, list) else [obj]
print("COUNT\t%d\t\t\t" % len(items))
for c in items:
    b = c.get("body") or ""
    if dom.search(b) or run.search(b):
        print("\t".join([c.get("node_id", ""), c.get("html_url", ""), (c.get("user") or {}).get("login", "?"), c.get("created_at", ""), " ".join(b.split())[:400]]))
' "$tmp" "$DOMAIN_RE" "$RUN_RE")
    inf "read ${n:-0} comment(s)"
    echo; echo "===== Verdict ====="
    if [[ $hits -gt 0 ]]; then caution "$hits comment(s) tell readers to run code. Hide them, report the accounts to GitHub, and warn the people in those issues who may have run the command"; return 1; fi
    ok "No comment in the last $days days tells readers to download and run code"; return 0
}

# ---------- mitigate and rollback ----------
cmd_mitigate() {
    local dry=0 d
    while [[ $# -gt 0 ]]; do case "$1" in --dry-run) dry=1 ;; *) die "Unknown mitigate option: $1 (--dry-run)" ;; esac; shift; done
    step "Block syslog.sbs in $HOSTS_FILE"
    if grep -qF "$HOSTS_MARK" "$HOSTS_FILE" 2>/dev/null; then ok "already blocked by this tool"; return 0; fi
    if [[ $dry -eq 1 ]]; then echo "  would add: 0.0.0.0 syslog.sbs and 0.0.0.0 www.syslog.sbs"; return 0; fi
    [[ -w "$HOSTS_FILE" ]] || die "cannot write $HOSTS_FILE: run as root"
    mkdir -p "$STATE_DIR" 2>/dev/null && cp -p "$HOSTS_FILE" "$STATE_DIR/hosts.before" 2>/dev/null
    { echo; echo "$HOSTS_MARK"; for d in syslog.sbs www.syslog.sbs; do echo "0.0.0.0 $d  $HOSTS_MARK"; done; } >>"$HOSTS_FILE" || { bad "cannot write $HOSTS_FILE"; return 1; }
    ok "blocked syslog.sbs and www.syslog.sbs (copy of the file: $STATE_DIR/hosts.before)"
    have resolvectl && resolvectl flush-caches 2>/dev/null && inf "flushed systemd-resolved's cache"
    [[ "$(uname -s)" == Darwin ]] && { dscacheutil -flushcache 2>/dev/null; killall -HUP mDNSResponder 2>/dev/null; inf "flushed the macOS DNS cache"; }
    inf "A hosts entry stops this one domain only. Undo with: $SCRIPT_NAME rollback"
    return 0
}
cmd_rollback() {
    local dry=0 tmp
    while [[ $# -gt 0 ]]; do case "$1" in --dry-run) dry=1 ;; *) die "Unknown rollback option: $1 (--dry-run)" ;; esac; shift; done
    step "Remove the block from $HOSTS_FILE"
    grep -qF "$HOSTS_MARK" "$HOSTS_FILE" 2>/dev/null || { ok "nothing from this tool in $HOSTS_FILE"; return 0; }
    if [[ $dry -eq 1 ]]; then echo "  would remove $(grep -cF "$HOSTS_MARK" "$HOSTS_FILE") marked line(s)"; return 0; fi
    [[ -w "$HOSTS_FILE" ]] || die "cannot write $HOSTS_FILE: run as root"
    tmp="$(mktemp)" || die "cannot make a temporary file"
    grep -vF "$HOSTS_MARK" "$HOSTS_FILE" | awk '{ l[NR] = $0 } END { n = NR; while (n > 0 && l[n] == "") n--; for (i = 1; i <= n; i++) print l[i] }' >"$tmp"
    cat "$tmp" >"$HOSTS_FILE" && rm -f "$tmp" && ok "removed the marked lines"
    return 0
}

main() {
    local CMD="${1:-hunt}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "GitHub fake fixes: commands in replies to bug reports that download and run malware (syslog.sbs, runtime.exe)"
    case "$CMD" in
        hunt|check) cmd_hunt "$@" ;;
        scan-repo) cmd_scan_repo "$@" ;;
        mitigate) cmd_mitigate "$@" ;;
        rollback) cmd_rollback "$@" ;;
        *) die "Unknown command: ${CMD} (hunt|scan-repo|mitigate|rollback|version)" ;;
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
