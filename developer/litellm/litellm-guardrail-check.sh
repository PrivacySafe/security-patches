#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# LiteLLM proxy guardrail sandbox escape: check and hunt  (v1)
# CVE-2026-40217
# A sandbox escape in the LiteLLM proxy's endpoint for testing custom guardrail
# code (POST /guardrails/test_custom_code) runs any command, as root in the
# default Docker image. It needs an admin key, but attackers spray default-style
# keys such as sk-1234; with no master key set, callers count as admin. Public
# exploit (X41 D-Sec), attempts in the wild (Zenity); CISA added it to KEV on
# Nov. 18, 2026 (federal deadline Dec. 2). Only the proxy server is at
# risk, not plain use of the Python SDK.
#
# Affected: 1.81.8 up to 1.83.11 (GitHub's range says below 1.83.10, its text
# says the fix is 1.83.11, so 1.83.10 counts as affected). Later releases had
# their own admin-takeover bugs, so the floor is higher: at least 1.106.9,
# 1.108.6 or 1.109.1, or a newer line; releases older than 1.106 have no fix.
#
# Usage:
#   litellm-guardrail-check.sh check     # read-only: installed versions, weak or missing master key
#   litellm-guardrail-check.sh hunt      # read-only: proxy logs naming the guardrail test endpoint
#   litellm-guardrail-check.sh version
#   litellm-guardrail-check.sh --help
#
# Exit codes: check: 0 nothing to do, 1 affected or below the safe floor, 2
# could not check. hunt: 0 nothing found, 1 something to look at, 2 could not
# check. No LiteLLM found: not applicable, exit 0.
#
# Until you can upgrade: block POST /guardrails/test_custom_code at your reverse
# proxy; keep the admin port off the internet; replace a guessable master key
# and rotate provider keys stored in the proxy; run the non-root image. In
# Docker, image tags do not reliably match versions: check pip show litellm
# inside the container.
#
# Environment: LITELLM_ROOTS (where to look for installed copies), LITELLM_CONFIGS
# (config.yaml and .env files or folders), LITELLM_LOGS.
#
# Sources: LiteLLM advisory GHSA-wxxx-gvqv-xp7p; X41 D-Sec advisory and proof of
# concept; Zenity Labs; LiteLLM advisories GHSA-2rwg-2wh4-7c4f, GHSA-w4c7-34wj-hqm8,
# GHSA-72m8-9m7m-h278 and GHSA-7hp6-4w63-5g45; CISA KEV.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/developer/litellm/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="litellm-guardrail-check.sh"
SCRIPT_VERSION="1.0.1"
SCRIPT_DATE="2026-12-12"
LITELLM_ROOTS="${LITELLM_ROOTS:-/usr/lib /usr/local/lib /opt /srv /home /root}"
LITELLM_CONFIGS="${LITELLM_CONFIGS:-/etc/litellm /opt/litellm /srv/litellm}"
LITELLM_LOGS="${LITELLM_LOGS:-/var/log/litellm /var/log/nginx/access.log /var/log/apache2/access.log}"
CVE="CVE-2026-40217"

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

# installed copies as "version<TAB>dist-info folder"
find_copies() {
    local r
    for r in $LITELLM_ROOTS; do
        [[ -d "$r" ]] || continue
        find "$r" -xdev -maxdepth 9 -type d -name 'litellm-*.dist-info' 2>/dev/null
    done | sort -u | while IFS= read -r d; do
        local v; v="$(awk -F': ' '$1=="Version"{print $2; exit}' "$d/METADATA" 2>/dev/null)"
        [[ -n "$v" ]] && printf '%s\t%s\n' "$v" "$d"
    done
}
# 1 affected by CVE-2026-40217, 2 below the later safe floor, 0 fine
judge() {
    local v="$1"
    if ! ver_lt "$v" 1.81.8 && ver_lt "$v" 1.83.11; then return 1; fi
    case "$v" in
        1.106.*) ver_lt "$v" 1.106.9 && return 2; return 0 ;;
        1.107.*) return 2 ;;
        1.108.*) ver_lt "$v" 1.108.6 && return 2; return 0 ;;
        1.109.*) ver_lt "$v" 1.109.1 && return 2; return 0 ;;
    esac
    ver_lt "$v" 1.106 && return 2
    return 0
}

cmd_check() {
    [[ $# -eq 0 ]] || die "check takes no options"
    local rc=0 n=0 v d s f
    step "Installed copies of LiteLLM"
    while IFS=$'\t' read -r v d; do
        [[ -n "$v" ]] || continue; n=$((n+1))
        judge "$v"; s=$?
        case $s in
            0) ok "litellm $v ($d)" ;;
            1) bad "litellm $v ($d): affected by $CVE, exploited; upgrade to at least 1.106.9, 1.108.6, or 1.109.1"; rc=1 ;;
            2) caution "litellm $v ($d): not affected by $CVE, but below the floor set by later admin-takeover advisories; upgrade to at least 1.106.9, 1.108.6, or 1.109.1"; rc=1 ;;
        esac
    done < <(find_copies)
    [[ $n -gt 0 ]] || na_exit "no installed copy of LiteLLM was found under $LITELLM_ROOTS (in Docker, run pip show litellm inside the container)"
    step "Master key"
    local any=0
    for f in $(for c in $LITELLM_CONFIGS; do [[ -d "$c" ]] && find "$c" -maxdepth 2 -type f \( -name '*.yaml' -o -name '*.yml' -o -name '.env' -o -name '*.env' \) 2>/dev/null || echo "$c"; done); do
        [[ -r "$f" ]] || continue; any=1
        if grep -qiE '(master_key|LITELLM_MASTER_KEY)["'\'' ]*[:=][[:space:]]*["'\'']?sk-1234\b' "$f"; then bad "$f: the master key is sk-1234, a key attackers spray; replace it and rotate the provider keys stored in the proxy"; rc=1
        elif grep -qiE 'master_key|LITELLM_MASTER_KEY' "$f"; then ok "$f sets a master key (make sure it is long and random)"; fi
    done
    [[ $any -eq 1 ]] || inf "no LiteLLM config file was read (set LITELLM_CONFIGS); with no master key at all, every caller counts as admin"
    echo; echo "===== Verdict ====="
    if [[ $rc -eq 1 ]]; then bad "Upgrade the proxy; until then block POST /guardrails/test_custom_code and keep the admin port off the internet"; else ok "Nothing to do"; fi
    return $rc
}

cmd_hunt() {
    [[ $# -eq 0 ]] || die "hunt takes no options"
    local f lf n any=0 found=0
    step "Requests to the guardrail test endpoint"
    for f in $LITELLM_LOGS; do
        for lf in $( [[ -d "$f" ]] && find "$f" -maxdepth 1 -type f || echo "$f" ); do
            [[ -r "$lf" ]] || continue; any=1
            n="$(read_log "$lf" | grep -c 'guardrails/test_custom_code')"
            if [[ "${n:-0}" -gt 0 ]]; then bad "$lf: $n request(s) to /guardrails/test_custom_code; attackers spray keys at this endpoint"; found=1; fi
        done
    done
    [[ $any -eq 1 ]] || { echo; echo "===== Verdict ====="; echo "[?] Could not check: no proxy or web server log was readable (set LITELLM_LOGS)."; return 2; }
    echo; echo "===== Verdict ====="
    if [[ $found -eq 1 ]]; then bad "Look at who sent these: a successful one runs commands as the proxy (root in the default image), which exposes stored provider and cloud keys"; return 1; fi
    ok "No requests to the guardrail test endpoint in the logs read"; return 0
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "LiteLLM proxy guardrail sandbox escape ($CVE)"
    case "$CMD" in
        check) cmd_check "$@" ;;
        hunt) cmd_hunt "$@" ;;
        *) die "Unknown command: ${CMD} (check|hunt|version)" ;;
    esac
}
main "$@"; exit
# Assisted-by: Claude Opus 5.5
