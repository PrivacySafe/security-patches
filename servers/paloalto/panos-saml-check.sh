#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: manual (needs the address of the firewall or Panorama and an API key)
# =============================================================================
# PAN-OS SAML signature flaw: remote check, content update, and hotfix  (v1)
# CVE-2026-0342 CVE-2026-0343
# PAN-OS can mishandle the signature on a SAML sign-in response: someone with
# no login can knock a firewall offline (repeated attempts reboot it into
# maintenance mode) or make it contact internal services. Palo Alto Networks
# reports exploit attempts against unpatched devices with no mitigations, and
# CISA added it to its KEV list on Dec. 10, 2026 (due Dec. 24, 2026 for U.S.
# federal civilian agencies). The same hotfixes fix CVE-2026-0343, which lets a
# logged-in administrator with network access run code as root.
#
# Affected: PA-Series and VM-Series firewalls and Panorama (virtual and
# M-Series) below the fixed hotfix for their release, but only with a SAML
# authentication profile that an active service uses: GlobalProtect portals
# (Clientless VPN included) and gateways, firewall or Panorama management
# sign-in, Captive Portal, or authentication policy rules. Cloud NGFW is not
# affected. Prisma Access is fixed by Palo Alto Networks on request.
#
# Fixed: 12.2.4-h5; 12.1.4-h16, 12.1.7-h16, 12.1.10-h7, 12.1.11-h1; 11.2.4-h26,
# 11.2.7-h26, 11.2.10-h20, 11.2.13-h7, 11.2.16-h4; 11.1.4-h41, 11.1.6-h43,
# 11.1.7-h15, 11.1.10-h39, 11.1.13-h19, 11.1.16-h8; 10.2.7-h42, 10.2.10-h46,
# 10.2.13-h30, 10.2.16-h15, 10.2.18-h16. Palo Alto Networks expected 11.2.4-h26,
# 11.2.13-h7, 11.1.4-h41, 11.1.7-h15, 10.2.7-h42, 10.2.13-h30, and 10.2.16-h15
# on Dec. 16, 2026; until then, move to a fixed build on the same branch.
#
# Usage:
#   panos-saml-check.sh check --host FW                 # read-only: build, content, SAML profiles, and where they are used
#   panos-saml-check.sh plan --host FW                  # read-only: every step for this device, in order
#   panos-saml-check.sh fix --host FW --content --yes   # download and install the latest Applications and Threats content
#   panos-saml-check.sh fix --host FW --hotfix --yes    # download and install the fixed hotfix for this build (no reboot)
#   panos-saml-check.sh version
#   panos-saml-check.sh --help
#
# It runs from any GNU/Linux or macOS host with curl and python3, against the
# XML API of a firewall or Panorama, over HTTPS with certificate checks on
# (--cacert FILE for a private CA). The API key is read from the file named by
# PANOS_API_KEY_FILE (default ~/.config/psf-security-patches/panos.key, readable
# by you only) or from PANOS_API_KEY, and is sent in a request header written
# to a private temporary file, never on the command line. check and plan need
# a key for a read-only administrator role with XML API configuration and
# operational access; fix needs one that may install software and content.
#
# fix --content installs the newest content, which carries Threat IDs 510056,
# 510059, and 510060 from version 9183-10399; enable them in a Vulnerability
# Protection profile on the rules that reach GlobalProtect, and on PAN-OS
# 12.2.4 and later enable PAN-OS Shield. They do not cover Captive Portal.
# fix --hotfix installs the hotfix and stops: reboot in a maintenance window
# (the device is offline while it restarts). For a pending build it names the
# fixed build on the same branch instead. If you cannot patch, move every
# service plan lists to a non-SAML authentication profile.
#
# Exit codes: check: 0 nothing to do, 1 affected, 2 could not check.
#
# Sources: Palo Alto Networks advisories for CVE-2026-0342 (Dec. 9, 2026,
# updated Dec. 11) and CVE-2026-0343; CISA KEV entry and BOD 26-04; CVE record;
# PAN-OS 12.2.4 and 12.2.5 known issues (PAN-341106); PAN-OS Shield
# documentation; PAN-OS XML API documentation.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/servers/paloalto/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="panos-saml-check.sh"
SCRIPT_VERSION="1.0.0"
SCRIPT_DATE="2026-12-14"
FIXED_BUILDS="12.2.4-h5 12.1.4-h16 12.1.7-h16 12.1.10-h7 12.1.11-h1 11.2.4-h26 11.2.7-h26 11.2.10-h20 11.2.13-h7 11.2.16-h4 11.1.4-h41 11.1.6-h43 11.1.7-h15 11.1.10-h39 11.1.13-h19 11.1.16-h8 10.2.7-h42 10.2.10-h46 10.2.13-h30 10.2.16-h15 10.2.18-h16"
PENDING_BUILDS="11.2.4-h26 11.2.13-h7 11.1.4-h41 11.1.7-h15 10.2.7-h42 10.2.13-h30 10.2.16-h15"
CONTENT_MIN="9183-10399"
KEY_FILE="${PANOS_API_KEY_FILE:-$HOME/.config/psf-security-patches/panos.key}"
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

HOST=""; CACERT=""; HDR=""
cleanup() { [[ -n "$HDR" && -f "$HDR" ]] && rm -f -- "$HDR"; return 0; }
trap cleanup EXIT

# ---------- versions ----------
# "11.1.16-h8" -> "11 1 16 8"; "11.1.16" -> "11 1 16 0"; anything else -> empty
vfields() { [[ "$1" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)(-h([0-9]+))?$ ]] && echo "${BASH_REMATCH[1]} ${BASH_REMATCH[2]} ${BASH_REMATCH[3]} ${BASH_REMATCH[5]:-0}"; }
# status of a build: "fixed", "affected TARGET", "pending TARGET ALT", "unknown"
judge_build() {
    local v="$1" a b c h f fa fb fc fh best="" top="" alt=""
    read -r a b c h <<<"$(vfields "$v")"
    [[ -n "${a:-}" ]] || { echo unknown; return; }
    for f in $FIXED_BUILDS; do
        read -r fa fb fc fh <<<"$(vfields "$f")"
        [[ "$fa.$fb" == "$a.$b" ]] || continue
        top="$f"                                   # the list is in order: the last one is the newest
        if [[ "$fc" -eq "$c" ]]; then best="$f"; [[ "$h" -ge "$fh" ]] && { echo fixed; return; }; fi
    done
    [[ -n "$top" ]] || { echo "affected unsupported"; return; }
    read -r fa fb fc fh <<<"$(vfields "$top")"
    if [[ -z "$best" ]]; then
        [[ "$c" -gt "$fc" ]] && { echo fixed; return; }  # a newer maintenance release than any listed fix
        # an unlisted maintenance release: the next fixed one up on the branch
        for f in $FIXED_BUILDS; do read -r fa fb fc fh <<<"$(vfields "$f")"; [[ "$fa.$fb" == "$a.$b" && "$fc" -gt "$c" ]] && { best="$f"; break; }; done
    fi
    for f in $FIXED_BUILDS; do [[ " $PENDING_BUILDS " == *" $f "* ]] && continue; read -r fa fb fc fh <<<"$(vfields "$f")"; [[ "$fa.$fb" == "$a.$b" && "$fc" -ge "$c" ]] && { alt="$f"; break; }; done
    if [[ " $PENDING_BUILDS " == *" $best "* ]]; then echo "pending $best ${alt:-none}"; else echo "affected ${best:-$top}"; fi
}
content_ok() { local a="${1%%-*}" b="${1##*-}" ma="${CONTENT_MIN%%-*}" mb="${CONTENT_MIN##*-}"; [[ "$a" =~ ^[0-9]+$ && "$b" =~ ^[0-9]+$ ]] || return 2; (( a > ma || (a == ma && b >= mb) )); }

# ---------- the XML API ----------
load_key() {
    local key="${PANOS_API_KEY:-}"
    if [[ -z "$key" ]]; then
        [[ -r "$KEY_FILE" ]] || die "No API key: put it in $KEY_FILE (chmod 600), or set PANOS_API_KEY_FILE or PANOS_API_KEY"
        local mode; mode="$(stat -c %a "$KEY_FILE" 2>/dev/null || stat -f %Lp "$KEY_FILE" 2>/dev/null)"
        [[ "$mode" =~ [0-7][0-7]0$ ]] || caution "$KEY_FILE can be read by other accounts (mode $mode): chmod 600 it"
        key="$(head -n1 "$KEY_FILE" | tr -d '\r\n')"
    fi
    [[ -n "$key" ]] || die "The API key is empty"
    [[ "$key" =~ ^[A-Za-z0-9+/=_-]+$ ]] || die "The API key has characters an API key does not have"
    HDR="$(mktemp "${TMPDIR:-/tmp}/psf-panos.XXXXXXXXXX")" || die "Could not make a temporary file"
    chmod 600 "$HDR"; printf 'X-PAN-KEY: %s\n' "$key" > "$HDR"
}
# api TYPE KEY=VALUE...: the response body, or exit 2
api() {
    local args=() kv out
    for kv in "$@"; do args+=(--data-urlencode "$kv"); done
    local tls=(); [[ -n "$CACERT" ]] && tls=(--cacert "$CACERT")
    out="$(curl -sS --fail --max-time 120 --proto '=https' "${tls[@]+"${tls[@]}"}" -H "@$HDR" "${args[@]}" "https://$HOST/api/" 2>&1)" || die "The API request to $HOST failed: $out"
    grep -q 'status="success"' <<<"$out" || die "$HOST refused the request: $(head -c 400 <<<"$out")"
    printf '%s' "$out"
}
op() { api type=op "cmd=$1"; }
# xml_get XPATH-LIKE: the text of the first element on a simple path (a/b/c) in the XML on stdin
xml_get() { python3 -I -c 'import sys, xml.etree.ElementTree as E
r = E.fromstring(sys.stdin.read()); e = r.find(".//" + sys.argv[1])
print((e.text or "").strip() if e is not None else "")' "$1"; }

# the SAML profiles in a configuration and every place one is used, as "profile<TAB>kind<TAB>where"
saml_usage() { python3 -I -c '
import sys, xml.etree.ElementTree as E
root = E.fromstring(sys.stdin.read())
parent = {c: p for p in root.iter() for c in p}
def path(e):
    out = []
    while e is not None:
        n = e.get("name"); out.append(e.tag + ("[" + n + "]" if n else "")); e = parent.get(e)
    return "/".join(reversed(out)).replace("response/result/", "")
saml = set()
for e in root.iter("entry"):
    m = e.find("method")
    if m is not None and m.find("saml-idp") is not None and parent.get(e) is not None and parent[e].tag == "authentication-profile":
        saml.add(e.get("name")); print("%s\tprofile\t%s" % (e.get("name"), path(e)))
objs = {}
for e in root.iter("entry"):
    if parent.get(e) is not None and parent[e].tag == "authentication-object":
        ap = e.find("authentication-profile")
        if ap is not None and (ap.text or "").strip() in saml: objs[e.get("name")] = ap.text.strip()
def kind(p):
    for k, w in (("global-protect-portal", "GlobalProtect portal"), ("global-protect-gateway", "GlobalProtect gateway"),
                 ("captive-portal", "Captive Portal"), ("authentication-object", "authentication enforcement object"),
                 ("mgt-config", "administrator account"), ("deviceconfig/system", "management sign-in"), ("panorama", "Panorama")):
        if k in p: return w
    return "other"
for e in root.iter("authentication-profile"):
    t = (e.text or "").strip()
    if t in saml and len(e) == 0:
        p = path(parent.get(e)); print("%s\t%s\t%s" % (t, kind(p), p))
for e in root.iter("authentication-enforcement"):
    t = (e.text or "").strip()
    if t in objs:
        r = parent.get(e); dis = r.find("disabled") if r is not None else None
        if dis is not None and (dis.text or "") == "yes": continue
        print("%s\tauthentication policy rule\t%s" % (objs[t], path(r)))
'; }

need_host() { [[ -n "$HOST" ]] || die "Give the firewall or Panorama with --host NAME"; }
parse_common() {
    REST=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --host) [[ $# -ge 2 ]] || die "--host needs a name"; HOST="$2"; shift 2 ;;
            --host=*) HOST="${1#--host=}"; shift ;;
            --cacert) [[ $# -ge 2 ]] || die "--cacert needs a file"; CACERT="$2"; shift 2 ;;
            --cacert=*) CACERT="${1#--cacert=}"; shift ;;
            *) REST+=("$1"); shift ;;
        esac
    done
    local re='^[][A-Za-z0-9.:_-]+$'
    [[ "$HOST" =~ $re ]] || die "--host: give a host name or address"
    [[ -z "$CACERT" || -r "$CACERT" ]] || die "--cacert: cannot read $CACERT"
    have curl || die "curl is needed"; have python3 || die "python3 is needed"
}

# reads the device and sets SW, MODEL, CONTENT, STATUS, USES (one line each)
read_device() {
    local info cfg
    info="$(op '<show><system><info></info></system></show>')" || exit 2
    SW="$(xml_get sw-version <<<"$info")"; MODEL="$(xml_get model <<<"$info")"; CONTENT="$(xml_get app-version <<<"$info")"
    UPTIME="$(xml_get uptime <<<"$info")"
    STATUS="$(judge_build "$SW")"
    cfg="$(api type=op 'cmd=<show><config><merged></merged></config></show>' 2>/dev/null)" || cfg=""
    [[ -n "$cfg" ]] || cfg="$(op '<show><config><running></running></config></show>')" || exit 2
    USES="$(saml_usage <<<"$cfg")" || die "Could not read the configuration of $HOST"
}

report() {
    local rc=0 t alt name kind where nuse=0
    inf "$HOST: $MODEL, PAN-OS $SW, content ${CONTENT:-unknown}, up ${UPTIME:-unknown}"
    step "Build"
    case "$STATUS" in
        fixed) ok "PAN-OS $SW: fixed for CVE-2026-0342 and CVE-2026-0343" ;;
        "affected unsupported") bad "PAN-OS $SW: no fixed build on this release: move to a supported fixed release"; rc=1 ;;
        affected\ *) bad "PAN-OS $SW: affected; install ${STATUS#affected } (fix --hotfix) or later"; rc=1 ;;
        pending\ *) read -r _ t alt <<<"$STATUS"; bad "PAN-OS $SW: its fix, $t, was expected on Dec. 16, 2026; move now to ${alt/none/a fixed build on this branch} or later, or switch away from SAML"; rc=1 ;;
        *) caution "Could not read the PAN-OS version ($SW)"; rc=2 ;;
    esac
    step "SAML authentication profiles and where they are used"
    local profiles=0
    while IFS=$'\t' read -r name kind where; do
        [[ -n "$name" ]] || continue
        if [[ "$kind" == profile ]]; then profiles=$((profiles+1)); inf "SAML profile $name ($where)"; continue; fi
        [[ "$kind" == "authentication enforcement object" ]] && continue
        nuse=$((nuse+1))
        if [[ "$STATUS" == fixed ]]; then inf "$kind uses SAML profile $name: $where"
        else bad "$kind uses SAML profile $name: $where"; rc=1; fi
    done <<<"$USES"
    if [[ $profiles -eq 0 ]]; then ok "No SAML authentication profile: not exposed to CVE-2026-0342 (CVE-2026-0343 still needs the hotfix)"
    elif [[ $nuse -eq 0 ]]; then ok "SAML profiles exist but no service uses one: not exposed to CVE-2026-0342 (a saved profile alone does not count)"; fi
    step "Threat Prevention content"
    if content_ok "$CONTENT"; then ok "Content $CONTENT carries Threat IDs 510056, 510059, and 510060: make sure a Vulnerability Protection profile blocks them on the rules that reach GlobalProtect"
    else caution "Content ${CONTENT:-unknown} is older than $CONTENT_MIN: run fix --content (needs a Threat Prevention subscription)"; [[ $rc -eq 0 ]] && rc=1; fi
    case "$SW" in
        12.2.4*|12.2.5*) inf "On $SW, Frontier Virtual Patching can break GlobalProtect SAML sign-in (PAN-341106); Palo Alto Networks says to keep profiles with it off the rules for GlobalProtect traffic, which also removes its protection there. Enable PAN-OS Shield" ;;
        12.2.*) inf "Enable PAN-OS Shield for GlobalProtect" ;;
    esac
    [[ "$STATUS" == fixed ]] || inf "Repeated attempts can reboot the device into maintenance mode: an unexplained restart (uptime above) is worth a look in the system log"
    return $rc
}

cmd_check() {
    parse_common "$@"; [[ ${#REST[@]} -eq 0 ]] || die "check takes only --host and --cacert"
    need_host; load_key; read_device
    local rc; report; rc=$?
    echo; echo "===== Verdict ====="
    case $rc in 0) ok "Nothing to do" ;; 1) bad "Install the hotfix; until then use plan for the steps" ;; *) caution "Could not check everything" ;; esac
    return $rc
}

cmd_plan() {
    parse_common "$@"; [[ ${#REST[@]} -eq 0 ]] || die "plan takes only --host and --cacert"
    need_host; load_key; read_device
    local n=1 t alt name kind where
    step "Plan for $HOST (PAN-OS $SW)"
    case "$STATUS" in
        fixed) echo "  $n. Nothing to install: $SW is fixed." ;;
        affected\ unsupported) echo "  $n. Upgrade to a supported release with a fixed build; then install its fixed hotfix." ;;
        affected\ *) echo "  $n. $SCRIPT_NAME fix --host $HOST --hotfix --yes   (installs ${STATUS#affected }; then reboot in a maintenance window)" ;;
        pending\ *) read -r _ t alt <<<"$STATUS"; echo "  $n. $t was expected on Dec. 16, 2026. Now: upgrade to ${alt/none/a fixed build on this branch} or later in a maintenance window, or wait for $t and use fix --hotfix." ;;
    esac; n=$((n+1))
    content_ok "$CONTENT" || { echo "  $n. $SCRIPT_NAME fix --host $HOST --content --yes"; n=$((n+1)); }
    echo "  $n. In a Vulnerability Protection profile, set Threat IDs 510056, 510059, and 510060 to block, and apply it to the security rules for traffic to GlobalProtect portals and gateways."; n=$((n+1))
    [[ "$SW" == 12.2.* ]] && { echo "  $n. Enable PAN-OS Shield."; n=$((n+1)); }
    if [[ "$STATUS" != fixed ]]; then
        while IFS=$'\t' read -r name kind where; do
            [[ -n "$name" && "$kind" != profile && "$kind" != "authentication enforcement object" ]] || continue
            case "$kind" in
                "Captive Portal") echo "  $n. Captive Portal uses $name and the Threat IDs do not cover it: switch it to a non-SAML profile now, or patch first ($where)." ;;
                "management sign-in"|"administrator account"|Panorama) echo "  $n. $kind uses $name: allow management only from trusted internal addresses, and switch to a non-SAML profile until patched ($where)." ;;
                *) echo "  $n. If you cannot patch at once, switch the $kind to a non-SAML profile ($where)." ;;
            esac; n=$((n+1))
        done <<<"$USES"
        echo "  $n. Commit, then run check again."
    fi
    return 0
}

# job ID: wait for an asynchronous job to finish; 0 if it succeeded
wait_job() {
    local id="$1" i out st res
    for ((i = 0; i < 360; i++)); do
        out="$(op "<show><jobs><id>$id</id></jobs></show>")"
        st="$(xml_get job/status <<<"$out")"; res="$(xml_get job/result <<<"$out")"
        [[ "$st" == FIN ]] && { [[ "$res" == OK ]] && return 0; caution "Job $id ended with $res: $(xml_get job/details <<<"$out" | head -c 300)"; return 1; }
        sleep 10
    done
    caution "Job $id is still running after an hour: watch it on the device"; return 1
}
job_of() { local id; id="$(xml_get job <<<"$1")"; [[ "$id" =~ ^[0-9]+$ ]] || die "The device did not return a job: $(head -c 300 <<<"$1")"; echo "$id"; }

cmd_fix() {
    parse_common "$@"
    local content=0 hotfix=0 yes=0 a
    for a in "${REST[@]+"${REST[@]}"}"; do case "$a" in --content) content=1 ;; --hotfix) hotfix=1 ;; --yes) yes=1 ;; --dry-run) ;; *) die "fix takes --content, --hotfix, --yes, --host, and --cacert" ;; esac; done
    [[ $content -eq 1 || $hotfix -eq 1 ]] || die "fix needs --content, --hotfix, or both"
    need_host; load_key; read_device
    local target="" id
    if [[ $hotfix -eq 1 ]]; then
        case "$STATUS" in
            fixed) ok "PAN-OS $SW is already fixed: no hotfix to install"; hotfix=0 ;;
            affected\ unsupported) die "PAN-OS $SW has no fixed build on its release: upgrade to a supported release first" ;;
            pending\ *) die "The fix for $SW was expected on Dec. 16, 2026 and may not be published yet; see plan for the fixed build on this branch" ;;
            affected\ *) target="${STATUS#affected }" ;;
            *) die "Could not read the PAN-OS version" ;;
        esac
    fi
    if [[ $yes -ne 1 ]]; then
        [[ $content -eq 1 ]] && inf "Would download and install the latest Applications and Threats content on $HOST"
        [[ -n "$target" ]] && inf "Would download and install PAN-OS $target on $HOST (no reboot)"
        inf "Nothing was changed: add --yes to do it"; return 0
    fi
    if [[ $content -eq 1 ]]; then
        step "Content update"
        id="$(job_of "$(op '<request><content><upgrade><download><latest/></download></upgrade></content></request>')")" || exit 2
        wait_job "$id" || die "The content download failed"
        id="$(job_of "$(op '<request><content><upgrade><install><version>latest</version></install></upgrade></content></request>')")" || exit 2
        wait_job "$id" || die "The content install failed"
        ok "Content installed: $(xml_get app-version <<<"$(op '<show><system><info></info></system></show>')")"
    fi
    if [[ -n "$target" ]]; then
        step "PAN-OS $target"
        op '<request><system><software><check></check></software></system></request>' >/dev/null
        id="$(job_of "$(op "<request><system><software><download><version>$target</version></download></software></system></request>")")" || exit 2
        wait_job "$id" || die "The download of $target failed (on an HA pair or with a base image missing, install from the web interface)"
        id="$(job_of "$(op "<request><system><software><install><version>$target</version></install></software></system></request>")")" || exit 2
        wait_job "$id" || die "The install of $target failed"
        ok "PAN-OS $target is installed and takes effect at the next reboot"
        inf "Reboot in a maintenance window (Device, Setup, Operations, Reboot Device, or: request restart system), then run check again"
    fi
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} from $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "PAN-OS SAML signature flaw (CVE-2026-0342) and administrator code execution (CVE-2026-0343)"
    case "$CMD" in
        check) cmd_check "$@" ;;
        plan) cmd_plan "$@" ;;
        fix) [[ " $* " == *" --yes "* ]] && psf_refuse_change "fix"; cmd_fix "$@" ;;
        *) die "Unknown command: ${CMD} (check|plan|fix|version)" ;;
    esac
}
main "$@"; exit
# Assisted-by: Claude Opus 5.5
