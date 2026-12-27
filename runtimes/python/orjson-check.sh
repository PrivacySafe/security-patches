#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# Python orjson field mix-up and memory corruption: check, switch, and update  (v1)
# CVE-2026-111182 CVE-2026-111186 CVE-2026-111189 CVE-2026-120505 CVE-2026-120506
# orjson, a fast JSON library for Python, has five flaws and no upstream fix.
# Reading JSON, loads() can put a value under the wrong key, even across
# requests in the same process, so an app can verify a token's signature and
# still read the wrong access level (CVE-2026-111182, 2.0.10 through 3.13.0).
# Writing JSON, dumps() can corrupt memory with nested arrays, NumPy arrays,
# and, in 3.12.0 and 3.13.0, mixed lists or tuples of strings and numbers, to
# a crash, a data leak, or code execution (CVE-2026-120505, CVE-2026-120506,
# CVE-2026-111186). Passing a released memoryview to loads() can expose
# another request's data (CVE-2026-111189, 3.5.0 through 3.13.0). Trail of
# Bits published working code for the field mix-up; no attacks were reported
# as of Dec. 13, 2026, and none of the five is on CISA's KEV list.
#
# Fixed: no orjson release. Trail of Bits maintains meteorjson, a fork with the
# orjson 3.13 API and the fixes, with security support until May 31, 2027.
# Home Assistant Core and Supervisor 2026.12.2 switched to it; Music
# Assistant 2.10.16 (beta 2.11.0rc6), ESPHome Device Builder 2026.11.3 (beta
# 2026.12.0b3), and the ESPHome Desktop App 1.4.0 have their own updates.
# Devices running ESPHome firmware are not affected. meteorjson 3.13.0 has two
# advisories of its own (memory held by temporary dataclasses on CPython 3.12
# and later, and a crash on a time zone offset error), fixed on its main
# branch on Dec. 11, 2026 but in no release as of Dec. 13.
#
# Usage:
#   orjson-check.sh check                 # read-only: every orjson, meteorjson, Home Assistant, Music Assistant, ESPHome
#   orjson-check.sh check --root DIR      # look only under DIR (repeat for more)
#   orjson-check.sh mitigate --venv DIR [--remove-orjson] [--dry-run]   # meteorjson in one Python environment
#   orjson-check.sh rollback --venv DIR [--dry-run]                     # put that environment back
#   orjson-check.sh update-ha [--dry-run] # Home Assistant OS or Supervised: update Supervisor and Core
#   orjson-check.sh version
#   orjson-check.sh --help
#
# mitigate installs "meteorjson[orjson]" with the environment's own pip. Trail
# of Bits says that extra makes existing orjson imports, dependencies' own
# included, use meteorjson; mitigate then imports orjson in that environment
# and reports which library answered. If orjson still answers, change the
# app's imports to meteorjson (or Python's built-in json) yourself. With
# --remove-orjson it also uninstalls orjson. The environment's package list
# before the change is kept in the backup folder; rollback removes meteorjson
# and puts back the orjson version that was there. Run your app's tests after
# either. Do not downgrade orjson: no older release is fixed.
#
# Until you switch: validate input before dumps(), keep nesting below 200
# levels, check NumPy array sizes and values, never pass a released
# memoryview to loads(), and run the app with the least privileges you can.
#
# Exit codes: check: 0 nothing to do, 1 affected, 2 could not check. No
# orjson and none of the products above: not applicable, exit 0.
#
# Environment: ORJSON_ROOTS (where to look, default "/usr /opt /srv /home
# /root /var/lib /config"), PSF_BACKUP_DIR.
#
# Sources: Trail of Bits and OpenAI (Dec. 10, 2026, updated Dec. 11); CERT/CC
# VU#691395 and its CSAF advisory; CVE records for all five IDs; PyPI release
# histories for orjson, meteorjson, and jiter; meteorjson advisories
# GHSA-qqhf-38q8-r27p and GHSA-qrww-563p-hxwh; Home Assistant, Nabu Casa,
# Music Assistant, and ESPHome announcements (Dec. 10 and 11, 2026).
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/runtimes/python/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="orjson-check.sh"
SCRIPT_VERSION="1.0.0"
SCRIPT_DATE="2026-12-14"
ROOTS="${ORJSON_ROOTS:-/usr /opt /srv /home /root /var/lib /config}"
BACKUP_DIR="${PSF_BACKUP_DIR:-/var/backups/psf-security-patches/orjson}"
HA_FIXED="2026.12.2"; MA_FIXED="2.10.16"; MA_BETA_FIXED="2.11.0rc6"; ESPHOME_FIXED="2026.11.3"; ESPHOME_BETA_FIXED="2026.12.0b3"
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
# a < b in PEP 440 order for the forms used here: 2026.12.0b3, 2.11.0rc6, 3.13.0
pep_key() { local v="$1"; v="$(sed -E 's/(a|b|rc)([0-9]+)$/~\1\2/' <<<"$v")"; echo "$v"; }
ver_lt()  { local a b; a="$(pep_key "$1")"; b="$(pep_key "$2")"; [[ "$a" != "$b" ]] && [[ "$(printf '%s\n%s\n' "$a" "$b" | sort -V | head -n1)" == "$a" ]]; }
is_root() { [[ "${EUID:-$(id -u)}" -eq 0 ]]; }

# installed distributions as "name<TAB>version<TAB>dist-info path", for NAME (a glob on the normalized name)
find_dists() {
    local name="$1" r d base n v
    for r in $ROOTS; do
        [[ -d "$r" ]] || continue
        find "$r" -xdev -maxdepth 9 -type d -iname "${name}-*.dist-info" 2>/dev/null
    done | sort -u | while IFS= read -r d; do
        base="${d##*/}"; base="${base%.dist-info}"
        n="${base%-*}"; v="${base##*-}"
        [[ -r "$d/METADATA" ]] && v="$(sed -n 's/^Version: //p' "$d/METADATA" | head -n1 | tr -d '\r')"
        printf '%s\t%s\t%s\n' "$n" "$v" "$d"
    done
}
# packages in the same site-packages that require orjson
required_by() {
    local site="${1%/*}" m out=()
    for m in "$site"/*.dist-info/METADATA; do
        [[ -r "$m" ]] || continue
        grep -qiE '^Requires-Dist: *orjson([^a-z0-9_-]|$)' "$m" 2>/dev/null || continue
        m="${m%/METADATA}"; m="${m##*/}"; out+=("${m%.dist-info}")
    done
    (IFS=', '; echo "${out[*]-}")
}
# 0 fixed, 1 affected: VER, stable fix, beta fix (a beta of the next release below the beta fix is affected)
judge_release() {
    local v="$1" fix="$2" beta="$3"
    if [[ "$v" =~ (a|b|rc)[0-9]+$ ]]; then ver_lt "$v" "$beta" && return 1; return 0; fi
    ver_lt "$v" "$fix" && return 1; return 0
}

cmd_check() {
    local rc=0 n=0 name v d rb a
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --root) [[ $# -ge 2 ]] || die "--root needs a folder"; a+="${a:+ }$2"; shift 2 ;;
            --root=*) a+="${a:+ }${1#--root=}"; shift ;;
            *) die "check takes only --root DIR" ;;
        esac
    done
    [[ -n "${a:-}" ]] && ROOTS="$a"

    step "orjson installs under $ROOTS"
    while IFS=$'\t' read -r name v d; do
        [[ -n "$v" ]] || continue; n=$((n+1)); rb="$(required_by "$d")"
        if compgen -G "${d%/*}/meteorjson_orjson-*.dist-info" >/dev/null; then
            ok "orjson $v (${d%/*}): installed, but meteorjson-orjson sends every import of orjson here to meteorjson; check again after updates${rb:+; required by: $rb}"
            continue
        elif ver_lt 3.13.0 "$v"; then
            caution "orjson $v (${d%/*}): newer than every version the CVEs list; check its release notes for these fixes before you keep it${rb:+; required by: $rb}"
        elif ver_lt "$v" 2.0.10; then
            caution "orjson $v (${d%/*}): older than the versions the CVEs list, but unmaintained and no safer: switch to meteorjson or json${rb:+; required by: $rb}"
        else
            bad "orjson $v (${d%/*}): affected by CVE-2026-111182 and, by version, the other four; no fixed release exists${rb:+; required by: $rb}: run mitigate --venv for this environment, or change the app to meteorjson or json"
        fi
        rc=1
    done < <(find_dists orjson | grep -v -i $'^meteorjson')
    [[ $n -gt 0 ]] || ok "No orjson found"

    step "meteorjson"
    local m=0
    while IFS=$'\t' read -r name v d; do
        [[ -n "$v" ]] || continue; m=$((m+1))
        if [[ "$v" == 3.13.0 ]]; then caution "meteorjson $v (${d%/*}): fixes the orjson flaws; its own advisories GHSA-qqhf-38q8-r27p and GHSA-qrww-563p-hxwh are fixed on its main branch but in no release as of Dec. 13, 2026: update when a newer release appears"
        else inf "meteorjson $v (${d%/*})"; fi
    done < <(find_dists meteorjson)
    [[ $m -gt 0 ]] || inf "No meteorjson found"

    step "Home Assistant, Music Assistant, and ESPHome"
    local p=0
    while IFS=$'\t' read -r name v d; do
        [[ -n "$v" ]] || continue; p=$((p+1))
        if judge_release "$v" "$HA_FIXED" "$HA_FIXED"; then ok "Home Assistant Core $v (${d%/*}): uses meteorjson"
        else bad "Home Assistant Core $v (${d%/*}): update to $HA_FIXED or later (update-ha, or pip in this environment)"; rc=1; fi
    done < <(find_dists homeassistant)
    while IFS=$'\t' read -r name v d; do
        [[ -n "$v" ]] || continue; p=$((p+1))
        if judge_release "$v" "$MA_FIXED" "$MA_BETA_FIXED"; then ok "Music Assistant $v (${d%/*})"
        else bad "Music Assistant $v (${d%/*}): update to $MA_FIXED (beta $MA_BETA_FIXED)"; rc=1; fi
    done < <(find_dists music_assistant)
    while IFS=$'\t' read -r name v d; do
        [[ -n "$v" ]] || continue; p=$((p+1))
        if judge_release "$v" "$ESPHOME_FIXED" "$ESPHOME_BETA_FIXED"; then ok "ESPHome Device Builder $v (${d%/*})"
        else bad "ESPHome Device Builder $v (${d%/*}): update to $ESPHOME_FIXED (beta $ESPHOME_BETA_FIXED); devices running ESPHome firmware need no update"; rc=1; fi
    done < <(find_dists esphome)
    if have ha; then
        local hv; hv="$(ha core info --raw-json 2>/dev/null | grep -oE '"version": *"[^"]+"' | head -n1 | grep -oE '[0-9][0-9a-z.]+')"
        if [[ -n "$hv" ]]; then p=$((p+1))
            if judge_release "$hv" "$HA_FIXED" "$HA_FIXED"; then ok "Home Assistant Core $hv (ha CLI)"; else bad "Home Assistant Core $hv (ha CLI): run update-ha"; rc=1; fi
        fi
    fi
    local eng img id lbl
    for eng in docker podman; do
        have "$eng" || continue
        while IFS=$'\t' read -r id img; do
            [[ -n "$id" ]] || continue
            case "$img" in *home-assistant/home-assistant*|*homeassistant/home-assistant*|*music-assistant*|*esphome/esphome*) ;; *) continue ;; esac
            p=$((p+1))
            lbl="$("$eng" inspect -f '{{index .Config.Labels "org.opencontainers.image.version"}}' "$id" 2>/dev/null)"
            [[ "$lbl" == "<no value>" ]] && lbl=""
            case "$img" in
                *home-assistant*) if [[ -n "$lbl" ]] && judge_release "$lbl" "$HA_FIXED" "$HA_FIXED"; then ok "$eng container $id ($img): Home Assistant $lbl"
                                  else bad "$eng container $id ($img): Home Assistant ${lbl:-version unknown}: pull $HA_FIXED or later and recreate the container"; rc=1; fi ;;
                *music-assistant*) inf "$eng container $id ($img) ${lbl:+$lbl}: make sure it is $MA_FIXED or later" ;;
                *esphome*) if [[ -n "$lbl" ]] && judge_release "$lbl" "$ESPHOME_FIXED" "$ESPHOME_BETA_FIXED"; then ok "$eng container $id ($img): ESPHome $lbl"
                           else bad "$eng container $id ($img): ESPHome ${lbl:-version unknown}: pull $ESPHOME_FIXED or later and recreate it"; rc=1; fi ;;
            esac
        done < <("$eng" ps --format '{{.ID}}\t{{.Image}}' 2>/dev/null)
    done
    [[ $p -gt 0 ]] || inf "None found"

    [[ $n -gt 0 || $m -gt 0 || $p -gt 0 ]] || na_exit "no orjson, meteorjson, Home Assistant, Music Assistant, or ESPHome was found under $ROOTS"
    echo; echo "===== Verdict ====="
    if [[ $rc -eq 1 ]]; then bad "Update the products above, and move your own apps off orjson (mitigate --venv DIR, or meteorjson or json in the code)"; else ok "Nothing to do"; fi
    return $rc
}

venv_python() {
    local dir="$1" py
    for py in "$dir/bin/python3" "$dir/bin/python"; do [[ -x "$py" ]] && { echo "$py"; return 0; }; done
    die "$dir has no bin/python3: give the folder of a Python virtual environment"
}
venv_state() { local d; d="$(cd "$1" && pwd -P)"; echo "$BACKUP_DIR/$(echo "$d" | sed 's#^/##; s#/#_#g')"; }
# which library answers "import orjson" in this environment: meteorjson, orjson, or none
who_answers() {
    "$1" -I -c 'import sys
try:
    import orjson
except Exception:
    print("none"); sys.exit()
try:
    import meteorjson
    if orjson is meteorjson or getattr(orjson, "dumps", None) is getattr(meteorjson, "dumps", 0):
        print("meteorjson"); sys.exit()
except Exception:
    pass
f = getattr(orjson, "__file__", "") or ""
try:
    import importlib.metadata as md
    for d in md.distributions():
        if (d.metadata.get("Name") or "").lower().startswith("meteorjson"):
            for p in d.files or []:
                if f and str(d.locate_file(p)) == f:
                    print("meteorjson"); sys.exit()
except Exception:
    pass
print("meteorjson" if "meteorjson" in f.lower() else "orjson")' 2>/dev/null || echo none
}

cmd_mitigate() {
    local dir="" dry=0 rm_orjson=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --venv) [[ $# -ge 2 ]] || die "--venv needs a folder"; dir="$2"; shift 2 ;;
            --venv=*) dir="${1#--venv=}"; shift ;;
            --dry-run) dry=1; shift ;;
            --remove-orjson) rm_orjson=1; shift ;;
            *) die "mitigate takes --venv DIR, --remove-orjson, and --dry-run" ;;
        esac
    done
    [[ -n "$dir" ]] || die "mitigate needs --venv DIR: the Python environment your app runs in"
    local py st before after
    py="$(venv_python "$dir")"; st="$(venv_state "$dir")"
    "$py" -I -m pip --version >/dev/null 2>&1 || die "$py has no pip"
    before="$(who_answers "$py")"
    inf "$dir: import orjson is answered by: $before"
    if [[ $dry -eq 1 ]]; then
        inf "Dry run: would keep the package list in $st and run: $py -m pip install 'meteorjson[orjson]'"
        [[ $rm_orjson -eq 1 ]] && inf "Dry run: would then run: $py -m pip uninstall -y orjson"
        return 0
    fi
    mkdir -p "$st" && chmod 700 "$st" || die "Could not create $st"
    "$py" -I -m pip freeze --all > "$st/freeze-before.txt" 2>/dev/null || die "pip freeze failed"
    "$py" -I -m pip install 'meteorjson[orjson]' || die "pip could not install meteorjson; nothing else was changed (package list kept in $st)"
    if [[ $rm_orjson -eq 1 ]]; then "$py" -I -m pip uninstall -y orjson || caution "pip could not uninstall orjson"; fi
    after="$(who_answers "$py")"
    case "$after" in
        meteorjson) ok "$dir: import orjson now loads meteorjson" ;;
        none) if [[ $rm_orjson -eq 1 ]]; then caution "$dir: import orjson now fails: change the app's imports to meteorjson, or run rollback"; return 1
              else caution "$dir: import orjson fails: check the environment"; return 1; fi ;;
        *) caution "$dir: import orjson still loads orjson: change the app's imports to meteorjson (or json), or run again with --remove-orjson"; return 1 ;;
    esac
    inf "Run the app's tests. Undo with: $SCRIPT_NAME rollback --venv $dir"
}

cmd_rollback() {
    local dir="" dry=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --venv) [[ $# -ge 2 ]] || die "--venv needs a folder"; dir="$2"; shift 2 ;;
            --venv=*) dir="${1#--venv=}"; shift ;;
            --dry-run) dry=1; shift ;;
            *) die "rollback takes --venv DIR and --dry-run" ;;
        esac
    done
    [[ -n "$dir" ]] || die "rollback needs --venv DIR"
    local py st old had_meteor
    py="$(venv_python "$dir")"; st="$(venv_state "$dir")"
    [[ -r "$st/freeze-before.txt" ]] || { caution "No saved package list for $dir in $st: nothing to roll back"; return 2; }
    old="$(grep -iE '^orjson==' "$st/freeze-before.txt" | head -n1)"
    had_meteor="$(grep -ciE '^meteorjson==' "$st/freeze-before.txt")"
    if [[ $dry -eq 1 ]]; then
        [[ "$had_meteor" -eq 0 ]] && inf "Dry run: would uninstall meteorjson and meteorjson-orjson"
        [[ -n "$old" ]] && inf "Dry run: would install $old"
        return 0
    fi
    if [[ "$had_meteor" -eq 0 ]]; then
        local rmv=(meteorjson)
        grep -qiE '^meteorjson[-_]orjson==' "$st/freeze-before.txt" || rmv+=(meteorjson-orjson)
        "$py" -I -m pip uninstall -y "${rmv[@]}" || caution "pip could not uninstall ${rmv[*]}"
    fi
    if [[ -n "$old" ]]; then "$py" -I -m pip install "$old" || { caution "pip could not install $old"; return 1; }; fi
    mv "$st/freeze-before.txt" "$st/freeze-before.$(date -u +%Y%m%dT%H%M%SZ).done"
    ok "$dir: back to the packages it had (import orjson: $(who_answers "$py"))"
}

cmd_update_ha() {
    local dry=0 a
    for a in "$@"; do case "$a" in --dry-run) dry=1 ;; *) die "update-ha takes --dry-run" ;; esac; done
    if have ha; then
        if [[ $dry -eq 1 ]]; then inf "Dry run: would run: ha supervisor update, then ha core update"; return 0; fi
        ha supervisor update || caution "ha supervisor update failed or there was nothing to update"
        ha core update || die "ha core update failed"
        ok "Home Assistant updated. Update Music Assistant and ESPHome from Settings, Add-ons as well"
        return 0
    fi
    local name v d found=0
    while IFS=$'\t' read -r name v d; do
        [[ -n "$v" ]] || continue; found=1
        local venv="${d%/lib/*}"
        if [[ -x "$venv/bin/python3" ]]; then
            if [[ $dry -eq 1 ]]; then inf "Dry run: would run: $venv/bin/python3 -m pip install --upgrade 'homeassistant>=$HA_FIXED' (as the account that owns $venv)"
            else
                is_root && caution "Running pip as root in $venv: files it writes will belong to root; run update-ha as the account that owns the environment instead"
                "$venv/bin/python3" -I -m pip install --upgrade "homeassistant>=$HA_FIXED" || die "pip failed in $venv"
                ok "$venv: Home Assistant Core updated; restart it"
            fi
        fi
    done < <(find_dists homeassistant)
    [[ $found -eq 1 ]] || inf "For Home Assistant Container: docker pull ghcr.io/home-assistant/home-assistant:stable, then recreate the container (for example docker compose up -d)"
}

# ---------- one change at a time ----------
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
    is_root || lk_dir="${STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/psf-security-patches/${SCRIPT_NAME%.sh}}"
    { mkdir -p "$lk_dir" && [[ -w "$lk_dir" ]]; } 2>/dev/null || return 0
    if [[ "${_PSF_FMT:-}" == jsonl ]]; then
        { exec {lk_rc}>>"$lk_dir/.lock" && flock -w "${PSF_LOCK_WAIT:-30}" "$lk_rc"; } 2>/dev/null || die "another run of ${SCRIPT_NAME} that changes this host is still in progress (lock: $lk_dir/.lock)"
        PSF_LOCK_HELD=1; return 0
    fi
    lk_rc=0; PSF_LOCK_HELD=1 flock -o -E 99 -w "${PSF_LOCK_WAIT:-30}" "$lk_dir/.lock" "${BASH:-bash}" "$0" "$@" || lk_rc=$?
    [[ $lk_rc -eq 99 ]] && die "another run of ${SCRIPT_NAME} that changes this host is still in progress after ${PSF_LOCK_WAIT:-30} seconds (lock: $lk_dir/.lock)"
    exit "$lk_rc"
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    is_root || BACKUP_DIR="${PSF_BACKUP_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/psf-security-patches/orjson}"
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "Python orjson (CVE-2026-111182, CVE-2026-111186, CVE-2026-111189, CVE-2026-120505, CVE-2026-120506)"
    case "$CMD" in
        check) cmd_check "$@" ;;
        mitigate) cmd_mitigate "$@" ;;
        rollback) cmd_rollback "$@" ;;
        update-ha) cmd_update_ha "$@" ;;
        *) die "Unknown command: ${CMD} (check|mitigate|rollback|update-ha|version)" ;;
    esac
}
lock_for_change "mitigate rollback update-ha" "$@"
main "$@"; exit
# Assisted-by: Claude Opus 5.5
