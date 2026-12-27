#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: manual (needs the SSH address of the router)
# =============================================================================
# MediaTek mt_wifi access point driver flaws: router check and mitigation  (v1)
# No CVE for the new issues; related: CVE-2025-20674 CVE-2024-20137 CVE-2023-32831
# mt_wifi is MediaTek's proprietary Wi-Fi access point driver, shipped in the
# stock firmware of routers from GL.iNet, ASUS, Xiaomi, TP-Link, Cudy, and
# others. Unlike the FLOSS mt76 driver that OpenWrt uses, it runs Wi-Fi
# authentication inside the kernel. On Dec. 12, 2026, researcher Mohammed
# al-Ramadany published, without prior coordination, flaws found over the air
# against a GL.iNet GL-MT6000 on firmware 4.11.4 (mt_wifi 7.6.7.1), with
# proof-of-concept code for most of them. A nearby device that does not know
# the password can join WPA2 and WPA3 networks; a captured WPA3 login can be
# decrypted passively; clients can be disconnected despite protected
# management frames; the router can be crashed before authentication; and
# unencrypted frames from an unauthenticated device reached the wired network
# in testing. Turning off WPS or OWE does not prevent these. 47 further issues
# came from fuzzing, 17 of them memory-safety bugs. No CVE IDs were assigned to
# the new issues and no attacks were reported as of Dec. 14, 2026; an attacker
# must be within Wi-Fi range.
#
# Fixed: none of the firmware images the researcher examined fixes the most
# serious issues, and some fixes in MediaTek's own source (7.6.7.3, 8.3.1.2)
# never reached vendor firmware. The researcher's advice: install vendor
# updates when they arrive, and move to OpenWrt and its mt76 driver.
#
# Usage:
#   mt-wifi-check.sh check --router root@192.168.8.1     # read-only, over SSH
#   mt-wifi-check.sh check                               # read-only, run on the router itself
#   mt-wifi-check.sh mitigate --router R --disable-wifi [--yes]   # turn off the radios mt_wifi drives
#   mt-wifi-check.sh mitigate --router R --hide-ssid [--yes]      # stop broadcasting network names (partial)
#   mt-wifi-check.sh rollback --router R [--yes]                  # put the Wi-Fi settings back
#   mt-wifi-check.sh version
#   mt-wifi-check.sh --help
#
# check reads the model and firmware, which driver runs each radio (mt_wifi or
# mt76), each network's security, whether its name is broadcast, WPS, and
# whether Wi-Fi shares a bridge with the wired LAN. It only reads, and it runs
# only BusyBox commands on the router, which needs no bash.
#
# mitigate works on routers configured with uci (OpenWrt-based firmware such
# as GL.iNet's); for other stock firmware it prints the settings to change in
# the router's web interface. --disable-wifi is the only change that removes
# the exposure: use wired connections, or a separate access point running
# OpenWrt with mt76, until a fix or OpenWrt is installed. --hide-ssid is
# partial: the researcher's first bypass needs a network with a visible name,
# but a hidden name can be learned from clients' probe requests and the other
# issues remain; we have not tested it. Every change first saves
# /etc/config/wireless on the router and on this computer. Without --yes it
# only shows what it would do. Run it over a wired connection: turning Wi-Fi
# off ends a session that uses it.
#
# Exit codes: check: 0 nothing found, 1 mt_wifi in use, 2 could not check. A
# router without mt_wifi: not applicable, exit 0.
#
# Environment: SSH_OPTS (extra ssh options), PSF_BACKUP_DIR.
#
# Sources: researcher's message to a public security mailing list hosted by
# Openwall (Dec. 12, 2026) and write-up (subjective.work); MediaTek Product
# Security Bulletin, December 2026 (Dec. 7, 2026); CVE-2025-20674;
# CVE-2024-20137; CVE-2023-32831; Vanhoef and Piessens, USENIX Security 2016.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/system/mediatek-wifi/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="mt-wifi-check.sh"
SCRIPT_VERSION="1.0.0"
SCRIPT_DATE="2026-12-14"
BACKUP_DIR="${PSF_BACKUP_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/psf-security-patches/mt-wifi}"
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

ROUTER=""
# run a POSIX sh script on the router (or here, without --router), from stdin
on_router() {
    if [[ -n "$ROUTER" ]]; then
        local opts=(-o BatchMode=yes -o ConnectTimeout=10)
        # shellcheck disable=SC2206   # SSH_OPTS is a list of options the user gives on purpose
        [[ -n "${SSH_OPTS:-}" ]] && opts+=($SSH_OPTS)
        ssh "${opts[@]}" -- "$ROUTER" sh -s
    else
        sh -s
    fi
}

# What the router reports, one "key<TAB>value" per line. BusyBox-only commands.
PROBE='
p() { printf "%s\t%s\n" "$1" "$2"; }
p model "$(cat /tmp/sysinfo/model 2>/dev/null || cat /proc/device-tree/model 2>/dev/null | tr -d "\000")"
[ -r /etc/glversion ] && p glinet "$(cat /etc/glversion)"
[ -r /etc/openwrt_release ] && p openwrt "$(. /etc/openwrt_release; echo "$DISTRIB_DESCRIPTION")"
for m in $(cat /proc/modules 2>/dev/null | cut -d" " -f1); do
  case "$m" in mt_wifi*|mtk_wifi*|mt7*_ap|mt_whnat|mtk_warp*|mt76*|mt79*e|mt7915e|mt7996e) p module "$m" ;; esac
done
v=$(cat /sys/module/mt_wifi/version 2>/dev/null); [ -n "$v" ] && p mtwifi_version "$v"
for i in /sys/class/net/*; do
  n=${i##*/}; d=$(readlink "$i/device/driver" 2>/dev/null); d=${d##*/}
  [ -d "$i/wireless" ] || [ -d "$i/phy80211" ] || case "$n" in ra*|rax*|rai*|apcli*|wds*) ;; *) continue ;; esac
  p netif "$n ${d:-?}"
done
for b in /sys/class/net/*/brif; do
  [ -d "$b" ] || continue; br=${b%/brif}; br=${br##*/}
  p bridge "$br $(ls "$b" | tr "\n" " ")"
done
if command -v uci >/dev/null 2>&1; then
  p uci yes
  uci -q show wireless 2>/dev/null | while IFS= read -r l; do p wireless "$l"; done
fi
'

declare -A DEVTYPE=() DEVOFF=()
IFS_TYPES=""
read_router() {
    PROBE_OUT="$(printf '%s' "$PROBE" | on_router)" || die "Could not run commands on ${ROUTER:-this host}${ROUTER:+ over SSH (key-based login is needed: ssh-copy-id $ROUTER)}"
    MODEL="$(awk -F'\t' '$1=="model"{print $2; exit}' <<<"$PROBE_OUT")"
    GL="$(awk -F'\t' '$1=="glinet"{print $2; exit}' <<<"$PROBE_OUT")"
    OWRT="$(awk -F'\t' '$1=="openwrt"{print $2; exit}' <<<"$PROBE_OUT")"
    MODS="$(awk -F'\t' '$1=="module"{print $2}' <<<"$PROBE_OUT" | tr '\n' ' ')"
    MTV="$(awk -F'\t' '$1=="mtwifi_version"{print $2; exit}' <<<"$PROBE_OUT")"
    HAS_UCI="$(awk -F'\t' '$1=="uci"{print $2; exit}' <<<"$PROBE_OUT")"
    WIRELESS="$(awk -F'\t' '$1=="wireless"{sub(/^wireless\t/,""); print}' <<<"$PROBE_OUT")"
    MTWIFI=0; MT76=0
    [[ " $MODS " =~ \ (mt_wifi|mtk_wifi|mt7[0-9a-z]*_ap)[a-z_0-9]*\  ]] && MTWIFI=1
    [[ " $MODS " =~ \ (mt76|mt79[0-9]*e|mt7915e|mt7996e)[a-z_0-9]*\  ]] && MT76=1
    local l sec val
    while IFS= read -r l; do
        [[ "$l" =~ ^wireless\.([A-Za-z0-9_]+)=wifi-device$ ]] && DEVTYPE[${BASH_REMATCH[1]}]=""
        if [[ "$l" =~ ^wireless\.([A-Za-z0-9_]+)\.type=\'?([^\']*)\'?$ ]]; then sec="${BASH_REMATCH[1]}"; val="${BASH_REMATCH[2]}"; [[ -n "${DEVTYPE[$sec]+x}" ]] && DEVTYPE[$sec]="$val"; fi
        if [[ "$l" =~ ^wireless\.([A-Za-z0-9_]+)\.disabled=\'?1\'?$ ]]; then DEVOFF[${BASH_REMATCH[1]}]=1; fi
        [[ "$l" =~ ^wireless\.([A-Za-z0-9_]+)=wifi-iface$ ]] && IFS_TYPES+="${BASH_REMATCH[1]} "
    done <<<"$WIRELESS"
}
# a uci option of a section, quotes removed
uopt() { sed -n "s/^wireless\.$1\.$2=//p" <<<"$WIRELESS" | head -n1 | tr -d "'"; }
# radios mt_wifi drives: a wifi-device whose type is not mac80211 (the mt76 path) on a router with mt_wifi loaded
mt_devices() { local d; [[ $MTWIFI -eq 1 ]] || return 0; for d in "${!DEVTYPE[@]}"; do [[ "${DEVTYPE[$d]}" != mac80211 ]] && echo "$d"; done | sort; }

cmd_check() {
    while [[ $# -gt 0 ]]; do
        case "$1" in --router) [[ $# -ge 2 ]] || die "--router needs user@host"; ROUTER="$2"; shift 2 ;; --router=*) ROUTER="${1#--router=}"; shift ;; *) die "check takes only --router" ;; esac
    done
    [[ -n "$ROUTER" || -r /etc/openwrt_release || -d /sys/module/mt_wifi ]] || die "Give the router with --router user@host, or run this on the router"
    read_router
    local rc=0
    step "Router"
    inf "Model: ${MODEL:-unknown}${GL:+, GL.iNet firmware $GL}${OWRT:+, $OWRT}"
    inf "Wi-Fi kernel modules: ${MODS:-none found}"
    if [[ $MTWIFI -eq 0 ]]; then
        if [[ $MT76 -eq 1 ]]; then ok "The radios use mt76, the FLOSS driver the researcher recommends: not affected by these mt_wifi issues"; echo; echo "===== Verdict ====="; ok "Nothing to do"; return 0; fi
        na_exit "no mt_wifi driver found on ${ROUTER:-this host}"
    fi
    bad "mt_wifi is loaded${MTV:+ (version $MTV)}: affected by the Dec. 12, 2026 disclosure; no vendor firmware is known to fix the most serious issues"
    rc=1
    [[ $MT76 -eq 1 ]] && inf "mt76 is loaded too: some radios may use it"
    step "Wi-Fi networks"
    if [[ "$HAS_UCI" != yes ]]; then
        caution "No uci on this router: check its web interface. mitigate cannot change it; turn off the radios there if you can, or replace the firmware"
    else
        local d on=0 nd=0 i dev ssid enc hid wps
        for d in $(mt_devices); do
            nd=$((nd+1))
            if [[ -n "${DEVOFF[$d]:-}" ]]; then ok "radio $d (type ${DEVTYPE[$d]:-unset}): disabled"; else bad "radio $d (type ${DEVTYPE[$d]:-unset}): on, driven by mt_wifi"; on=1; fi
        done
        for i in $IFS_TYPES; do
            dev="$(uopt "$i" device)"; ssid="$(uopt "$i" ssid)"; enc="$(uopt "$i" encryption)"; hid="$(uopt "$i" hidden)"; wps="$(uopt "$i" wps_pushbutton)"
            [[ -n "$dev" && -n "${DEVTYPE[$dev]+x}" && "${DEVTYPE[$dev]}" != mac80211 ]] || continue
            [[ -n "${DEVOFF[$dev]:-}" || "$(uopt "$i" disabled)" == 1 ]] && continue
            case "$enc" in
                sae*) caution "\"$ssid\" ($i, $enc): WPA3 SAE logins on mt_wifi can be decrypted from a capture, and a stale login can be reused" ;;
                psk2*|psk*) caution "\"$ssid\" ($i, $enc): WPA2 on mt_wifi can be joined without the password" ;;
                owe*|none|"") caution "\"$ssid\" ($i, ${enc:-open}): open or OWE network on mt_wifi" ;;
                *) inf "\"$ssid\" ($i, $enc)" ;;
            esac
            [[ "$hid" == 1 ]] && inf "\"$ssid\": name not broadcast" || inf "\"$ssid\": name broadcast (the first bypass needs this)"
            [[ "$wps" == 1 ]] && inf "\"$ssid\": WPS push button on (turning it off does not stop the bypass)"
        done
        if [[ $nd -eq 0 ]]; then caution "Could not tell from /etc/config/wireless which radios mt_wifi drives: check them in the web interface"
        elif [[ $on -eq 0 ]]; then ok "Every radio mt_wifi drives is off"; rc=0; fi
    fi
    step "Wired and wireless on one bridge"
    local br
    while IFS= read -r br; do
        [[ -n "$br" ]] || continue
        if [[ "$br" =~ (^|\ )(ra|rax|rai)[0-9]+ ]] && [[ "$br" =~ (^|\ )(eth|lan)[0-9a-z.]* ]]; then
            caution "Bridge ${br%% *} joins Wi-Fi and wired ports: frames injected over Wi-Fi reached the wired LAN in the researcher's tests"
        else inf "Bridge: $br"; fi
    done < <(awk -F'\t' '$1=="bridge"{print $2}' <<<"$PROBE_OUT")
    echo; echo "===== Verdict ====="
    if [[ $rc -eq 1 ]]; then
        bad "Watch for vendor firmware that fixes this; move to OpenWrt with mt76 where your model is supported; until then mitigate --disable-wifi (use wired or a separate OpenWrt access point)"
    else ok "mt_wifi is loaded but its radios are off"; fi
    return $rc
}

save_local() {
    mkdir -p "$BACKUP_DIR" && chmod 700 "$BACKUP_DIR" || die "Could not create $BACKUP_DIR"
    local tag="${ROUTER:-local}"; tag="${tag//[^A-Za-z0-9._-]/_}"
    local f; f="$BACKUP_DIR/$tag.wireless.$(date -u +%Y%m%dT%H%M%SZ)"
    printf 'cat /etc/config/wireless\n' | on_router > "$f" || die "Could not read /etc/config/wireless from the router"
    [[ -s "$f" ]] || die "The router's /etc/config/wireless is empty or missing"
    echo "$f"
}

cmd_mitigate() {
    local what="" yes=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --router) [[ $# -ge 2 ]] || die "--router needs user@host"; ROUTER="$2"; shift 2 ;;
            --router=*) ROUTER="${1#--router=}"; shift ;;
            --disable-wifi) what=disable; shift ;;
            --hide-ssid) what=hide; shift ;;
            --yes) yes=1; shift ;;
            --dry-run) yes=0; shift ;;
            *) die "mitigate takes --router, --disable-wifi or --hide-ssid, and --yes" ;;
        esac
    done
    [[ -n "$what" ]] || die "mitigate needs --disable-wifi or --hide-ssid"
    read_router
    [[ $MTWIFI -eq 1 ]] || { ok "No mt_wifi driver on ${ROUTER:-this host}: nothing to do"; return 0; }
    [[ "$HAS_UCI" == yes ]] || die "This firmware has no uci: in the router's web interface, turn off the Wi-Fi radios (or hide the network names)"
    local cmds="" d i n=0
    if [[ "$what" == disable ]]; then
        for d in $(mt_devices); do cmds+="uci set wireless.$d.disabled=1"$'\n'; n=$((n+1)); done
    else
        for i in $IFS_TYPES; do d="$(uopt "$i" device)"; [[ -n "$d" && "${DEVTYPE[$d]:-mac80211}" != mac80211 ]] || continue; cmds+="uci set wireless.$i.hidden=1"$'\n'; n=$((n+1)); done
    fi
    [[ $n -gt 0 ]] || { ok "Nothing to change"; return 0; }
    step "Changes for ${ROUTER:-this host}"
    printf '%s' "$cmds" | sed 's/^/      /'
    echo "      uci commit wireless; wifi reload"
    if [[ $yes -ne 1 ]]; then inf "Nothing was changed: add --yes to apply. Use a wired connection: Wi-Fi sessions may drop"; return 0; fi
    local saved; saved="$(save_local)" || exit 2
    ok "Saved the router's /etc/config/wireless to $saved"
    { echo 'set -e'; echo 'cp /etc/config/wireless /etc/config/wireless.psf-before-mitigate'; printf '%s' "$cmds"; echo 'uci commit wireless'; echo '(wifi reload || wifi) >/dev/null 2>&1 &'; } | on_router || die "The router refused the change; it keeps /etc/config/wireless.psf-before-mitigate"
    if [[ "$what" == disable ]]; then ok "The radios mt_wifi drives are off. Undo with: $SCRIPT_NAME rollback --router ${ROUTER:-} --yes"
    else ok "Network names are no longer broadcast; clients must be told the name. This is partial: see --help. Undo with rollback"; fi
}

cmd_rollback() {
    local yes=0
    while [[ $# -gt 0 ]]; do
        case "$1" in --router) [[ $# -ge 2 ]] || die "--router needs user@host"; ROUTER="$2"; shift 2 ;; --router=*) ROUTER="${1#--router=}"; shift ;; --yes) yes=1; shift ;; --dry-run) shift ;; *) die "rollback takes --router and --yes" ;; esac
    done
    local tag="${ROUTER:-local}" f; tag="${tag//[^A-Za-z0-9._-]/_}"
    f="$(ls -1 "$BACKUP_DIR/$tag.wireless."* 2>/dev/null | sort | head -n1)"
    [[ -n "$f" ]] || die "No saved Wi-Fi settings for ${ROUTER:-this host} in $BACKUP_DIR"
    inf "Will restore the router's /etc/config/wireless from $f (the copy from before the first mitigate)"
    [[ $yes -eq 1 ]] || { inf "Nothing was changed: add --yes"; return 0; }
    { echo 'set -e'; echo "cat > /etc/config/wireless <<'PSF_EOF'"; cat -- "$f"; echo 'PSF_EOF'; echo '(wifi reload || wifi) >/dev/null 2>&1 &'; } | on_router || die "Could not restore /etc/config/wireless"
    mkdir -p "$BACKUP_DIR/restored" && mv -- "$BACKUP_DIR/$tag.wireless."* "$BACKUP_DIR/restored/"
    ok "Restored. Wi-Fi is reloading on the router"
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} at $(date -u +%FT%TZ)"
    echo "MediaTek mt_wifi access point driver (Dec. 12, 2026 disclosure; CVE-2025-20674 and others)"
    case "$CMD" in
        check) cmd_check "$@" ;;
        mitigate) cmd_mitigate "$@" ;;
        rollback) cmd_rollback "$@" ;;
        *) die "Unknown command: ${CMD} (check|mitigate|rollback|version)" ;;
    esac
}
main "$@"; exit
# Assisted-by: Claude Opus 5.5
