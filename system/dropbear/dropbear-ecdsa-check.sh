#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# Dropbear SSH ECDSA key leak: check, mitigate, update, and rotate  (v1)
# CVE-2026-146431
# Dropbear's ECDSA signing, done by its bundled LibTomCrypt or the system's,
# leaks timing that can expose the private key after enough signatures. The
# server signs with its host key before anyone logs in, so a stolen ECDSA host
# key lets someone impersonate the server. A stolen ECDSA user key used with
# dbclient lets someone sign in where that key is trusted. Dropbear estimates
# 1,300 to 2,000 signatures for a P-256 key on a 32-bit system and 1.3 to 2
# million on a 64-bit system, under ideal timing measurements. No public
# exploit and no attacks were reported as of Dec. 14, 2026; it is not on
# CISA's KEV list.
#
# Affected: Dropbear 2013.62 up to, but excluding, 2026.95, when it signs with
# an ECDSA key. Fixed: Dropbear 2026.95 (Dec. 9, 2026) fixes its bundled
# LibTomCrypt; a build that uses the system's LibTomCrypt needs that library
# patched too. Debian 12 fixes: dropbear 2022.83-1+deb12u4 and libtomcrypt
# 1.18.2-6+deb12u1. OpenWrt 24.10.8 and 25.12.6 build Dropbear without ECDSA
# by default; custom builds and some snapshots enable it.
#
# Usage:
#   dropbear-ecdsa-check.sh check                  # read-only: versions, library, host keys in use, user keys
#   dropbear-ecdsa-check.sh check --host HOST[:PORT]   # also ask a remote SSH server (needs ssh-keyscan)
#   dropbear-ecdsa-check.sh mitigate [--dry-run] [--restart]   # sign with Ed25519 and RSA host keys only
#   dropbear-ecdsa-check.sh rollback [--dry-run] [--restart]   # put the configuration back
#   dropbear-ecdsa-check.sh update [--dry-run]     # upgrade dropbear and libtomcrypt with the package manager
#   dropbear-ecdsa-check.sh rotate [--dry-run] [--force]       # after patching: a new ECDSA host key
#   dropbear-ecdsa-check.sh version
#   dropbear-ecdsa-check.sh --help
#
# mitigate works where the host keys are set in one place: OpenWrt
# (/etc/config/dropbear, "list keyfile") and Debian and Ubuntu
# (/etc/default/dropbear, DROPBEAR_EXTRA_ARGS). It makes an Ed25519 host key if
# there is none, names the Ed25519 and RSA keys with -r so Dropbear loads no
# other, and removes -R, which makes keys of any type on demand. With
# --restart it restarts Dropbear and asks it, with ssh-keyscan where
# installed, whether it still offers ECDSA. The ECDSA key file stays where it
# is. Clients that pinned the ECDSA host key will ask to accept the Ed25519
# one: check its fingerprint with the server's owner.
#
# rotate replaces the ECDSA host key with a new one, keeping the old in the
# backup folder; it runs only when check finds Dropbear and LibTomCrypt
# patched, unless --force. Replace ECDSA user keys you used repeatedly with an
# untrusted server yourself, and remove the old ones from the accounts that
# trust them.
#
# Exit codes: check: 0 nothing to do, 1 affected or a key to replace, 2 could
# not check. No Dropbear found: not applicable, exit 0.
#
# Environment: DROPBEAR_KEY_DIR (default /etc/dropbear), HOME_ROOTS (where to
# look for user keys, default "/root /home"), PSF_BACKUP_DIR.
#
# Sources: CVE record and CISA assessment; Dropbear 2026.95 release notes
# (Dec. 9, 2026); Dropbear maintainer on the mailing list (Dec. 11, 2026);
# LibTomCrypt fix; Debian security tracker; OpenWrt build options and pull
# requests 27306 and 27374; RFC 4251, 4252, and 4253.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/system/dropbear/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="dropbear-ecdsa-check.sh"
SCRIPT_VERSION="1.0.0"
SCRIPT_DATE="2026-12-14"
FIXED_UPSTREAM="2026.95"
DEB12_DROPBEAR="2022.83-1+deb12u4"
DEB12_LIBTOMCRYPT="1.18.2-6+deb12u1"
KEY_DIR="${DROPBEAR_KEY_DIR:-/etc/dropbear}"
HOME_ROOTS="${HOME_ROOTS:-/root /home}"
BACKUP_DIR="${PSF_BACKUP_DIR:-/var/backups/psf-security-patches/dropbear-ecdsa}"
MARK="psf-security-patches CVE-2026-146431"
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
is_root() { [[ "${EUID:-$(id -u)}" -eq 0 ]]; }
SELF_CMD="$(printf '%q ' "$0" "$@")"; SELF_CMD="${SELF_CMD% }"
need_root() {
    is_root && return 0
    if have sudo; then die "${1}: run it as root, for example: sudo ${SELF_CMD}"; else die "${1}: run it as root"; fi
}

# ---------- what is installed ----------
find_dropbear() { local b; for b in "$(command -v dropbear 2>/dev/null)" /usr/sbin/dropbear /usr/bin/dropbear /sbin/dropbear; do [[ -n "$b" && -x "$b" ]] && { echo "$b"; return 0; }; done; return 1; }
find_dropbearkey() { local b; for b in "$(command -v dropbearkey 2>/dev/null)" /usr/bin/dropbearkey /usr/sbin/dropbearkey; do [[ -n "$b" && -x "$b" ]] && { echo "$b"; return 0; }; done; return 1; }
# "2022.83" from "Dropbear v2022.83" (dropbear -V writes to stderr)
prog_version() { "$1" -V 2>&1 | grep -oE '[0-9]{4}\.[0-9]+' | head -n1; }
os_id() { ( . /etc/os-release 2>/dev/null; echo "${ID:-unknown} ${VERSION_CODENAME:-} ${VERSION_ID:-}" ); }
deb_ver() { dpkg-query -W -f='${Status} ${Version}\n' "$1" 2>/dev/null | awk '$3=="installed"{print $4}'; }
is_openwrt() { [[ -r /etc/openwrt_release ]]; }
# key types this dropbearkey can make: "rsa ecdsa ed25519" (empty if unknown)
key_types() { local k; k="$(find_dropbearkey)" || return 0; "$k" -h 2>&1 | sed -n '/-t type/,/^[[:space:]]*-f/p' | grep -oE '\b(rsa|dss|ecdsa|ed25519)\b' | sort -u | tr '\n' ' '; }
# the type of a Dropbear or OpenSSH key file, from its public part: ecdsa, ed25519, rsa, dss, or empty
key_type() {
    local f="$1" k pub=""
    if k="$(find_dropbearkey)"; then pub="$("$k" -y -f "$f" 2>/dev/null | grep -E '^(ssh-|ecdsa-)' | head -n1)"; fi
    [[ -z "$pub" && -r "$f.pub" ]] && pub="$(head -n1 "$f.pub")"
    [[ -z "$pub" ]] && grep -q 'BEGIN EC PRIVATE KEY' "$f" 2>/dev/null && pub="ecdsa-"
    case "$pub" in ecdsa-*) echo ecdsa ;; ssh-ed25519*) echo ed25519 ;; ssh-rsa*) echo rsa ;; ssh-dss*) echo dss ;; esac
}
# the command lines of running dropbear servers, arguments separated by tabs
running_servers() {
    local p
    for p in /proc/[0-9]*; do
        [[ "$(cat "$p/comm" 2>/dev/null)" == dropbear ]] || continue
        tr '\0' '\t' < "$p/cmdline" 2>/dev/null; echo
    done | sort -u
}
# the host key files a command line loads: its -r files, or the default files when there is none
keys_of_cmdline() {
    local line="$1" a prev="" any=0 IFS=$'\t'
    for a in $line; do
        if [[ "$prev" == -r ]]; then echo "$a"; any=1; fi
        [[ "$a" == -r?* ]] && { echo "${a#-r}"; any=1; }
        prev="$a"
    done
    if [[ $any -eq 0 ]]; then local t; for t in rsa dss ecdsa ed25519; do [[ -e "$KEY_DIR/dropbear_${t}_host_key" ]] && echo "$KEY_DIR/dropbear_${t}_host_key"; done; fi
}
cmdline_has_R() { [[ $'\t'"$1"$'\t' == *$'\t'-R$'\t'* || $'\t'"$1" =~ $'\t'-[a-zA-Z]*R[a-zA-Z]*$'\t' ]]; }
cmdline_ports() { local line="$1" a prev="" any=0 IFS=$'\t'; for a in $line; do [[ "$prev" == -p ]] && { echo "${a##*:}"; any=1; }; [[ "$a" == -p?* ]] && { a="${a#-p}"; echo "${a##*:}"; any=1; }; prev="$a"; done; [[ $any -eq 1 ]] || echo 22; }

# ssh-keyscan: does HOST:PORT offer an ECDSA host key? prints the server banner on stdout; 0 yes, 1 no, 2 unknown
offers_ecdsa() {
    local host="$1" port="$2" out
    have ssh-keyscan || return 2
    out="$(ssh-keyscan -T 8 -p "$port" -t ecdsa -- "$host" 2>&1)"
    grep -oE 'SSH-2\.0-[^ ]+' <<<"$out" | head -n1
    grep -qE '[[:space:]]ecdsa-sha2-' <<<"$out" && return 0
    grep -q 'SSH-2.0' <<<"$out" && return 1
    return 2
}

# ---------- check ----------
# 0 fixed, 1 affected, 3 unknown (a distribution package that may carry a backport)
judge_dropbear() {
    local v="$1" os pkg
    os="$(os_id)"
    if have dpkg-query; then
        pkg="$(deb_ver dropbear-bin)"; [[ -n "$pkg" ]] || pkg="$(deb_ver dropbear)"
        if [[ -n "$pkg" ]]; then
            if [[ "$os" == "debian bookworm"* ]]; then dpkg --compare-versions "$pkg" ge "$DEB12_DROPBEAR" && return 0; return 1; fi
            ver_lt "$v" "$FIXED_UPSTREAM" || return 0
            [[ "$os" == "debian trixie"* || "$os" == "debian forky"* || "$os" == "debian sid"* ]] && return 1
            return 3
        fi
    fi
    ver_lt "$v" "$FIXED_UPSTREAM" || return 0
    if have rpm && rpm -q dropbear >/dev/null 2>&1; then return 3; fi
    return 1
}
# the system LibTomCrypt this dropbear links to, if any: "path<TAB>package version"
system_libtomcrypt() {
    local b="$1" lib v=""
    have ldd || return 1
    lib="$(ldd "$b" 2>/dev/null | awk '/libtomcrypt/ {print $3; exit}')"
    [[ -n "$lib" ]] || return 1
    if have dpkg-query; then v="$(deb_ver libtomcrypt1)"; fi
    if [[ -z "$v" ]] && have rpm; then v="$(rpm -q --qf '%{VERSION}-%{RELEASE}' libtomcrypt 2>/dev/null)"; fi
    if [[ -z "$v" ]] && have opkg; then v="$(opkg list-installed 2>/dev/null | awk '$1 ~ /libtomcrypt/ {print $3; exit}')"; fi
    printf '%s\t%s\n' "$lib" "${v:-unknown}"
}

cmd_check() {
    local hosts=() rc=0 b k v s lib lv types any=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --host) [[ $# -ge 2 ]] || die "--host needs HOST or HOST:PORT"; hosts+=("$2"); shift 2 ;;
            --host=*) hosts+=("${1#--host=}"); shift ;;
            *) die "check takes only --host HOST[:PORT]" ;;
        esac
    done
    local h host port banner bv
    for h in "${hosts[@]+"${hosts[@]}"}"; do
        any=1; host="${h%:*}"; port=22; [[ "$h" == *:* ]] && port="${h##*:}"
        [[ "$port" =~ ^[0-9]+$ ]] || die "--host $h: the port must be a number"
        step "Remote server $host port $port"
        banner="$(offers_ecdsa "$host" "$port")"; s=$?
        [[ -n "$banner" ]] && inf "$host:$port says $banner"
        bv="$(grep -oE 'dropbear_[0-9]{4}\.[0-9]+' <<<"$banner" | grep -oE '[0-9]{4}\.[0-9]+')"
        case $s in
            0) if [[ -n "$bv" ]] && ver_lt "$bv" "$FIXED_UPSTREAM"; then bad "$host:$port: Dropbear $bv offers an ECDSA host key: affected by CVE-2026-146431 unless the vendor backported the fix; update the firmware or package, or run mitigate on it"; rc=1
               elif [[ -n "$bv" ]]; then ok "$host:$port: Dropbear $bv offers ECDSA, and this version is fixed (check the system LibTomCrypt on the host itself)"
               else inf "$host:$port offers an ECDSA host key but is not Dropbear by its banner"; fi ;;
            1) if [[ -n "$bv" ]]; then ok "$host:$port: Dropbear $bv offers no ECDSA host key"; else inf "$host:$port offers no ECDSA host key"; fi ;;
            2) caution "$host:$port: could not ask the server (no ssh-keyscan, or no answer)"; [[ $rc -eq 0 ]] && rc=2 ;;
        esac
    done

    step "Dropbear on this host"
    b="$(find_dropbear)" || b=""
    local cl; cl="$(command -v dbclient 2>/dev/null || true)"
    if [[ -z "$b" && -z "$cl" ]]; then
        [[ $any -eq 1 ]] && { echo; echo "===== Verdict ====="; [[ $rc -eq 1 ]] && bad "A remote server needs attention" || ok "Nothing to do for the servers asked"; return $rc; }
        na_exit "Dropbear is not installed on this host (use --host to ask a remote server)"
    fi
    types="$(key_types)"
    v=""
    [[ -n "$b" ]] && v="$(prog_version "$b")"
    [[ -z "$v" && -n "$cl" ]] && v="$(prog_version "$cl")"
    inf "Dropbear ${v:-unknown version} (${b:-$cl}), OS: $(os_id)"
    if [[ -n "$types" ]]; then inf "Key types this build can make: $types"; fi
    if [[ -n "$types" && " $types " != *" ecdsa "* ]]; then
        ok "This Dropbear build has no ECDSA support: not affected by CVE-2026-146431"
        echo; echo "===== Verdict ====="; ok "Nothing to do"; return $rc
    fi
    judge_dropbear "${v:-0}"; s=$?
    local patched=0
    case $s in
        0) ok "Dropbear ${v}: fixed version or patched package"; patched=1 ;;
        1) bad "Dropbear ${v}: affected by CVE-2026-146431 (fixed in $FIXED_UPSTREAM; Debian 12: $DEB12_DROPBEAR): run update, or mitigate until a fix arrives"; rc=1 ;;
        3) caution "Dropbear ${v}: a distribution package that may carry a backported fix; compare it with your distribution's advisory for CVE-2026-146431"; [[ $rc -eq 0 ]] && rc=1 ;;
    esac
    if [[ -n "$b" ]] && IFS=$'\t' read -r lib lv < <(system_libtomcrypt "$b"); then
        if have dpkg-query && [[ "$(os_id)" == "debian bookworm"* ]] && [[ "$lv" != unknown ]] && dpkg --compare-versions "$lv" ge "$DEB12_LIBTOMCRYPT"; then
            ok "System LibTomCrypt $lv ($lib): patched"
        elif [[ "$(os_id)" == "debian trixie"* || "$(os_id)" == "debian forky"* || "$(os_id)" == "debian sid"* ]]; then
            bad "System LibTomCrypt $lv ($lib): Debian listed it as vulnerable in this release on Dec. 14, 2026; update when a fix arrives, and mitigate until then"; rc=1; patched=0
        else
            caution "This Dropbear uses the system LibTomCrypt $lv ($lib): the library needs its own fix for CVE-2026-146431; check your distribution's advisory"; [[ $rc -eq 0 ]] && rc=1; patched=0
        fi
    elif [[ -n "$b" ]]; then
        inf "Dropbear uses its bundled LibTomCrypt (or ldd is missing): the Dropbear update covers it"
    fi

    step "Host keys the running server signs with"
    local line f t nserv=0 port
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue; nserv=$((nserv+1))
        inf "dropbear running: ${line//$'\t'/ }"
        while IFS= read -r f; do
            t="$(key_type "$f")"
            if [[ "$t" == ecdsa ]]; then
                if [[ $patched -eq 1 ]]; then caution "$f: ECDSA host key in use; if this server was reachable from untrusted networks while unpatched, run rotate"; [[ $rc -eq 0 ]] && rc=1
                else bad "$f: ECDSA host key in use by an affected Dropbear: run mitigate"; rc=1; fi
            else inf "$f: ${t:-unknown type} host key"; fi
        done < <(keys_of_cmdline "$line")
        if cmdline_has_R "$line" && [[ $patched -eq 0 ]]; then bad "-R is set: Dropbear makes host keys of any type on demand, ECDSA included: run mitigate"; rc=1; fi
        while IFS= read -r port; do
            offers_ecdsa 127.0.0.1 "$port" >/dev/null; s=$?
            case $s in
                0) if [[ $patched -eq 1 ]]; then inf "port $port offers an ECDSA host key (fixed Dropbear)"; else bad "port $port offers an ECDSA host key to anyone who connects"; rc=1; fi ;;
                1) ok "port $port offers no ECDSA host key" ;;
            esac
        done < <(cmdline_ports "$line")
    done < <(running_servers)
    [[ $nserv -gt 0 ]] || inf "No Dropbear server is running"
    if is_openwrt; then
        local kf; kf="$(uci -q get dropbear.@dropbear[0].keyfile 2>/dev/null || true)"
        inf "OpenWrt: keyfile list: ${kf:-(none: Dropbear loads every key in $KEY_DIR)}"
    fi

    step "User keys for dbclient"
    local home kfile nuser=0
    for home in $HOME_ROOTS; do
        [[ -d "$home" ]] || continue
        while IFS= read -r kfile; do
            [[ -f "$kfile" && "$kfile" != *.pub ]] || continue
            t="$(key_type "$kfile")"; [[ "$t" == ecdsa ]] || continue
            nuser=$((nuser+1))
            caution "$kfile: ECDSA user key: if dbclient used it repeatedly with an untrusted server while unpatched, replace it and remove the old public key from the accounts that trust it"
            [[ $rc -eq 0 ]] && rc=1
        done < <(find "$home" -maxdepth 3 -path '*/.ssh/*' -type f \( -name 'id_*' -o -name '*dropbear*' \) 2>/dev/null)
    done
    [[ $nuser -gt 0 ]] || ok "No ECDSA user keys found under $HOME_ROOTS"

    echo; echo "===== Verdict ====="
    case $rc in
        0) ok "Nothing to do" ;;
        1) bad "Update Dropbear (and the system LibTomCrypt, if it uses one); until then run mitigate. After patching, replace exposed ECDSA keys (rotate)" ;;
        *) caution "Could not check everything" ;;
    esac
    return $rc
}

# ---------- backups ----------
backup_file() {
    local f="$1" stamp base
    mkdir -p "$BACKUP_DIR" && chmod 700 "$BACKUP_DIR" || die "Could not create $BACKUP_DIR"
    stamp=$(date -u +%Y%m%dT%H%M%SZ); base=$(echo "$f" | sed 's#^/##; s#/#_#g')
    cp -a "$f" "$BACKUP_DIR/${stamp}.${base}.bak" || die "Could not back up $f"
    printf '%s\t%s\n' "$f" "$BACKUP_DIR/${stamp}.${base}.bak" >> "$BACKUP_DIR/.manifest.tsv"
}
# a file this run created: rollback removes it
record_new() { mkdir -p "$BACKUP_DIR" && chmod 700 "$BACKUP_DIR"; printf '%s\t%s\n' "$1" "-" >> "$BACKUP_DIR/.manifest.tsv"; }

restart_dropbear() {
    if is_openwrt && [[ -x /etc/init.d/dropbear ]]; then /etc/init.d/dropbear restart
    elif have systemctl && systemctl list-unit-files dropbear.service >/dev/null 2>&1; then systemctl restart dropbear
    elif [[ -x /etc/init.d/dropbear ]]; then /etc/init.d/dropbear restart
    else caution "Restart Dropbear yourself: no init script or systemd unit was found"; return 1; fi
}

# the non-ECDSA host keys to use, making an Ed25519 key if there is none
safe_keys() {
    local dry="$1" k f out=()
    k="$(find_dropbearkey)" || die "dropbearkey is not installed: it is needed to make an Ed25519 host key"
    f="$KEY_DIR/dropbear_ed25519_host_key"
    if [[ ! -s "$f" ]]; then
        if [[ " $(key_types) " == *" ed25519 "* || -z "$(key_types)" ]]; then
            if [[ "$dry" == 1 ]]; then inf "Dry run: would make $f with dropbearkey -t ed25519" >&2
            else mkdir -p "$KEY_DIR"; ( umask 077; "$k" -t ed25519 -f "$f" >/dev/null 2>&1 ) || die "dropbearkey could not make $f"; record_new "$f"; ok "Made a new Ed25519 host key: $f" >&2; fi
        fi
    fi
    [[ -s "$f" || "$dry" == 1 ]] && out+=("$f")
    [[ -s "$KEY_DIR/dropbear_rsa_host_key" ]] && out+=("$KEY_DIR/dropbear_rsa_host_key")
    [[ ${#out[@]} -gt 0 ]] || die "No Ed25519 or RSA host key could be found or made in $KEY_DIR; Dropbear would have no host key"
    printf '%s\n' "${out[@]}"
}

cmd_mitigate() {
    local dry=0 restart=0 a
    for a in "$@"; do case "$a" in --dry-run) dry=1 ;; --restart) restart=1 ;; *) die "mitigate takes --dry-run and --restart" ;; esac; done
    [[ $dry -eq 1 ]] || need_root "mitigate changes the host"
    find_dropbear >/dev/null || die "Dropbear is not installed here; nothing to mitigate"
    [[ -n "$(key_types)" && " $(key_types) " != *" ecdsa "* ]] && { ok "This Dropbear build has no ECDSA support: nothing to do"; return 0; }
    local keys; keys="$(safe_keys "$dry")" || exit 2
    step "Host keys Dropbear will load"
    printf '%s\n' "$keys" | sed 's/^/      /'
    if is_openwrt && have uci; then
        local n=0 sec
        while IFS= read -r sec; do
            [[ -n "$sec" ]] || continue; n=$((n+1))
            if [[ $dry -eq 1 ]]; then inf "Dry run: would set $sec keyfile to the files above and remove ECDSA files from it"; continue; fi
            [[ $n -eq 1 ]] && backup_file /etc/config/dropbear
            uci -q delete "$sec.keyfile"; uci -q delete "$sec.rsakeyfile"
            local f; while IFS= read -r f; do uci add_list "$sec.keyfile=$f"; done <<<"$keys"
        done < <(uci -q show dropbear 2>/dev/null | sed -n 's/^\(dropbear\.[^.=]*\)=dropbear$/\1/p')
        [[ $n -gt 0 ]] || die "No dropbear section in /etc/config/dropbear"
        [[ $dry -eq 1 ]] || { uci commit dropbear; ok "OpenWrt: /etc/config/dropbear now names only the keys above ($n instance(s))"; }
    elif [[ -f /etc/default/dropbear ]]; then
        local cur new f
        cur="$(bash -c '. /etc/default/dropbear >/dev/null 2>&1; printf %s "${DROPBEAR_EXTRA_ARGS:-}"')"
        [[ "$cur" == *'"'* || "$cur" == *"'"* || "$cur" == *'$'* ]] && die "DROPBEAR_EXTRA_ARGS in /etc/default/dropbear uses quotes or variables; edit it by hand: add -r for each file above and remove -R"
        new="$(awk -v ORS=' ' '{ for (i = 1; i <= NF; i++) { if ($i == "-R") continue; if ($i == "-r") { i++; continue } if ($i ~ /^-r./) continue; print $i } }' <<<"$cur")"
        while IFS= read -r f; do new+="-r $f "; done <<<"$keys"; new="${new% }"
        if [[ $dry -eq 1 ]]; then inf "Dry run: would set DROPBEAR_EXTRA_ARGS=\"$new\" in /etc/default/dropbear (was \"$cur\")"
        else
            backup_file /etc/default/dropbear
            sed -i -E "s/^([[:space:]]*DROPBEAR_EXTRA_ARGS=.*)$/# \1  # disabled by $MARK/" /etc/default/dropbear
            printf '# %s: Ed25519 and RSA host keys only\nDROPBEAR_EXTRA_ARGS="%s"\n' "$MARK" "$new" >> /etc/default/dropbear
            ok "/etc/default/dropbear: DROPBEAR_EXTRA_ARGS=\"$new\""
        fi
        if have systemctl && systemctl cat dropbear.service 2>/dev/null | grep -E '^ExecStart=' | grep -qE '(^|[[:space:]])-[a-zA-Z]*R'; then
            caution "The dropbear.service unit itself passes -R: Dropbear may still make an ECDSA key on demand. Add a drop-in (systemctl edit dropbear) whose ExecStart has no -R"
        fi
    else
        die "No /etc/config/dropbear (OpenWrt) or /etc/default/dropbear (Debian, Ubuntu) here: start Dropbear with -r for each file above and without -R"
    fi
    if [[ $dry -eq 1 ]]; then inf "Dry run: nothing was changed"; return 0; fi
    if [[ $restart -eq 1 ]]; then
        restart_dropbear && sleep 2
        local line port s fail=0
        while IFS= read -r line; do
            [[ -n "$line" ]] || continue
            while IFS= read -r port; do
                offers_ecdsa 127.0.0.1 "$port" >/dev/null; s=$?
                case $s in 0) bad "port $port still offers an ECDSA host key: see the warnings above"; fail=1 ;; 1) ok "port $port offers no ECDSA host key" ;; *) inf "port $port: could not confirm (no ssh-keyscan)" ;; esac
            done < <(cmdline_ports "$line")
        done < <(running_servers)
        [[ $fail -eq 0 ]] || return 1
    else
        inf "Restart Dropbear for this to take effect, or run again with --restart"
    fi
    inf "Undo with: $SCRIPT_NAME rollback --restart. Clients that pinned the ECDSA host key will ask to accept the new one: check its fingerprint first"
    return 0
}

cmd_rollback() {
    local dry=0 restart=0 a
    for a in "$@"; do case "$a" in --dry-run) dry=1 ;; --restart) restart=1 ;; *) die "rollback takes --dry-run and --restart" ;; esac; done
    [[ $dry -eq 1 ]] || need_root "rollback changes the host"
    [[ -f "$BACKUP_DIR/.manifest.tsv" ]] || { caution "No backups at $BACKUP_DIR; nothing to roll back"; return 2; }
    local orig bk failed=0
    while IFS=$'\t' read -r orig bk; do
        if [[ "$bk" == - ]]; then
            if [[ $dry -eq 1 ]]; then inf "Dry run: would remove $orig, which mitigate made"; else rm -f -- "$orig" && ok "Removed $orig"; fi
            continue
        fi
        [[ -f "$bk" ]] || { caution "Backup missing: $bk"; failed=1; continue; }
        if [[ $dry -eq 1 ]]; then inf "Dry run: would restore $orig from $bk"; continue; fi
        if cp -a "$bk" "$orig"; then ok "Restored $orig"; else caution "Could not restore $orig"; failed=1; fi
    done < <(tac "$BACKUP_DIR/.manifest.tsv")
    if [[ $dry -eq 1 ]]; then inf "Dry run: nothing was changed"; return $failed; fi
    mv "$BACKUP_DIR/.manifest.tsv" "$BACKUP_DIR/.manifest.$(date -u +%Y%m%dT%H%M%SZ).done"
    is_openwrt && have uci && uci -q revert dropbear
    if [[ $restart -eq 1 ]]; then restart_dropbear; else inf "Restart Dropbear for this to take effect, or run again with --restart"; fi
    return $failed
}

cmd_update() {
    local dry=0 a
    for a in "$@"; do case "$a" in --dry-run) dry=1 ;; *) die "update takes --dry-run" ;; esac; done
    [[ $dry -eq 1 ]] || need_root "update changes the host"
    local cmd=()
    if have apt-get; then
        local p pk=(); for p in dropbear dropbear-bin dropbear-run libtomcrypt1; do [[ -n "$(deb_ver "$p")" ]] && pk+=("$p"); done
        [[ ${#pk[@]} -gt 0 ]] || die "No dropbear package is installed through apt"
        [[ $dry -eq 1 ]] || apt-get update -q || die "apt-get update failed"
        cmd=(apt-get install -y --only-upgrade "${pk[@]}")
    elif have dnf; then cmd=(dnf upgrade -y dropbear libtomcrypt)
    elif have yum; then cmd=(yum update -y dropbear libtomcrypt)
    elif have apk; then cmd=(apk upgrade dropbear)
    elif have opkg; then
        [[ $dry -eq 1 ]] || opkg update || die "opkg update failed"
        cmd=(opkg upgrade dropbear)
    else die "No supported package manager found; install Dropbear $FIXED_UPSTREAM or your vendor's fix"; fi
    if [[ $dry -eq 1 ]]; then inf "Dry run: would run: ${cmd[*]}"; return 0; fi
    "${cmd[@]}" || die "${cmd[*]} failed"
    ok "Package update finished. Running check again:"
    cmd_check
}

cmd_rotate() {
    local dry=0 force=0 a
    for a in "$@"; do case "$a" in --dry-run) dry=1 ;; --force) force=1 ;; *) die "rotate takes --dry-run and --force" ;; esac; done
    [[ $dry -eq 1 ]] || need_root "rotate changes the host"
    local b v s k f
    b="$(find_dropbear)" || die "Dropbear is not installed here"
    v="$(prog_version "$b")"; judge_dropbear "${v:-0}"; s=$?
    if [[ $s -ne 0 && $force -ne 1 ]]; then die "Dropbear $v is not known to be fixed: update first (a new ECDSA key would leak the same way), or use --force"; fi
    k="$(find_dropbearkey)" || die "dropbearkey is not installed"
    f="$KEY_DIR/dropbear_ecdsa_host_key"
    [[ -e "$f" ]] || { ok "No ECDSA host key at $f: nothing to rotate"; return 0; }
    if [[ $dry -eq 1 ]]; then inf "Dry run: would keep $f in $BACKUP_DIR and make a new P-256 ECDSA key"; return 0; fi
    backup_file "$f"
    rm -f -- "$f"
    if ! ( umask 077; "$k" -t ecdsa -s 256 -f "$f" >/dev/null 2>&1 ); then
        caution "dropbearkey failed; restoring the old key"
        cp -a "$(tail -n1 "$BACKUP_DIR/.manifest.tsv" | cut -f2)" "$f" || caution "Could not restore $f: copy it back from $BACKUP_DIR"
        return 2
    fi
    ok "New ECDSA host key: $f"
    "$k" -y -f "$f" 2>/dev/null | grep -i fingerprint | sed 's/^/      /'
    inf "Restart Dropbear, publish the new fingerprint, and tell users to replace the old host key in known_hosts"
}

# ---------- one change at a time ----------
# lock_for_change CMDS ARGS...: when a command that changes this host is asked for, and it is not a dry run,
# run the script again under flock(1), so two runs cannot interleave their changes.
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

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "Dropbear SSH ECDSA key leak (CVE-2026-146431)"
    case "$CMD" in
        check) cmd_check "$@" ;;
        mitigate) cmd_mitigate "$@" ;;
        rollback) cmd_rollback "$@" ;;
        update) cmd_update "$@" ;;
        rotate) cmd_rotate "$@" ;;
        *) die "Unknown command: ${CMD} (check|mitigate|rollback|update|rotate|version)" ;;
    esac
}
lock_for_change "mitigate rollback update rotate" "$@"
main "$@"; exit
# Assisted-by: Claude Opus 5.5
