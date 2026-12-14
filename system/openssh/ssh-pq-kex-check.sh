#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# SSH post-quantum key exchange: check, test, and apply  (v2)
# No CVE: a configuration check for the SSH client of the user who runs it, on
# macOS and GNU/Linux (no root needed), and, as root, for this host's sshd.
#
# On Dec. 2, 2026 the NSA told owners and vendors of National Security
# Systems to move to post-quantum cryptography "immediately"; the risk to act
# on now is "harvest now, decrypt later": an SSH session recorded today with
# classical key exchange could be read later. OpenSSH 9.0 and later use the
# hybrid sntrup761x25519-sha512 by default, and OpenSSH 10 mlkem768x25519-sha256,
# but the client uses the first algorithm in its own list that the server also
# supports. A setting that puts a classical algorithm first makes every
# session classical, even with a server that offers post-quantum.
#
# macOS 26 ships /etc/ssh/crypto.conf, included from
# /etc/ssh/ssh_config.d/100-macos.conf, with
#   KexAlgorithms ^ecdh-sha2-nistp256
# The ^ moves classical ECDH on P-256 to the front, so almost every SSH
# connection from a Mac (servers, git over SSH) uses it (Sudolabs,
# Dec. 3, 2026). Hardening guides, old dotfiles and crypto policies can do
# the same on GNU/Linux.
#
# check looks at what this user's ssh offers (ssh -G), names the file and line
# that decide it (~/.ssh/config, /etc/ssh/ssh_config, and the files they
# include), checks the hosts named in ~/.ssh/config, warns on pre-standard
# names from the Open Quantum Safe research fork of OpenSSH (kyber, dilithium
# and others, which are not ML-KEM or ML-DSA), lists this user's SSH keys,
# and, as root, checks that this host's sshd accepts post-quantum key exchange
# (sshd -T).
# test HOST connects to a server (ssh -v HOST true, without prompting) and
# reports the key exchange the two actually agreed on. apply puts the
# post-quantum hybrids this ssh knows first, in a Host * block at the end of
# ~/.ssh/config: the P-384 one first where ssh has it, then classical P-384
# ahead of X25519, then everything already allowed, so nothing stops
# connecting. Your own file is read before the system files, so the block wins
# over /etc without changing anything there, and it survives macOS updates;
# at the end of the file it leaves any KexAlgorithms line you set for a
# particular host in charge of that host. rollback removes it.
#
# Usage:
#   ssh-pq-kex-check.sh check             # read-only: what ssh offers, why, what to run
#   sudo ssh-pq-kex-check.sh check        # also what this host's sshd accepts
#   ssh-pq-kex-check.sh test HOST...      # connect and report the agreed key exchange
#   ssh-pq-kex-check.sh apply [--dry-run] # post-quantum first, in ~/.ssh/config
#   ssh-pq-kex-check.sh rollback [--dry-run]
#   ssh-pq-kex-check.sh version | --help
#
# Exit codes: check and test: 0 post-quantum first, 1 configuration changes recommended,
# 2 could not check. apply and rollback: 0 done, 2 failed (the file is put
# back as it was).
#
# Runs with the bash that macOS ships (3.2) and on GNU/Linux. --output jsonl
# needs bash 4 or later (on macOS: brew install bash). For every account on a
# GNU/Linux server, and to change sshd, use pq-readiness.sh apply ssh instead.
#
# What apply writes, at the end of ~/.ssh/config:
#   # >>> psf-security-patches ssh-pq-kex-check: ...
#   Host *
#       KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,...
#   # <<< psf-security-patches ssh-pq-kex-check
# ssh uses the first value it finds for each setting, so a KexAlgorithms line
# near the top of ~/.ssh/config, outside any Host block, would still win;
# check names it and apply then stops and says so.
# A copy of the file as it was goes to
# ~/.local/state/psf-security-patches/ssh-pq-kex-check/. apply checks the result
# with ssh -G and puts the file back if a post-quantum algorithm is not then
# first.
#
# Environment: SSH_BIN, SSHD_BIN, SSH_KEYGEN_BIN, PSF_HOME (default: this
# user's home), PSF_ETC (default /etc), STATE_DIR; for tests SSH_VERSION,
# SSH_KEX_LIST, SERVER_KEX, PSF_OS, PSF_OS_VERSION.
#
# Sources: NSA advisory PP-26-4956 (Dec. 2, 2026); OpenSSH 9.0 and 10.0
# release notes and post-quantum page; Sudolabs, "Your Mac Is Quietly Turning Off Post-Quantum SSH"
# (Dec. 3, 2026); Open Quantum Safe, OQS-OpenSSH; IBM Developer, "Set up a
# quantum-safe SSH connection" (an OQS-OpenSSH tutorial); Red Hat on
# mlkem1024nistp384-sha384 in RHEL 10.2.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/system/openssh/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="ssh-pq-kex-check.sh"
SCRIPT_VERSION="2.2.2"
SCRIPT_DATE="2026-12-12"
# --output jsonl uses bash 4 features; macOS ships bash 3.2
_psf_want_jsonl=0; _psf_prev=""
for _psf_x in "$@"; do
    case "$_psf_x" in --output=jsonl) _psf_want_jsonl=1 ;; jsonl) [[ "$_psf_prev" == --output ]] && _psf_want_jsonl=1 ;; esac
    _psf_prev="$_psf_x"
done
[[ "${PSF_OUTPUT:-}" == jsonl ]] && _psf_want_jsonl=1
if [[ $_psf_want_jsonl -eq 1 && "${BASH_VERSINFO[0]:-0}" -lt 4 ]]; then
    echo "--output jsonl needs bash 4 or later (this is bash ${BASH_VERSION}). On macOS: brew install bash, then run it with \"\$(brew --prefix)/bin/bash\" $0" >&2
    exit 2
fi
unset _psf_want_jsonl _psf_prev _psf_x
ETC="${PSF_ETC:-/etc}"
SSH_BIN="${SSH_BIN:-$(command -v ssh 2>/dev/null || echo /usr/bin/ssh)}"
SSHD_BIN="${SSHD_BIN:-/usr/sbin/sshd}"
SSH_KEYGEN_BIN="${SSH_KEYGEN_BIN:-$(command -v ssh-keygen 2>/dev/null || echo /usr/bin/ssh-keygen)}"
USER_HOME="${PSF_HOME:-}"
if [[ -z "$USER_HOME" ]]; then USER_HOME="$(eval "echo ~$(id -un 2>/dev/null | sed 's/[^A-Za-z0-9._-]//g')" 2>/dev/null)"; fi
[[ -n "$USER_HOME" && -d "$USER_HOME" ]] || USER_HOME="${HOME:-/}"
USER_CONF="$USER_HOME/.ssh/config"
STATE_DIR="${STATE_DIR:-$USER_HOME/.local/state/psf-security-patches/ssh-pq-kex-check}"
PROBE_HOST="psf-pq-probe.invalid"
MARK_BEGIN="# >>> psf-security-patches ssh-pq-kex-check: post-quantum key exchange first (undo: ssh-pq-kex-check.sh rollback)"
MARK_END="# <<< psf-security-patches ssh-pq-kex-check"
PQ_SSH_RE='^(mlkem768x25519-sha256|mlkem1024nistp384-sha384|mlkem768nistp256-sha256|sntrup761x25519-sha512(@openssh\.com)?)$'
OQS_RE='(kyber|dilithium|frodokem|falcon[0-9]|sphincs|bike-l[0-9]|hqc-[0-9]|mceliece|-oqs-|oqs-|@openquantumsafe\.org|(^|,)mlkem(512|768|1024)-sha)'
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

# root never runs a program it found unless root owns it and every folder above it
owner_uid() { stat -c %u "$1" 2>/dev/null || stat -f %u "$1" 2>/dev/null; }
root_safe() {
    local p="$1" d
    [[ "${EUID:-$(id -u)}" -ne 0 ]] && { [[ -x "$p" ]]; return; }
    [[ -x "$p" && "$(owner_uid "$p")" == 0 ]] || return 1
    d="$(dirname "$p")"; while [[ "$d" != "/" ]]; do [[ "$(owner_uid "$d")" == 0 ]] || return 1; d="$(dirname "$d")"; done
    return 0
}

is_root() { [[ "${EUID:-$(id -u)}" -eq 0 ]]; }
run_safe() { root_safe "$1" || return 1; "$@" 2>/dev/null; }
# lock_for_change CMDS ARGS...: a command that changes this host, and is not a dry run, runs again under
# flock(1) so two runs cannot interleave. The lock is STATE_DIR/.lock; PSF_LOCK_HELD marks the re-run.
lock_for_change() {
    [[ -z "${PSF_LOCK_HELD:-}" ]] || return 0
    local lk_cmds=" $1 " lk_arg lk_hit=0 lk_rc; shift
    for lk_arg in "$@"; do
        case "$lk_arg" in --dry-run|-h|--help|help|-V|--version|version) return 0 ;; esac
        [[ "$lk_cmds" == *" $lk_arg "* ]] && lk_hit=1
    done
    [[ $lk_hit -eq 1 ]] || return 0
    psf_refuse_change "lock_for_change"
    command -v flock >/dev/null 2>&1 || return 0
    { mkdir -p "$STATE_DIR" && [[ -w "$STATE_DIR" ]]; } 2>/dev/null || return 0
    if [[ "${_PSF_FMT:-}" == jsonl ]]; then   # --output jsonl: take the lock in this run, so its records are kept
        { exec {lk_rc}>>"$STATE_DIR/.lock" && flock -w "${PSF_LOCK_WAIT:-30}" "$lk_rc"; } 2>/dev/null || die "another run of ${SCRIPT_NAME} that changes this account is still in progress (lock: $STATE_DIR/.lock)"
        PSF_LOCK_HELD=1; return 0
    fi
    lk_rc=0; PSF_LOCK_HELD=1 flock -o -E 99 -w "${PSF_LOCK_WAIT:-30}" "$STATE_DIR/.lock" "${BASH:-bash}" "$0" "$@" || lk_rc=$?
    [[ $lk_rc -eq 99 ]] && die "another run of ${SCRIPT_NAME} that changes this account is still in progress (lock: $STATE_DIR/.lock)"
    exit "$lk_rc"
}

# ---------- results ----------------------------------------------------------
PLAN=(); RC=0; CHECKED=0; HARD=0
todo()  { local c; [[ "${_PSF_FMT:-}" == jsonl ]] && declare -F _psf_rec >/dev/null && _psf_rec action "" "$*"; for c in ${PLAN[@]+"${PLAN[@]}"}; do [[ "$c" == "$*" ]] && return 0; done; PLAN+=("$*"); }
need()  { RC=1; [[ "${1:-}" == hard ]] && HARD=1; return 0; }
LIMITS=()
limit() { local label="$1" c; shift; PSF_KIND=limit caution "$*"; for c in ${LIMITS[@]+"${LIMITS[@]}"}; do [[ "$c" == "$label" ]] && return 0; done; LIMITS+=("$label"); }
lower() { tr '[:upper:]' '[:lower:]'; }
# version a < b, field by field (no sort -V: older macOS sort lacks it)
ver_lt2() {
    local a="$1" b="$2" x y
    while [[ -n "$a" || -n "$b" ]]; do
        x="${a%%.*}"; y="${b%%.*}"; x="${x//[!0-9]/}"; y="${y//[!0-9]/}"
        [[ "${x:-0}" -lt "${y:-0}" ]] && return 0
        [[ "${x:-0}" -gt "${y:-0}" ]] && return 1
        [[ "$a" == *.* ]] && a="${a#*.}" || a=""
        [[ "$b" == *.* ]] && b="${b#*.}" || b=""
    done
    return 1
}

# ---------- this computer ----------------------------------------------------
os_kind() {
    [[ -n "${PSF_OS:-}" ]] && { echo "$PSF_OS"; return; }
    case "$(uname -s 2>/dev/null)" in Darwin) echo darwin ;; Linux) echo linux ;; *) uname -s 2>/dev/null | lower ;; esac
}
os_label() {
    local k v; k="$(os_kind)"
    if [[ "$k" == darwin ]]; then
        v="${PSF_OS_VERSION:-$(sw_vers -productVersion 2>/dev/null)}"; echo "macOS ${v:-?}"
    elif [[ -r "$ETC/os-release" ]]; then (. "$ETC/os-release" 2>/dev/null; echo "${PRETTY_NAME:-${NAME:-GNU/Linux}}")
    elif [[ -r /etc/os-release ]]; then (. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-${NAME:-GNU/Linux}}")
    else echo "$k"; fi
}
ssh_version() {
    [[ -n "${SSH_VERSION:-}" ]] && { echo "$SSH_VERSION"; return; }
    root_safe "$SSH_BIN" || return
    "$SSH_BIN" -V 2>&1 | grep -oE 'OpenSSH_[0-9]+\.[0-9]+' | head -n1 | sed 's/OpenSSH_//'
}
ssh_kex_list() {
    if [[ -n "${SSH_KEX_LIST:-}" ]]; then echo "$SSH_KEX_LIST" | tr ',' '\n'; return; fi
    run_safe "$SSH_BIN" -Q kex
}
ssh_knows() { ssh_kex_list | grep -qxF "$1"; }
# what ssh would offer to HOST, after every config file: ssh -G
client_kex() { run_safe "$SSH_BIN" -G "$1" | awk '$1=="kexalgorithms" {print $2; exit}'; }
ssh_g_error() { root_safe "$SSH_BIN" && "$SSH_BIN" -G "$1" 2>&1 >/dev/null | grep -v '^$' | head -n 3 | tr '\n' ' '; }
canon_kw() {
    case "$1" in
        kexalgorithms) echo KexAlgorithms ;; hostkeyalgorithms) echo HostKeyAlgorithms ;;
        pubkeyacceptedalgorithms) echo PubkeyAcceptedAlgorithms ;; pubkeyacceptedkeytypes) echo PubkeyAcceptedKeyTypes ;;
        casignaturealgorithms) echo CASignatureAlgorithms ;; hostbasedacceptedalgorithms) echo HostbasedAcceptedAlgorithms ;;
        hostbasedkeytypes) echo HostbasedKeyTypes ;; *) echo "$1" ;;
    esac
}
first_of() { echo "$1" | cut -d, -f1; }
has_pq() { echo "$1" | tr ',' '\n' | grep -qE "$PQ_SSH_RE"; }
best_first() {
    if ssh_knows mlkem1024nistp384-sha384; then [[ "$1" == mlkem1024nistp384-sha384 ]]
    else echo "$1" | grep -qE '^(mlkem768x25519-sha256|sntrup761x25519-sha512(@openssh\.com)?)$'; fi
}
classical_p384_first() {   # list: does classical P-384 come before classical X25519?
    local a i=0 c="" p=""
    ssh_knows ecdh-sha2-nistp384 || return 0
    for a in ${1//,/ }; do
        i=$((i + 1))
        [[ -z "$c" && "$a" == curve25519-sha256* ]] && c=$i
        [[ -z "$p" && "$a" == ecdh-sha2-nistp384 ]] && p=$i
    done
    [[ -z "$c" ]] && return 0
    [[ -n "$p" && $p -lt $c ]]
}

# ---------- the config files that decide it ----------------------------------
# RECS: one record per relevant line, in the order ssh reads them:
#   file<TAB>line<TAB>scope<TAB>keyword<TAB>value
# scope is "all" (before any Host or Match block, or in Host *) or "Host x y" / "Match ...".
RECS=""
WALKED=" "
cfg_lines() {   # file: line numbers, lowercased keyword, value (Include, Host, Match, and algorithm settings)
    awk '{
        l=$0; sub(/^[ \t]+/,"",l); if (l=="" || substr(l,1,1)=="#") next
        k=l; sub(/[ \t=].*/,"",k); k=tolower(k)
        v=l; sub(/^[^ \t=]+[ \t]*=?[ \t]*/,"",v); sub(/[ \t]+$/,"",v)
        if (k ~ /^(include|host|match|kexalgorithms|hostkeyalgorithms|pubkeyacceptedalgorithms|pubkeyacceptedkeytypes|casignaturealgorithms|hostbasedacceptedalgorithms|hostbasedkeytypes)$/) print NR "\t" k "\t" v
    }' "$1" 2>/dev/null
}
walk_cfg() {   # file base-dir scope depth
    local f="$1" base="$2" scope="$3" depth="$4" n k v pat g
    [[ -r "$f" && $depth -lt 8 ]] || return 0
    [[ "$WALKED" == *" $f "* ]] && return 0
    WALKED+="$f "
    while IFS=$'\t' read -r n k v; do
        case "$k" in
            host) if [[ "$v" == "*" ]]; then scope="all"; else scope="Host $v"; fi ;;
            match) if [[ "$(echo "$v" | lower)" == all ]]; then scope="all"; else scope="Match $v"; fi ;;
            include)
                for pat in $v; do
                    case "$pat" in \~/*) pat="$USER_HOME/${pat#\~/}" ;; /*) ;; *) pat="$base/$pat" ;; esac
                    for g in $pat; do [[ -f "$g" ]] && walk_cfg "$g" "$base" "$scope" $((depth + 1)); done
                done ;;
            *) RECS+="$f"$'\t'"$n"$'\t'"$scope"$'\t'"$k"$'\t'"$v"$'\n' ;;
        esac
    done < <(cfg_lines "$f")
}
collect_cfg() {
    RECS=""; WALKED=" "
    walk_cfg "$USER_CONF" "$USER_HOME/.ssh" all 0
    walk_cfg "$ETC/ssh/ssh_config" "$ETC/ssh" all 0
}
# the first KexAlgorithms line that applies to every host: the one ssh uses
kex_winner() { printf '%s' "$RECS" | awk -F'\t' '$3=="all" && $4=="kexalgorithms" {print; exit}'; }
where_from() {   # record: "FILE line N"
    local f n; f="$(echo "$1" | cut -f1)"; n="$(echo "$1" | cut -f2)"
    echo "$f line $n"
}
apple_note() {
    case "$1" in */ssh/crypto.conf) [[ "$(os_kind)" == darwin ]] && echo " (a file Apple ships with macOS)" ;; esac
}

# ---------- checks -----------------------------------------------------------
check_computer() {
    step "This computer"
    local v
    inf "$(os_label), user $(id -un 2>/dev/null || echo '?'), home $USER_HOME"
    is_root && inf "running as root checks root's own ssh client; run it as each user whose SSH you want to check"
    v="$(ssh_version)"
    if [[ -z "$v" ]]; then inf "OpenSSH client not found at $SSH_BIN (or, as root, not owned by root)"; return 1; fi
    CHECKED=1
    if ver_lt2 "$v" 9.0; then
        caution "OpenSSH $v does not use post-quantum key exchange by default: update to 9.0 or later (10.0 makes mlkem768x25519-sha256 the default)"; need
        if [[ "$(os_kind)" == darwin ]]; then todo "Update macOS, or install a current OpenSSH: brew install openssh"
        else todo "Update OpenSSH to your distribution's current release (9.0 or later)"; fi
    else ok "OpenSSH $v"; fi
    if ! ssh_kex_list | grep -qE "$PQ_SSH_RE"; then
        caution "this OpenSSH knows no post-quantum key exchange (ssh -Q kex)"; need
    fi
    return 0
}
CUR=""; SSH_BROKEN=0
check_offer() {
    step "Key exchange this ssh offers"
    local c f w val
    collect_cfg
    c="$(client_kex "$PROBE_HOST")"
    if [[ -z "$c" ]]; then
        bad "ssh rejects its configuration, so this user cannot connect anywhere: $(ssh_g_error "$PROBE_HOST")"; need hard
        todo "Fix the line ssh complains about (see: ssh -G $PROBE_HOST), then run check again"
        SSH_BROKEN=1; return
    fi
    CUR="$c"; f="$(first_of "$c")"
    w="$(kex_winner)"; val="$(echo "$w" | cut -f5)"
    if ! has_pq "$c"; then
        if ssh_kex_list | grep -qE "$PQ_SSH_RE"; then
            bad "this user's ssh offers no post-quantum key exchange, although this OpenSSH has it: $c"; need hard
        else caution "this user's ssh offers no post-quantum key exchange: $c"; need; fi
        [[ -n "$w" ]] && caution "set by $(where_from "$w")$(apple_note "$(echo "$w" | cut -f1)"): KexAlgorithms $val"
        todo "Put post-quantum key exchange first in ~/.ssh/config: ${SCRIPT_NAME} apply   (preview: add --dry-run)"
    elif [[ ! "$f" =~ $PQ_SSH_RE ]]; then
        caution "this user's ssh offers $f first: every server that also supports it will use it, so these sessions are not post-quantum, although post-quantum is in the list"; need
        [[ -n "$w" ]] && caution "set by $(where_from "$w")$(apple_note "$(echo "$w" | cut -f1)"): KexAlgorithms $val"
        todo "Put post-quantum key exchange first in ~/.ssh/config: ${SCRIPT_NAME} apply   (preview: add --dry-run)"
    elif [[ "$f" == mlkem768nistp256-sha256 ]]; then
        caution "this user's ssh offers mlkem768nistp256-sha256 first: its classical half is P-256, a 256-bit curve"; need
        todo "Put the strongest hybrid first in ~/.ssh/config: ${SCRIPT_NAME} apply"
    elif ! best_first "$f"; then
        caution "this user's ssh offers $f first, but this OpenSSH has mlkem1024nistp384-sha384 (ML-KEM-1024 with P-384)"; need
        todo "Put mlkem1024nistp384-sha384 first in ~/.ssh/config: ${SCRIPT_NAME} apply"
    else
        ok "this user's ssh offers $f first (hybrid post-quantum)"
        [[ "$f" == mlkem1024nistp384-sha384 ]] || limit "SSH: X25519 hybrid first (no P-384 hybrid in this OpenSSH)" "$f is the strongest hybrid this OpenSSH has; its classical half is X25519, a 256-bit curve. mlkem1024nistp384-sha384 is in RHEL 10.2 and later"
        [[ -n "$w" ]] && inf "decided by $(where_from "$w"): KexAlgorithms $val"
    fi
    if has_pq "$c" && ! classical_p384_first "$c"; then
        caution "with a server that has no hybrid, this ssh falls back to X25519 (curve25519-sha256) before P-384 (ecdh-sha2-nistp384)"; need
        [[ ${#PLAN[@]} -gt 0 && "${PLAN[${#PLAN[@]}-1]}" == *"${SCRIPT_NAME} apply"* ]] || todo "Put post-quantum key exchange first, then P-384 ahead of X25519, in ~/.ssh/config: ${SCRIPT_NAME} apply"
    fi
    if [[ -n "$w" && "$(echo "$w" | cut -f1)" != "$USER_CONF" ]] && grep -qxF "$MARK_BEGIN" "$USER_CONF" 2>/dev/null; then
        caution "the block that ${SCRIPT_NAME} apply wrote in $USER_CONF is not the setting ssh uses: something above it, or an Include, comes first"; need
    fi
}
config_hosts() {   # literal host names from Host lines of ~/.ssh/config (no patterns, no negation)
    printf '%s' "$RECS" | awk -F'\t' -v f="$USER_CONF" '$1==f && $3 ~ /^Host / {sub(/^Host /,"",$3); n=split($3,a," "); for (i=1;i<=n;i++) if (a[i] !~ /[*?!]/) print a[i]}' | awk '!seen[$0]++' | head -n 25
}
check_hosts() {
    local h c f n=0 r shown=0
    [[ $SSH_BROKEN -eq 0 ]] || return 0
    while IFS= read -r h; do
        [[ -n "$h" ]] || continue
        [[ $shown -eq 0 ]] && { step "Hosts named in ~/.ssh/config"; shown=1; }
        c="$(client_kex "$h")"; [[ -n "$c" ]] || continue
        n=$((n + 1)); f="$(first_of "$c")"
        if [[ "$c" == "$CUR" ]]; then continue; fi
        if [[ "$f" =~ $PQ_SSH_RE ]]; then ok "$h: offers $f first"; continue; fi
        caution "$h: offers $f first, so sessions with it are not post-quantum"; need
        r="$(printf '%s' "$RECS" | awk -F'\t' -v h="$h" '$4=="kexalgorithms" && $3 ~ /^Host / {s=" " substr($3,6) " "; if (index(s, " " h " ")) {print; exit}}')"
        if [[ -n "$r" ]]; then
            caution "  set by $(where_from "$r") ($(echo "$r" | cut -f3)): KexAlgorithms $(echo "$r" | cut -f5)"
            todo "Edit $(where_from "$r") ($(echo "$r" | cut -f3)): put mlkem768x25519-sha256 (or mlkem1024nistp384-sha384 where ssh has it) first, or remove the line if the server supports post-quantum"
        else todo "Find the KexAlgorithms setting for $h (ssh -G $h | grep kexalgorithms) and put a post-quantum hybrid first"; fi
    done < <(config_hosts)
    [[ $shown -eq 1 && $n -gt 0 ]] && inf "$n host(s) checked; any not listed offer the same as above"
    return 0
}
check_oqs() {
    local f n s k v hit=0
    while IFS=$'\t' read -r f n s k v; do
        [[ -n "$f" ]] || continue
        echo "$v" | lower | grep -qE "$OQS_RE" || continue
        [[ $hit -eq 0 ]] && { step "Pre-standard algorithm names"; hit=1; }
        k="$(canon_kw "$k")"
        caution "$f line $n ($k): $v uses names from the Open Quantum Safe research fork of OpenSSH (OQS-OpenSSH): draft Kyber, Dilithium and similar schemes, not the ML-KEM and ML-DSA standards. Standard OpenSSH does not know them, and the project says not to rely on the fork to protect sensitive data"; need
        todo "Replace the $k line in $f (line $n) with standard algorithms: mlkem768x25519-sha256 (OpenSSH 10), or mlkem1024nistp384-sha384 where ssh has it"
    done < <(printf '%s' "$RECS")
    return 0
}
check_keys() {
    local k typ bits any=0
    for k in "$USER_HOME"/.ssh/id_*.pub; do
        [[ -r "$k" ]] || continue
        [[ $any -eq 0 ]] && { step "Your SSH keys"; any=1; }
        typ="$(awk '{print $1; exit}' "$k")"
        case "$typ" in
            ssh-rsa)
                bits="$(run_safe "$SSH_KEYGEN_BIN" -lf "$k" | awk '{print $1; exit}')"
                if [[ -n "$bits" && "$bits" -lt 2048 ]]; then caution "$k: RSA-$bits: too short even today"; need; todo "Make a new key and put it on your servers: ssh-keygen -t ecdsa -b 384"
                else inf "$k: RSA${bits:+-$bits}: signs only, so recorded sessions are not at risk from it; ECDSA P-384 is the stronger classical choice (ssh-keygen -t ecdsa -b 384)"; fi ;;
            ssh-dss) caution "$k: DSA: OpenSSH 10 no longer supports it, and it is weak today"; need; todo "Replace $k: ssh-keygen -t ecdsa -b 384, then put the new public key on your servers" ;;
            ssh-ed25519|ecdsa-sha2-nistp256) inf "$k: $typ, a 256-bit curve: it signs only, so recorded sessions are not at risk from it; P-384 is stronger (ssh-keygen -t ecdsa -b 384). No post-quantum SSH user keys are in standard OpenSSH yet" ;;
            ecdsa-sha2-nistp384|ecdsa-sha2-nistp521) ok "$k: $typ" ;;
            sk-*) inf "$k: $typ (a hardware security key)" ;;
            *) inf "$k: $typ" ;;
        esac
    done
    return 0
}
server_kex() {
    [[ -n "${SERVER_KEX:-}" ]] && { echo "$SERVER_KEX"; return 0; }
    is_root || return 1
    run_safe "$SSHD_BIN" -T | awk '$1=="kexalgorithms" {print $2; exit}'
}
check_server() {
    local sv
    [[ -n "${SERVER_KEX:-}" || -x "$SSHD_BIN" ]] || return 0
    step "Server: what this host's sshd accepts (sshd -T)"
    if sv="$(server_kex)" && [[ -n "$sv" ]]; then
        CHECKED=1
        if has_pq "$sv"; then ok "sshd accepts post-quantum key exchange (first: $(first_of "$sv")); the client's order decides which one a session uses"
        else bad "sshd accepts no post-quantum key exchange ($sv): a KexAlgorithms line in sshd_config drops it"; need hard
            todo "Remove or fix the KexAlgorithms line in sshd_config, then reload sshd (on GNU/Linux: sudo pq-readiness.sh apply ssh)"; fi
    else inf "server settings not read: run as root (sudo ${SCRIPT_NAME} check)"; fi
}
run_checks() {
    if check_computer; then
        check_offer
        check_hosts
        check_oqs
        check_keys
    fi
    check_server
}

cmd_check() {
    [[ $# -eq 0 ]] || die "check takes no options (to connect to a server: test HOST)"
    run_checks
    echo; echo "===== Assessment Summary ====="
    if [[ $CHECKED -eq 0 ]]; then echo "[?] Could not check: neither the OpenSSH client nor sshd's settings could be read."; return 2; fi
    if [[ $RC -eq 1 ]]; then
        local msg="Recommended configuration changes: ${#PLAN[@]}. The commands to run:"
        if [[ "${_PSF_FMT:-}" == jsonl ]]; then echo "$msg"; elif [[ $HARD -eq 1 ]]; then bad "$msg"; else caution "$msg"; fi
        local c; for c in ${PLAN[@]+"${PLAN[@]}"}; do echo "    - $c"; done
    else ok "This user's ssh offers hybrid post-quantum key exchange first. To see what a server agrees to: ${SCRIPT_NAME} test HOST"; fi
    if [[ ${#LIMITS[@]} -gt 0 ]]; then
        local lm="Current transitional limitations (no stronger supported configuration is available here yet):"
        if [[ "${_PSF_FMT:-}" == jsonl ]]; then echo "$lm"; else caution "$lm"; fi
        local l; for l in ${LIMITS[@]+"${LIMITS[@]}"}; do echo "    - $l"; done
    fi
    return $RC
}

cmd_test() {
    [[ $# -gt 0 ]] || die "test needs at least one host: test HOST..."
    root_safe "$SSH_BIN" || die "OpenSSH client not found at $SSH_BIN (or, as root, not owned by root)"
    local h out k hk rc=0 a
    for h in "$@"; do
        case "$h" in -*) die "test: $h is not a host name" ;; esac
    done
    step "Key exchange agreed with each server"
    for h in "$@"; do
        out="$("$SSH_BIN" -v -o BatchMode=yes -o ConnectTimeout=10 -- "$h" true 2>&1 </dev/null | tr -d '\r')"
        k="$(echo "$out" | sed -nE 's/.*kex: algorithm: ([^ ]+).*/\1/p' | head -n1)"
        hk="$(echo "$out" | sed -nE 's/.*kex: host key algorithm: ([^ ]+).*/\1/p' | head -n1)"
        if [[ -z "$k" ]]; then
            a="$(echo "$out" | grep -vE '^debug' | tail -n1)"
            inf "$h: no key exchange happened (${a:-no answer}); is the name right and the server reachable?"
            [[ $rc -eq 0 ]] && rc=2
        elif [[ "$k" =~ $PQ_SSH_RE ]]; then
            ok "$h: $k (hybrid post-quantum)${hk:+, host key $hk}"
            [[ "$k" == mlkem768nistp256-sha256 ]] && caution "$h: the classical half of $k is P-256, a 256-bit curve"
        else
            caution "$h: $k: classical, so a recording of this session could be read later${hk:+ (host key $hk)}"
            rc=1
            case "$(first_of "$(client_kex "$h")")" in
                mlkem*|sntrup*) inf "  this ssh offers post-quantum first, so the server has none: OpenSSH 9.0 or later there (pq-readiness.sh check on a GNU/Linux server)" ;;
                *) inf "  this ssh does not offer post-quantum first: ${SCRIPT_NAME} check" ;;
            esac
        fi
    done
    echo; echo "===== Assessment Summary ====="
    case $rc in
        0) ok "Every server agreed to hybrid post-quantum key exchange" ;;
        1) caution "At least one session used classical key exchange (see above)" ;;
        *) echo "[?] At least one server could not be reached" ;;
    esac
    return $rc
}

pq_line() {   # current list: the hybrids this ssh knows (P-384 first), classical P-384 and P-521, then the rest
    local cur="$1" known a out=""
    known="$(ssh_kex_list)"
    for a in mlkem1024nistp384-sha384 mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com; do
        echo "$known" | grep -qxF "$a" && out="${out:+$out,}$a"
    done
    [[ -n "$out" ]] || return 1
    for a in ecdh-sha2-nistp384 ecdh-sha2-nistp521; do
        if [[ ",$cur," == *",$a,"* ]] || echo "$known" | grep -qxF "$a"; then out="$out,$a"; fi
    done
    for a in ${cur//,/ }; do [[ ",$out," == *",$a,"* ]] || out="$out,$a"; done
    echo "KexAlgorithms $out"
}
strip_block() {   # file: its lines without the block apply wrote, and the blank line apply put before it
    awk -v b="$MARK_BEGIN" -v e="$MARK_END" -v d="${2:-0}" '
        $0==b {skip=1; if (d && held && hl=="") held=0; next}
        skip && $0==e {skip=0; next}
        skip {next}
        {if (held) print hl; hl=$0; held=1}
        END {if (held) print hl}' "$1"
}
write_conf() {   # content-file: write it into ~/.ssh/config, keeping a symlink or the file's mode
    if [[ -e "$USER_CONF" || -L "$USER_CONF" ]]; then cat -- "$1" >"$USER_CONF"
    else (umask 077; cat -- "$1" >"$USER_CONF"); fi
}
cmd_apply() {
    local dry=0 a cur line first tmp old created=0 other w sep
    for a in "$@"; do case "$a" in --dry-run) dry=1 ;; *) die "apply: unknown argument $a (apply [--dry-run])" ;; esac; done
    root_safe "$SSH_BIN" || die "OpenSSH client not found at $SSH_BIN (or, as root, not owned by root)"
    is_root && inf "running as root changes root's own ~/.ssh/config ($USER_CONF); for every account on a GNU/Linux server use pq-readiness.sh apply ssh"
    step "Post-quantum key exchange first in $USER_CONF"
    cur="$(client_kex "$PROBE_HOST")"; [[ -n "$cur" ]] || die "ssh -G $PROBE_HOST did not answer: fix the config file it complains about first"
    if [[ "$(first_of "$cur")" =~ $PQ_SSH_RE ]] && best_first "$(first_of "$cur")" && classical_p384_first "$cur"; then
        ok "ssh already offers $(first_of "$cur") first, with P-384 ahead of X25519: nothing to change"; return 0
    fi
    line="$(pq_line "$cur")" || die "this OpenSSH knows no post-quantum key exchange (ssh -Q kex): update OpenSSH first"
    first="$(first_of "${line#KexAlgorithms }")"
    collect_cfg
    other="$(printf '%s' "$RECS" | awk -F'\t' -v f="$USER_CONF" '$1==f && $4=="kexalgorithms" {print $2}' | tr '\n' ' ')"
    if [[ $dry -eq 1 ]]; then
        inf "would add at the end of $USER_CONF:"
        echo "    $MARK_BEGIN"; echo "    Host *"; echo "        $line"; echo "    $MARK_END"
        [[ -n "$other" ]] && inf "KexAlgorithms lines already in $USER_CONF (line ${other% }) keep deciding the hosts they are set for"
        return 0
    fi
    mkdir -p "$STATE_DIR" 2>/dev/null || die "cannot create $STATE_DIR"
    if [[ ! -d "$USER_HOME/.ssh" ]]; then mkdir -p "$USER_HOME/.ssh" && chmod 700 "$USER_HOME/.ssh" || die "cannot create $USER_HOME/.ssh"; fi
    tmp="$(mktemp "$STATE_DIR/config.XXXXXX")" || die "cannot write in $STATE_DIR"
    old="$(mktemp "$STATE_DIR/old.XXXXXX")" || die "cannot write in $STATE_DIR"
    if [[ -e "$USER_CONF" ]]; then
        cp -p -- "$USER_CONF" "$old" || die "cannot read $USER_CONF"
        [[ -e "$STATE_DIR/config.before-apply" ]] || cp -p -- "$USER_CONF" "$STATE_DIR/config.before-apply"
    else created=1; : >"$STATE_DIR/created-by-apply"; fi
    # remember what apply adds before its block (a final newline, a blank line), so rollback gives the file back exactly
    if [[ $created -eq 0 ]] && ! grep -qxF "$MARK_BEGIN" "$old"; then
        sep=""
        if [[ -s "$old" ]]; then
            [[ "$(tail -c 1 "$old" | od -An -c | tr -d ' ')" == '\n' ]] || sep="n"
            [[ -n "$(tail -n 1 "$old")" ]] && sep="${sep}b"
        fi
        echo "$sep" >"$STATE_DIR/added-before-block"
    fi
    sep="$(cat "$STATE_DIR/added-before-block" 2>/dev/null)"
    {
        if [[ $created -eq 0 ]]; then
            case "$sep" in *b*) strip_block "$old" 1; echo ;; *) strip_block "$old" 0 ;; esac
        fi
        echo "$MARK_BEGIN"; echo "Host *"; echo "    $line"; echo "$MARK_END"
    } >"$tmp"
    write_conf "$tmp" || { rm -f -- "$tmp" "$old"; die "cannot write $USER_CONF"; }
    rm -f -- "$tmp"
    a="$(client_kex "$PROBE_HOST")"
    if [[ "$(first_of "$a")" != "$first" ]]; then
        if [[ $created -eq 1 ]]; then rm -f -- "$USER_CONF" "$STATE_DIR/created-by-apply"; else write_conf "$old"; fi
        rm -f -- "$old"
        w="$(kex_winner)"
        if [[ -n "$w" && "$(echo "$w" | cut -f1)" == "$USER_CONF" ]]; then
            caution "ssh -G does not put $first first after the change: $(where_from "$w") sets KexAlgorithms for every host before the new block (ssh uses the first value it finds). Edit that line, putting $first first, or remove it. $USER_CONF is back as it was"
        else caution "ssh -G does not put $first first after the change (${a:-no answer}): an earlier setting wins, or ssh rejected the line. $USER_CONF is back as it was"; fi
        return 2
    fi
    rm -f -- "$old"
    ok "$USER_CONF: ssh now offers $first first; everything allowed before still follows, so no server stops connecting"
    [[ "$first" == mlkem1024nistp384-sha384 ]] || PSF_KIND=limit caution "$first is first because this OpenSSH has no P-384 hybrid: its classical half is X25519, a 256-bit curve, but it is the only option here that resists \"harvest now, decrypt later\". Run apply again once ssh has mlkem1024nistp384-sha384"
    [[ -n "$other" ]] && inf "KexAlgorithms lines already in $USER_CONF (line ${other% }) keep deciding the hosts they are set for; check lists any that put a classical algorithm first"
    inf "to see what a server agrees to: ${SCRIPT_NAME} test HOST; to undo: ${SCRIPT_NAME} rollback"
    return 0
}
cmd_rollback() {
    local dry=0 a tmp sep
    for a in "$@"; do case "$a" in --dry-run) dry=1 ;; *) die "rollback: unknown argument $a" ;; esac; done
    step "Undo apply"
    if ! grep -qxF "$MARK_BEGIN" "$USER_CONF" 2>/dev/null; then ok "no block from apply in $USER_CONF: nothing to undo"; return 0; fi
    if [[ $dry -eq 1 ]]; then inf "would remove the block between the psf-security-patches markers from $USER_CONF"; return 0; fi
    mkdir -p "$STATE_DIR" 2>/dev/null || die "cannot create $STATE_DIR"
    tmp="$(mktemp "$STATE_DIR/config.XXXXXX")" || die "cannot write in $STATE_DIR"
    sep="$(cat "$STATE_DIR/added-before-block" 2>/dev/null)"
    case "$sep" in *b*) strip_block "$USER_CONF" 1 >"$tmp" ;; *) strip_block "$USER_CONF" 0 >"$tmp" ;; esac
    if [[ "$sep" == *n* && -s "$tmp" ]] && command -v perl >/dev/null 2>&1; then perl -0777 -pi -e 's/\n\z//' "$tmp"; fi
    if [[ -e "$STATE_DIR/created-by-apply" && ! -L "$USER_CONF" ]] && ! grep -q '[^[:space:]]' "$tmp"; then
        rm -f -- "$USER_CONF" "$STATE_DIR/created-by-apply" "$tmp"; ok "removed $USER_CONF (apply had created it)"
    else
        write_conf "$tmp" || { rm -f -- "$tmp"; die "cannot write $USER_CONF"; }
        rm -f -- "$tmp" "$STATE_DIR/created-by-apply" "$STATE_DIR/added-before-block"; ok "removed the block from $USER_CONF"
    fi
    [[ -e "$STATE_DIR/config.before-apply" ]] && inf "the file as it was before the first apply is kept in $STATE_DIR/config.before-apply"
    a="$(client_kex "$PROBE_HOST")"
    [[ -n "$a" ]] && inf "ssh now offers $(first_of "$a") first" || { caution "ssh -G $PROBE_HOST fails after the rollback: check $USER_CONF"; return 2; }
    return 0
}
lock_for_change "apply rollback" "$@"

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "SSH post-quantum key exchange"
    case "$CMD" in
        check) cmd_check "$@" ;;
        test) cmd_test "$@" ;;
        apply) cmd_apply "$@" ;;
        rollback) cmd_rollback "$@" ;;
        *) die "Unknown command: ${CMD} (check|test|apply|rollback|version)" ;;
    esac
}
main "$@"; exit
# Assisted-by: Claude Opus 5.5
