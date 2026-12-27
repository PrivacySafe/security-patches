#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# Apereo CAS unauthenticated code execution (theme resolution): check and hunt  (v1)
# No CVE yet. Apereo disclosure of Sept. 8, 2026 (fixed in 7.3.8.3), and of
# Dec. 4, 2026 (SAML2, OAuth and OpenID Connect fixes in 7.3.9 and 8.0.5).
#
# A request with no login runs code on a CAS 7.3 server: CrowdStrike describes
# it as Spring Expression Language injection in the way CAS resolves its theme,
# and Apereo says "You are affected if you simply run CAS": no feature or custom
# theme is needed. CrowdStrike reports that an attacker using AI tools broke into
# a U.S. logistics company and two insurers through it between Oct. 4 and 9
# 2026, and took TOTP MFA seeds, SAML and OAuth/JWT signing keys, Kerberos
# keytabs, LDAP and service-account passwords and a TLS private key. It is not on
# CISA's KEV list. Apereo publishes no workaround: updating is the only fix.
#
# Affected: 7.3 before 7.3.8.3. Apereo's best-effort analysis says 8.0 is not
# affected; it does not say whether lines older than 7.3 are, and gives them no
# fixes (end of life). The Dec. 4 fixes concern 7.3 and 8.0 servers that act
# as a SAML2 identity provider or an OAuth or OpenID Connect provider; details
# are held back. Apereo ends fixes for 7.3 on Dec. 31, 2026.
#
# Usage:
#   apereo-cas-check.sh check     # read-only: CAS overlays and deployments, versions, provider modules
#   apereo-cas-check.sh hunt      # read-only: CrowdStrike's indicators, CAS's child processes
#   apereo-cas-check.sh version
#   apereo-cas-check.sh --help
#
# Exit codes: check: 0 nothing to do, 1 affected or something to update, 2 could
# not check. hunt: 0 nothing found, 1 something to look at, 2 could not check.
# No CAS found: not applicable, exit 0.
#
# The version is cas.version in an overlay's gradle.properties, or the version
# of cas-server-core in a deployed web application (WEB-INF/lib, or BOOT-INF/lib
# inside a cas.war). To update: set cas.version to 7.3.9 or 8.0.5 and rebuild
# (./gradlew clean build); patch releases are drop-in replacements unless you
# override CAS's own Java classes. If a 7.3 server ran without 7.3.8.3 after
# Sept. 8, 2026, treat what it held as exposed: replace the SAML and OAuth or
# OpenID Connect signing keys, re-enroll MFA, and change the LDAP, Kerberos,
# database and service-account passwords and keys it could reach. CrowdStrike
# also advises allowing CAS only the outbound connections it needs, and removing
# interpreters such as JShell and Python from where it runs.
#
# Containers: check also reads CAS in running docker and podman containers
# (SCAN_CONTAINERS=1, the default; 0 skips them): the overlay's build files are
# copied, and for a deployment only the names of its jars, listed inside the
# container, are recreated here as empty files. hunt looks inside each CAS
# container for CrowdStrike's files, keys, and markers with find and grep. A path
# shown as .../docker_NAME/PATH is the PATH inside the container NAME.
#
# Environment: CAS_ROOTS (where to look for overlays and deployments),
# LOG_DIRS (logs hunt reads), HUNT_SINCE (default 2026-09-01), SCAN_CONTAINERS.
#
# Sources: Apereo CAS disclosures of Sept. 8 and Dec. 4, 2026 and its
# maintenance policy; CrowdStrike, "CrowdStrike Observed LLM-Assisted Campaign
# Against Apereo CAS", Dec. 7, 2026, for the indicators.
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/web-apps/apereo-cas/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="apereo-cas-check.sh"
SCRIPT_VERSION="1.1.1"
SCRIPT_DATE="2026-12-25"
CAS_ROOTS="${CAS_ROOTS:-/opt /srv /etc/cas /usr/local /var/lib /usr/share /home /root}"
LOG_DIRS="${LOG_DIRS:-/var/log /etc/cas/logs /opt/cas/logs /opt/tomcat/logs}"
HUNT_SINCE="${HUNT_SINCE:-2026-09-01}"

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
print_help() { awk 'f && /^# =+$/ {exit} f {sub(/^# ?/,""); print} /^# =+$/ {f=1}' "$SELF"; }
# version a < b (dotted numbers, compared field by field)
ver_lt()  { [[ "$1" != "$2" ]] && [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" == "$1" ]]; }
read_log() { case "$1" in *.gz) gzip -dc -- "$1" 2>/dev/null ;; *) cat -- "$1" 2>/dev/null ;; esac; }

# CrowdStrike's indicators (Dec. 7, 2026)
C2_ADDR="84.75.40.95"
POC_SHA256="a69d65015a03d12c92875baf311ff000f7937089aeda55165d17fc1208dacc6b"
KEY1="AAAAC3NzaC1lZDI1NTE5AAAAIJ4S761MS692NFtPpDpzTws6XRwwLNg9wBPpxDPhCXRr"
KEY2="AAAAC3NzaC1lZDI1NTE5AAAAIAEY+WUPsMyS9EJR46mPQiHcnUf6fTZZvS0TBtH/UCAs"
STRINGS_RE='KANAL-TEST-blackfyre|root@blackfyre|KEYON_|84\.75\.40\.95'

# Each CAS found, as "version<TAB>kind<TAB>where<TAB>modules" (modules: saml-idp, oauth, oidc, comma-separated)
modules_in() {   # <list of jar or dependency names on stdin>
    local m=() l; l="$(cat)"
    grep -qE 'cas-server-support-saml-idp' <<<"$l" && m+=(saml-idp)
    grep -qE 'cas-server-support-oauth' <<<"$l" && m+=(oauth)
    grep -qE 'cas-server-support-oidc' <<<"$l" && m+=(oidc)
    local IFS=,; echo "${m[*]:-}"
}
# ---------- running containers -----------------------------------------------
# An install inside a container is not on the host. For each running docker or podman container, find
# the files this check reads by name and path pattern, copy ONLY those files into a private temporary
# directory (mode 0700, removed on exit) under the same path, and let the normal checks judge the copy.
# Paths the container reports are checked before they are used, files are read with "exec cat" into regular
# files (at most 2 MB), and nothing runs in a container beyond "find" and "cat". A path shown as
# .../docker_NAME/PATH is the PATH inside the container NAME. SCAN_CONTAINERS=0 skips this.
CTR_STAGE=""; CTR_DIRS=()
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
ctr_stage() {   # <-name pattern> <-path pattern> [search roots inside the container]  -> adds staged top directories to CTR_DIRS (call it in the main shell, not in $(...))
    local name="$1" path="$2" roots="${3:-/var/www /srv /opt /home /usr/share /usr/local /app}" rt id cname list f s top
    [[ "${SCAN_CONTAINERS:-1}" == 1 ]] || return 0
    for rt in docker podman; do
        command -v "$rt" >/dev/null 2>&1 || continue
        while read -r id cname; do
            [[ -n "$id" ]] || continue
            list="$("$rt" exec "$id" sh -c "find $roots -xdev -maxdepth 9 -type f -name '$name' -path '$path' -size -2048k 2>/dev/null | head -n 50" 2>/dev/null)" || continue
            [[ -n "$list" ]] || continue
            if [[ -z "$CTR_STAGE" ]]; then
                CTR_STAGE="$(mktemp -d)" || return 0
                chmod 700 "$CTR_STAGE"
                trap 'rm -rf "${CTR_STAGE:-/nonexistent}"' EXIT
            fi
            cname="${cname:-$id}"; cname="${cname//[^A-Za-z0-9_.-]/_}"
            top="$CTR_STAGE/${rt}_${cname}"
            while IFS= read -r f; do
                [[ "$f" =~ ^/[A-Za-z0-9._/@+-]+$ && "$f" != *..* ]] || continue
                s="$top$f"; psf_ctr_cat "$rt" "$id" "$f" "$top" "$s" || continue
            done <<<"$list"
            [[ -d "$top" && " ${CTR_DIRS[*]} " != *" $top "* ]] && CTR_DIRS+=("$top")
        done < <("$rt" ps --format '{{.ID}} {{.Names}}' 2>/dev/null)
    done
}
disp() { local p="$1"; [[ -n "$CTR_STAGE" && "$p" == "$CTR_STAGE"/* ]] && p="${p#"$CTR_STAGE"/}"; echo "$p"; }
# CAS inside running containers. Overlays: gradle.properties and the build files are copied. Deployments:
# only the NAMES of the jars are needed, so each exploded WEB-INF/lib and each cas*.war is listed inside the
# container (unzip -Z1 or jar tf, where the image has one) and recreated here as empty files with those
# names. A war that cannot be listed inside is copied out if it is under 600 MB, listed, and deleted.
cas_stage_containers() {
    local rt id cname list f top lib names tmpw
    [[ "${SCAN_CONTAINERS:-1}" == 1 ]] || return 0
    ctr_stage 'gradle.properties' '*' "/opt /srv /etc/cas /usr/local /var/lib /usr/share /home /root /docker /app"
    ctr_stage '*.gradle' '*' "/opt /srv /etc/cas /usr/local /var/lib /usr/share /home /root /docker /app"
    for rt in docker podman; do
        command -v "$rt" >/dev/null 2>&1 || continue
        while read -r id cname; do
            [[ -n "$id" ]] || continue
            cname="${cname:-$id}"; cname="${cname//[^A-Za-z0-9_.-]/_}"
            list="$("$rt" exec "$id" sh -c "find / -xdev -maxdepth 8 \\( -iname 'cas*.war' -type f -o -name 'cas-server-core-[0-9]*.jar' -path '*/WEB-INF/lib/*' \\) 2>/dev/null | head -n 20" 2>/dev/null)" || continue
            [[ -n "$list" ]] || continue
            if [[ -z "$CTR_STAGE" ]]; then CTR_STAGE="$(mktemp -d)" || return 0; chmod 700 "$CTR_STAGE"; trap 'rm -rf "${CTR_STAGE:-/nonexistent}"' EXIT; fi
            top="$CTR_STAGE/${rt}_${cname}"
            while IFS= read -r f; do
                [[ "$f" =~ ^/[A-Za-z0-9._/@+-]+$ && "$f" != *..* ]] || continue
                if [[ "$f" == *.jar ]]; then
                    lib="$(dirname "$f")"
                    names="$("$rt" exec "$id" sh -c "ls '$lib'" 2>/dev/null)"
                else
                    lib="${f}.contents/WEB-INF/lib"
                    names="$("$rt" exec "$id" sh -c "unzip -Z1 '$f' 2>/dev/null || jar tf '$f' 2>/dev/null" 2>/dev/null)"
                    if [[ -z "$names" ]]; then
                        tmpw="$CTR_STAGE/.war.$$"
                        if [[ "$("$rt" exec "$id" sh -c "wc -c < '$f'" 2>/dev/null)" -lt 629145600 ]] 2>/dev/null && psf_ctr_cat "$rt" "$id" "$f" "$CTR_STAGE" "$tmpw" 629145600; then
                            names="$(zipinfo -1 "$tmpw" 2>/dev/null || unzip -Z1 "$tmpw" 2>/dev/null)"
                        fi
                        rm -f "$tmpw"
                    fi
                    names="$(grep -oE '[^/]+\.jar$' <<<"$names")"
                fi
                [[ -n "$names" ]] || continue
                mkdir -p "$top$lib"
                while IFS= read -r n; do [[ "$n" =~ ^[A-Za-z0-9._+-]+\.jar$ ]] && : >"$top$lib/$n"; done <<<"$names"
            done <<<"$list"
            [[ -d "$top" && " ${CTR_DIRS[*]} " != *" $top "* ]] && CTR_DIRS+=("$top")
        done < <("$rt" ps --format '{{.ID}} {{.Names}}' 2>/dev/null)
    done
    [[ ${#CTR_DIRS[@]} -gt 0 ]] && CAS_ROOTS="$CAS_ROOTS ${CTR_DIRS[*]}"
    return 0
}
# hunt inside running containers: CrowdStrike's files, keys, and markers, read with find and grep only
cas_hunt_containers() {
    local rt id cname out
    [[ "${SCAN_CONTAINERS:-1}" == 1 ]] || return 0
    for rt in docker podman; do
        command -v "$rt" >/dev/null 2>&1 || continue
        while read -r id cname; do
            [[ -n "$id" ]] || continue
            "$rt" exec "$id" sh -c "find / -xdev -maxdepth 8 \\( -iname 'cas*.war' -o -name 'cas-server-core-*.jar' \\) 2>/dev/null | head -n1" 2>/dev/null | grep -q . || continue
            CH_ANY=1
            out="$("$rt" exec "$id" sh -c "ls -d /tmp/poc /tmp/poc.log /tmp/.x2 2>/dev/null; grep -lsE 'root@blackfyre|$KEY1|${KEY2//+/\\+}' /root/.ssh/authorized_keys* /home/*/.ssh/authorized_keys* 2>/dev/null; grep -rlsaE '$STRINGS_RE' /tmp /var/tmp /root /home 2>/dev/null | head -n 10" 2>/dev/null)"
            if [[ -n "$out" ]]; then PSF_KIND=compromise bad "container ${cname:-$id} ($rt): $(tr '\n' ' ' <<<"$out")"; CH_FOUND=1
            else ok "container ${cname:-$id} ($rt): none of CrowdStrike's files, keys, or markers in /tmp, /var/tmp, /root, or /home"; fi
        done < <("$rt" ps --format '{{.ID}} {{.Names}}' 2>/dev/null)
    done
}
# CAS's Java processes (only java, so a shell whose command line names CAS does not count)
cas_pids() {
    local p a
    for p in $(pgrep -x java 2>/dev/null); do
        a="$(tr '\0' ' ' < "/proc/$p/cmdline" 2>/dev/null)"
        [[ "$a" =~ cas\.war|org\.apereo\.cas|/cas/WEB-INF ]] && echo "$p"
    done
}
find_cas() {
    local r f d v
    for r in $CAS_ROOTS; do
        [[ -d "$r" ]] || continue
        # overlays: gradle.properties with cas.version
        find "$r" -xdev -maxdepth 6 -name gradle.properties -type f 2>/dev/null | while IFS= read -r f; do
            v="$(sed -nE 's/^[[:space:]]*cas\.version[[:space:]]*[=:][[:space:]]*([0-9][0-9A-Za-z.+-]*).*/\1/p' "$f" 2>/dev/null | head -n1)"
            [[ -n "$v" ]] || continue
            d="$(dirname "$f")"
            printf '%s\toverlay\t%s\t%s\n' "$v" "$f" "$(cat "$d"/build.gradle "$d"/*.gradle 2>/dev/null | modules_in)"
        done
        # exploded deployments: WEB-INF/lib/cas-server-core-*.jar
        find "$r" -xdev -maxdepth 9 -name 'cas-server-core-[0-9]*.jar' -path '*/WEB-INF/lib/*' 2>/dev/null | while IFS= read -r f; do
            v="$(basename "$f" | sed -E 's/^cas-server-core-//; s/\.jar$//')"
            printf '%s\tdeployed\t%s\t%s\n' "$v" "$(dirname "$f")" "$(ls "$(dirname "$f")" 2>/dev/null | modules_in)"
        done
        # packed web applications: cas*.war with BOOT-INF/lib or WEB-INF/lib inside
        find "$r" -xdev -maxdepth 7 -iname 'cas*.war' -type f 2>/dev/null | while IFS= read -r f; do
            local list; list="$(zipinfo -1 "$f" 2>/dev/null || unzip -Z1 "$f" 2>/dev/null)"
            v="$(grep -oE 'cas-server-core-[0-9][0-9A-Za-z.+-]*\.jar' <<<"$list" | head -n1 | sed -E 's/^cas-server-core-//; s/\.jar$//')"
            if [[ -n "$v" ]]; then printf '%s\twar\t%s\t%s\n' "$v" "$f" "$(modules_in <<<"$list")"
            else printf '?\twar\t%s\t\n' "$f"; fi
        done
    done | sort -u
}

cmd_check() {
    [[ $# -eq 0 ]] || die "check takes no options"
    local rc=0 n=0 v kind where mods base
    cas_stage_containers
    step "CAS overlays and deployments"
    while IFS=$'\t' read -r v kind where mods; do
        [[ -n "$v" ]] || continue; n=$((n+1))
        if [[ "$v" == "?" ]]; then caution "$(disp "$where"): a CAS web application whose version could not be read (no cas-server-core jar listed); check it by hand"; rc=1; continue; fi
        base="${v%%[-+]*}"
        local what prov=""; what="CAS $v ($kind: $(disp "$where"))"
        [[ -n "$mods" ]] && prov=" acting as ${mods//,/, } provider"
        case "$base" in
            7.3.*)
                if ver_lt "$base" 7.3.8.3; then
                    PSF_KIND=exposure bad "$what: affected by the exploited theme-resolution flaw (fixed in 7.3.8.3); anyone who reaches its login page can run code. Update to 7.3.9"; rc=1
                    caution "$what: if it ran like this after Sept. 8, 2026, treat its keys and secrets as exposed (see the help: signing keys, MFA, directory, and service-account passwords)"
                elif ver_lt "$base" 7.3.9; then
                    if [[ -n "$mods" ]]; then caution "$what$prov: has the Dec. 4 fixes still to come (SAML2, OAuth, OIDC; details held back). Update to 7.3.9"; rc=1
                    else inf "$what: fixed for the exploited flaw; 7.3.9 adds the Dec. 4 fixes for SAML2, OAuth, and OIDC providers"; fi
                else ok "$what: fixed (7.3.9 or later)"; fi
                caution "$what: Apereo ends all fixes for 7.3 on Dec. 31, 2026; plan the move to 8.0"
                ;;
            8.0.*)
                if ver_lt "$base" 8.0.5; then
                    if [[ -n "$mods" ]]; then caution "$what$prov: update to 8.0.5 for the Dec. 4 fixes (SAML2, OAuth, OIDC; details held back)"; rc=1
                    else inf "$what: not affected by the exploited flaw; 8.0.5 has the Dec. 4 fixes for SAML2, OAuth, and OIDC providers, which this one does not appear to use"; fi
                else ok "$what: up-to-date (8.0.5 or later)"; fi
                ;;
            *)
                if ver_lt "$base" 7.3; then PSF_KIND=exposure bad "$what: a line Apereo treats as end of life, with no fixes; Apereo does not say whether it is affected. Move to 8.0.5"; rc=1
                else inf "$what: newer than this tool knows; check Apereo's announcements"; fi
                ;;
        esac
    done < <(find_cas)
    [[ $n -gt 0 ]] || na_exit "no CAS overlay (gradle.properties with cas.version) or deployment was found under $CAS_ROOTS (set CAS_ROOTS)"
    step "Running CAS"
    local pids; pids="$(cas_pids | tr '\n' ' ')"; pids="${pids% }"
    if [[ -n "$pids" ]]; then inf "CAS appears to run as process(es) $pids. CrowdStrike: allow it only the outbound connections it needs, and keep JShell, Python and other interpreters away from it"
    else inf "no running CAS process recognized (it may run under a name this tool does not know)"; fi
    echo; echo "===== Verdict ====="
    if [[ $rc -eq 1 ]]; then bad "Update CAS: set cas.version to 7.3.9 (or 8.0.5) and rebuild with ./gradlew clean build. Then run hunt"; else ok "No affected CAS found"; fi
    return $rc
}

cmd_hunt() {
    [[ $# -eq 0 ]] || die "hunt takes no options"
    local found=0 any=0 f d h u l
    step "Files the attacker wrote"
    for f in /tmp/poc /tmp/poc.log /tmp/.x2; do
        [[ -e "$f" ]] || continue; any=1
        PSF_KIND=compromise bad "$f exists ($(stat -c '%y, owner %U' "$f" 2>/dev/null)): CrowdStrike lists it"; found=1
    done
    while IFS= read -r f; do
        any=1
        if [[ "$(sha256sum -- "$f" 2>/dev/null | cut -d' ' -f1)" == "$POC_SHA256" ]]; then PSF_KIND=compromise bad "$f: the SHA-256 of the attacker's exploit binary"; found=1; fi
    done < <(find /tmp /var/tmp /dev/shm -xdev -maxdepth 2 -type f -size -20M -newermt "$HUNT_SINCE" 2>/dev/null)
    step "SSH keys"
    while IFS=: read -r u _ _ _ _ h _; do
        [[ -n "$h" && -d "$h/.ssh" ]] || continue
        for f in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do
            [[ -r "$f" ]] || continue; any=1
            if grep -qE "root@blackfyre|$KEY1|${KEY2//+/\\+}" "$f"; then PSF_KIND=compromise bad "$f ($u): holds a key CrowdStrike lists for this attacker"; found=1; fi
        done
        [[ -e "$h/.ssh/tun" ]] && { PSF_KIND=indicator caution "$h/.ssh/tun ($u): CrowdStrike names a tunnel key at this path in its cases"; found=1; }
    done < <(getent passwd 2>/dev/null || cat /etc/passwd)
    step "Connections and listeners"
    if command -v ss >/dev/null 2>&1; then
        any=1
        if ss -tnp 2>/dev/null | grep -q "$C2_ADDR"; then PSF_KIND=compromise bad "a connection to the attacker's server $C2_ADDR now: $(ss -tnp 2>/dev/null | grep "$C2_ADDR" | head -n3 | tr -s ' ' | tr '\n' ';')"; found=1; fi
        if ss -ltn 2>/dev/null | grep -qE '127\.0\.0\.1:2223\b'; then PSF_KIND=indicator caution "something listens on 127.0.0.1:2223, the reverse SSH tunnel port in one of CrowdStrike's cases"; found=1; fi
    fi
    step "Processes started by CAS"
    local p c
    for p in $(cas_pids); do
        any=1
        while read -r c; do
            [[ -n "$c" ]] || continue
            if [[ "$c" =~ (^|/)(sh|bash|dash|zsh|python[0-9.]*|perl|jshell|nc|ncat|socat|curl|wget|ssh|openssl)([[:space:]]|$) ]]; then PSF_KIND=indicator bad "CAS process $p has a child: $c (CrowdStrike: watch for unusual child processes of CAS's Java process)"; found=1; fi
        done < <(ps --ppid "$p" -o args= 2>/dev/null)
    done
    step "Containers"
    CH_ANY=0; CH_FOUND=0; cas_hunt_containers
    [[ $CH_ANY -eq 1 ]] && any=1; [[ $CH_FOUND -eq 1 ]] && found=1
    [[ $CH_ANY -eq 1 ]] || inf "no running container with CAS in it"
    step "Logs and shell histories since $HUNT_SINCE"
    local n=0
    for d in $LOG_DIRS; do
        [[ -e "$d" ]] || continue
        while IFS= read -r f; do
            [[ -r "$f" ]] || continue; any=1
            l="$(read_log "$f" | grep -aE "$STRINGS_RE" | head -n3)"
            if [[ -n "$l" ]]; then n=$((n+1)); PSF_KIND=compromise bad "$f names the attacker's server or markers: $(head -c 300 <<<"$l" | tr '\n' ' ')"; found=1; fi
        done < <(find "$d" -xdev -maxdepth 4 -type f -newermt "$HUNT_SINCE" -size -500M 2>/dev/null)
    done
    while IFS=: read -r u _ _ _ _ h _; do
        for f in "$h/.bash_history" "$h/.zsh_history" "$h/.python_history" "$h/.jshell_history"; do
            [[ -r "$f" ]] || continue; any=1
            if grep -aqE "$STRINGS_RE|/tmp/poc" "$f"; then PSF_KIND=compromise bad "$f ($u): names the attacker's server, markers or /tmp/poc"; found=1; fi
            [[ "$f" == *jshell_history ]] && { PSF_KIND=indicator caution "$f ($u): JShell was used by this account; the attacker used JShell to decrypt CAS's LDAP password in memory"; found=1; }
        done
    done < <(getent passwd 2>/dev/null || cat /etc/passwd)
    [[ $any -eq 1 ]] || { echo; echo "===== Verdict ====="; echo "[?] Could not check: nothing could be read (run as root)."; return 2; }
    echo; echo "===== Verdict ====="
    if [[ $found -eq 1 ]]; then bad "Something to look at. If any of it is real: keep the evidence, take CAS off the network, rebuild it, and replace the signing keys, MFA enrollments and passwords it held"; return 1; fi
    ok "Nothing found in what could be read. CrowdStrike's attacker cleaned up, and its indicators are from three cases only: this is not proof"; return 0
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "Apereo CAS unauthenticated code execution (theme resolution; no CVE yet)"
    case "$CMD" in
        check) cmd_check "$@" ;;
        hunt) cmd_hunt "$@" ;;
        *) die "Unknown command: ${CMD} (check|hunt|version)" ;;
    esac
}
main "$@"; exit
# Assisted-by: Claude Opus 5.5
