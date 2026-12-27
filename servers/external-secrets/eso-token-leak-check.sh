#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# External Secrets Operator sends its own token to an attacker: check, hunt, mitigate  (v1)
# CVE-2026-130877 (Red Hat RHSB-2026-022)
# A user who may create or change External Secrets resources in one namespace
# can make the operator send its own Kubernetes ServiceAccount token to a
# server the user names. That identity reads every Secret in the cluster and
# can create tokens for any ServiceAccount: cluster administrator. CVSS 9.9.
# Published Dec. 12, 2026; no exploitation reported. Red Hat's knowledge base
# describes the same mechanism under CVE-2026-133354, pointing to the same
# bulletin.
#
#   The trigger is a Kubernetes auth block that names neither secretRef nor
#   serviceAccountRef: the operator then authenticates with its own token. The
#   paths: spec.provider.vault.auth.kubernetes and
#   spec.provider.akeyless.authSecretRef.kubernetesAuth on SecretStore and
#   ClusterSecretStore; spec.provider.auth.kubernetes on VaultDynamicSecret;
#   spec.generator.vaultDynamicSecretSpec.provider.auth.kubernetes on
#   ClusterGenerator. Namespace edit is enough, because the operator keeps
#   ClusterRoles that aggregate into edit. No fixed operator version was named
#   as of Dec. 20, 2026.
#
# Usage:
#   eso-token-leak-check.sh check            # read-only (kubectl or oc): the operator, ambient-identity stores, the aggregated roles, the policy
#   eso-token-leak-check.sh hunt             # read-only: API server audit log for tokens the operator minted for other ServiceAccounts
#   eso-token-leak-check.sh mitigate [--enforce] [--dry-run]
#                                            # ValidatingAdmissionPolicies that refuse auth blocks without an explicit identity (Audit and Warn first)
#   eso-token-leak-check.sh rollback [--dry-run]
#   eso-token-leak-check.sh version | --help
#
# Exit codes: check: 0 nothing to do, 1 exposed or findings, 2 could not
# check. hunt: 0 nothing found, 1 something to look at, 2 could not check. No
# External Secrets in the cluster: not applicable, exit 0.
#
# mitigate applies three ValidatingAdmissionPolicies (psf-eso-explicit-auth-*)
# and their bindings, after the shape Red Hat's knowledge base gives: an auth
# block must name secretRef or serviceAccountRef. They start with
# validationActions [Audit, Warn], so nothing is refused while audit events
# show which stores would be; --enforce switches them to [Deny, Audit]. Before
# --enforce, move legitimate stores to an explicit serviceAccountRef. rollback
# deletes the policies and bindings. Needs Kubernetes 1.30 or later
# (admissionregistration.k8s.io/v1); OpenShift 4.12 to 4.16: ask Red Hat.
# Do not edit the external-secrets-controller ClusterRole: the operator puts it
# back. Apply the platform fix in RHSB-2026-022 too.
#
# Environment: KUBECTL (kubectl or oc), AUDIT_LOGS (audit log files for hunt),
# PSF_LOCK_WAIT.
#
# Sources: Red Hat RHSB-2026-022, the CVE record, Bugzilla 2582108, and Red Hat
# knowledge base article 7151145 (mitigating CVE-2026-133354).
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/servers/external-secrets/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="eso-token-leak-check.sh"
SCRIPT_VERSION="1.0.1"
SCRIPT_DATE="2026-12-26"
CVE="CVE-2026-130877"
AUDIT_LOGS="${AUDIT_LOGS:-}"
STATE_DIR="${STATE_DIR:-${HOME:-/tmp}/.local/state/psf-security-patches/eso}"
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
read_log() { case "$1" in *.gz) gzip -dc -- "$1" 2>/dev/null ;; *) cat -- "$1" 2>/dev/null ;; esac; }

KC=""
pick_kubectl() {
    if [[ -n "${KUBECTL:-}" ]]; then KC="$KUBECTL"; elif have kubectl; then KC=kubectl; elif have oc; then KC=oc; else return 1; fi
    have python3 || die "python3 is needed to read the cluster's JSON"
    "$KC" version --request-timeout=10s >/dev/null 2>&1 || "$KC" get --raw /version --request-timeout=10s >/dev/null 2>&1 || return 2
    return 0
}
kget() { "$KC" get "$@" -o json --request-timeout=30s 2>/dev/null; }

# ambient-identity objects from a JSON list on stdin: "kind ns name server path"
AMBIENT_PY='
import json, sys
try: items = json.load(sys.stdin).get("items", [])
except Exception: items = []
def dig(o, path):
    for k in path:
        if not isinstance(o, dict) or k not in o: return None
        o = o[k]
    return o
paths = {
  "SecretStore": [("spec.provider.vault.auth.kubernetes", ["spec","provider","vault"]), ("spec.provider.akeyless.authSecretRef.kubernetesAuth", ["spec","provider","akeyless"])],
  "ClusterSecretStore": [("spec.provider.vault.auth.kubernetes", ["spec","provider","vault"]), ("spec.provider.akeyless.authSecretRef.kubernetesAuth", ["spec","provider","akeyless"])],
  "VaultDynamicSecret": [("spec.provider.auth.kubernetes", ["spec","provider"])],
  "ClusterGenerator": [("spec.generator.vaultDynamicSecretSpec.provider.auth.kubernetes", ["spec","generator","vaultDynamicSecretSpec","provider"])],
}
for it in items:
    kind = it.get("kind", "?")
    for p, base in paths.get(kind, []):
        blk = dig(it, p.split("."))
        if not isinstance(blk, dict): continue
        if "secretRef" in blk or "serviceAccountRef" in blk: continue
        b = dig(it, base) or {}
        srv = b.get("server") or b.get("akeylessGWApiURL") or "?"
        md = it.get("metadata", {})
        print(kind, md.get("namespace", "-"), md.get("name", "?"), srv, p)
'

RC=0
cmd_check() {
    [[ $# -eq 0 ]] || die "check takes no options"
    local st out line n=0 r
    pick_kubectl; st=$?
    [[ $st -eq 1 ]] && na_exit "neither kubectl nor oc is installed"
    [[ $st -eq 2 ]] && { echo "[?] Could not check: $KC cannot reach the cluster (check the context and credentials)."; return 2; }
    step "External Secrets Operator in the cluster"
    "$KC" get crd secretstores.external-secrets.io --request-timeout=20s >/dev/null 2>&1 || na_exit "the cluster has no External Secrets custom resources"
    out="$(kget deploy -A | python3 -I -c '
import json,sys
for d in json.load(sys.stdin).get("items",[]):
    for c in d.get("spec",{}).get("template",{}).get("spec",{}).get("containers",[]):
        if "external-secrets" in c.get("image",""): print(d["metadata"]["namespace"], d["metadata"]["name"], c["image"])')"
    if [[ -n "$out" ]]; then while IFS= read -r line; do inf "deployment $line"; done <<<"$out"; fi
    out="$(kget csv -A 2>/dev/null | python3 -I -c '
import json,sys
try: items=json.load(sys.stdin).get("items",[])
except Exception: items=[]
seen=set()
for c in items:
    n=c["metadata"]["name"]
    if "external-secrets" in n and n not in seen: seen.add(n); print(n, c.get("status",{}).get("phase","?"))' 2>/dev/null)"
    [[ -n "$out" ]] && while IFS= read -r line; do inf "operator (OLM): $line. Red Hat released fixed operator images on Dec. 21, 2026 (RHSA-2026:120286, 120342, 120371, 120397, 120546, and 120550): compare this version with the advisory for your channel"; done <<<"$out"
    step "Stores and generators that use the operator's own identity"
    for r in secretstores.external-secrets.io clustersecretstores.external-secrets.io vaultdynamicsecrets.generators.external-secrets.io clustergenerators.generators.external-secrets.io; do
        while IFS= read -r line; do
            [[ -n "$line" ]] || continue; n=$((n+1))
            PSF_KIND=exposed caution "$line: an auth block with neither secretRef nor serviceAccountRef sends the operator's token to that server. Confirm the server is yours, then give it an explicit serviceAccountRef"
        done < <(kget "$r" -A | python3 -I -c "$AMBIENT_PY")
    done
    [[ $n -eq 0 ]] && ok "no store or generator uses the operator's own identity" || RC=1
    step "Who can create stores"
    out="$(kget clusterrole external-secrets-edit | python3 -I -c 'import json,sys
try: l=json.load(sys.stdin).get("metadata",{}).get("labels",{})
except Exception: l={}
print(",".join(k for k,v in l.items() if "aggregate-to" in k and v=="true"))')"
    if [[ -n "$out" ]]; then caution "ClusterRole external-secrets-edit aggregates into $out: every user with namespace edit can create a SecretStore, which is all the flaw needs"; RC=1
    else inf "no aggregated external-secrets-edit ClusterRole found"; fi
    step "Admission policy"
    out="$(kget validatingadmissionpolicybindings | python3 -I -c 'import json,sys
try: items=json.load(sys.stdin).get("items",[])
except Exception: items=[]
for b in items:
    n=b["metadata"]["name"]
    if n.startswith("psf-eso-explicit-auth") or n.startswith("eso-require-explicit-auth"): print(n, ",".join(b.get("spec",{}).get("validationActions",[])))')"
    if [[ -z "$out" ]]; then caution "no policy refuses auth blocks without an explicit identity: $SCRIPT_NAME mitigate"; RC=1
    else while IFS= read -r line; do case "$line" in *Deny*) ok "policy binding $line (enforced)" ;; *) caution "policy binding $line: audit only; switch to --enforce once the audit events are clean" ;; esac; done <<<"$out"; fi
    echo; echo "===== Verdict ====="
    if [[ $RC -eq 1 ]]; then caution "Apply the platform fix in RHSB-2026-022, give every store an explicit serviceAccountRef, and enforce the admission policy ($SCRIPT_NAME mitigate, then --enforce). Then run $SCRIPT_NAME hunt"; return 1; fi
    ok "Nothing to do"; return 0
}

cmd_hunt() {
    [[ $# -eq 0 ]] || die "hunt takes no options"
    local f any=0 out found=0 tmp
    local -a logs=()
    step "API server audit log: tokens the operator's identity created"
    if [[ -n "$AUDIT_LOGS" ]]; then read -r -a logs <<<"$AUDIT_LOGS"
    else for f in /var/log/kubernetes/audit*.log* /var/log/kube-apiserver/audit*.log* /var/log/kubernetes/kube-apiserver-audit*.log*; do [[ -f "$f" ]] && logs+=("$f"); done; fi
    if [[ ${#logs[@]} -eq 0 ]] && pick_kubectl && [[ "$KC" == *oc ]]; then
        tmp="$(mktemp)"; trap 'rm -f -- "$tmp"' RETURN
        "$KC" adm node-logs --role=master --path=kube-apiserver/audit.log >"$tmp" 2>/dev/null && [[ -s "$tmp" ]] && logs+=("$tmp")
    fi
    for f in ${logs[@]+"${logs[@]}"}; do
        [[ -r "$f" ]] || continue; any=1
        out="$(read_log "$f" | python3 -I -c '
import json, sys
ESO = "system:serviceaccount:external-secrets:external-secrets"
seen = 0
for line in sys.stdin:
    i = line.find("{")
    if i < 0 or ESO not in line: continue
    try: e = json.loads(line[i:])
    except Exception: continue
    o = e.get("objectRef", {}); u = e.get("user", {}).get("username", "")
    if u == ESO and o.get("resource") == "serviceaccounts" and o.get("subresource") == "token" and e.get("verb") == "create":
        ns, n = o.get("namespace", "-"), o.get("name", "?")
        if ns != "external-secrets":
            seen += 1
            if seen <= 20: print("%s token for %s/%s from %s" % (e.get("requestReceivedTimestamp", "?"), ns, n, ",".join(e.get("sourceIPs", []))))
    ann = e.get("annotations", {})
    if any("validation_failure" in k for k in ann) and "explicit-auth" in json.dumps(ann):
        print("policy %s: %s %s/%s by %s" % (ann.get("validation.policy.admission.k8s.io/validation_failure","?")[:80], o.get("resource"), o.get("namespace","-"), o.get("name"), u))
')"
        if [[ -n "$out" ]]; then PSF_KIND=indicator bad "$f: the operator's identity minted tokens for ServiceAccounts outside its namespace, or the policy flagged a store:"; while IFS= read -r f; do echo "        $f"; done <<<"$out"; found=1; fi
    done
    echo; echo "===== Verdict ====="
    [[ $any -eq 1 ]] || { echo "[?] Could not check: no audit log was readable (set AUDIT_LOGS, or run with oc on OpenShift)."; return 2; }
    if [[ $found -eq 1 ]]; then caution "Something to look at (above). Preserve the audit evidence, contact your platform vendor, and rotate the Secrets and ServiceAccount tokens the operator's identity could reach, with your incident response"; return 1; fi
    ok "No token minted by the operator's identity outside its namespace in what could be read"; return 0
}

policy_yaml() {   # actions: "Audit, Warn" or "Deny, Audit"
    local act="$1" k res grp
    for k in stores vds gen; do
        case $k in
            stores) grp="external-secrets.io"; res='"secretstores", "clustersecretstores"' ;;
            vds) grp="generators.external-secrets.io"; res='"vaultdynamicsecrets"' ;;
            gen) grp="generators.external-secrets.io"; res='"clustergenerators"' ;;
        esac
        cat <<EOF
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: psf-eso-explicit-auth-$k
  labels: {app.kubernetes.io/managed-by: psf-security-patches}
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
    - apiGroups: ["$grp"]
      apiVersions: ["*"]
      operations: ["CREATE", "UPDATE"]
      resources: [$res]
  validations:
EOF
        case $k in
            stores)
                cat <<'EOF'
  - expression: "!has(object.spec.provider) || !has(object.spec.provider.vault) || !has(object.spec.provider.vault.auth) || !has(object.spec.provider.vault.auth.kubernetes) || has(object.spec.provider.vault.auth.kubernetes.secretRef) || has(object.spec.provider.vault.auth.kubernetes.serviceAccountRef)"
    message: "CVE-2026-130877: vault.auth.kubernetes must name secretRef or serviceAccountRef"
  - expression: "!has(object.spec.provider) || !has(object.spec.provider.akeyless) || !has(object.spec.provider.akeyless.authSecretRef) || !has(object.spec.provider.akeyless.authSecretRef.kubernetesAuth) || has(object.spec.provider.akeyless.authSecretRef.kubernetesAuth.secretRef) || has(object.spec.provider.akeyless.authSecretRef.kubernetesAuth.serviceAccountRef)"
    message: "CVE-2026-130877: akeyless kubernetesAuth must name secretRef or serviceAccountRef"
EOF
                ;;
            vds)
                cat <<'EOF'
  - expression: "!has(object.spec.provider) || !has(object.spec.provider.auth) || !has(object.spec.provider.auth.kubernetes) || has(object.spec.provider.auth.kubernetes.secretRef) || has(object.spec.provider.auth.kubernetes.serviceAccountRef)"
    message: "CVE-2026-130877: auth.kubernetes must name secretRef or serviceAccountRef"
EOF
                ;;
            gen)
                cat <<'EOF'
  - expression: "!has(object.spec.generator) || !has(object.spec.generator.vaultDynamicSecretSpec) || !has(object.spec.generator.vaultDynamicSecretSpec.provider) || !has(object.spec.generator.vaultDynamicSecretSpec.provider.auth) || !has(object.spec.generator.vaultDynamicSecretSpec.provider.auth.kubernetes) || has(object.spec.generator.vaultDynamicSecretSpec.provider.auth.kubernetes.secretRef) || has(object.spec.generator.vaultDynamicSecretSpec.provider.auth.kubernetes.serviceAccountRef)"
    message: "CVE-2026-130877: auth.kubernetes must name secretRef or serviceAccountRef"
EOF
                ;;
        esac
        cat <<EOF
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: psf-eso-explicit-auth-$k
  labels: {app.kubernetes.io/managed-by: psf-security-patches}
spec:
  policyName: psf-eso-explicit-auth-$k
  validationActions: [$act]
EOF
    done
}
cmd_mitigate() {
    local enforce=0 dry=0 st act f
    while [[ $# -gt 0 ]]; do case "$1" in --enforce) enforce=1 ;; --dry-run) dry=1 ;; *) die "Unknown mitigate option: $1 (--enforce --dry-run)" ;; esac; shift; done
    pick_kubectl; st=$?
    [[ $st -eq 0 ]] || die "kubectl or oc must reach the cluster"
    "$KC" get crd secretstores.external-secrets.io --request-timeout=20s >/dev/null 2>&1 || na_exit "the cluster has no External Secrets custom resources"
    act="Audit, Warn"; [[ $enforce -eq 1 ]] && act="Deny, Audit"
    mkdir -p "$STATE_DIR" && chmod 700 "$STATE_DIR" || die "cannot create $STATE_DIR"
    f="$STATE_DIR/policies.yaml"; policy_yaml "$act" >"$f"
    step "Admission policies: auth blocks must name an identity ($act)"
    if [[ $dry -eq 1 ]]; then
        "$KC" apply --dry-run=server -f "$f" 2>&1 | sed 's/^/  /' || true
        echo "[i] Dry run finished: the API server checked the policies, nothing was changed. The YAML is in $f"; return 0
    fi
    local out rc
    out="$("$KC" apply -f "$f" 2>&1)"; rc=$?
    sed 's/^/  /' <<<"$out"
    [[ $rc -eq 0 ]] || die "the API server refused the policies (Kubernetes 1.30 or later is needed)"
    {
        echo "applied" >"$STATE_DIR/applied.txt"
        ok "Policies applied in $act mode. Undo with: $SCRIPT_NAME rollback"
        inf "Check they compiled: $KC get validatingadmissionpolicy -l app.kubernetes.io/managed-by=psf-security-patches -o jsonpath='{range .items[*]}{.metadata.name}: {.status.typeChecking}{\"\\n\"}{end}'"
        [[ $enforce -eq 1 ]] || caution "Audit and Warn only: read the audit events, move legitimate stores to serviceAccountRef, then run: $SCRIPT_NAME mitigate --enforce"
    }
    return 0
}
cmd_rollback() {
    local dry=0 st k
    while [[ $# -gt 0 ]]; do case "$1" in --dry-run) dry=1 ;; *) die "Unknown rollback option: $1 (--dry-run)" ;; esac; shift; done
    pick_kubectl; st=$?
    [[ $st -eq 0 ]] || die "kubectl or oc must reach the cluster"
    for k in stores vds gen; do
        if [[ $dry -eq 1 ]]; then echo "  would delete validatingadmissionpolicybinding and validatingadmissionpolicy psf-eso-explicit-auth-$k"; continue; fi
        "$KC" delete validatingadmissionpolicybinding "psf-eso-explicit-auth-$k" --ignore-not-found >/dev/null 2>&1
        "$KC" delete validatingadmissionpolicy "psf-eso-explicit-auth-$k" --ignore-not-found >/dev/null 2>&1 && ok "removed psf-eso-explicit-auth-$k"
    done
    [[ $dry -eq 1 ]] && { echo "[i] Dry run finished: nothing was changed."; return 0; }
    rm -f -- "$STATE_DIR/applied.txt"
    caution "Stores without an explicit identity are accepted again"; return 0
}

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "External Secrets Operator token leak to cluster administrator ($CVE)"
    case "$CMD" in
        check) cmd_check "$@" ;;
        hunt) cmd_hunt "$@" ;;
        mitigate) cmd_mitigate "$@" ;;
        rollback) cmd_rollback "$@" ;;
        *) die "Unknown command: ${CMD} (check|hunt|mitigate|rollback|version)" ;;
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
