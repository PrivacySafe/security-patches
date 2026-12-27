#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# psf-run: check
# =============================================================================
# Post-quantum readiness: check, plan, and apply  (v1)
# The NSA's mission includes breaking encryption, including yours. Take its
# recommendations seriously, but approach them with skepticism.
#
# No CVE: a readiness check against the current guidance.
# On Dec. 2, 2026 the NSA told owners and vendors of National Security
# Systems to "immediately accelerate" the move to post-quantum cryptography
# (advisory PP-26-4956, "Immediate Actions to Push Toward Post-Quantum"). The
# same day the NSA, CISA, and the White House's Office of the National Cyber
# Director said AI companies had disclosed findings that affect some
# cryptography in use today, and that these are not an immediate, widespread
# threat. NIST's final IR 8547 (Oct. 27, 2026) deprecates RSA, ECDSA, EdDSA
# and (EC)DH at every key size after 2030 and disallows them after 2035. The
# risk to act on now is "harvest now, decrypt later": traffic recorded today
# with classical key exchange could be read later. Key exchange comes first;
# signatures and certificates follow as standards and browsers allow.
#
# The NSA's mission includes breaking encryption. It pushed a backdoored
# random number generator (Dual_EC_DRBG) into a NIST standard, withdrawn in
# 2014. It also wrote EternalBlue, around a Windows flaw it kept from
# Microsoft for more than five years, until the tool was stolen and leaked in
# 2017 and WannaCry and NotPetya used it against computers around the world.
# Its guidance is taken seriously because of what EternalBlue showed: the NSA
# knows about weaknesses long before the rest of us and tells nobody until it
# has to. ('guidance' gives the sources.) It is a warning to heed, not an
# authority to trust: the tool never relies on one algorithm alone, checks the
# NSA against European agencies and open implementations, and goes its own way
# where they differ (hybrids above all).
#
# The tool favors hybrids: a post-quantum algorithm combined with a classical
# one, so that a properly constructed hybrid keeps the session keys
# confidential even if one component is compromised. OpenSSL, OpenSSH and the
# browsers use them by default, and Germany's BSI and France's ANSSI recommend
# them. No RSA or elliptic-curve key is quantum-resistant at any size: P-384 and
# RSA-3072 are acceptable during the transition for certificates and signatures, and as the
# classical half of a hybrid, but key exchange with a classical algorithm
# alone, P-384 included, stays open to "harvest now, decrypt later". 256-bit
# curves (P-256, X25519, Ed25519) give about 128-bit classical strength,
# against about 192-bit for P-384, so the tool warns on each and suggests P-384:
# SecP384r1MLKEM1024 first in TLS (then X25519MLKEM768, the only hybrid
# browsers support), mlkem1024nistp384-sha384 in SSH where OpenSSH has it,
# ecp384-ke1_mlkem1024 in strongSwan (a required post-quantum preshared key, or
# PPK, where an older IPsec peer cannot use ML-KEM), and P-384 certificates and host keys.
# P-384 comes before X25519 at every level, hybrid against hybrid and
# classical against classical, including SSH's classical fallback.
#
# check looks at what decides post-quantum key exchange on this host: the
# OpenSSL library and the system crypto policy, the group settings of nginx,
# Apache, HAProxy, Dovecot, and Postfix, the certificates they serve and
# Certbot's renewal settings, SSH (naming the file that puts a classical
# algorithm first, every account's ~/.ssh/config, and pre-standard names from
# the Open Quantum Safe research fork such as kyber and dilithium), DNS
# (whether Unbound, BIND and systemd-resolved trust KSK-2024, the root key
# since Oct. 11, 2026; the algorithms of DNSSEC zone keys in BIND, Knot DNS
# and PowerDNS; and the key exchange of DNS over TLS and HTTPS),
# WireGuard, Tailscale, NetBird, OpenVPN and IPsec, Tor, and GnuPG (the version, and the GPG
# keys of the account that runs the check, judged one capability at a time: classical strength,
# post-quantum encryption, post-quantum signing, and compatibility; RSA-4096 meets our classical
# recommendation for GPG, and no RSA or elliptic-curve key is quantum-resistant). It also
# warns on old and weak cryptography they allow: TLS 1.0 and 1.1, SSLv3, RC4,
# 3DES and other weak suites, short Diffie-Hellman parameters, old curves,
# CBC ciphers, MD5 and SHA-1 MACs and signatures in SSH, DSA and short RSA
# keys, and SHA-1 and 256-bit DNSSEC algorithms. Each finding explains its
# security implications, and the assessment summary lists the commands to
# run. Where no stronger supported configuration exists yet (WireGuard, Tor,
# the X25519 hybrid that browsers and older OpenSSH need), the tool still
# warns, uses the strongest supported option, and lists the finding in the
# summary as a transitional limitation.
# plan prints only those commands. guidance prints our approach to NSA guidance, then
# the NSA, NIST, CISA, BSI, and ANSSI guidance in force, with dates and
# sources. apply ssh puts the hybrid
# post-quantum SSH key exchange first for sshd and for every user's ssh client,
# checks the result, and reloads sshd; rollback undoes it. A KexAlgorithms
# line for every host in a user's ~/.ssh/config still wins over it for that
# user. On a Mac, or for one desktop user, use ssh-pq-kex-check.sh.
#
# The tool reads configuration files directly. It runs openssl, ssh, sshd,
# ssh-keygen, tor, gpg, swanctl, tailscale, and certbot only to print versions and
# settings, and as root only if root owns them and every folder above them.
# gpg only lists this account's keys (--no-autostart: no agent is started);
# nothing is generated, exported, changed, or uploaded.
#
# Usage:
#   pq-readiness.sh check [--tls HOST:PORT] [--age FILE]
#                                    # read-only: findings, why they matter, the commands to run
#   pq-readiness.sh plan             # read-only: only the commands
#   pq-readiness.sh guidance         # the guidance in force, our approach to it, and sources
#   pq-readiness.sh apply ssh        # put post-quantum SSH key exchange first (root; --dry-run to preview)
#   pq-readiness.sh rollback         # undo apply ssh (root; --dry-run to preview)
#   pq-readiness.sh version
#   pq-readiness.sh --help
#
# check reads configuration, which does not prove what a server negotiates.
# --tls connects once to each address you name and reports the TLS 1.3 group
# that was used (OpenSSL 3.5 or later on this host). --age runs age-inspect on
# each age file you name and reports its recipient types, without decrypting
# it. Both can be given more than once; neither runs unless you ask.
#
# Exit codes: 0 no configuration changes recommended, 1 configuration changes
# recommended, 2 could not check or a change failed. A transitional
# limitation (WireGuard, Tor, the X25519 hybrids browsers and older OpenSSH
# need) is listed in the assessment summary and does not change the exit code
# on its own.
#
# What apply ssh writes (the hybrids this OpenSSH knows, the P-384 one first,
# then the algorithms already in use, so nothing is removed):
#   /etc/ssh/sshd_config.d/00-psf-pq-kex.conf
#   /etc/ssh/ssh_config.d/00-psf-pq-kex.conf
#   KexAlgorithms mlkem1024nistp384-sha384,mlkem768x25519-sha256,...
# (mlkem1024nistp384-sha384 only where this OpenSSH has it, as on RHEL 10.2)
# It keeps a copy of any file it replaces in
# /var/lib/psf-security-patches/pq-readiness/, runs sshd -t before reloading,
# and undoes the change if sshd -T or ssh -G does not then put a post-quantum
# algorithm first (an earlier KexAlgorithms line in sshd_config wins).
#
# Environment: PSF_ETC (default /etc), OPENSSL_BIN, SSH_BIN, SSHD_BIN,
# SSH_KEYGEN_BIN, TOR_BIN, GPG_BIN, SWANCTL_BIN, TAILSCALE_BIN, NETBIRD_BIN,
# ROSENPASS_BIN, GPGSM_BIN, AGE_INSPECT_BIN, OBSCURA_VERSION, CERTBOT_BIN (default: the first of /usr/bin, /snap/bin,
# /usr/local/bin and /opt/certbot/bin that has certbot), CRYPTO_POLICY_DIR, STATE_DIR, SSHD_RELOAD (the command that
# reloads sshd), DNS_VAR_DIRS (where BIND keeps keys and its managed-keys
# database), TRUST_ANCHOR_DIRS (systemd-resolved's trust anchor folders); for tests OPENSSL_VERSION_LINE, OPENSSL_KEMS, CLIENT_KEX,
# SERVER_KEX, CLIENT_CONF, SERVER_CONF, SSH_VERSION, SSH_KEX_LIST,
# TOR_VERSION_LINE, TOR_LIBS, GPG_VERSION, GPG_SECRET_KEYLIST and GPG_KEYLIST
# (gpg --with-colons listings), SWAN_VERSION, TAILSCALE_VERSION, NETBIRD_PRESENT,
# NETBIRD_VERSION and NETBIRD_STATUS (netbird status -d), CERTBOT_VERSION.
# GNUPGHOME chooses the GnuPG keyring, as it does for gpg.
#
# Sources: NSA press release and advisory PP-26-4956 (Dec. 2, 2026); joint
# statement of ONCD, NSA, and CISA (Dec. 2, 2026); NIST IR 8547 final
# (Oct. 27, 2026); NSA CNSA 2.0 FAQ; NIST on Dual_EC_DRBG (2014); on
# EternalBlue, The Washington Post, NPR, and Microsoft's Brad Smith (May 2017); Executive Order 14412 and OMB M-26-15
# (June 2026); NSPM-19 (Dec. 11, 2026); CISA product categories for PQC (Jan. 23, 2026); OpenSSL 3.5
# release notes and CVE-2026-2673; OpenSSH post-quantum page; the Tor
# Project's post-quantum TLS notice to relay operators; Chrome's Merkle Tree
# Certificates plan (Feb. 27, 2026); Anthropic's lattice papers and the
# Cryptography Incident Review Group's statement (Nov. 30, 2026); EFF on
# Certbot and P-384 (Dec. 4, 2026); the Certbot 5.11.0 change log (Dec. 8, 2026); BSI TR-02102-1 (2026-01) and ANSSI's
# position on hybrid post-quantum cryptography; Tailscale 1.106 and NetBird's
# post-quantum notes (December 2026); OpenVPN's post-quantum guide; RFC 8996
# and RFC 7465; IANA on the root KSK-2024 rollover; RFC 9904 and RFC 9905;
# Cloudflare on ML-DSA-44 DNSSEC in 1.1.1.1 (Sept. 10, 2026); Chrome on
# distrusting P-256 CA keys and Mozilla's post-quantum transition (Dec. 3
# 2026); ISO/IEC 18033-2 Amendment 2 (June 2026), BSI TR-02102-1 and ANSSI on
# FrodoKEM, and BSI on Classic McEliece (Oct. 1, 2026); NIST SP 800-208 and
# RFC 8554 on stateful hash-based signatures; Reuters on the NSA, Juniper and
# Dual_EC (Oct. 28, 2020); The New York Times on the Dec. 2 briefing (Dec. 9, 2026); BSI's
# notes on Classic McEliece (Oct. 1, 2026).
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/system/post-quantum/
# =============================================================================
set -uo pipefail
SELF="$0"
SCRIPT_NAME="pq-readiness.sh"
SCRIPT_VERSION="1.14.0"
SCRIPT_DATE="2026-12-26"
ETC="${PSF_ETC:-/etc}"
OPENSSL_BIN="${OPENSSL_BIN:-/usr/bin/openssl}"
SSH_BIN="${SSH_BIN:-/usr/bin/ssh}"
SSHD_BIN="${SSHD_BIN:-/usr/sbin/sshd}"
TOR_BIN="${TOR_BIN:-/usr/bin/tor}"
GPG_BIN="${GPG_BIN:-/usr/bin/gpg}"
CERTBOT_BIN="${CERTBOT_BIN:-}"
SWANCTL_BIN="${SWANCTL_BIN:-/usr/sbin/swanctl}"
SSH_KEYGEN_BIN="${SSH_KEYGEN_BIN:-/usr/bin/ssh-keygen}"
TAILSCALE_BIN="${TAILSCALE_BIN:-/usr/bin/tailscale}"
NETBIRD_BIN="${NETBIRD_BIN:-/usr/bin/netbird}"
GPGSM_BIN="${GPGSM_BIN:-/usr/bin/gpgsm}"
AGE_INSPECT_BIN="${AGE_INSPECT_BIN:-/usr/bin/age-inspect}"
TLS_TARGETS=(); AGE_FILES=()
ROSENPASS_BIN="${ROSENPASS_BIN:-/usr/bin/rosenpass}"
CRYPTO_POLICY_DIR="${CRYPTO_POLICY_DIR:-/usr/share/crypto-policies/policies/modules}"
STATE_DIR="${STATE_DIR:-/var/lib/psf-security-patches/pq-readiness}"
SSHD_DROPIN="$ETC/ssh/sshd_config.d/00-psf-pq-kex.conf"
SSH_DROPIN="$ETC/ssh/ssh_config.d/00-psf-pq-kex.conf"
PQ_SSH_RE='^(mlkem768x25519-sha256|mlkem1024nistp384-sha384|mlkem768nistp256-sha256|sntrup761x25519-sha512(@openssh\.com)?)$'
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
root_safe() {
    local p="$1" d
    [[ "${EUID:-$(id -u)}" -ne 0 ]] && { [[ -x "$p" ]]; return; }
    [[ -x "$p" && "$(stat -c %u "$p" 2>/dev/null)" == 0 ]] || return 1
    d="$(dirname "$p")"; while [[ "$d" != "/" ]]; do [[ "$(stat -c %u "$d" 2>/dev/null)" == 0 ]] || return 1; d="$(dirname "$d")"; done
    return 0
}

is_root() { [[ "${EUID:-$(id -u)}" -eq 0 ]]; }
SELF_CMD="$(printf '%q ' "$0" "$@")"; SELF_CMD="${SELF_CMD% }"
need_root() {
    local how="${2-, or add --dry-run to see what it would do}"
    is_root && return 0
    if have sudo; then die "${1}: run it as root, for example: sudo ${SELF_CMD}${how}"
    else die "${1}: run it as root (sudo is not installed here)${how}"; fi
}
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
        { exec {lk_rc}>>"$STATE_DIR/.lock" && flock -w "${PSF_LOCK_WAIT:-30}" "$lk_rc"; } 2>/dev/null || die "another run of ${SCRIPT_NAME} that changes this host is still in progress (lock: $STATE_DIR/.lock)"
        PSF_LOCK_HELD=1; return 0
    fi
    lk_rc=0; PSF_LOCK_HELD=1 flock -o -E 99 -w "${PSF_LOCK_WAIT:-30}" "$STATE_DIR/.lock" "${BASH:-bash}" "$0" "$@" || lk_rc=$?
    [[ $lk_rc -eq 99 ]] && die "another run of ${SCRIPT_NAME} that changes this host is still in progress (lock: $STATE_DIR/.lock)"
    exit "$lk_rc"
}

# ---------- what the host has ------------------------------------------------
PLAN=(); RC=0; CHECKED=0
todo()  { local c; [[ "${_PSF_FMT:-}" == jsonl ]] && declare -F _psf_rec >/dev/null && _psf_rec action "" "$*"; for c in "${PLAN[@]+"${PLAN[@]}"}"; do [[ "$c" == "$*" ]] && return 0; done; PLAN+=("$*"); }
HARD=0
need()  { RC=1; [[ "${1:-}" == hard ]] && HARD=1; return 0; }
# limit LABEL MESSAGE: a WARN about a transitional limitation (no stronger supported configuration here yet);
# listed in the assessment summary, and it does not change the exit code on its own
LIMITS=()
limit() { local label="$1" c; shift; PSF_KIND=limit caution "$*"; for c in "${LIMITS[@]+"${LIMITS[@]}"}"; do [[ "$c" == "$label" ]] && return 0; done; LIMITS+=("$label"); }
run_safe() { local b="$1"; shift; root_safe "$b" || return 1; "$b" "$@" 2>/dev/null; }

OS_ID=""; OS_VER=""; OS_LIKE=""
read_os() {
    local f="$ETC/os-release"
    [[ -r "$f" ]] || return 0
    OS_ID="$(sed -n 's/^ID=//p' "$f" | tr -d '"' | head -n1)"
    OS_VER="$(sed -n 's/^VERSION_ID=//p' "$f" | tr -d '"' | head -n1)"
    OS_LIKE="$(sed -n 's/^ID_LIKE=//p' "$f" | tr -d '"' | head -n1)"
}
# the Red Hat family: RHEL and its rebuilds, numbered as RHEL is
is_rhel_family() { case "$OS_ID" in rhel|rocky|almalinux|ol|centos|redhat) return 0 ;; esac; return 1; }
# RHEL major and minor version, as two numbers ("9 7"); minor 0 when the release has none
rhel_ver() { local v="${OS_VER:-0}"; echo "${v%%.*} $([[ "$v" == *.* ]] && echo "${v#*.}" | grep -oE '^[0-9]+' || echo 0)"; }

OSSL_VER=""; OSSL_PQ=0; OSSL_P384H=0; OSSL_SIG_PQ=0; OSSL_DEFAULT_BUG=0
openssl_info() {
    local line kems sigs
    line="${OPENSSL_VERSION_LINE:-$(run_safe "$OPENSSL_BIN" version)}" || true
    [[ -n "$line" ]] || return 1
    [[ "$line" == *LibreSSL* ]] && { OSSL_VER="LibreSSL $(grep -oE '[0-9]+\.[0-9]+\.[0-9]+' <<<"$line" | head -n1)"; return 0; }
    # the library the services load, when the command line tool says it differs
    if [[ "$line" =~ Library:\ OpenSSL\ ([0-9]+\.[0-9]+\.[0-9]+) ]]; then OSSL_VER="${BASH_REMATCH[1]}"
    else OSSL_VER="$(grep -oE '[0-9]+\.[0-9]+\.[0-9]+' <<<"$line" | head -n1)"; fi
    kems="${OPENSSL_KEMS-$(run_safe "$OPENSSL_BIN" list -kem-algorithms)}"
    sigs="${OPENSSL_SIGS-$(run_safe "$OPENSSL_BIN" list -signature-algorithms)}"
    grep -qi 'X25519MLKEM768' <<<"$kems" && OSSL_PQ=1
    grep -qi 'SecP384r1MLKEM1024' <<<"$kems" && OSSL_P384H=1
    grep -qi 'ML-DSA' <<<"$sigs" && OSSL_SIG_PQ=1
    # CVE-2026-2673: a server group list that uses the DEFAULT keyword may not pick the hybrid group
    if [[ "$OSSL_VER" =~ ^3\.5\.([0-9]+)$ ]] && (( BASH_REMATCH[1] < 6 )); then OSSL_DEFAULT_BUG=1; fi
    if [[ "$OSSL_VER" =~ ^3\.6\.([0-9]+)$ ]] && (( BASH_REMATCH[1] < 2 )); then OSSL_DEFAULT_BUG=1; fi
    return 0
}

upgrade_hint() {
    case "$OS_ID:$OS_VER" in
        ubuntu:24.04) echo "Ubuntu 24.04 ships OpenSSL 3.0; Canonical has announced a backport of 3.5 for it, without a date; Ubuntu 26.04 LTS ships 3.5 with X25519MLKEM768 on by default" ;;
        ubuntu:22.04) echo "Ubuntu 22.04 ships OpenSSL 3.0; Ubuntu 26.04 LTS ships 3.5 with X25519MLKEM768 on by default" ;;
        ubuntu:2[0-5].*) echo "Ubuntu 26.04 LTS ships OpenSSL 3.5 with X25519MLKEM768 on by default" ;;
        debian:12) echo "Debian 12 ships OpenSSL 3.0; Debian 13 ships 3.5" ;;
        debian:1[01]) echo "Debian $OS_VER ships OpenSSL 1.1.1; Debian 13 ships 3.5" ;;
        fedora:*) echo "Fedora $OS_VER ships OpenSSL older than 3.5; Fedora 43 and later ship 3.5" ;;
        trisquel:*) echo "Trisquel $OS_VER is based on Ubuntu 24.04 or earlier and ships OpenSSL 3.0; no Trisquel release ships OpenSSL 3.5 yet" ;;
        *)
            if is_rhel_family; then
                local maj min; read -r maj min <<<"$(rhel_ver)"
                if (( maj <= 8 )); then echo "RHEL $OS_VER and its rebuilds have no ML-KEM in OpenSSL; RHEL 9.7 has it with the PQ subpolicy, and RHEL 10.1 and later have it on by default"
                elif (( maj == 9 )); then echo "RHEL $OS_VER and its rebuilds have no ML-KEM in OpenSSL; RHEL 9.7 and later ship OpenSSL 3.5, with ML-KEM in the PQ subpolicy"
                else echo "RHEL $OS_VER and its rebuilds have no ML-KEM in OpenSSL; RHEL 10.1 and later ship OpenSSL 3.5 with ML-KEM on by default"; fi
            else echo "post-quantum TLS needs a maintained OpenSSL release with post-quantum support (3.5 LTS, supported until April 8, 2030, or newer) or a distribution package that backports it"; fi ;;
    esac
}

# ---------- checks -------------------------------------------------------------
check_guidance_brief() {
    step "The guidance in force (run 'guidance' for details and sources)"
    inf "The NSA's mission includes breaking encryption, including yours (it worked to backdoor Dual_EC_DRBG, and EternalBlue was its own exploit, kept from Microsoft for five years until it leaked; 'guidance' gives the sources): its guidance is read as a warning about what a capable attacker knows, not as a guarantee, and checked against BSI, ANSSI, NIST, and open implementations"
    inf "NSA, Dec. 2, 2026 (PP-26-4956): inventory cryptography; TLS 1.3 with post-quantum settings; post-quantum CAs; re-sign code; update software; isolate what cannot be upgraded"
    inf "NIST IR 8547 (final, Oct. 27, 2026): RSA, ECDSA, EdDSA, and (EC)DH deprecated after 2030, disallowed after 2035, at every key size"
    inf "CNSA 2.0: required in new National Security Systems from Jan. 1, 2027 (ML-KEM-1024, ML-DSA-87, LMS, or XMSS for code signing). We differ on signing: LMS and XMSS break if a counter is ever reused (a restored backup or cloned signer can do it), so we prefer SLH-DSA, which the NSA left off its list"
    inf "Chrome stops trusting certificate authorities on ECDSA P-256 in chains that end at a root in the Chrome Root Store on March 15, 2027 (full-page warning); locally trusted private CAs are exempt. Edge and Apple plan the same for that date, and Microsoft removes P-256 roots from Windows on Feb. 23, 2027. From Jan. 15, 2027 Apple bars CAs in its program from signing server certificates with P-256 keys. Firefox prefers P-384 when a hybrid is not available"
    inf "\"Harvest now, decrypt later\": key exchange is the part to fix now; certificates and signatures can only be forged once a quantum computer exists"
    inf "Hybrid first: a properly constructed hybrid of a post-quantum and a classical algorithm keeps the session keys confidential even if one component is compromised; Germany's BSI and France's ANSSI recommend hybrids, and OpenSSL, OpenSSH and the browsers use them by default"
    inf "256-bit curves (P-256, X25519, Ed25519) give about 128-bit classical strength, against about 192-bit for P-384: this tool favors P-384 over X25519 at every level (hybrid against hybrid, classical against classical) and warns on each 256-bit curve. The one exception: X25519MLKEM768 stays ahead of classical P-384, because for a browser the choice is that hybrid or no post-quantum protection at all"
}

check_openssl() {
    step "OpenSSL: the TLS library most services on this host use"
    if ! openssl_info; then inf "openssl not found (or, as root, not owned by root): TLS readiness not checked"; return; fi
    CHECKED=1
    if [[ "$OSSL_VER" == LibreSSL* ]]; then
        caution "$OSSL_VER: check its release notes for ML-KEM; this tool reads only OpenSSL's algorithm lists"; need
        return
    fi
    if [[ $OSSL_PQ -eq 1 ]]; then
        ok "OpenSSL $OSSL_VER offers hybrid post-quantum key exchange: X25519MLKEM768 (first in its default list)$([[ $OSSL_P384H -eq 1 ]] && echo " and SecP384r1MLKEM1024 (ML-KEM-1024 with P-384)")"
        [[ $OSSL_SIG_PQ -eq 1 ]] && inf "ML-DSA signatures are available too, for internal certificates and code signing"
        [[ $OSSL_DEFAULT_BUG -eq 1 ]] && inf "upstream OpenSSL $OSSL_VER has CVE-2026-2673 unless your distribution backported the fix: a server group list built with the DEFAULT keyword may not pick the hybrid group (fixed in 3.5.6 and 3.6.2); see the TLS services below"
    else
        caution "OpenSSL $OSSL_VER has no ML-KEM: TLS here can only use classical groups (X25519, P-256, P-384), so recorded sessions stay readable to a future quantum computer. $(upgrade_hint)"
        need
        case "$OS_ID" in
            ubuntu) todo "Upgrade to Ubuntu 26.04 LTS (OpenSSL 3.5): sudo do-release-upgrade" ;;
            debian) todo "Upgrade to Debian 13 (OpenSSL 3.5): follow the Debian 13 release notes, chapter 4" ;;
            fedora) todo "Upgrade to Fedora 43 or later (OpenSSL 3.5): sudo dnf system-upgrade download --releasever=43, then sudo dnf system-upgrade reboot" ;;
            trisquel) todo "No Trisquel release ships OpenSSL 3.5 yet: put a TLS terminator on OpenSSL 3.5 or later in front, and upgrade once a Trisquel release does" ;;
            *)
                if is_rhel_family; then
                    local maj min; read -r maj min <<<"$(rhel_ver)"
                    if (( maj == 9 )); then todo "Update to RHEL 9.7 or later (OpenSSL 3.5): sudo dnf upgrade, then turn ML-KEM on: sudo update-crypto-policies --set DEFAULT:PQ"
                    elif (( maj >= 10 )); then todo "Update to RHEL 10.1 or later (OpenSSL 3.5, ML-KEM on by default): sudo dnf upgrade"
                    else todo "Upgrade to RHEL 10.1 or later (OpenSSL 3.5, ML-KEM on by default), or to RHEL 9.7 or later with the PQ subpolicy: see Red Hat's in-place upgrade documentation (Leapp)"; fi
                else todo "Upgrade to a release with a maintained OpenSSL that has post-quantum support, 3.5 LTS or newer (Ubuntu 26.04 LTS, Debian 13, Fedora 43, RHEL 9.7, or 10.1)"; fi ;;
        esac
        inf "Until then, a TLS terminator in front (a load balancer, CDN or reverse proxy on OpenSSL 3.5 or later) can give the public side post-quantum key exchange"
    fi
    if [[ "$OSSL_VER" =~ ^(0|1)\. ]]; then
        caution "OpenSSL $OSSL_VER is past its end of life (1.1.1 ended in September 2023): no security fixes, no TLS 1.3 before 1.1.1, no post-quantum groups"; need
    fi
    [[ "$OSSL_VER" =~ ^3\.0\. ]] && inf "upstream support for OpenSSL 3.0 ended on Sept. 7, 2026; GNU/Linux distributions such as Ubuntu and Red Hat still patch their own 3.0 packages, so check yours is in support"
    local cnf
    for cnf in "$ETC/ssl/openssl.cnf" "$ETC/pki/tls/openssl.cnf"; do
        [[ -r "$cnf" ]] || continue
        if grep -qiE '^[[:space:]]*MinProtocol[[:space:]]*=[[:space:]]*(SSLv3|TLSv1(\.[01])?)[[:space:]]*$' "$cnf"; then caution "$cnf allows $(sed -nE 's/^[[:space:]]*MinProtocol[[:space:]]*=[[:space:]]*([^[:space:]]+).*/\1/p' "$cnf" | head -n1) for every program that uses OpenSSL's defaults"; need; todo "In $cnf set: MinProtocol = TLSv1.2"; fi
        if grep -qiE '^[[:space:]]*CipherString[[:space:]]*=.*@SECLEVEL=[01]' "$cnf"; then caution "$cnf lowers OpenSSL's security level to 0 or 1, which allows SHA-1 signatures and short keys"; need; todo "In $cnf remove @SECLEVEL=0 or 1 from CipherString (the default is 2)"; fi
    done
    check_crypto_policy
}

check_crypto_policy() {
    local cur="$ETC/crypto-policies/state/current" be="$ETC/crypto-policies/back-ends/opensslcnf.config" pol mods=""
    [[ -r "$cur" ]] || return 0
    pol="$(head -n1 "$cur")"
    if [[ "$pol" == LEGACY* ]]; then caution "system crypto policy $pol allows SHA-1, TLS 1.0 and 1.1 in some back ends, and 2048-bit Diffie-Hellman"; need; todo "Move off the LEGACY crypto policy: sudo update-crypto-policies --set DEFAULT (test the old peers that needed it first)"; fi
    if [[ -r "$be" ]] && grep -qi 'mlkem' "$be"; then ok "system crypto policy $pol includes ML-KEM groups"; return; fi
    [[ $OSSL_PQ -eq 1 ]] || { inf "system crypto policy: $pol"; return; }
    [[ -d "$CRYPTO_POLICY_DIR" ]] && mods="$(cd "$CRYPTO_POLICY_DIR" && ls -- *.pmod 2>/dev/null | sed 's/\.pmod$//' | grep -i pq | tr '\n' ' ')"
    bad "system crypto policy $pol leaves ML-KEM out, so services that follow it use classical key exchange although OpenSSL offers more"
    need hard
    if [[ -n "$mods" ]]; then todo "Add the post-quantum subpolicy (available here: ${mods% }): sudo update-crypto-policies --set ${pol%%:*}:${mods%% *}"
    else todo "Update crypto-policies (RHEL 10.1 and later include ML-KEM in DEFAULT; RHEL 9.7 has it in the PQ subpolicy; on Fedora, install the latest crypto-policies), then: sudo update-crypto-policies --set DEFAULT"; fi
}

TLS_FILES=(); CERTS=(); CHAINS=(); GROUPS_SET=" "
collect_tls_files() {
    local d f
    TLS_FILES=()
    for d in nginx apache2 httpd haproxy dovecot postfix; do
        [[ -d "$ETC/$d" ]] || continue
        while IFS= read -r -d '' f; do TLS_FILES+=("$f"); done < <(find -L "$ETC/$d" -maxdepth 4 -type f \( -name '*.conf' -o -name '*.cfg' -o -name 'main.cf' -o -path '*/sites-enabled/*' -o -path '*/conf.d/*' \) -print0 2>/dev/null)
    done
    # Files in sites-available, conf-available, mods-available, modules-available, and nginx's
    # snippets are not in force unless a file that is includes them (Debian enables them by symlink).
    local kept=() maybe=() inc=""
    for f in "${TLS_FILES[@]}"; do
        case "$f" in */sites-available/*|*/conf-available/*|*/mods-available/*|*/modules-available/*|*/snippets/*) maybe+=("$f") ;; *) kept+=("$f") ;; esac
    done
    [[ ${#maybe[@]} -gt 0 ]] || return 0
    [[ ${#kept[@]} -gt 0 ]] && inc="$(grep -hiE '^[[:space:]]*(include|includeoptional)[[:space:]]' "${kept[@]}" 2>/dev/null)"
    TLS_FILES=("${kept[@]}")
    for f in "${maybe[@]}"; do
        grep -qF -- "$(basename "$f")" <<<"$inc" && TLS_FILES+=("$f")
    done
    return 0
}
groups_example() {
    case "$1" in
        nginx) echo "ssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768:secp384r1;" ;;
        apache) echo "SSLOpenSSLConfCmd Groups SecP384r1MLKEM1024:X25519MLKEM768:secp384r1" ;;
        haproxy) echo "curves SecP384r1MLKEM1024:X25519MLKEM768:P-384 (on the bind line, or ssl-default-bind-curves in global)" ;;
        dovecot) echo "ssl_curve_list = SecP384r1MLKEM1024:X25519MLKEM768:secp384r1" ;;
        postfix) echo "tls_eecdh_auto_curves = SecP384r1MLKEM1024 X25519MLKEM768 secp384r1" ;;
    esac
}
GROUPS_WHY="SecP384r1MLKEM1024 first (ML-KEM-1024 with P-384), X25519MLKEM768 second because it is the only hybrid browsers support, classical P-384 last; no P-256. Add X25519 at the end only if old clients fail"
P256_RE='^(prime256v1|p-256|secp256r1|secp256r1mlkem768)$'
split_groups() { tr ': ,' '\n\n\n' <<<"$1" | sed 's/^[*?]//' | grep -v '^$'; }
judge_groups() {   # kind file line value
    local kind="$1" f="$2" n="$3" v="$4" first p256 todo_line
    todo_line="In $f line $n write: $(groups_example "$kind") ($GROUPS_WHY), then reload the service"
    if [[ $OSSL_DEFAULT_BUG -eq 1 ]] && grep -q 'DEFAULT' <<<"$v"; then
        caution "$f:$n uses DEFAULT with OpenSSL $OSSL_VER (CVE-2026-2673): the hybrid group may not be chosen. Fixed in 3.5.6 and 3.6.2; distributions backport the fix without changing the version, so check your package's changelog"; need
        todo "Update OpenSSL to a package that fixes CVE-2026-2673 (upstream 3.5.6 or 3.6.2), or: $todo_line"
        return
    fi
    if grep -qiE '^(auto|default)$' <<<"$v"; then
        if [[ $OSSL_PQ -eq 1 ]]; then
            caution "$f:$n leaves the choice to OpenSSL ($v): its default puts X25519MLKEM768 first and also offers P-256 and X25519, 256-bit curves weaker than P-384"; need
            todo "$todo_line"
        else ok "$f:$n leaves the choice to OpenSSL ($v)"; fi
        return
    fi
    if ! grep -qi 'mlkem' <<<"$v"; then
        if [[ $OSSL_PQ -eq 1 ]]; then bad "$f:$n sets the groups to $v: this turns post-quantum key exchange off although OpenSSL offers it"; need hard
        else caution "$f:$n sets the groups to $v: after the OpenSSL upgrade this line would still keep post-quantum key exchange off"; need; fi
        todo "$todo_line"
        return
    fi
    first="$(split_groups "$v" | head -n1)"
    p256="$(split_groups "$v" | grep -iE "$P256_RE" | tr '\n' ' ')"
    local fine=1
    if ! grep -qi 'mlkem' <<<"$first"; then
        caution "$f:$n lists a hybrid group, but $first comes first: a client that offers both may get classical key exchange"; need; fine=0
    elif [[ "${first,,}" == x25519mlkem768 && $OSSL_P384H -eq 1 ]]; then
        caution "$f:$n puts X25519MLKEM768 first: its classical half is X25519, a 256-bit curve; put SecP384r1MLKEM1024 first and keep X25519MLKEM768 second for browsers"; need; fine=0
    fi
    local x i=0 xi="" pi=""
    for x in $(split_groups "$v" | grep -vi mlkem); do
        i=$((i + 1))
        [[ -z "$xi" && "${x,,}" == x25519 ]] && xi=$i
        [[ -z "$pi" && "${x,,}" =~ ^(secp384r1|p-384|secp521r1|p-521)$ ]] && pi=$i
    done
    if [[ -n "$xi" ]] && { [[ -z "$pi" ]] || (( xi < pi )); }; then
        caution "$f:$n puts classical X25519 before P-384 (or leaves P-384 out): a client without a hybrid would get X25519"; need; fine=0
    fi
    if [[ -n "$p256" ]]; then
        caution "$f:$n offers P-256 (${p256% }): a 256-bit curve, about 128-bit classical strength against about 192-bit for P-384"; need; fine=0
    fi
    local old; old="$(split_groups "$v" | grep -iE '^(secp192r1|prime192v1|secp224r1|p-224|secp256k1|brainpool.*|ffdhe2048|sect.*)$' | tr '\n' ' ')"
    if [[ -n "$old" ]]; then caution "$f:$n offers old or weak groups (${old% }): remove them"; need; fine=0; fi
    if [[ $fine -eq 1 ]]; then
        ok "$f:$n puts a P-384 hybrid first: $v"
        if split_groups "$v" | grep -qix x25519mlkem768; then
            limit "TLS: X25519MLKEM768 kept for browsers" "$f:$n keeps X25519MLKEM768, whose classical half is X25519, a 256-bit curve: browsers support no other hybrid, so for them it is the only option that resists \"harvest now, decrypt later\""
        else
            caution "$f:$n has no X25519MLKEM768: browsers support no other hybrid, so they fall back to classical key exchange"; need; todo "$todo_line"
        fi
    else todo "$todo_line"; fi
}
judge_protocols() {   # kind file line value
    local kind="$1" f="$2" n="$3" t="$4" old="" tok
    case "$t" in
        old:*) old="${t#old:}" ;;
        pf:*) t="${t#pf:}"
              for tok in $(tr ':, ' '\n\n\n' <<<"$t"); do
                  case "$tok" in ">=SSLv3"|">=TLSv1"|">=TLSv1.1"|SSLv3|TLSv1|TLSv1.1) old="${old:+$old }$tok" ;; esac
              done ;;
        *) if [[ "$kind" == nginx || "$kind" == apache ]]; then
               for tok in $t; do case "$tok" in SSLv2|SSLv3|TLSv1|TLSv1.1|+SSLv3|+TLSv1|+TLSv1.1) old="${old:+$old }$tok" ;; esac; done
               if [[ "$t" != *TLSv1.3* && ( "$kind" == nginx || ( "$t" != *all* ) ) ]] || [[ "$t" == *-TLSv1.3* ]]; then
                   bad "$f:$n leaves TLS 1.3 out ($t): hybrid post-quantum groups exist only in TLS 1.3"; need hard
                   if [[ "$kind" == nginx ]]; then todo "In $f line $n write: ssl_protocols TLSv1.2 TLSv1.3;"; else todo "In $f line $n write: SSLProtocol -all +TLSv1.2 +TLSv1.3"; fi
               fi
           fi ;;
    esac
    [[ -n "$old" ]] || return 0
    caution "$f:$n allows old protocol versions ($old): TLS 1.0 and 1.1 are deprecated since 2021 (RFC 8996) and SSLv3 is broken"; need
    case "$kind" in
        nginx) todo "In $f line $n write: ssl_protocols TLSv1.2 TLSv1.3;" ;;
        apache) todo "In $f line $n write: SSLProtocol -all +TLSv1.2 +TLSv1.3" ;;
        haproxy) todo "In $f line $n use: ssl-min-ver TLSv1.2" ;;
        dovecot) todo "In $f line $n write: ssl_min_protocol = TLSv1.2" ;;
        postfix) todo "In $f line $n write >=TLSv1.2 (on port 25 an old sender then falls back to plain text, so judge that trade-off for smtpd_tls_protocols)" ;;
    esac
}
judge_ciphers() {   # kind file line value
    local kind="$1" f="$2" n="$3" ci="$4" w
    if [[ "$ci" == *-grade ]]; then w="${ci%-grade} grade"
    else w="$(weak_tokens "$ci")"; fi
    [[ -n "$w" ]] || return 0
    caution "$f:$n allows weak ciphers ($w): RC4, 3DES, DES, export, NULL and MD5 suites are broken or too weak (RFC 7465 bans RC4)"; need
    todo "In $f line $n allow only AEAD suites (ECDHE with AES-GCM or ChaCha20-Poly1305), or remove the setting to use the library default; prefix anything you keep out with !"
}
judge_dh() {   # file line paramfile
    local f="$1" n="$2" p="$3" bits
    [[ -r "$p" ]] || { inf "$f:$n names $p (not readable)"; return 0; }
    bits="$(run_safe "$OPENSSL_BIN" pkeyparam -in "$p" -noout -text | grep -oE '\(([0-9]+) bit' | grep -oE '[0-9]+' | head -n1)"
    [[ -n "$bits" ]] || bits="$(run_safe "$OPENSSL_BIN" dhparam -in "$p" -noout -text | grep -oE '\(([0-9]+) bit' | grep -oE '[0-9]+' | head -n1)"
    [[ -n "$bits" ]] || return 0
    if (( bits < 2048 )); then caution "$p: $bits-bit Diffie-Hellman parameters, too short today (Logjam)"; need; todo "Replace $p with 3072-bit parameters (openssl dhparam -out $p 3072) or remove the setting; TLS 1.3 and ECDHE do not use it"
    elif (( bits < 3072 )); then inf "$p: $bits-bit Diffie-Hellman parameters (only TLS 1.2 clients without ECDHE use them; below 3072 bits, about 128-bit strength)"; fi
}
check_tls_services() {
    step "TLS services: settings that choose the key exchange groups"
    collect_tls_files
    if [[ ${#TLS_FILES[@]} -eq 0 ]]; then inf "no nginx, Apache, HAProxy, Dovecot, or Postfix configuration found under $ETC"; return; fi
    CHECKED=1
    local f n l v kind t ci dh kinds=" "
    for f in "${TLS_FILES[@]}"; do
        case "$f" in */nginx/*) kind=nginx ;; */apache2/*|*/httpd/*) kind=apache ;; */haproxy/*) kind=haproxy ;; */dovecot/*) kind=dovecot ;; */postfix/*) kind=postfix ;; esac
        [[ "$kinds" == *" $kind "* ]] || kinds+="$kind "
        while IFS=: read -r n l; do
            l="${l%%#*}"; v=""; t=""; ci=""; dh=""
            case "$kind" in
                nginx)   [[ "$l" =~ ^[[:space:]]*ssl_ecdh_curve[[:space:]]+([^;]+) ]] && v="${BASH_REMATCH[1]}"
                         [[ "$l" =~ ^[[:space:]]*ssl_protocols[[:space:]]+([^;]+) ]] && t="${BASH_REMATCH[1]}"
                         [[ "$l" =~ ^[[:space:]]*ssl_ciphers[[:space:]]+([^;]+) ]] && ci="${BASH_REMATCH[1]}"
                         [[ "$l" =~ ^[[:space:]]*ssl_dhparam[[:space:]]+([^;[:space:]]+) ]] && dh="${BASH_REMATCH[1]}" ;;
                apache)  [[ "$l" =~ SSLOpenSSLConfCmd[[:space:]]+(Curves|Groups)[[:space:]]+([^[:space:]]+) ]] && v="${BASH_REMATCH[2]}"
                         [[ "$l" =~ ^[[:space:]]*SSLProtocol[[:space:]]+(.*) ]] && t="${BASH_REMATCH[1]}"
                         [[ "$l" =~ ^[[:space:]]*SSLCipherSuite[[:space:]]+(SSL[[:space:]]+)?([^[:space:]]+)[[:space:]]*$ ]] && ci="${BASH_REMATCH[2]}"
                         [[ "$l" =~ SSLOpenSSLConfCmd[[:space:]]+DHParameters[[:space:]]+\"?([^\"[:space:]]+) ]] && dh="${BASH_REMATCH[1]}" ;;
                haproxy) [[ "$l" =~ (^|[[:space:]])(ssl-default-bind-curves|ssl-default-server-curves|curves)[[:space:]]+([^[:space:]]+) ]] && v="${BASH_REMATCH[3]}"
                         [[ "$l" =~ ssl-min-ver[[:space:]]+(SSLv3|TLSv1\.0|TLSv1\.1) ]] && t="old:${BASH_REMATCH[1]}"
                         [[ "$l" =~ (^|[[:space:]])(force-sslv3|force-tlsv10|force-tlsv11)([[:space:]]|$) ]] && t="old:${BASH_REMATCH[2]}"
                         [[ "$l" =~ (^|[[:space:]])(ssl-default-bind-ciphers|ssl-default-server-ciphers|ciphers)[[:space:]]+([^[:space:]]+) ]] && ci="${BASH_REMATCH[3]}" ;;
                dovecot) [[ "$l" =~ ^[[:space:]]*ssl_curve_list[[:space:]]*=[[:space:]]*(.+) ]] && v="${BASH_REMATCH[1]}"
                         [[ "$l" =~ ^[[:space:]]*ssl_min_protocol[[:space:]]*=[[:space:]]*(SSLv3|TLSv1|TLSv1\.1)[[:space:]]*$ ]] && t="old:${BASH_REMATCH[1]}"
                         [[ "$l" =~ ^[[:space:]]*ssl_cipher_list[[:space:]]*=[[:space:]]*(.+) ]] && ci="${BASH_REMATCH[1]}"
                         [[ "$l" =~ ^[[:space:]]*ssl_dh[[:space:]]*=[[:space:]]*\<?([^[:space:]]+) ]] && dh="${BASH_REMATCH[1]}" ;;
                postfix) [[ "$l" =~ ^[[:space:]]*tls_eecdh_auto_curves[[:space:]]*=[[:space:]]*(.+) ]] && v="${BASH_REMATCH[1]}"
                         [[ "$l" =~ ^[[:space:]]*(smtpd|smtp|lmtp)_tls_(mandatory_)?protocols[[:space:]]*=[[:space:]]*(.*) ]] && t="pf:${BASH_REMATCH[3]}"
                         [[ "$l" =~ ^[[:space:]]*(smtpd|smtp)_tls_(mandatory_)?ciphers[[:space:]]*=[[:space:]]*(export|low)[[:space:]]*$ ]] && ci="${BASH_REMATCH[3]}-grade"
                         [[ "$l" =~ ^[[:space:]]*smtpd_tls_dh1024_param_file[[:space:]]*=[[:space:]]*([^[:space:]]+) ]] && dh="${BASH_REMATCH[1]}" ;;
            esac
            v="${v%"${v##*[![:space:]]}"}"
            [[ -n "$v" ]] && { GROUPS_SET+="$kind "; judge_groups "$kind" "$f" "$n" "$v"; }
            [[ -n "$t" ]] && judge_protocols "$kind" "$f" "$n" "$t"
            [[ -n "$ci" ]] && judge_ciphers "$kind" "$f" "$n" "$ci"
            [[ -n "$dh" ]] && judge_dh "$f" "$n" "$dh"
        done < <(grep -nE 'ssl_ecdh_curve|ssl_protocols|ssl_ciphers|ssl_dhparam|SSLOpenSSLConfCmd|SSLProtocol|SSLCipherSuite|curves|ssl-min-ver|force-|ciphers|ssl_curve_list|ssl_min_protocol|ssl_cipher_list|ssl_dh|tls_eecdh_auto_curves|_tls_|dh1024' "$f" 2>/dev/null)
        collect_certs "$kind" "$f"
    done
    # a service with no group setting gets OpenSSL's default list
    for kind in $kinds; do
        [[ " $GROUPS_SET " == *" $kind "* ]] && continue
        if [[ $OSSL_PQ -eq 1 ]]; then
            caution "$kind sets no key exchange groups, so it uses OpenSSL's default: X25519MLKEM768 first, then classical X25519, P-256, and P-384. 256-bit curves are weaker than P-384"; need
            todo "Set the $kind key exchange groups: $(groups_example "$kind") ($GROUPS_WHY), then reload $kind"
        else inf "$kind sets no key exchange groups; after the OpenSSL upgrade, set them to put a P-384 hybrid first: $(groups_example "$kind")"; fi
    done
    return 0
}


collect_certs() {   # kind file: certificate paths the configuration names
    local kind="$1" f="$2" p
    while IFS= read -r p; do
        p="${p%;}"; p="${p#<}"; p="${p//\"/}"
        if [[ "$p" == CHAIN:* ]]; then p="${p#CHAIN:}"; [[ "$p" == /* ]] && CHAINS+=("$p"); continue; fi
        [[ -n "$p" && "$p" == /* ]] || continue
        if [[ -d "$p" ]]; then for x in "$p"/*.pem "$p"/*.crt; do [[ -f "$x" ]] && CERTS+=("$x"); done
        else CERTS+=("$p"); fi
    done < <(case "$kind" in
        nginx)   sed -nE 's/^[[:space:]]*ssl_certificate[[:space:]]+([^;[:space:]]+).*/\1/p' "$f" ;;
        apache)  sed -nE 's/^[[:space:]]*SSLCertificateFile[[:space:]]+([^[:space:]]+).*/\1/p' "$f"
                 sed -nE 's/^[[:space:]]*SSLCertificateChainFile[[:space:]]+([^[:space:]]+).*/\1/p' "$f" | while IFS= read -r x; do printf 'CHAIN:%s\n' "$x"; done ;;
        haproxy) grep -oE '[[:space:]]crt[[:space:]]+[^[:space:]]+' "$f" | awk '{print $2}' ;;
        dovecot) sed -nE 's/^[[:space:]]*ssl_cert[[:space:]]*=[[:space:]]*<?([^[:space:]]+).*/\1/p' "$f" ;;
        postfix) sed -nE 's/^[[:space:]]*smtpd_tls_cert_file[[:space:]]*=[[:space:]]*([^[:space:]]+).*/\1/p' "$f" ;;
    esac 2>/dev/null)
}
# Chrome stops trusting CA keys on ECDSA P-256 (secp256r1) from March 15, 2027, 00:00 UTC,
# in chains that end at a root in the Chrome Root Store: a server certificate whose chain
# runs through such a CA gets a full-page warning, whatever the server certificate's own key.
# Chrome's Dec. 11, 2026 clarification exempts locally trusted private CAs. Edge and Apple
# plan the same for March 15, 2027; Microsoft removes P-256 roots from Windows on Feb. 23, 2027. Apple bars
# CAs in its program from signing subscriber certificates with P-256 keys from Jan. 15, 2027.
# Mozilla is weighing a similar step for Firefox.
P256_CA_DEADLINE="2027-03-15"
P256_CA_OTHERS="Edge and Apple plan the same for that date, and Microsoft removes P-256 roots from Windows on Feb. 23, 2027"
# Does the first certificate in $1 lead to a root in this system's trust store, with the
# certificates in every file given as intermediates? 0: yes (a public chain, as far as this
# system's store matches the Chrome Root Store), 1: no (likely a private CA), 2: no store.
chain_public() {
    local store="" s args=()
    for s in "$ETC/ssl/certs/ca-certificates.crt" "$ETC/pki/tls/certs/ca-bundle.crt" "$ETC/pki/ca-trust/extracted/pem/tls-ca-bundle.pem" "$ETC/ssl/cert.pem"; do
        [[ -r "$s" ]] && { store="$s"; break; }
    done
    [[ -n "$store" ]] || return 2
    for s in "$@"; do args+=(-untrusted "$s"); done
    openssl verify -no-CApath -no_check_time -CAfile "$store" "${args[@]}" "$1" >/dev/null 2>&1 && return 0
    return 1
}
# CA certificates in a PEM file, past the first unless all=1: one line each,
# "curve|subject|not after" for those on P-256, "other|subject|" for the rest
chain_cas() {   # file [all]
    local f="$1" all="${2:-0}" b
    [[ -r "$f" ]] || return 0
    run_safe "$OPENSSL_BIN" crl2pkcs7 -nocrl -certfile "$f" | run_safe "$OPENSSL_BIN" pkcs7 -print_certs -text -noout | awk -v all="$all" '
        function out() { if (n > (all ? 0 : 1) && ca) print (p256 ? "p256" : "other") "|" subj "|" na }
        /^Certificate:/ { out(); n++; ca=0; p256=0; subj=""; na=""; next }
        /^[[:space:]]*Subject:/ { sub(/^[[:space:]]*Subject: */, ""); subj=$0 }
        /^[[:space:]]*Not After *:/ { sub(/^[[:space:]]*Not After *: */, ""); na=$0 }
        /CA:TRUE/ { ca=1 }
        /(ASN1 OID|NIST CURVE): (prime256v1|P-256)/ { p256=1 }
        END { out() }'
}
check_certificates() {
    step "Certificates the services present"
    local c d seen=" " fps=" " fp txt alg bits curve end n=0 rsa4096=0 pq=0 le reissue
    for d in "$ETC"/letsencrypt/live/*/cert.pem; do [[ -f "$d" ]] && CERTS+=("$d"); done
    if [[ ${#CERTS[@]} -eq 0 ]]; then inf "no certificate named in a TLS configuration or under $ETC/letsencrypt/live"; return; fi
    for c in "${CERTS[@]}"; do
        [[ "$seen" == *" $c "* ]] && continue; seen+="$c "
        [[ $n -lt 25 ]] || { inf "(more certificates not listed)"; break; }
        if [[ ! -r "$c" ]]; then inf "$c: not readable (run as root)"; continue; fi
        txt="$(run_safe "$OPENSSL_BIN" x509 -in "$c" -noout -text -fingerprint -sha256)" || { inf "$c: openssl could not read it"; continue; }
        fp="$(sed -nE 's/^sha256 Fingerprint=(.*)/\1/Ip' <<<"$txt" | head -n1)"
        if [[ -n "$fp" ]]; then [[ "$fps" == *" $fp "* ]] && continue; fps+="$fp "; fi
        n=$((n + 1))
        alg="$(sed -nE 's/^[[:space:]]*Public Key Algorithm: (.*)/\1/p' <<<"$txt" | head -n1)"
        bits="$(grep -oE 'Public-Key: \(([0-9]+) bit' <<<"$txt" | grep -oE '[0-9]+' | head -n1)"
        curve="$(sed -nE 's/^[[:space:]]*(ASN1 OID|NIST CURVE): (.*)/\2/p' <<<"$txt" | tail -n1)"
        end="$(sed -nE 's/^[[:space:]]*Not After *: (.*)/\1/p' <<<"$txt" | head -n1)"
        case "$alg" in
            rsaEncryption) alg="RSA ${bits:-?}"; [[ "${bits:-0}" -ge 4096 ]] && rsa4096=1 ;;
            id-ecPublicKey) alg="ECDSA ${curve:-?}" ;;
            *ML-DSA*|*ml-dsa*|*SLH-DSA*) pq=1 ;;
        esac
        [[ "$c" =~ /letsencrypt/live/([^/]+)/ ]] && le="${BASH_REMATCH[1]}" || le=""
        if [[ -n "$le" ]]; then reissue="Move the Certbot certificate $le to P-384 (this also records P-384 in its renewal file; observe Let's Encrypt's certificate issuance rate limits): $(certbot_fix "$le")"
        else reissue="Reissue $c with an ECDSA P-384 key at its next renewal"; fi
        case "$alg" in
            RSA*) [[ "${bits:-0}" -lt 3072 && -n "$le" ]] && LE_FLAGGED+=" $le "
                  if [[ "${bits:-0}" -lt 2048 ]]; then bad "$c: $alg, expires ${end:-?}: too short even today; replace it with ECDSA P-384"; need hard; todo "${reissue/ at its next renewal/ now}"
                  elif [[ "${bits:-0}" -lt 3072 ]]; then caution "$c: $alg, expires ${end:-?}: below RSA-3072 (about 128-bit classical strength) and P-384 (about 192-bit)"; need; todo "$reissue"
                  else inf "$c: $alg, expires ${end:-?}: the strongest classical choice for now, still not quantum-safe"; fi ;;
            *prime256v1*|*P-256*|*secp256k1*) [[ -n "$le" ]] && LE_FLAGGED+=" $le "; caution "$c: $alg, expires ${end:-?}: a 256-bit curve, about 128-bit classical strength against about 192-bit for P-384"; need; todo "$reissue" ;;
            *secp384r1*|*P-384*|*secp521r1*|*P-521*) inf "$c: $alg, expires ${end:-?}: the strongest classical choice for now, still not quantum-safe" ;;
            "ECDSA "*) caution "$c: $alg, expires ${end:-?}: a curve outside the browsers' P-256 and P-384"; need; todo "Reissue $c with an ECDSA P-384 key" ;;
            ED25519) caution "$c: Ed25519, expires ${end:-?}: a 256-bit curve, and browsers do not accept it for HTTPS"; need; todo "Reissue $c with an ECDSA P-384 key at its next renewal" ;;
            *) inf "$c: $alg, expires ${end:-?}" ;;
        esac
        check_chain "$c" "$end" "$txt" "$le"
    done
    for c in "${CHAINS[@]}"; do check_chain "$c" "" "" "" 1; done
    [[ $n -gt 0 ]] && CHECKED=1
    inf "HTTPS certificates: no post-quantum web certificates exist yet, so ECDSA P-384 (or RSA-3072 and up) is the choice for now. Browsers trust RSA and ECDSA roots only, and Chrome plans post-quantum HTTPS through Merkle Tree Certificates rather than post-quantum X.509 (wider trials from Q1 2027). A forged certificate needs a quantum computer at the time of the attack, so recorded traffic is not at risk from it"
    [[ $rsa4096 -eq 1 ]] && inf "Forgery risk: RSA-4096 is stronger but still not quantum-proof; key size does not help against Shor's algorithm, and NIST deprecates RSA at every size after 2030"
    [[ $pq -eq 1 ]] && ok "an ML-DSA or SLH-DSA certificate is in use (internal clients only: browsers do not accept them)"
    inf "Private CAs: RSA-3072 or P-384 roots now, and a parallel ML-DSA-87 CA where you can; OpenSSL 3.5 can issue ML-DSA certificates for internal use"
}
check_chain() {   # file leaf-not-after leaf-text letsencrypt-name [chain-file-only]
    local c="$1" end="$2" txt="$3" le="$4" only="${5:-0}" files=("$1") line cas="" kind subj na sig iss sub e dl
    [[ "$only" -eq 0 && "$c" == */cert.pem && -r "${c%/cert.pem}/chain.pem" ]] && files+=("${c%/cert.pem}/chain.pem")
    for f in "${files[@]}"; do
        local a=0; [[ "$only" -eq 1 || "$f" != "$c" ]] && a=1
        while IFS= read -r line; do [[ -n "$line" ]] && cas+="$line"$'\n'; done < <(chain_cas "$f" "$a")
    done
    if grep -q '^p256|' <<<"$cas"; then
        local pub=0; chain_public "${files[@]}" || pub=$?
        while IFS='|' read -r kind subj na; do
            [[ "$kind" == p256 ]] || continue
            if [[ "$pub" -eq 1 ]]; then
                inf "$c: its chain runs through a CA on ECDSA P-256 ($subj) but does not lead to a root in this system's trust store, so it looks like a private CA. Chrome's planned distrust applies only to chains that end at a root in the Chrome Root Store, not to locally trusted private CAs; P-384 or RSA CA keys remain the stronger choice"
                continue
            fi
            [[ "$only" -eq 1 ]] && { caution "$c: the chain file holds a CA on ECDSA P-256 ($subj): if the chain ends at a root in the Chrome Root Store, Chrome stops trusting it on March 15, 2027 (locally trusted private CAs are exempt). $P256_CA_OTHERS"; need; todo "Replace the chain in $c with one from a CA whose keys are P-384 or RSA, before March 15, 2027"; continue; }
            e="$(date -u -d "$end" +%s 2>/dev/null || echo 0)"; dl="$(date -u -d "$P256_CA_DEADLINE" +%s)"
            if [[ "$e" -gt "$dl" ]]; then
                bad "$c: its chain runs through a CA on ECDSA P-256 ($subj). In chains that end at a root in the Chrome Root Store, Chrome stops trusting such CAs on March 15, 2027 and will block this certificate then, before it expires (${end}); locally trusted private CAs are exempt. $P256_CA_OTHERS"; need hard
            else
                caution "$c: its chain runs through a CA on ECDSA P-256 ($subj). In chains that end at a root in the Chrome Root Store, Chrome stops trusting such CAs on March 15, 2027; this certificate expires first (${end:-?}), so the next one must come from a CA whose keys are P-384 or RSA. $P256_CA_OTHERS"; need
            fi
            if [[ -n "$le" ]]; then todo "Renew the Certbot certificate $le so its chain no longer runs through a P-256 CA, before March 15, 2027 (Let's Encrypt's P-384 intermediates qualify)"
            else todo "Get $c reissued by a CA whose intermediate and root keys are P-384 or RSA, and install the new chain, before March 15, 2027"; fi
        done <<<"$cas"
    elif [[ "$only" -eq 0 && -z "$cas" && -n "$txt" && ${#CHAINS[@]} -eq 0 ]]; then
        # no chain in the file: the issuer's signature is the only clue
        sig="$(sed -nE 's/^[[:space:]]*Signature Algorithm: (.*)/\1/p' <<<"$txt" | head -n1)"
        iss="$(sed -nE 's/^[[:space:]]*Issuer: (.*)/\1/p' <<<"$txt" | head -n1)"; sub="$(sed -nE 's/^[[:space:]]*Subject: (.*)/\1/p' <<<"$txt" | head -n1)"
        if [[ "$sig" == ecdsa-with-SHA256 && "$iss" != "$sub" ]]; then
            caution "$c: its issuer ($iss) signed with ecdsa-with-SHA256, which usually means a CA key on ECDSA P-256, and the file holds no chain to confirm it. Chrome stops trusting P-256 CAs in chains that end at a root in the Chrome Root Store on March 15, 2027 (locally trusted private CAs are exempt): check the chain the server sends (openssl s_client -connect HOST:443 -showcerts)"
            need
        fi
    fi
}

# Certbot keeps the key type, curve and RSA size of each certificate in its
# renewal file, and renews with the same settings. A certificate pinned there
# to P-256 or RSA stays that way at every renewal. Certbot 5.11.0 (Dec. 8, 2026)
# made P-384 the default curve, but a certificate issued with --reuse-key keeps
# its old key, and Certbot refuses to change a reused key's curve unless
# --new-key is added; --reuse-key --new-key replaces the key once and keeps
# reusing the new one (Certbot change log, 5.11.0; renewal.py). Distributions
# may carry the new default as a patch to an older release, so the version
# alone does not decide.
LE_FLAGGED=" "
CERTBOT_V=""
certbot_reuses() {   # name: is reuse_key set in its renewal file?
    local f="$ETC/letsencrypt/renewal/$1.conf"
    [[ -r "$f" ]] && grep -qiE '^[[:space:]]*reuse_key[[:space:]]*=[[:space:]]*(true|yes|on|1)[[:space:]]*$' "$f"
}
certbot_fix() {      # name: the command that moves the certificate to a new P-384 key
    if certbot_reuses "$1"; then
        echo "sudo certbot renew --cert-name $1 --force-renewal --reuse-key --new-key --key-type ecdsa --elliptic-curve secp384r1"
    else
        echo "sudo certbot renew --cert-name $1 --key-type ecdsa --elliptic-curve secp384r1 --force-renewal"
    fi
}
certbot_live_curve() {   # name: the curve of its current certificate, if readable
    local c="$ETC/letsencrypt/live/$1/cert.pem"
    [[ -r "$c" ]] && have openssl || return 0
    openssl x509 -in "$c" -noout -text 2>/dev/null | sed -nE 's/^[[:space:]]*NIST CURVE: (P-[0-9]+).*/\1/p' | head -n1
}
certbot_version() {
    local b
    if [[ -n "${CERTBOT_VERSION:-}" ]]; then CERTBOT_V="$CERTBOT_VERSION"; return; fi
    for b in "$CERTBOT_BIN" /usr/bin/certbot /snap/bin/certbot /usr/local/bin/certbot /opt/certbot/bin/certbot; do
        [[ -n "$b" && -x "$b" ]] || continue
        CERTBOT_V="$(run_safe "$b" --version | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)"
        [[ -n "$CERTBOT_V" ]] && return
    done
}
certbot_default_p384() {   # 0 yes, 1 no, 2 unknown
    [[ -n "$CERTBOT_V" ]] || return 2
    ver_lt "$CERTBOT_V" 5.11.0 && return 1
    return 0
}
check_certbot_renewal() {
    local f name kt curve size what fix n=0 reuse why
    for f in "$ETC"/letsencrypt/renewal/*.conf; do
        [[ -f "$f" ]] || continue
        if [[ $n -eq 0 ]]; then
            step "Certbot renewal settings"
            certbot_version
            if certbot_default_p384; then ok "Certbot $CERTBOT_V: P-384 is the default curve (5.11.0 and later)"
            elif [[ -n "$CERTBOT_V" ]]; then
                caution "Certbot $CERTBOT_V predates 5.11.0, which made P-384 the default curve; unless the distribution patched in the new default, certificates without a curve in their renewal file renew with P-256"; need
                todo "Update Certbot to 5.11.0 or later, or set elliptic_curve = secp384r1 in each renewal file under $ETC/letsencrypt/renewal"
            else inf "Certbot's version could not be read; 5.11.0 and later default to P-384"; fi
        fi
        n=$((n + 1))
        if [[ ! -r "$f" ]]; then inf "$f: not readable (run as root)"; continue; fi
        name="$(basename "$f" .conf)"
        kt="$(sed -nE 's/^[[:space:]]*key_type[[:space:]]*=[[:space:]]*([A-Za-z0-9]+).*/\1/p' "$f" | tail -n1)"
        curve="$(sed -nE 's/^[[:space:]]*elliptic_curve[[:space:]]*=[[:space:]]*([A-Za-z0-9]+).*/\1/p' "$f" | tail -n1)"
        size="$(sed -nE 's/^[[:space:]]*rsa_key_size[[:space:]]*=[[:space:]]*([0-9]+).*/\1/p' "$f" | tail -n1)"
        reuse=""; certbot_reuses "$name" && reuse=1
        fix="$(certbot_fix "$name")"
        what=""
        if [[ "$kt" == rsa || ( -z "$kt" && -n "$size" ) ]]; then
            [[ "${size:-2048}" -lt 3072 ]] && what="renews as RSA-${size:-2048}"
        elif [[ "$kt" == ecdsa ]]; then
            case "$curve" in
                secp384r1|secp521r1) ok "$f: renews as ECDSA ${curve}"; continue ;;
                "") if [[ -n "$reuse" ]]; then
                        case "$(certbot_live_curve "$name")" in
                            P-384|P-521) ok "$f: reuses its existing key (reuse_key), which is ECDSA $(certbot_live_curve "$name")"; continue ;;
                            P-256) what="reuses its existing ECDSA P-256 key (reuse_key)" ;;
                            *) what="reuses its existing key (reuse_key), whose curve is not recorded" ;;
                        esac
                    elif certbot_default_p384; then ok "$f: renews with Certbot's default curve, P-384"; continue
                    else inf "$f: renews with Certbot's default curve: P-384 from Certbot 5.11.0, P-256 before it; or set elliptic_curve = secp384r1 now"; continue; fi ;;
                *) what="is pinned to ECDSA $curve" ;;
            esac
        else
            inf "$f: no key type recorded, so Certbot's default applies (P-384 from Certbot 5.11.0)"; continue
        fi
        [[ -n "$what" ]] || { inf "$f: renews as RSA-$size"; continue; }
        if [[ -n "$reuse" && "$what" != reuses* ]]; then what="reuses its key (reuse_key) and $what"; fi
        if [[ -n "$reuse" ]]; then
            why=": Certbot 5.11.0 keeps a reused key, and refuses to change its key type or curve without --new-key"
        else
            why=": every renewal keeps it, even with Certbot 5.11.0's P-384 default"
        fi
        if [[ "$LE_FLAGGED" == *" $name "* ]]; then
            caution "$f $what$why; moving the certificate to P-384 (above) also changes this file"
        else
            caution "$f $what$why"; need
            todo "Move the Certbot certificate $name to P-384 (this also updates $f; observe Let's Encrypt's certificate issuance rate limits): $fix"
        fi
    done
    [[ $n -gt 0 ]] && CHECKED=1
    return 0
}

client_kex() {
    [[ -n "${CLIENT_KEX:-}" ]] && { echo "$CLIENT_KEX"; return 0; }
    run_safe "$SSH_BIN" -G localhost | awk '$1=="kexalgorithms" {print $2; exit}'
}
server_kex() {
    [[ -n "${SERVER_KEX:-}" ]] && { echo "$SERVER_KEX"; return 0; }
    is_root || return 1
    run_safe "$SSHD_BIN" -T | awk '$1=="kexalgorithms" {print $2; exit}'
}
ssh_version() {
    [[ -n "${SSH_VERSION:-}" ]] && { echo "$SSH_VERSION"; return; }
    root_safe "$SSH_BIN" || return
    "$SSH_BIN" -V 2>&1 | grep -oE 'OpenSSH_[0-9]+\.[0-9]+' | head -n1 | sed 's/OpenSSH_//'
}
ssh_kex_list() {   # every key exchange this OpenSSH knows
    [[ -n "${SSH_KEX_LIST:-}" ]] && { tr ',' '\n' <<<"$SSH_KEX_LIST"; return; }
    run_safe "$SSH_BIN" -Q kex
}
has_pq_ssh() { tr ',' '\n' <<<"$1" | grep -qE "$PQ_SSH_RE"; }
first_of() { cut -d, -f1 <<<"$1"; }
ssh_knows() { ssh_kex_list | grep -qxF "$1"; }
best_first() {   # is this first algorithm the strongest hybrid this OpenSSH has?
    if ssh_knows mlkem1024nistp384-sha384; then [[ "$1" == mlkem1024nistp384-sha384 ]]
    else [[ "$1" =~ ^(mlkem768x25519-sha256|sntrup761x25519-sha512(@openssh\.com)?)$ ]]; fi
}
classical_p384_first() {   # list: does classical P-384 come before classical X25519?
    local a i=0 c="" p=""
    ssh_knows ecdh-sha2-nistp384 || return 0
    for a in ${1//,/ }; do
        i=$((i + 1))
        [[ -z "$c" && "$a" == curve25519-sha256* ]] && c=$i
        [[ -z "$p" && "$a" =~ ^ecdh-sha2-nistp(384|521)$ ]] && p=$i
    done
    [[ -z "$c" ]] || { [[ -n "$p" ]] && (( p < c )); }
}
best_order() { best_first "$(first_of "$1")" && classical_p384_first "$1"; }
judge_ssh_first() {   # who first-algorithm
    local who="$1" a="$2"
    case "$a" in
        mlkem1024nistp384-sha384) ok "$who: $a first (ML-KEM-1024 with P-384)" ;;
        mlkem768nistp256-sha256) caution "$who: $a first: its classical half is P-256, a 256-bit curve weaker than P-384"; need; SSH_FIX=1 ;;
        mlkem768x25519-sha256|sntrup761x25519-sha512*)
            if ssh_knows mlkem1024nistp384-sha384; then caution "$who: $a first: its classical half is X25519, a 256-bit curve; this OpenSSH also has mlkem1024nistp384-sha384 (ML-KEM-1024 with P-384)"; need; SSH_FIX=1
            else limit "SSH: X25519 hybrid (this OpenSSH has no P-384 hybrid)" "$who: $a, whose classical half is X25519, a 256-bit curve. It stays first because it is the only option here that resists \"harvest now, decrypt later\"; a P-384 hybrid (mlkem1024nistp384-sha384) is in RHEL 10.2 and later"; fi ;;
        *) bad "$who: $a first: classical key exchange for most connections"; need hard; SSH_FIX=1 ;;
    esac
}
# ---------- which file decides the SSH client's key exchange ----------------
# RECS: file<TAB>line<TAB>scope<TAB>keyword<TAB>value, in the order ssh reads them; scope "all" means every host.
RECS=""; WALKED=" "; WALK_HOME=""
OQS_RE='(kyber|dilithium|frodokem|falcon[0-9]|sphincs|bike-l[0-9]|hqc-[0-9]|mceliece|-oqs-|oqs-|@openquantumsafe\.org|(^|,)mlkem(512|768|1024)-sha)'
cfg_lines() {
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
            match) if [[ "${v,,}" == all ]]; then scope="all"; else scope="Match $v"; fi ;;
            include)
                for pat in $v; do
                    case "$pat" in \~/*) pat="$WALK_HOME/${pat#\~/}" ;; /*) ;; *) pat="$base/$pat" ;; esac
                    for g in $pat; do [[ -f "$g" ]] && walk_cfg "$g" "$base" "$scope" $((depth + 1)); done
                done ;;
            *) RECS+="$f"$'\t'"$n"$'\t'"$scope"$'\t'"$k"$'\t'"$v"$'\n' ;;
        esac
    done < <(cfg_lines "$f")
}
canon_kw() {
    case "$1" in
        kexalgorithms) echo KexAlgorithms ;; hostkeyalgorithms) echo HostKeyAlgorithms ;;
        pubkeyacceptedalgorithms) echo PubkeyAcceptedAlgorithms ;; pubkeyacceptedkeytypes) echo PubkeyAcceptedKeyTypes ;;
        casignaturealgorithms) echo CASignatureAlgorithms ;; *) echo "$1" ;;
    esac
}
my_home() { getent passwd "$(id -u)" 2>/dev/null | cut -d: -f6 || echo "${HOME:-/root}"; }
name_client_cause() {   # say which KexAlgorithms line decides this user's ssh client
    local w
    RECS=""; WALKED=" "; WALK_HOME="$(my_home)"
    walk_cfg "$WALK_HOME/.ssh/config" "$WALK_HOME/.ssh" all 0
    walk_cfg "$ETC/ssh/ssh_config" "$ETC/ssh" all 0
    w="$(printf '%s' "$RECS" | awk -F'\t' '$3=="all" && $4=="kexalgorithms" {print; exit}')"
    [[ -n "$w" ]] && caution "  set by $(cut -f1 <<<"$w") line $(cut -f2 <<<"$w"): KexAlgorithms $(cut -f5 <<<"$w")"
    return 0
}
kex_value_first() {   # a KexAlgorithms value: the algorithm it puts first, or nothing for + and - (which do not reorder)
    local v="$1"
    case "$v" in +*|-*) return 0 ;; ^*) v="${v#^}" ;; esac
    first_of "$v"
}
passwd_lines() { if [[ "$ETC" == /etc ]] && have getent; then getent passwd; else cat "$ETC/passwd" 2>/dev/null; fi; }
check_user_ssh_configs() {   # every account's ~/.ssh/config: a line for every host that puts classical key exchange first
    local name uid home sh f n scope k v first me count=0
    me="$(my_home)"
    while IFS=: read -r name _ uid _ _ home sh; do
        [[ "$uid" =~ ^[0-9]+$ ]] || continue
        [[ "$uid" -eq 0 || "$uid" -ge 1000 ]] || continue
        [[ "$sh" == */nologin || "$sh" == */false ]] && continue
        [[ -n "$home" && "$home" != "$me" && -e "$home/.ssh/config" ]] || continue
        count=$((count + 1)); [[ $count -le 500 ]] || break
        if [[ ! -r "$home/.ssh/config" ]]; then inf "$name: $home/.ssh/config not readable (run as root)"; continue; fi
        RECS=""; WALKED=" "; WALK_HOME="$home"
        walk_cfg "$home/.ssh/config" "$home/.ssh" all 0
        while IFS=$'\t' read -r f n scope k v; do
            [[ -n "$f" ]] || continue
            if [[ "${v,,}" =~ $OQS_RE ]]; then
                caution "$name: $f line $n ($(canon_kw "$k")): $v uses names from the Open Quantum Safe research fork of OpenSSH: draft Kyber or Dilithium, not ML-KEM or ML-DSA; standard OpenSSH rejects the file"; need
                todo "Replace the $(canon_kw "$k") line in $f (line $n) with standard algorithms (mlkem768x25519-sha256, or mlkem1024nistp384-sha384 where OpenSSH has it)"
                continue
            fi
            [[ "$k" == kexalgorithms ]] || continue
            first="$(kex_value_first "$v")"
            if [[ "$v" == -* ]]; then
                has_pq_ssh "${v#-}" && { caution "$name: $f line $n removes post-quantum key exchange (KexAlgorithms $v)"; need; todo "Edit $f line $n: stop removing the post-quantum algorithms"; }
                continue
            fi
            [[ -n "$first" ]] || continue
            [[ "$first" =~ $PQ_SSH_RE ]] && continue
            if [[ "$scope" == all ]]; then
                caution "$name: $f line $n (every host): KexAlgorithms $v puts $first first, ahead of the system setting, so this user's SSH sessions are classical"; need
                todo "Edit $f line $n (user $name): put mlkem768x25519-sha256 (or mlkem1024nistp384-sha384) first, or remove the line so the system setting applies; or, as that user, run ssh-pq-kex-check.sh apply"
            else
                inf "$name: $f line $n ($scope): KexAlgorithms $v puts $first first for that host only (fine if the server has no post-quantum key exchange)"
            fi
        done < <(printf '%s' "$RECS")
    done < <(passwd_lines)
    return 0
}
check_ssh_oqs() {   # pre-standard names in the system SSH files
    local f n scope k v line
    RECS=""; WALKED=" "; WALK_HOME="$(my_home)"
    walk_cfg "$ETC/ssh/ssh_config" "$ETC/ssh" all 0
    for f in "$ETC/ssh/sshd_config" "$ETC"/ssh/sshd_config.d/*.conf; do
        [[ -r "$f" ]] || continue
        while IFS=$'\t' read -r n k v; do
            [[ "$k" =~ ^(include|host|match)$ ]] && continue
            RECS+="$f"$'\t'"$n"$'\t'all$'\t'"$k"$'\t'"$v"$'\n'
        done < <(cfg_lines "$f")
    done
    while IFS=$'\t' read -r f n scope k v; do
        [[ -n "$f" ]] || continue
        [[ "${v,,}" =~ $OQS_RE ]] || continue
        caution "$f line $n ($(canon_kw "$k")): $v uses names from the Open Quantum Safe research fork of OpenSSH (OQS-OpenSSH): draft Kyber, Dilithium and similar schemes, not the ML-KEM and ML-DSA standards. Standard OpenSSH rejects them, and the project says not to rely on the fork to protect sensitive data$([[ "${v,,}" == *frodokem* ]] && echo ". FrodoKEM itself is a sound conservative choice; the problem is the research fork, not the algorithm")"; need
        todo "Replace the $(canon_kw "$k") line in $f (line $n) with standard algorithms (mlkem768x25519-sha256, or mlkem1024nistp384-sha384 where OpenSSH has it)"
    done < <(printf '%s' "$RECS")
    return 0
}
SSH_WEAK_RE='^(3des-cbc|aes128-cbc|aes192-cbc|aes256-cbc|blowfish-cbc|cast128-cbc|arcfour.*|rijndael-cbc@lysator\.liu\.se|hmac-md5.*|hmac-sha1.*|hmac-ripemd160.*|umac-64.*|diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1|gss-.*-sha1-.*|ssh-rsa|ssh-dss|ssh-rsa-cert-v01@openssh\.com|ssh-dss-cert-v01@openssh\.com)$'
ssh_full() {   # client|server: the whole effective configuration
    if [[ "$1" == client ]]; then [[ -n "${CLIENT_CONF:-}" ]] && { echo "$CLIENT_CONF"; return 0; }; run_safe "$SSH_BIN" -G localhost
    else [[ -n "${SERVER_CONF:-}" ]] && { echo "$SERVER_CONF"; return 0; }; is_root || return 1; run_safe "$SSHD_BIN" -T; fi
}
check_ssh_weak() {
    local who conf key val w fixes line kw k bits
    for who in server client; do
        conf="$(ssh_full "$who")" || continue
        [[ -n "$conf" ]] || continue
        fixes=""
        for key in ciphers macs kexalgorithms hostkeyalgorithms pubkeyacceptedalgorithms pubkeyacceptedkeytypes; do
            val="$(awk -v k="$key" '$1==k {print $2; exit}' <<<"$conf")"
            [[ -n "$val" ]] || continue
            w="$(tr ',' '\n' <<<"$val" | grep -E "$SSH_WEAK_RE" | tr '\n' ',' | sed 's/,$//')"
            [[ -n "$w" ]] || continue
            case "$key" in ciphers) kw=Ciphers ;; macs) kw=MACs ;; kexalgorithms) kw=KexAlgorithms ;; hostkeyalgorithms) kw=HostKeyAlgorithms ;; *) kw=PubkeyAcceptedAlgorithms ;; esac
            fixes="${fixes:+$fixes; }$kw -$w"
        done
        [[ -n "$fixes" ]] || continue
        if [[ "$who" == server ]]; then
            caution "sshd allows weak algorithms (CBC ciphers, MD5 or SHA-1 MACs and signatures, 1024- or 2048-bit SHA-1 Diffie-Hellman): $fixes"; need
            todo "In $ETC/ssh/sshd_config (before any Include, or in a drop-in that is read first), add: ${fixes//; /, }, then: sudo sshd -t && sudo systemctl reload ssh"
        else
            caution "this user's ssh client allows weak algorithms: $fixes"; need
            todo "At the top of ~/.ssh/config or $ETC/ssh/ssh_config, add: ${fixes//; /, }"
        fi
    done
    for k in "$ETC"/ssh/ssh_host_*_key.pub; do
        [[ -r "$k" ]] || continue
        case "$(awk '{print $1}' "$k")" in
            ssh-dss) caution "host key $k is DSA, which OpenSSH has dropped"; need; todo "Remove the DSA host key ($k) and its HostKey line" ;;
            ssh-rsa)
                bits="$(run_safe "$SSH_KEYGEN_BIN" -lf "$k" | awk '{print $1}')"
                if [[ -n "$bits" ]] && (( bits < 3072 )); then caution "host key $k is RSA-$bits, below RSA-3072 (about 128-bit classical strength) and P-384 (about 192-bit)"; need; todo "Add an ECDSA P-384 host key (see above) or replace $k with RSA-3072 or larger (clients will see a changed key for that type)"; fi ;;
        esac
    done
}
check_ssh() {
    step "SSH"
    local v c s k hk="" typ
    SSH_FIX=0
    v="$(ssh_version)"
    if [[ -z "$v" ]]; then inf "OpenSSH not found (or, as root, not owned by root)"
    else
        CHECKED=1
        if ver_lt "$v" 9.0; then caution "OpenSSH $v does not use post-quantum key exchange by default: update to 9.0 or later (10.0 makes mlkem768x25519-sha256 the default)"; need; todo "Update OpenSSH to 9.0 or later (your distribution's current release)"
        else ok "OpenSSH $v uses hybrid post-quantum key exchange by default"; fi
    fi
    if c="$(client_kex)" && [[ -n "$c" ]]; then
        CHECKED=1; judge_ssh_first "this user's ssh client offers" "$(first_of "$c")"
        [[ "$(first_of "$c")" =~ $PQ_SSH_RE ]] || name_client_cause
        if has_pq_ssh "$c" && ! classical_p384_first "$c"; then
            caution "this user's ssh client falls back to X25519 (curve25519-sha256) before P-384 (ecdh-sha2-nistp384) with a server that has no hybrid"; need; SSH_FIX=1
        fi
    fi
    if s="$(server_kex)" && [[ -n "$s" ]]; then
        if ! has_pq_ssh "$s"; then bad "sshd accepts no post-quantum key exchange ($s): a KexAlgorithms line drops it"; need hard; SSH_FIX=1
        else judge_ssh_first "sshd prefers" "$(first_of "$s")"; fi
    elif [[ -x "$SSHD_BIN" ]] && ! is_root; then inf "sshd settings not read: run as root"; fi
    [[ $SSH_FIX -eq 1 ]] && todo "Put the strongest hybrid SSH key exchange first for sshd and every user: sudo ${SELF_CMD%% *} apply ssh   (preview: add --dry-run)"
    # the host keys sshd uses (sshd -T, as root), or else every key in $ETC/ssh
    local keys=() p384="" weak="" pqhk=0
    if is_root && [[ -x "$SSHD_BIN" ]]; then
        while IFS= read -r k; do [[ -r "$k.pub" ]] && keys+=("$k.pub"); done < <(run_safe "$SSHD_BIN" -T | awk '$1 == "hostkey" {print $2}')
    fi
    if [[ ${#keys[@]} -eq 0 ]]; then for k in "$ETC"/ssh/ssh_host_*_key.pub; do [[ -r "$k" ]] && keys+=("$k"); done; fi
    for k in ${keys[@]+"${keys[@]}"}; do
        case "$(awk '{print $1}' "$k")" in ecdsa-sha2-nistp384|ecdsa-sha2-nistp521) p384="${p384:-$k}" ;; esac
    done
    [[ -n "$p384" ]] && ok "host key ${p384%.pub} is ECDSA $(awk '{print $1}' "$p384" | sed 's/ecdsa-sha2-nistp/P-/')"
    for k in ${keys[@]+"${keys[@]}"}; do
        typ="$(awk '{print $1}' "$k")"; hk="${hk:+$hk, }$typ"
        case "$typ" in
            ssh-ed25519|ecdsa-sha2-nistp256)
                weak="${weak:+$weak, }${k%.pub}"
                caution "host key $k ($typ): a 256-bit curve, weaker than P-384. Host keys sign, so recorded sessions are not at risk; the concern is forgery once a quantum computer exists, and classical strength until then"; need
                if [[ -z "$p384" ]]; then
                    todo "Add an ECDSA P-384 host key: sudo ssh-keygen -t ecdsa -b 384 -N '' -f $ETC/ssh/ssh_host_ecdsa384_key, add 'HostKey $ETC/ssh/ssh_host_ecdsa384_key' to sshd_config, and reload sshd (clients that already know another key type keep using it)"
                fi ;;
            ssh-mldsa87-p384|ssh-mldsa44-ed25519)
                pqhk=1
                inf "host key $k ($typ): a composite of ML-DSA and a classical signature. Only recent clients accept it (OpenSSH 10.6 for ssh-mldsa44-ed25519): keep the P-384 host key next to it" ;;
            ssh-mldsa44-ed25519@openssh.com)
                pqhk=1
                caution "host key $k ($typ): made with the experimental support before OpenSSH 10.6, which no longer reads it"; need
                todo "Remove $k and ${k%.pub}, or make the key again with OpenSSH 10.6 or later: sudo ssh-keygen -t mldsa44-ed25519 -N '' -f ${k%.pub}" ;;
        esac
    done
    [[ -n "$p384" && -n "$weak" ]] && todo "Once clients have learned the P-384 host key (OpenSSH 8.5 and later learn a server's other host keys on their own, with UpdateHostKeys), remove the HostKey lines for $weak from the sshd configuration and reload sshd; a client that knows only a removed key then asks to confirm the P-384 one"
    [[ -n "$p384" && -n "$weak" ]] && inf "the P-384 host key is offered next to the 256-bit ones, and OpenSSH clients prefer Ed25519 and P-256 to P-384 when a server offers them"
    if [[ -n "$hk" && $pqhk -eq 1 ]]; then inf "host keys: $hk. Post-quantum host keys are new: clients that do not accept them authenticate this server with a classical key"
    elif [[ -n "$hk" ]]; then inf "host keys: $hk. None is post-quantum. OpenSSH 10.6 and later accept ssh-mldsa44-ed25519 host keys (ssh-keygen -t mldsa44-ed25519), next to a classical one"; fi
    check_ssh_oqs
    if is_root; then check_user_ssh_configs; else inf "other users' ~/.ssh/config not read: run as root"; fi
    check_ssh_weak
    return 0
}


check_vpn() {
    step "VPN and overlay networks"
    local f peers psk any=0 n
    local rp=0; { [[ -x "$ROSENPASS_BIN" ]] || [[ -d "$ETC/rosenpass" ]]; } && rp=1
    for f in "$ETC"/wireguard/*.conf; do
        [[ -e "$f" ]] || continue
        any=1
        if [[ ! -r "$f" ]]; then inf "$f: not readable (run as root)"; continue; fi
        CHECKED=1
        peers="$(grep -ciE '^[[:space:]]*\[Peer\]' "$f")"; psk="$(grep -ciE '^[[:space:]]*PresharedKey[[:space:]]*=' "$f")"
        if [[ "$peers" -gt 0 && "$psk" -lt "$peers" && $rp -eq 0 ]]; then
            caution "$f: $((peers - psk)) of $peers peers have no PresharedKey. WireGuard has no post-quantum key exchange: its handshake is X25519 only, so a recorded session can be decrypted once X25519 falls. A PresharedKey on both ends mixes a symmetric secret into every handshake"; need
            todo "For each peer in $f without one: wg genpsk, then add 'PresharedKey = <key>' under its [Peer] on both ends (pass the key over an already secure channel), then: sudo wg syncconf $(basename "$f" .conf) <(wg-quick strip $(basename "$f" .conf)). Or run Rosenpass, which refreshes the PresharedKey with a post-quantum key exchange"
        elif [[ $rp -eq 1 ]]; then ok "$f: Rosenpass is installed; check that it serves this interface (wg show $(basename "$f" .conf) preshared-keys changes every two minutes)"
            inf "Rosenpass: Kyber-512 protects the preshared key it derives; its static keys are Classic McEliece, which BSI advised against for new developments on Oct. 1, 2026 (key-recovery estimates below its claimed level, no practical attack). Recorded traffic is not at risk from that; follow Rosenpass's releases for new parameters"
        elif [[ "$peers" -gt 0 ]]; then
            limit "WireGuard: X25519 only (PresharedKey on every peer)" "$f: every peer ($peers) has a PresharedKey, which protects recorded traffic while those keys stay secret. WireGuard itself still has no post-quantum key exchange (its developer points to the PresharedKey and is investigating a version 2): rotate the keys, or let Rosenpass refresh them"
        fi
    done
    local tv
    if [[ -n "${TAILSCALE_VERSION:-}" ]] || root_safe "$TAILSCALE_BIN"; then
        tv="${TAILSCALE_VERSION:-$("$TAILSCALE_BIN" version 2>/dev/null | head -n1)}"; tv="$(grep -oE '^[0-9]+\.[0-9]+\.[0-9]+' <<<"$tv")"
        if [[ -n "$tv" ]]; then
            any=1; CHECKED=1
            if ver_lt "$tv" 1.106.0; then caution "Tailscale $tv: classical WireGuard (X25519) only. Tailscale 1.106 (Dec. 3, 2026) adds a hybrid ML-KEM-768 handshake between two 1.106 or later devices"; need; todo "Update Tailscale to 1.106 or later on every device"
            else
                ok "Tailscale $tv adds a hybrid ML-KEM-768 handshake with peers on 1.106 or later"
                limit "Tailscale: peers older than 1.106 stay classical" "Tailscale: connections to peers older than 1.106 still use classical WireGuard (X25519); update every device"
            fi
        fi
    fi
    if [[ -n "${NETBIRD_PRESENT:-}" ]] || root_safe "$NETBIRD_BIN"; then
        any=1; CHECKED=1
        check_netbird
    fi
    check_obscura && any=1
    check_openvpn && any=1
    check_ipsec && any=1
    [[ $any -eq 1 ]] || inf "no WireGuard, Tailscale, NetBird, OpenVPN, or IPsec configuration found"
}

WEAK_CIPHER_RE='(^|[-_])(rc4|3des|des|des-cbc3|des-ede3|exp|export|null|enull|anull|md5|idea|seed|rc2|adh|aecdh|bf|cast|cast5|cast128)($|[-_])'
weak_tokens() {   # list of algorithms, separators : , space; prints the weak ones that are not removed
    tr ':, ' '\n\n\n' <<<"$1" | grep -v '^$' | grep -vE '^[!-]' | sed 's/^+//' | grep -iE "$WEAK_CIPHER_RE" | tr '\n' ' ' | sed 's/ $//'
}
# NetBird 0.85.0 (Dec. 7, 2026) can derive the WireGuard preshared key from a hybrid X25519 and ML-KEM-1024
# exchange. It is experimental and off by default: strict mode refuses peers without it, permissive mode
# falls back to classical keys. NetBird documents the wording of "netbird status -d" for strict mode only.
check_netbird() {
    local nv="${NETBIRD_VERSION:-}" st="${NETBIRD_STATUS:-}" t=() mech
    if [[ -z "${NETBIRD_PRESENT:-}" ]]; then
        command -v timeout >/dev/null 2>&1 && t=(timeout 10)
        [[ -n "$nv" ]] || nv="$(${t[@]+"${t[@]}"} "$NETBIRD_BIN" version 2>/dev/null | head -n1)"
        [[ -n "$st" ]] || st="$(${t[@]+"${t[@]}"} "$NETBIRD_BIN" status -d 2>/dev/null)"
    fi
    nv="$(grep -oE '[0-9]+\.[0-9]+\.[0-9]+' <<<"$nv" | head -n1)"
    if [[ -z "$nv" ]]; then
        caution "NetBird: its version could not be read. Before 0.85.0 its WireGuard tunnels are X25519 only unless a preshared key is set"; need
        todo "NetBird: update every peer to 0.85.0 or later and turn on its ML-KEM key exchange (netbird down, then netbird up --enable-pq-mlkem --pq-mlkem-strict), or set the same preshared key on every peer (netbird up --preshared-key <key>)"
        return
    fi
    if ver_lt "$nv" 0.85.0; then
        caution "NetBird $nv: its WireGuard tunnels are X25519 only unless a preshared key is set. NetBird 0.85.0 (Dec. 7, 2026) adds an experimental hybrid ML-KEM-1024 key exchange; its Rosenpass support is deprecated from 0.82.0"; need
        todo "NetBird: update every peer to 0.85.0 or later and turn on its ML-KEM key exchange (netbird down, then netbird up --enable-pq-mlkem --pq-mlkem-strict); until then, set the same preshared key on every peer (netbird up --preshared-key <key>)"
        return
    fi
    mech="$(sed -nE 's/^[[:space:]]*Quantum resistance mechanism:[[:space:]]*(.*)$/\1/p' <<<"$st" | head -n1)"
    if grep -qiE '^[[:space:]]*Quantum resistance:[[:space:]]*true' <<<"$st"; then
        if [[ "$mech" == *ML-KEM*strict* ]]; then
            ok "NetBird $nv: hybrid X25519 and ML-KEM-1024 key exchange for the preshared key, in strict mode (experimental)"
        elif [[ "$mech" == *ML-KEM* ]]; then
            caution "NetBird $nv: its ML-KEM key exchange is on ($mech), not in strict mode: a tunnel to a peer without it falls back to classical keys"; need
            todo "NetBird: once every peer has 0.85.0 or later with ML-KEM on, refuse the classical fallback: netbird down, then netbird up --enable-pq-mlkem --pq-mlkem-strict"
        else
            caution "NetBird $nv: quantum resistance is on through ${mech:-another mechanism}, and NetBird's Rosenpass support is deprecated from 0.82.0"; need
            todo "NetBird: move to its ML-KEM key exchange on every peer: netbird down, then netbird up --enable-pq-mlkem --pq-mlkem-strict"
        fi
    elif [[ -n "$st" ]] && grep -qiE '^[[:space:]]*Quantum resistance:[[:space:]]*false' <<<"$st"; then
        caution "NetBird $nv: its experimental hybrid ML-KEM-1024 key exchange is available but off, so its WireGuard tunnels are X25519 only unless a preshared key is set"; need
        todo "NetBird: turn on its ML-KEM key exchange on every peer: netbird down, then netbird up --enable-pq-mlkem --pq-mlkem-strict (use --pq-mlkem-strict=false while some peers lack it)"
    else
        caution "NetBird $nv: 'netbird status -d' did not say whether its ML-KEM key exchange is on. It is experimental and off by default"; need
        todo "NetBird: read 'Quantum resistance' in: netbird status -d. To turn it on: netbird down, then netbird up --enable-pq-mlkem --pq-mlkem-strict"
    fi
}

check_openvpn() {
    local f v any=1 found=0 w
    for f in "$ETC"/openvpn/*.conf "$ETC"/openvpn/server/*.conf "$ETC"/openvpn/client/*.conf; do
        [[ -r "$f" ]] || continue
        found=1; CHECKED=1
        v="$(sed -nE 's/^[[:space:]]*tls-groups[[:space:]]+"?([^"[:space:]]+)"?.*/\1/p' "$f" | head -n1)"
        if [[ -n "$v" ]]; then
            if grep -qi mlkem <<<"$v"; then ok "$f: tls-groups lists a hybrid ($v)"
            else caution "$f: tls-groups $v leaves the hybrids out: OpenVPN's control channel then uses classical key exchange"; need; todo "In $f set: tls-groups \"SecP384r1MLKEM1024:X25519MLKEM768:secp384r1\" (both ends need OpenSSL 3.5; OpenVPN Connect from 3.9.0 on macOS, 3.7.2 on Android, 3.7.4 on iOS)"; fi
        elif [[ $OSSL_PQ -eq 1 ]]; then
            caution "$f: no tls-groups line, so OpenVPN uses OpenSSL's default: X25519MLKEM768 first with clients on OpenSSL 3.5, classical with the rest (OpenVPN Connect before 3.9.0 on macOS, 3.7.2 on Android and 3.7.4 on iOS among them)"; need
            todo "In $f set: tls-groups \"SecP384r1MLKEM1024:X25519MLKEM768:secp384r1\" (add :X25519 at the end only while old clients still need it)"
        else caution "$f: OpenVPN's control channel uses classical key exchange until this host has OpenSSL 3.5"; need; fi
        if grep -qiE '^[[:space:]]*tls-version-min[[:space:]]+1\.[01]([[:space:]]|$)' "$f"; then caution "$f: tls-version-min allows TLS 1.0 or 1.1, deprecated since 2021 (RFC 8996)"; need; todo "In $f set: tls-version-min 1.2"; fi
        w="$(sed -nE 's/^[[:space:]]*(cipher|data-ciphers|data-ciphers-fallback|ncp-ciphers)[[:space:]]+(.*)/\2/p' "$f" | tr '\n' ':')"
        w="$(weak_tokens "$w")"
        if [[ -n "$w" ]]; then caution "$f: weak data channel ciphers allowed: $w"; need; todo "In $f use only AEAD ciphers: data-ciphers AES-256-GCM:CHACHA20-POLY1305 (and remove BF-CBC and other old ciphers)"; fi
        if grep -qiE '^[[:space:]]*auth[[:space:]]+(md5|none|sha1)([[:space:]]|$)' "$f"; then caution "$f: auth $(sed -nE 's/^[[:space:]]*auth[[:space:]]+([^[:space:]]+).*/\1/p' "$f" | head -n1) is weak"; need; todo "In $f set: auth SHA256 (or remove it and use AEAD ciphers only)"; fi
        if grep -qiE '^[[:space:]]*tls-crypt(-v2)?[[:space:]]' "$f"; then inf "$f: tls-crypt encrypts the handshake with a static key, which also helps against \"harvest now, decrypt later\" while that key stays secret"
        else inf "$f: no tls-crypt; adding tls-crypt-v2 hides the handshake under a static key and helps against \"harvest now, decrypt later\""; fi
    done
    [[ $found -eq 1 ]] || return 1
    return 0
}
IPSEC_WEAK_RE='^(modp768|modp1024|modp1536|3des|des|md5|sha1|sha|aes128cbc|cast128|blowfish)$'
check_ipsec() {
    local f found=0 swan="" props=0 pqp=0 conns=0 ppk=0 ppkreq=0 sv l w
    for f in "$ETC"/swanctl/swanctl.conf "$ETC"/swanctl/conf.d/*.conf "$ETC"/ipsec.conf "$ETC"/ipsec.d/*.conf; do
        [[ -r "$f" ]] || continue
        # post-quantum preshared keys (RFC 8784): strongSwan's ppk_id and ppk_required, Libreswan's ppk=
        conns=$((conns + $(grep -cE '^[[:space:]]*children[[:space:]]*[{]|^conn[[:space:]]+[^%[:space:]]' "$f")))
        ppk=$((ppk + $(grep -cE '^[[:space:]]*(ppk_id[[:space:]]*=[[:space:]]*[^[:space:]#]|ppk[[:space:]]*=[[:space:]]*(yes|propose|insist))' "$f")))
        ppkreq=$((ppkreq + $(grep -cE '^[[:space:]]*(ppk_required[[:space:]]*=[[:space:]]*(yes|true|1|enabled)|ppk[[:space:]]*=[[:space:]]*insist)([[:space:]#]|$)' "$f")))
        while IFS=: read -r n l; do
            found=1; CHECKED=1
            [[ "$f" == */swanctl/* ]] && swan=1
            props=$((props + 1)); grep -qi mlkem <<<"$l" && pqp=$((pqp + 1))
            w="$(sed -E 's/^[^=]*=[[:space:]]*//' <<<"$l" | tr ',;!-' '\n\n\n\n' | tr -d ' ' | grep -iE "$IPSEC_WEAK_RE" | sort -u | tr '\n' ' ')"
            if [[ -n "$w" ]]; then caution "$f:$n uses weak IPsec algorithms: ${w% }"; need; todo "In $f line $n remove ${w% } (use aes256gcm16, prfsha384, ecp384 with ke1_mlkem1024)"; fi
        done < <(grep -nE '^[[:space:]]*(proposals|esp_proposals|ike|esp|phase2alg)[[:space:]]*=' "$f" 2>/dev/null)
    done
    [[ $found -eq 1 ]] || return 1
    if [[ -n "$swan" ]]; then
        sv="${SWAN_VERSION:-$(run_safe "$SWANCTL_BIN" --version | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)}"
        if [[ -n "$sv" ]] && ver_lt "$sv" 6.0.0; then caution "strongSwan $sv has no ML-KEM: 6.0 and later add it as an extra key exchange (RFC 9370)"; need; todo "Update strongSwan to 6.0 or later (from 5.7.0 it can use a PPK until then)"; fi
    fi
    if [[ $pqp -eq 0 && $ppk -gt 0 && $ppkreq -ge $ppk && $ppkreq -ge $conns ]]; then
        limit "IPsec: a post-quantum preshared key (PPK) instead of ML-KEM" "IPsec: no proposal adds ML-KEM, but $ppkreq connection(s) require a post-quantum preshared key (PPK), which keeps the VPN traffic protected if the classical key exchange is broken later. It is a fallback: with RFC 8784 the first handshake, which shows who connects, stays exposed, and a stolen PPK no longer protects recorded traffic. Use a random PPK of at least 256 bits, and add ML-KEM once both ends support it"
    elif [[ $pqp -eq 0 && $ppk -gt 0 ]]; then
        caution "no IPsec proposal adds ML-KEM, and a post-quantum preshared key (PPK) is configured but not required on every connection: a connection can still be made without it"; need
        todo "Add ML-KEM to each IPsec proposal on both ends (ke1_mlkem1024, strongSwan 6.0 or later). Where a peer cannot do it, require the PPK on every connection once both ends have it: ppk_required = yes (strongSwan) or ppk=insist (Libreswan)"
    elif [[ $pqp -eq 0 ]]; then
        caution "no IPsec proposal adds ML-KEM: IKE and Child SA keys are classical"; need
        todo "Add an ML-KEM key exchange to each IPsec proposal, e.g. aes256gcm16-prfsha384-ecp384-ke1_mlkem1024 (P-384 with ML-KEM-1024; x25519-ke1_mlkem768 only where a peer cannot do it), on both ends, then reload (sudo swanctl --load-all). Only where an older IKEv2 peer cannot do ML-KEM, require a random 256-bit post-quantum preshared key instead (PPK, RFC 8784): ppk_id and ppk_required = yes in strongSwan 5.7.0 or later, ppk=insist in Libreswan. An ordinary IKEv2 PSK does not help"
    else ok "$pqp of $props IPsec proposal(s) add ML-KEM"; fi
    return 0
}

check_tor() {
    local rc="$ETC/tor/torrc" line libs tv osv
    [[ -r "$rc" ]] || return 0
    step "Tor"
    CHECKED=1
    line="${TOR_VERSION_LINE:-$(run_safe "$TOR_BIN" --version | head -n1)}"
    tv="$(grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' <<<"$line" | head -n1)"
    libs="${TOR_LIBS:-$(run_safe "$TOR_BIN" --library-versions)}"
    osv="$(awk '/^OpenSSL/ {print $NF; exit}' <<<"$libs")"
    if grep -qE '^[[:space:]]*ORPort[[:space:]]+' "$rc"; then
        if [[ -n "$tv" && -n "$osv" ]] && ! ver_lt "$tv" 0.4.8.17 && ! ver_lt "$osv" 3.5.0; then
            ok "this relay (Tor $tv, OpenSSL $osv) offers the X25519/ML-KEM-768 hybrid in its TLS link layer"
        else
            caution "this relay (Tor ${tv:-?}, OpenSSL ${osv:-?}) offers classical TLS only: relays offer the post-quantum TLS handshake from Tor 0.4.8.17 built with OpenSSL 3.5 or later"; need
            todo "Update the relay to Tor 0.4.8.17 or later built with OpenSSL 3.5 or later (the Tor Project's packages, on a release with OpenSSL 3.5)"
        fi
    fi
    limit "Tor: circuit handshake X25519, onion and relay keys Ed25519" "Tor: the circuit handshake (ntor v3) is X25519, and onion addresses and relay identities are Ed25519, all 256-bit curves with no post-quantum option in a Tor release yet (proposal 355 lists the designs). Only the TLS link between relays gets ML-KEM. Traffic recorded today could be decrypted once X25519 falls; keep Tor and OpenSSL current"
}

# GnuPG: the GPG keys of the account that runs the check, read-only (gpg --with-colons). The policy:
# RSA-4096 and larger meet our classical recommendation for GPG (the FSF's Email Self-Defense guide
# asks for 4096 bits); RSA-3072 is acceptable; RSA-2048 should move to stronger parameters; RSA below
# 2048 bits and DSA are weak. No RSA or elliptic-curve key is quantum-resistant, so every classical key
# also gets a migration note. A hybrid ML-KEM encryption subkey (GnuPG's LibrePGP Kyber, algorithm 8, or
# RFC 9980's, 35 to 40) gives post-quantum encryption, never post-quantum signatures; ML-DSA (30, 31)
# is reported separately. An algorithm this tool does not know is reported for checking, never passed.
# Each capability is judged on its own: one post-quantum subkey does not pass a whole key. Nothing is
# generated, changed, exported, or sent: gpg only lists keys, with --no-autostart so that no agent or
# keyboxd is started. For tests, GPG_SECRET_KEYLIST and GPG_KEYLIST hold colon listings to read instead.
gpg_algo() {   # algo-number length curve: a short description and a class
    local a="$1" n="$2" c="$3"
    case "$a" in
        1|2|3)   echo "RSA-$n|rsa" ;;
        16|20)   echo "Elgamal-$n|elg" ;;
        17)      echo "DSA-$n|dsa" ;;
        18|19|22) echo "${c:-unknown curve} ($( case "$a" in 18) echo ECDH ;; 19) echo ECDSA ;; *) echo EdDSA ;; esac))|ecc" ;;
        25)      echo "X25519|ecc" ;;
        26)      echo "X448|ecc" ;;
        27)      echo "Ed25519|ecc" ;;
        28)      echo "Ed448|ecc" ;;
        8)       echo "Kyber ${c:-(composite)} (LibrePGP hybrid ML-KEM)|kem" ;;
        35)      echo "ML-KEM-768+X25519 (RFC 9980)|kem" ;;
        36)      echo "ML-KEM-1024+X448 (RFC 9980)|kem" ;;
        37|38|39|40) echo "${c:-ML-KEM composite} (GnuPG hybrid ML-KEM, algorithm $a)|kem" ;;
        30)      echo "ML-DSA-65+Ed25519 (RFC 9980)|pqsig" ;;
        31)      echo "ML-DSA-87+Ed448 (RFC 9980)|pqsig" ;;
        32|33|34) echo "SLH-DSA (RFC 9980, algorithm $a)|pqsig" ;;
        9)       echo "Dilithium (GnuPG, experimental)|pqsig" ;;
        *)       echo "unknown algorithm ${a:-?}|unknown" ;;
    esac
}
gpg_small_curve() {   # 256-bit curves give about 128-bit classical strength
    case "$1" in *25519*|*nistp256*|*brainpoolP256r1*|*secp256k1*|*_bp256*|mlk768) return 0 ;; esac; return 1
}
gpg_list() {   # secret|public: the colon listing for this account, or nothing
    local what="$1" hd
    if [[ "$what" == secret && -n "${GPG_SECRET_KEYLIST+x}" ]]; then printf '%s\n' "$GPG_SECRET_KEYLIST"; return 0; fi
    if [[ "$what" == public && -n "${GPG_KEYLIST+x}" ]]; then printf '%s\n' "$GPG_KEYLIST"; return 0; fi
    hd="${GNUPGHOME:-$(my_home)/.gnupg}"
    [[ -e "$hd/pubring.kbx" || -e "$hd/pubring.gpg" || -d "$hd/public-keys.d" ]] || return 1
    LC_ALL=C LANGUAGE=C run_safe "$GPG_BIN" --homedir "$hd" --batch --no-tty --no-autostart --no-auto-check-trustdb \
        --no-permission-warning --trust-model always --with-colons --fixed-list-mode --with-keygrip \
        "--list-$( [[ "$what" == secret ]] && echo secret-keys || echo keys )"
}
gpg_own_from_public() {   # public colon listing on stdin: the keys whose private part is in this keyring's files
    local hd="${GNUPGHOME:-$(my_home)/.gnupg}" grips=""
    [[ -d "$hd/private-keys-v1.d" ]] && grips="$(ls -1 "$hd/private-keys-v1.d" 2>/dev/null | sed -n 's/\.key$//p' | tr '\n' ' ')"
    awk -F: -v grips=" $grips " '
        function flush() { if (blk != "" && own) printf "%s", blk; blk = ""; own = 0 }
        $1=="pub" { flush(); sub(/^pub/, "sec"); blk = $0 "\n"; last = "k"; next }
        $1=="sub" { sub(/^sub/, "ssb"); blk = blk $0 "\n"; last = "k"; next }
        $1=="grp" && last=="k" { if (index(grips, " " $10 " ")) own = 1; last = ""; next }
        END { flush() }'
}
gpg_assess_secret() {   # colon listing on stdin: one finding per capability for every key this account holds
    local line t val algo len curve caps card p last="" seen="" primary="" n=0 skipped=0 recs=""
    local -a parts
    # one record per key part: primary|validity|algo|length|curve|capabilities|token
    while IFS= read -r line; do
        IFS=: read -r -a parts <<<"$line"
        t="${parts[0]:-}"
        case "$t" in
            sec|ssb)
                [[ "$t" == sec ]] && primary="${parts[4]:-?}"
                recs+="$primary|${parts[1]:-}|${parts[3]:-}|${parts[2]:-}|${parts[16]:-}|${parts[11]:-}|${parts[14]:-}"$'\n' ;;
        esac
    done
    [[ -n "$recs" ]] || return 1
    while IFS='|' read -r p val algo len curve caps card; do
        [[ -n "$p" ]] || continue
        if [[ "$p" != "$last" ]]; then
            [[ -n "$last" ]] && gpg_judge_key "$last" "$seen"
            last="$p"; seen=""; n=$((n + 1))
        fi
        case "$val" in r|e) skipped=$((skipped + 1)); continue ;; esac
        seen+="$val|$algo|$len|$curve|$caps|$card"$'\n'
    done <<<"$recs"
    [[ -n "$last" ]] && gpg_judge_key "$last" "$seen"
    [[ $skipped -gt 0 ]] && inf "skipped $skipped revoked or expired key part(s): they no longer encrypt or sign"
    GPG_OWN_KEYS=$n
    return 0
}
gpg_judge_key() {   # key-id records: classical strength, post-quantum encryption, post-quantum signing, compatibility
    local id="$1" recs="$2" val algo len curve caps card d desc cls
    local weakest="" worst=0 enc_cls="" enc_desc="" pq_enc="" pq_sig="" unknown="" fmt8=0 fmt9980=0 small=0 cardinfo=0
    if [[ -z "$recs" ]]; then inf "key $id: every part is revoked or expired"; return 0; fi
    while IFS='|' read -r val algo len curve caps card; do
        [[ -n "$algo$len$curve" ]] || { [[ -n "$val$caps" ]] && cardinfo=1; continue; }
        d="$(gpg_algo "$algo" "$len" "$curve")"; desc="${d%|*}"; cls="${d##*|}"
        case "$cls" in
            rsa) local r=0
                 if [[ -z "$len" ]]; then cardinfo=1
                 elif (( len < 2048 )); then r=4
                 elif (( len < 3072 )); then r=3
                 elif (( len < 4096 )); then r=2
                 else r=1; fi
                 (( r > worst )) && { worst=$r; weakest="$desc"; } ;;
            dsa) (( 4 > worst )) && { worst=4; weakest="$desc"; } ;;
            elg) local r=3; [[ -n "$len" ]] && (( len < 2048 )) && r=4; (( r > worst )) && { worst=$r; weakest="$desc"; } ;;
            ecc) local r=1; { gpg_small_curve "$curve" || gpg_small_curve "$desc"; } && { r=2; small=1; }
                 (( r > worst )) && { worst=$r; weakest="$desc"; } ;;
            kem) [[ "$caps" == *e* ]] && pq_enc="$desc"; [[ "$algo" == 8 ]] && fmt8=1; [[ "$algo" =~ ^3[5-9]$|^40$ ]] && fmt9980=1
                 gpg_small_curve "$curve" && small=1 ;;
            pqsig) [[ "$caps" =~ [sc] ]] && pq_sig="$desc" ;;
            unknown) unknown+="${unknown:+, }$desc" ;;
        esac
    done <<<"$recs"
    # 1. classical strength
    case "$worst" in
        4) bad "key $id: $weakest is weak: replace the key with RSA-4096 (gpg --quick-generate-key USER-ID rsa4096)"; need
           todo "Replace GPG key $id ($weakest) with an RSA-4096 key and a hybrid ML-KEM encryption subkey" ;;
        3) caution "key $id: $weakest should move to stronger parameters: it is not broken, but new keys should be RSA-4096"; need
           todo "Plan to replace GPG key $id ($weakest) with an RSA-4096 key" ;;
        2) if [[ "$weakest" == RSA-* ]]; then inf "key $id: $weakest gives acceptable classical security; for new keys that need broad compatibility, use RSA-4096"
           else caution "key $id: $weakest is a 256-bit curve, about 128-bit classical strength; P-384 (nistp384) or RSA-4096 keeps a wider margin"; fi ;;
        1) if [[ "$weakest" == RSA-* ]]; then caution "key $id: $weakest meets our classical GPG compatibility recommendation but is not quantum-resistant$( [[ -n "$pq_enc" ]] && echo "; its signatures stay classical" || echo ". Consider hybrid ML-KEM encryption where recipient software supports it")"
           else caution "key $id: $weakest gives strong classical security but is not quantum-resistant"; fi ;;
        0) [[ -n "$unknown" ]] || inf "key $id: no classical key part could be read (a smartcard key without full details?)" ;;
    esac
    (( worst >= 2 )) && caution "key $id: ${weakest} is not quantum-resistant$( [[ -n "$pq_enc" ]] && echo ": its signatures stay classical" || echo ". Consider hybrid ML-KEM encryption where recipient software supports it")"
    # 2. post-quantum encryption
    if [[ -n "$pq_enc" ]]; then
        ok "key $id: post-quantum encryption subkey: $pq_enc"
        [[ $small -eq 1 ]] && inf "key $id: the classical half of the hybrid is a 256-bit curve; ky768_bp384 (GnuPG's default for 'pqc' since 2.5.25) is the stronger choice"
    elif [[ "$GPG_V_OK" -eq 1 ]]; then
        caution "key $id: no post-quantum encryption subkey: messages and files encrypted to it are open to \"harvest now, decrypt later\""
        todo "Add a hybrid ML-KEM encryption subkey to GPG key $id where recipients use GnuPG 2.5 or later: gpg --quick-add-key $id ky768_bp384 encr"
    else
        caution "key $id: no post-quantum encryption subkey, and this GnuPG ($GPG_V) cannot add one: GnuPG 2.5 or later can"
    fi
    # 3. post-quantum signing
    if [[ -n "$pq_sig" ]]; then caution "key $id: post-quantum signing key $pq_sig: few GPG programs can verify it yet"
    else inf "key $id: signatures and certifications are classical (no released GnuPG makes post-quantum signatures)"; fi
    # 4. compatibility
    [[ $fmt8 -eq 1 ]] && inf "key $id: the Kyber subkey uses GnuPG's LibrePGP format: GnuPG 2.5 and later read it; programs that follow only RFC 9980, such as Sequoia, do not"
    [[ $fmt9980 -eq 1 ]] && caution "key $id: RFC 9980 ML-KEM support in GnuPG is new (2.5.25, Dec. 9, 2026) and has known import and export bugs: test with every recipient"
    [[ -n "$unknown" ]] && caution "key $id: $unknown: this tool does not know it, so it is not counted as post-quantum; check it with gpg --list-keys $id"
    [[ $cardinfo -eq 1 ]] && inf "key $id: some parts show no algorithm or size (a smartcard or other hardware key): check them on the device"
    return 0
}
gpg_assess_public() {   # colon listing on stdin: how many keys in this keyring can receive post-quantum encryption
    awk -F: '
        $1=="pub" { if (k) { tot++; if (pq) n++ } k = ($2 != "r" && $2 != "e"); pq = 0; next }
        $1=="sub" && k && $2 != "r" && $2 != "e" && $12 ~ /e/ && ($4 == 8 || ($4 >= 35 && $4 <= 40)) { pq = 1 }
        END { if (k) { tot++; if (pq) n++ } print tot+0, n+0 }'
}
check_gpg() {
    local v sec pub tot n
    v="${GPG_VERSION:-$(run_safe "$GPG_BIN" --version | head -n1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+')}"
    [[ -n "$v" ]] || return 0
    step "GnuPG"
    GPG_V="$v"; GPG_V_OK=0; ver_lt "$v" 2.5.0 || GPG_V_OK=1
    if [[ $GPG_V_OK -eq 0 ]]; then inf "GnuPG $v has no post-quantum encryption; GnuPG 2.5 and later add hybrid ML-KEM (Kyber) encryption subkeys. Files encrypted to classical keys today are the harvest-now risk for data at rest"
    else inf "GnuPG $v can add a hybrid ML-KEM encryption subkey (recipients need GnuPG 2.5 or later to read it); GnuPG's post-quantum support covers encryption, not signatures"; fi
    GPG_OWN_KEYS=0
    pub="$(gpg_list public)" || pub=""
    sec="$(gpg_list secret)" || sec=""
    # gpg lists secret keys only through gpg-agent, which this check does not start: without a running
    # agent, the keys whose private part is in the keyring's own files are found by keygrip instead
    [[ -z "$sec" && -z "${GPG_SECRET_KEYLIST+x}" && -n "$pub" ]] && sec="$(gpg_own_from_public <<<"$pub")"
    if [[ -n "$sec" ]] && gpg_assess_secret <<<"$sec"; then :
    elif [[ -n "${GPG_SECRET_KEYLIST+x}" ]] || [[ -e "${GNUPGHOME:-$(my_home)/.gnupg}" ]]; then
        inf "no secret GPG keys could be listed for this account (none, or gpg-agent is not running: this check starts nothing)"
    else
        inf "no GnuPG keyring for this account ($(id -un 2>/dev/null || echo this user)); only this account's keys are checked"
        return 0
    fi
    if [[ -n "$pub" ]]; then
        read -r tot n < <(gpg_assess_public <<<"$pub")
        if [[ "${tot:-0}" -gt 0 && "$n" -eq "$tot" ]]; then inf "all $tot valid public keys in this keyring have a post-quantum encryption subkey"
        elif [[ "${tot:-0}" -eq 1 && "$n" -eq 0 ]]; then inf "the one valid public key in this keyring has no post-quantum encryption subkey: messages to it use classical encryption only"
        elif [[ "${tot:-0}" -gt 0 && "$n" -eq 0 ]]; then inf "none of the $tot valid public keys in this keyring has a post-quantum encryption subkey: messages to them use classical encryption only"
        elif [[ "${tot:-0}" -gt 0 ]]; then inf "$n of $tot valid public keys in this keyring have a post-quantum encryption subkey; messages to the others use classical encryption only"; fi
    fi
    [[ $GPG_OWN_KEYS -gt 0 ]] && limit "GnuPG: signatures classical" "GnuPG: signatures and certifications stay classical; RFC 9980 (June 2026) defines ML-DSA and SLH-DSA signatures, which released GnuPG does not make"
    return 0
}

# ---------- DNS: DNSSEC and encrypted DNS --------------------------------------
# The root zone's key-signing key changed on Oct. 11, 2026: KSK-2024 (key tag 38696)
# replaced KSK-2017 (20326). A validating resolver that trusts only KSK-2017 can no longer
# validate the root zone. DNSSEC signs answers; it does not encrypt them. Queries are
# encrypted only by DNS over TLS or HTTPS, where "harvest now, decrypt later" applies.
KSK2024_DS='. IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16'
KSK2024_BIND='. initial-ds 38696 8 2 "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16";'
# dns_records MODE FILE...: MODE is zone (zone-file syntax: key files, anchor files, BIND's
# managed-keys database) or bindconf (named.conf syntax; root anchors only). Prints
#   KEY owner flags algorithm key-tag bits     and     DS owner key-tag algorithm digest-type
dns_records() {
    local mode="$1"; shift
    awk -v mode="$mode" '
    BEGIN { B = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"; last = "." }
    # the key tag of RFC 4034 appendix B, and the size of an RSA modulus, from the base64 key
    function key(owner, f, p, a, s,   i, c, k, v, nb, ac, n, byte, b0, b1, b2, bits) {
        ac = f + p * 256 + a; n = 0; v = 0; nb = 0
        for (i = 1; i <= length(s); i++) {
            c = substr(s, i, 1); if (c == "=") break
            k = index(B, c); if (k == 0) continue
            v = v * 64 + (k - 1); nb += 6
            if (nb >= 8) {
                nb -= 8; byte = int(v / 2 ^ nb); v -= byte * 2 ^ nb
                if (n == 0) b0 = byte; else if (n == 1) b1 = byte; else if (n == 2) b2 = byte
                if (n % 2 == 0) ac += byte * 256; else ac += byte
                n++
            }
        }
        ac += int(ac / 65536) % 65536
        bits = 0
        if (a == 5 || a == 7 || a == 8 || a == 10) bits = (b0 > 0 ? n - 1 - b0 : n - 3 - (b1 * 256 + b2)) * 8
        else if (a == 13 || a == 15) bits = 256
        else if (a == 14) bits = 384
        else if (a == 16) bits = 448
        print "KEY", tolower(owner), f, a, ac % 65536, bits
    }
    function rest(T, from, n,   s, j) { s = ""; for (j = from; j <= n; j++) s = s T[j]; return s }
    function parse(rec,   T, n, t, i, ty, owner) {
        if (rec ~ /^[ \t]*$/) return
        split(rec, T, /[ \t]+/)
        if (T[1] == "$ORIGIN") { origin = tolower(T[2]); return }
        if (T[1] ~ /^\$/) return
        if (rec ~ /^[ \t]/) owner = last
        else {
            owner = T[1]
            if (owner == "@") owner = origin
            else if (owner !~ /\.$/ && origin != "") owner = owner (origin == "." ? "." : "." origin)
            last = owner
        }
        n = split(rec, T, /[ \t]+/); t = 0
        for (i = 1; i <= n; i++) { ty = toupper(T[i]); if (ty == "DNSKEY" || ty == "KEYDATA" || ty == "DS") { t = i; break } }
        if (t == 0) return
        if (ty == "DNSKEY" && n >= t + 4) key(owner, T[t+1], T[t+2], T[t+3], rest(T, t + 4, n))
        else if (ty == "KEYDATA" && n >= t + 7) key(owner, T[t+4], T[t+5], T[t+6], rest(T, t + 7, n))
        else if (ty == "DS" && n >= t + 3) print "DS", tolower(owner), T[t+1], T[t+2], T[t+3]
    }
    FNR == 1 { if (rec != "") parse(rec); rec = ""; open = 0; last = "."; origin = "" }
    mode == "zone" {
        line = $0; sub(/;.*/, "", line)
        rec = open ? rec " " line : line
        tmp = rec; o = gsub(/\(/, "", tmp); tmp = rec; cl = gsub(/\)/, "", tmp)
        if (o > cl) { open = 1; next }
        open = 0; gsub(/[()]/, " ", rec); parse(rec); rec = ""
        next
    }
    mode == "bindconf" {
        line = $0
        if (line ~ /^[ \t]*(#|\/\/)/) next
        sub(/#.*$/, "", line); sub(/[ \t;{}]\/\/.*$/, "", line)
        all = all " " line
    }
    function anchors(re, kind,   s, m, T, n, i, j) {
        s = all
        while (match(s, re)) {
            m = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
            gsub(/"/, " ", m); n = split(m, T, /[ \t{;]+/)
            for (i = 1; i <= n; i++) {
                if (kind == "key" && (T[i] == "initial-key" || T[i] == "static-key")) { key(".", T[i+1], T[i+2], T[i+3], rest(T, i + 4, n)); break }
                if (kind == "ds" && (T[i] == "initial-ds" || T[i] == "static-ds")) { print "DS", ".", T[i+1], T[i+2], T[i+3]; break }
                if (kind == "old" && T[i] == "257") { key(".", T[i], T[i+1], T[i+2], rest(T, i + 3, n)); break }
            }
        }
    }
    END {
        if (mode == "zone") { if (rec != "") parse(rec); exit }
        while (match(all, /\/\*/)) {
            s = substr(all, RSTART + 2); e = index(s, "*/")
            if (e == 0) { all = substr(all, 1, RSTART - 1); break }
            all = substr(all, 1, RSTART - 1) " " substr(s, e + 2)
        }
        anchors("[ \t{;]\"?\\.\"?[ \t]+(initial-key|static-key)[ \t]+[0-9]+[ \t]+[0-9]+[ \t]+[0-9]+[ \t]+\"[^\"]*\"", "key")
        anchors("[ \t{;]\"?\\.\"?[ \t]+(initial-ds|static-ds)[ \t]+[0-9]+[ \t]+[0-9]+[ \t]+[0-9]+", "ds")
        anchors("[ \t{;]\"?\\.\"?[ \t]+257[ \t]+[0-9]+[ \t]+[0-9]+[ \t]+\"[^\"]*\"", "old")
    }' "$@" 2>/dev/null
}
root_tags() {   # mode file...: the key tags of the root keys these files trust (revoked keys left out)
    dns_records "$@" | awk '$1 == "KEY" && $2 == "." && $3 == 257 { print $5 } $1 == "DS" && $2 == "." { print $3 }' | sort -un | tr '\n' ' ' | sed 's/ $//'
}
judge_anchor() {   # who where tags fix
    local who="$1" where="$2" tags=" $3 " fix="$4"
    if [[ "$tags" == *" 38696 "* ]]; then ok "$who trusts KSK-2024 (key tag 38696), the root zone's key since Oct. 11, 2026 ($where)"
    elif [[ "$tags" == *" 20326 "* ]]; then bad "$who trusts only KSK-2017 (key tag 20326) in $where: KSK-2017 stopped signing the root zone on Oct. 11, 2026, so validation fails and validated lookups return SERVFAIL"; need hard; todo "$fix"
    elif [[ -n "${3// /}" ]]; then caution "$who: $where names root keys with tags $3, but not KSK-2024 (38696)"; need; todo "$fix"
    else return 1; fi
    return 0
}
conf_files() {   # main include-regex: the file and the files it includes (globs allowed), at most 60
    local main="$1" re="$2" f g p n=0 seen=" " queue=("$1")
    [[ -f "$main" ]] || return 0
    while [[ ${#queue[@]} -gt 0 && $n -lt 60 ]]; do
        f="${queue[0]}"; queue=("${queue[@]:1}")
        [[ -f "$f" && "$seen" != *" $f "* ]] || continue
        seen+="$f "; n=$((n + 1)); echo "$f"
        while IFS= read -r g; do
            [[ "$g" == /* ]] || g="$(dirname "$main")/$g"
            for p in $g; do [[ -f "$p" ]] && queue+=("$p"); done
        done < <(sed -nE "s/$re/\\1/p" "$f" 2>/dev/null)
    done
}
DNS_VAR_DIRS="${DNS_VAR_DIRS-$([[ "$ETC" == /etc ]] && echo "/var/cache/bind /var/lib/bind /var/named /var/named/dynamic")}"
TRUST_ANCHOR_DIRS="${TRUST_ANCHOR_DIRS-$ETC/dnssec-trust-anchors.d$([[ "$ETC" == /etc ]] && echo " /run/dnssec-trust-anchors.d /usr/local/lib/dnssec-trust-anchors.d /usr/lib/dnssec-trust-anchors.d")}"
UB_FILES=(); NAMED_FILES=(); RESOLVED_FILES=(); DNS_RESOLVER=0; DNS_SIGNED=0
ub_vals() {   # key: every value of an unbound.conf setting, without quotes
    local f; for f in "${UB_FILES[@]}"; do sed -nE "s/^[[:space:]]*$1:[[:space:]]*\"?([^\"#]*[^\"#[:space:]])\"?.*/\\1/p" "$f" 2>/dev/null; done
}
named_text() { local f; for f in "${NAMED_FILES[@]}"; do sed -E 's://.*$::; s:#.*$::' "$f" 2>/dev/null; done | tr '\n' ' '; }
named_val() {   # setting: its first value in named.conf, without quotes
    named_text | grep -oE "(^|[[:space:];{])$1[[:space:]]+\"?[^\";[:space:]]+" | head -n1 | sed -E "s/.*$1[[:space:]]+\"?//"
}
check_dns() {
    local f
    while IFS= read -r f; do UB_FILES+=("$f"); done < <(conf_files "$ETC/unbound/unbound.conf" '^[[:space:]]*include[-a-z]*:[[:space:]]*"?([^"#[:space:]]+).*')
    for f in "$ETC/bind/named.conf" "$ETC/named.conf"; do
        [[ -f "$f" ]] || continue
        while IFS= read -r f; do NAMED_FILES+=("$f"); done < <(conf_files "$f" '^[[:space:]]*include[[:space:]]+"([^"]+)".*')
        break
    done
    for f in "$ETC/systemd/resolved.conf" "$ETC"/systemd/resolved.conf.d/*.conf; do [[ -f "$f" ]] && RESOLVED_FILES+=("$f"); done
    local knot="$ETC/knot/knot.conf" pdns="" dnsdist="$ETC/dnsdist/dnsdist.conf"
    for f in "$ETC/powerdns/pdns.conf" "$ETC/pdns/pdns.conf"; do [[ -f "$f" ]] && { pdns="$f"; break; }; done
    if [[ ${#UB_FILES[@]} -eq 0 && ${#NAMED_FILES[@]} -eq 0 && ${#RESOLVED_FILES[@]} -eq 0 && ! -f "$knot" && -z "$pdns" && ! -f "$dnsdist" ]]; then
        inf "DNS: no Unbound, BIND, Knot DNS, PowerDNS, dnsdist, or systemd-resolved configuration found under $ETC"; return
    fi
    CHECKED=1
    step "DNSSEC validation: the root key"
    check_unbound_anchor
    check_bind_anchor
    check_resolved_anchor
    [[ $DNS_RESOLVER -eq 1 ]] && inf "To test a resolver from another computer: a resolver that trusts KSK-2024 answers names that start with root-key-sentinel-is-ta-38696 and returns SERVFAIL for root-key-sentinel-not-ta-38696 (RFC 8509; use a test domain that supports it). A resolver without RFC 8509 support gives no answer either way"
    [[ $DNS_RESOLVER -eq 0 ]] && inf "no validating resolver found"
    step "DNSSEC signing: the algorithms of zone keys"
    check_zone_keys "$knot" "$pdns"
    step "DNS over TLS and HTTPS: key exchange for DNS queries"
    check_dns_tls "$dnsdist"
}
check_unbound_anchor() {
    [[ ${#UB_FILES[@]} -gt 0 ]] || return 0
    local mc dir a files=() tags where="" missing=""
    mc="$(ub_vals module-config | tail -n1)"
    if [[ -n "$mc" && "$mc" != *validator* ]]; then inf "Unbound does not validate DNSSEC (module-config: $mc)"; return; fi
    dir="$(ub_vals directory | tail -n1)"; dir="${dir:-$ETC/unbound}"
    while IFS= read -r a; do
        [[ -n "$a" ]] || continue
        [[ "$a" == /* ]] || a="$dir/$a"
        if [[ -r "$a" ]]; then files+=("$a"); where+="${where:+, }$a"
        elif [[ -e "$a" ]]; then missing+="${missing:+, }$a (not readable$(is_root || echo "; run as root"))"
        else missing+="${missing:+, }$a (does not exist yet)"; fi
    done < <(ub_vals auto-trust-anchor-file; ub_vals trust-anchor-file; ub_vals trusted-keys-file)
    tags="$( { [[ ${#files[@]} -gt 0 ]] && root_tags zone "${files[@]}"; ub_vals trust-anchor | root_tags zone /dev/stdin; } | tr ' ' '\n' | grep -v '^$' | sort -un | tr '\n' ' ' | sed 's/ $//')"
    [[ -n "$(ub_vals trust-anchor)" ]] && where+="${where:+, }trust-anchor lines in ${UB_FILES[0]}"
    if [[ -z "$where" ]]; then
        if [[ -n "$missing" ]]; then inf "Unbound: trust anchor file $missing, so the root key it trusts was not checked"; DNS_RESOLVER=1
        else inf "Unbound has no trust anchor configured, so it does not validate DNSSEC"; fi
        return
    fi
    DNS_RESOLVER=1
    local fix="Give Unbound the KSK-2024 trust anchor: for auto-trust-anchor-file, run unbound-anchor -a FILE as the unbound user (or update your distribution's root key package, dns-root-data on Debian and Ubuntu); for trust-anchor-file, add the line: $KSK2024_DS. Then restart unbound"
    judge_anchor "Unbound" "$where" "$tags" "$fix" || inf "Unbound: no root trust anchor in $where"
}
check_bind_anchor() {
    [[ ${#NAMED_FILES[@]} -gt 0 ]] || return 0
    local txt val d m dbs=() tags
    txt="$(named_text)"
    if grep -qE '(^|[[:space:];{])recursion[[:space:]]+no[[:space:]]*;' <<<"$txt" && ! grep -qE 'recursion[[:space:]]+yes' <<<"$txt"; then
        inf "BIND: recursion is off, so it answers only for its own zones and does not validate"; return
    fi
    val="$(named_val dnssec-validation)"; val="${val:-auto}"
    case "$val" in
        no|false) inf "BIND does not validate DNSSEC (dnssec-validation $val)"; return ;;
        yes|true)
            DNS_RESOLVER=1
            tags="$(root_tags bindconf "${NAMED_FILES[@]}")"
            judge_anchor "BIND" "${NAMED_FILES[0]} (dnssec-validation yes)" "$tags" "Add KSK-2024 to the trust-anchors statement in ${NAMED_FILES[0]}: $KSK2024_BIND then run rndc reconfig" \
                || { bad "BIND: dnssec-validation yes, but no root trust anchor in ${NAMED_FILES[0]}: nothing validates"; need hard; todo "Use dnssec-validation auto in ${NAMED_FILES[0]} (BIND's built-in root keys), or add a trust-anchors statement with: $KSK2024_BIND"; }
            return ;;
    esac
    DNS_RESOLVER=1
    for d in "$(named_val managed-keys-directory)" "$(named_val directory)" $DNS_VAR_DIRS; do
        [[ -n "$d" && -d "$d" ]] || continue
        for m in "$d"/managed-keys.bind "$d"/*.mkeys; do [[ -f "$m" ]] && dbs+=("$m"); done
    done
    if [[ ${#dbs[@]} -eq 0 ]]; then
        inf "BIND validates with its built-in root keys (dnssec-validation $val); BIND 9.18.32 and later include KSK-2024. Its managed-keys database was not found$(is_root || echo " (run as root to read it)"), so the root key it learned was not checked"; return
    fi
    if [[ ! -r "${dbs[0]}" ]]; then inf "BIND: ${dbs[0]} not readable$(is_root || echo " (run as root)")"; return; fi
    tags="$(root_tags zone "${dbs[@]}")"
    judge_anchor "BIND" "${dbs[*]}" "$tags" "Update BIND to a release whose built-in keys include KSK-2024 (9.18.32 and later), then stop named, move ${dbs[0]} (and its .jnl file) aside so BIND starts again from its built-in keys, and start named" \
        || inf "BIND: no root key in ${dbs[*]}"
}
check_resolved_anchor() {
    [[ ${#RESOLVED_FILES[@]} -gt 0 ]] || return 0
    local mode d f files=() tags
    mode="$(sed -nE 's/^[[:space:]]*DNSSEC[[:space:]]*=[[:space:]]*([^[:space:]#]*).*/\1/p' "${RESOLVED_FILES[@]}" 2>/dev/null | tail -n1)"
    case "${mode,,}" in
        yes|true|1|allow-downgrade) ;;
        "") inf "systemd-resolved: DNSSEC is not set in ${RESOLVED_FILES[0]}, so the build's default applies ('resolvectl status' shows it)"; return ;;
        *) inf "systemd-resolved does not validate DNSSEC (DNSSEC=$mode)"; return ;;
    esac
    DNS_RESOLVER=1
    for d in $TRUST_ANCHOR_DIRS; do for f in "$d"/*.positive; do [[ -f "$f" ]] && files+=("$f"); done; done
    if [[ ${#files[@]} -gt 0 ]]; then
        tags="$(root_tags zone "${files[@]}")"
        judge_anchor "systemd-resolved" "${files[*]}" "$tags" "Add KSK-2024 to $ETC/dnssec-trust-anchors.d/root.positive: $KSK2024_DS, then: systemctl restart systemd-resolved" && return
    fi
    inf "systemd-resolved (DNSSEC=$mode) uses its built-in root key. It does not update trust anchors on its own, so check that your systemd package includes KSK-2024 (Red Hat added it for RHEL 10.1), or add $ETC/dnssec-trust-anchors.d/root.positive with: $KSK2024_DS"
}
alg_name() {
    case "$1" in
        1) echo RSAMD5 ;; 3) echo DSA ;; 5) echo RSASHA1 ;; 6) echo DSA-NSEC3-SHA1 ;; 7) echo RSASHA1-NSEC3-SHA1 ;;
        8) echo RSASHA256 ;; 10) echo RSASHA512 ;; 12) echo ECC-GOST ;; 13) echo "ECDSAP256SHA256 (P-256)" ;;
        14) echo "ECDSAP384SHA384 (P-384)" ;; 15) echo ED25519 ;; 16) echo ED448 ;; 18) echo ML-DSA-44 ;; *) echo "algorithm $1" ;;
    esac
}
knot_alg() {
    case "${1,,}" in
        rsasha1) echo 5 ;; rsasha1-nsec3-sha1) echo 7 ;; rsasha256) echo 8 ;; rsasha512) echo 10 ;;
        ecdsap256sha256) echo 13 ;; ecdsap384sha384) echo 14 ;; ed25519) echo 15 ;; ed448) echo 16 ;; *) echo "$1" ;;
    esac
}
judge_zone_alg() {   # zone algorithm bits where fix
    local z="$1" a="$2" bits="$3" w="$4" fix="$5" name; name="$(alg_name "$a")"
    case "$a" in
        1|3|5|6|7|12) bad "$z: signed with $name (algorithm $a), $w: signing with it is forbidden (RFC 9905 for the SHA-1 algorithms 5 and 7; the IANA registry for the others), and validators that dropped it treat the zone as unsigned"; need hard; todo "$fix" ;;
        8|10) if (( bits > 0 && bits < 2048 )); then bad "$z: signed with $name, RSA-$bits, $w: too short even today"; need hard; todo "$fix"
              elif (( bits > 0 && bits < 3072 )); then caution "$z: signed with $name, RSA-$bits, $w: below RSA-3072 (about 128-bit classical strength) and P-384 (about 192-bit)"; need; todo "$fix"
              else inf "$z: signed with $name$( (( bits > 0 )) && echo ", RSA-$bits"), $w: acceptable during the transition, still not quantum-safe; P-384 gives smaller answers"; fi ;;
        13|15) caution "$z: signed with $name, $w: a 256-bit curve, about 128-bit classical strength against about 192-bit for P-384"; need; todo "$fix" ;;
        14) ok "$z: signed with $name, $w: the strongest classical choice for now, still not quantum-safe" ;;
        16) inf "$z: signed with $name, $w: about 224-bit classical strength, but fewer validators support it than P-384" ;;
        18) ok "$z: signed with ML-DSA-44 (algorithm 18), $w: post-quantum, in testing (its use in DNSSEC is still an Internet-Draft, and validators without it treat it as unknown)" ;;
        *) inf "$z: signed with $name, $w" ;;
    esac
}
ROLL_BIND="Plan an algorithm rollover of ZONE to ECDSAP384SHA384 (algorithm 14): in the zone's dnssec-policy set 'algorithm ecdsap384sha384' for its keys, and BIND rolls the algorithm over in stages. Publish the new DS record at the parent (your registrar) when 'rndc dnssec -status ZONE' says it is ready, tell BIND with 'rndc dnssec -checkds published ZONE' (or configure parental-agents), and remove the old DS only when BIND asks. A mistake makes the zone fail validation"
check_zone_keys() {   # knot.conf pdns.conf
    local knot="$1" pdns="$2" d dirs=() keys=() ds=() rec z algs a bits only18 fix
    if [[ ${#NAMED_FILES[@]} -gt 0 ]]; then
        while IFS= read -r d; do dirs+=("$d"); done < <(named_text | grep -oE '(key-directory|directory)[[:space:]]+"[^"]+"' | sed -E 's/.*"([^"]+)"/\1/')
        dirs+=("$(dirname "${NAMED_FILES[0]}")")
        for d in $DNS_VAR_DIRS; do dirs+=("$d"); done
        for d in "${dirs[@]}"; do
            [[ -d "$d" ]] || continue
            while IFS= read -r -d '' rec; do keys+=("$rec"); done < <(find "$d" -maxdepth 3 -type f -name 'K*.key' -print0 2>/dev/null)
            while IFS= read -r -d '' rec; do ds+=("$rec"); done < <(find "$d" -maxdepth 3 -type f -name 'dsset-*' -print0 2>/dev/null)
        done
    fi
    if [[ ${#keys[@]} -gt 0 ]]; then
        DNS_SIGNED=1
        mapfile -t keys < <(printf '%s\n' "${keys[@]}" | sort -u)
        local zones; zones="$(dns_records zone "${keys[@]}" | awk '$1 == "KEY" && ($3 == 256 || $3 == 257) { k = $2 " " $4; if (!(k in s) || $6 > s[k]) s[k] = $6 } END { for (k in s) print k, s[k] }' | sort)"
        for z in $(awk '{print $1}' <<<"$zones" | sort -u); do
            algs="$(awk -v z="$z" '$1 == z {print $2}' <<<"$zones" | sort -n | tr '\n' ' ')"
            fix="${ROLL_BIND//ZONE/$z}"
            only18=1
            for a in $algs; do
                bits="$(awk -v z="$z" -v a="$a" '$1 == z && $2 == a {print $3}' <<<"$zones")"
                [[ "$a" == 18 ]] || only18=0
                judge_zone_alg "$z" "$a" "$bits" "BIND key files" "$fix"
            done
            if [[ $only18 -eq 1 ]]; then caution "$z has only ML-DSA-44 keys: validators that do not support it treat the zone as unsigned; publish it alongside a classical algorithm"; need; todo "Sign $z with ECDSAP384SHA384 as well as ML-DSA-44"; fi
        done
    fi
    if [[ ${#ds[@]} -gt 0 ]]; then
        for z in $(dns_records zone "${ds[@]}" | awk '$1 == "DS" && $5 == 1 {print $2}' | sort -u); do
            caution "$z: a SHA-1 DS record (digest type 1) in its dsset file: RFC 9905 forbids SHA-1 DS records for delegation"; need
            todo "Make sure the parent zone (your registrar) publishes only SHA-256 DS records (digest type 2) for $z, and remove any SHA-1 (digest type 1) DS record there"
        done
    fi
    if [[ -f "$knot" ]] && grep -qiE '^[[:space:]]*dnssec-signing:[[:space:]]*(on|true)' "$knot" 2>/dev/null; then
        DNS_SIGNED=1
        local names; names="$(sed -nE 's/^[[:space:]]*algorithm:[[:space:]]*([A-Za-z0-9-]+).*/\1/p' "$knot" | sort -u)"
        [[ -n "$names" ]] || names="ecdsap256sha256"
        fix="Plan an algorithm rollover of each signed zone to ECDSAP384SHA384 (algorithm 14): set 'algorithm: ecdsap384sha384' in the policy section of $knot, and Knot DNS rolls the algorithm over in stages. Publish the new DS record at the parent when Knot asks, then run 'knotc zone-ksk-submitted ZONE'. A mistake makes the zone fail validation"
        for a in $names; do judge_zone_alg "Knot DNS zones" "$(knot_alg "$a")" 0 "$knot$(grep -qiE '^[[:space:]]*algorithm:' "$knot" || echo ", Knot's default policy")" "$fix"; done
        inf "Knot DNS keeps its keys in a database: 'keymgr ZONE list' shows each zone's keys"
    fi
    if [[ -n "$pdns" ]]; then
        local ksk; ksk="$(sed -nE 's/^[[:space:]]*default-ksk-algorithm[[:space:]]*=[[:space:]]*([^[:space:]#]+).*/\1/p' "$pdns" | tail -n1)"
        case "${ksk:-ecdsa256}" in
            ecdsa384|ecdsap384sha384|14) inf "PowerDNS signs new zones with ECDSA P-384 (default-ksk-algorithm=$ksk in $pdns)" ;;
            *) inf "PowerDNS signs new zones with ${ksk:-ecdsa256 (its default)}; set default-ksk-algorithm=ecdsa384 in $pdns for P-384. Its keys are in its database: 'pdnsutil show-zone ZONE' shows each zone's algorithm" ;;
        esac
    fi
    if [[ $DNS_SIGNED -eq 1 ]]; then
        limit "DNSSEC: no post-quantum signatures in general use yet" "Post-quantum DNSSEC is in testing: ML-DSA-44 (algorithm 18) has a number, 1.1.1.1 validates it, and its use is still an Internet-Draft; the root zone is signed with RSA. A forged answer needs a quantum computer at the time of the attack, so recorded traffic is not at risk from it"
    elif [[ ${#NAMED_FILES[@]} -eq 0 && ! -f "$knot" && -z "$pdns" ]]; then inf "no authoritative DNS server configuration found"
    else inf "no DNSSEC signing keys found in BIND's key folders$(is_root || echo " (run as root to read them all)")"; fi
}
dns_tls_groups() {   # who
    local who="$1" cnf g=""
    if [[ -z "$OSSL_VER" ]]; then inf "$who: OpenSSL not found, so the key exchange was not checked"; return; fi
    if [[ $OSSL_PQ -eq 0 ]]; then caution "$who: classical key exchange only (OpenSSL $OSSL_VER has no ML-KEM), so DNS queries recorded today could be read later"; need; return; fi
    for cnf in "$ETC/ssl/openssl.cnf" "$ETC/pki/tls/openssl.cnf" "$ETC/crypto-policies/back-ends/opensslcnf.config"; do
        [[ -r "$cnf" ]] || continue
        g="$(sed -nE 's/^[[:space:]]*Groups[[:space:]]*=[[:space:]]*([^[:space:]#]+).*/\1/p' "$cnf" | tail -n1)"
        [[ -n "$g" ]] && break
    done
    if [[ -n "$g" && "$(split_groups "$g" | head -n1 | tr 'A-Z' 'a-z')" == secp384r1mlkem1024 ]]; then ok "$who uses the system OpenSSL groups from $cnf, a P-384 hybrid first: $g"
    elif [[ -n "$g" ]] && split_groups "$g" | head -n1 | grep -qi mlkem; then limit "DNS over TLS: the system OpenSSL group order" "$who uses the system OpenSSL groups from $cnf ($g): a hybrid first, but not the P-384 one"
    elif [[ -n "$g" ]]; then caution "$who uses the system OpenSSL groups from $cnf ($g), with no hybrid first: classical key exchange"; need; todo "In $cnf put SecP384r1MLKEM1024:X25519MLKEM768 at the start of Groups (this changes every program that uses OpenSSL's defaults)"
    else limit "DNS over TLS: OpenSSL's default groups" "$who sets no key exchange groups, so it uses OpenSSL's default: X25519MLKEM768 first (post-quantum, with X25519, a 256-bit curve, as its classical half), then classical X25519 and P-256. Where the software has no setting for them, a Groups line in the system OpenSSL configuration sets them for every program that uses OpenSSL"; fi
}
check_dns_tls() {   # dnsdist.conf
    local dnsdist="$1" any=0 txt p mode
    if [[ ${#UB_FILES[@]} -gt 0 ]]; then
        if [[ -n "$(ub_vals tls-service-key)" ]]; then any=1; dns_tls_groups "Unbound (serving DNS over TLS$([[ -n "$(ub_vals https-port)" ]] && echo " and HTTPS"))"; fi
        if ub_vals tls-upstream | grep -qx yes || ub_vals forward-tls-upstream | grep -qx yes; then any=1; dns_tls_groups "Unbound (sending queries upstream over TLS)"; fi
    fi
    if [[ ${#NAMED_FILES[@]} -gt 0 ]]; then
        txt="$(named_text)"
        if grep -qE 'listen-on(-v6)?[^;{]*[[:space:]]tls[[:space:]]+[^[:space:];]+' <<<"$txt" && ! grep -qE 'listen-on(-v6)?[^;{]*[[:space:]]tls[[:space:]]+none' <<<"$txt"; then
            any=1
            p="$(grep -oE '(^|[[:space:];}])tls[[:space:]]+[^[:space:];{]+[[:space:]]*\{[^}]*protocols[[:space:]]*\{[^}]*\}' <<<"$txt" | grep -oE 'protocols[[:space:]]*\{[^}]*\}' | head -n1)"
            if [[ -n "$p" && "$p" != *TLSv1.3* ]]; then bad "BIND serves DNS over TLS without TLS 1.3 ($p): hybrid post-quantum groups exist only in TLS 1.3"; need hard; todo "In the tls statement of ${NAMED_FILES[0]} write: protocols { TLSv1.2; TLSv1.3; };"
            else dns_tls_groups "BIND (serving DNS over TLS$(grep -qE 'listen-on(-v6)?[^;{]*[[:space:]]http[[:space:]]' <<<"$txt" && echo " and HTTPS"))"; fi
        fi
    fi
    if [[ -f "$dnsdist" ]] && grep -qE 'add(TLS|DOH|DOQ|DOH3)Local' "$dnsdist" 2>/dev/null; then
        any=1; inf "dnsdist serves encrypted DNS ($dnsdist): this tool does not read its TLS settings; on OpenSSL 3.5 and later its key exchange follows OpenSSL's groups unless its configuration sets them"
    fi
    if [[ ${#RESOLVED_FILES[@]} -gt 0 ]]; then
        mode="$(sed -nE 's/^[[:space:]]*DNSOverTLS[[:space:]]*=[[:space:]]*([^[:space:]#]*).*/\1/p' "${RESOLVED_FILES[@]}" 2>/dev/null | tail -n1)"
        case "${mode,,}" in yes|true|1|opportunistic) any=1; inf "systemd-resolved sends queries over TLS (DNSOverTLS=$mode) with the TLS library it was built with; its key exchange follows that library's defaults (OpenSSL 3.5 and later: X25519MLKEM768 first)" ;; esac
    fi
    [[ $any -eq 1 ]] || inf "no DNS over TLS or HTTPS found: DNSSEC signs answers but does not encrypt queries, so the names this host looks up travel in the clear. Encrypted DNS (DoT or DoH) with a hybrid group protects them from \"harvest now, decrypt later\""
}

check_notes() {
    step "Notes: hybrids, classical keys, and what no setting changes"
    inf "Hybrid first: prefer a post-quantum algorithm combined with a classical one over either alone, and a P-384 hybrid (SecP384r1MLKEM1024, mlkem1024nistp384-sha384, ecp384-ke1_mlkem1024) over a 256-bit one; X25519MLKEM768 stays second in TLS because it is the only hybrid browsers support. Post-quantum alone (ML-KEM-1024) is CNSA 2.0's end point; classical alone is what to move away from"
    inf "Classical keys: no RSA or elliptic-curve key is quantum-resistant at any size, and NIST deprecates them all after 2030. P-384 and RSA-3072 are acceptable during the transition for certificates and signatures, and as the classical half of a hybrid. 256-bit curves (P-256, X25519, Ed25519) and RSA-2048 are below that. Key exchange with P-384 alone is still open to \"harvest now, decrypt later\""
    inf "Browser calls and nearby sharing (WebRTC): the browser makes its own DTLS certificate, usually ECDSA P-256, and its own key exchange; no server setting changes them"
    inf "Tor: onion addresses are Ed25519 by protocol and the circuit handshake is X25519; that changes only with the Tor protocol"
    inf "WireGuard: X25519 only, with no post-quantum key exchange; a PresharedKey (static, or refreshed by Rosenpass) is the protection, and tools built on WireGuard add their own (Tailscale 1.106 adds ML-KEM-768; NetBird 0.85.0 has an experimental ML-KEM-1024 option, off by default)"
    inf "Old and weak cryptography: TLS 1.0 and 1.1 (deprecated since 2021, RFC 8996), SSLv3, RC4, 3DES, DES, export and NULL suites, MD5 and SHA-1 MACs and signatures, Diffie-Hellman below 2048 bits, DSA keys: the tool warns on each where a configuration allows it"
    inf "HTTPS certificates: no post-quantum web certificates exist yet"
    inf "DNS: DNSSEC signs answers and does not encrypt them; post-quantum DNSSEC (ML-DSA-44, algorithm 18) is in testing and the root zone is signed with RSA. The names a host looks up are protected only by DNS over TLS or HTTPS, with a hybrid group"
    inf "OpenSSL version: post-quantum TLS needs a maintained release with post-quantum support: OpenSSL 3.5 LTS (until April 8, 2030), a newer supported one, or a distribution package that backports it. A distribution maintains its own package after the upstream branch ends. Ubuntu 24.04 ships 3.0, so servers on it negotiate classical groups only; Canonical has announced a 3.5 backport without a date"
    inf "Forgery risk: RSA-4096 is stronger but still not quantum-proof"
}

# The group a server really negotiates, for the addresses given with --tls: one TLS 1.3 connection each.
check_tls_negotiated() {
    [[ ${#TLS_TARGETS[@]} -gt 0 ]] || return 0
    step "Negotiated TLS 1.3 group (--tls)"
    if [[ $OSSL_PQ -ne 1 ]]; then inf "not checked: this host's OpenSSL offers no hybrid group, so it could only negotiate a classical one. Run this from a host with OpenSSL 3.5 or later"; return 0; fi
    local a h o g t=() sni=()
    command -v timeout >/dev/null 2>&1 && t=(timeout 10)
    for a in "${TLS_TARGETS[@]}"; do
        h="${a%:*}"; sni=()
        [[ "$h" == \[* || "$h" =~ ^[0-9.]+$ ]] || sni=(-servername "$h")
        o="$(${t[@]+"${t[@]}"} "$OPENSSL_BIN" s_client -connect "$a" ${sni[@]+"${sni[@]}"} -tls1_3 </dev/null 2>/dev/null)"
        g="$(sed -nE 's/^(Negotiated TLS1\.3 group|Peer Temp Key|Server Temp Key): *([^,]+).*/\2/p' <<<"$o" | head -n1)"
        if [[ -z "$g" || "$g" == *NULL* ]]; then caution "$a: no TLS 1.3 connection, or OpenSSL did not name the group"; need; continue; fi
        CHECKED=1
        case "$g" in
            *MLKEM*) ok "$a negotiated $g with this host's OpenSSL. A client that offers other groups can get another one" ;;
            *) caution "$a negotiated $g, a classical group, although this host's OpenSSL offers a hybrid one: traffic recorded now can be decrypted later"; need
               todo "Give the TLS service at $a the groups SecP384r1MLKEM1024:X25519MLKEM768:secp384r1 (see the TLS services above, or the server's own documentation)" ;;
        esac
    done
    return 0
}

# Obscura's package, by its version. Its settings are not read.
check_obscura() {
    local v="${OBSCURA_VERSION:-}"
    [[ -n "$v" ]] || v="$(dpkg-query -W -f='${Version}' obscura 2>/dev/null)" || v=""
    if [[ -z "$v" ]] && command -v rpm >/dev/null 2>&1; then v="$(rpm -q --qf '%{VERSION}' obscura 2>/dev/null)" || v=""; fi
    v="$(grep -oE '[0-9]+(\.[0-9]+)+' <<<"$v" | head -n1)"
    [[ -n "$v" ]] || return 1
    CHECKED=1
    if ver_lt "$v" 1.189; then
        caution "Obscura $v: classical key exchange only. Version 1.189 (Dec. 17, 2026) adds a hybrid X25519 and ML-KEM-768 key exchange to its relay"; need
        todo "Update Obscura to 1.189 or later"
    else
        ok "Obscura $v uses a hybrid X25519 and ML-KEM-768 key exchange to its relay"
        limit "Obscura: post-quantum protection of the inner tunnel is experimental" "Obscura: the inner WireGuard tunnel to Mullvad is post-quantum only if you turn on its experimental setting, which this tool does not read"
    fi
    return 0
}

# S/MIME is a separate system from GPG keys, with its own certificates.
check_gpgsm() {
    root_safe "$GPGSM_BIN" || return 0
    inf "S/MIME (gpgsm) is separate from GPG keys: its certificates are not read here, and a Kyber subkey on a GPG key does not protect S/MIME mail. Mail encrypted to an RSA or elliptic-curve certificate is classical"
}

# age files the administrator names with --age. age-inspect reads the header and does not decrypt.
check_age_files() {
    [[ ${#AGE_FILES[@]} -gt 0 ]] || return 0
    step "age files (--age)"
    local f o pq st
    if ! root_safe "$AGE_INSPECT_BIN"; then inf "not checked: age-inspect was not found, or as root is not owned by root (set AGE_INSPECT_BIN)"; return 0; fi
    for f in "${AGE_FILES[@]}"; do
        o="$("$AGE_INSPECT_BIN" --json <"$f" 2>/dev/null | tr -d '\n')"
        pq="$(sed -nE 's/.*"postquantum"[[:space:]]*:[[:space:]]*"(yes|no|unknown)".*/\1/p' <<<"$o")"
        st="$(sed -nE 's/.*"stanza_types"[[:space:]]*:[[:space:]]*\[([^]]*)\].*/\1/p' <<<"$o" | tr -d '" ' | tr -cd 'A-Za-z0-9,._-')"
        [[ -n "$pq" ]] && CHECKED=1
        case "$pq:$st" in
            *:*scrypt*) ok "$f: encrypted with a passphrase (scrypt), with no public-key step. Its strength is the passphrase's" ;;
            yes:*) ok "$f: post-quantum recipients ($st)" ;;
            no:*) caution "$f: classical recipients ($st): anyone who copies this file now could decrypt it once a quantum computer exists"; need
                todo "Encrypt $f again to a hybrid recipient (age-keygen -pq), and delete the classical copies you no longer need" ;;
            unknown:*) caution "$f: age-inspect does not know every recipient type (${st:-none named}), so post-quantum protection is not confirmed"; need ;;
            *) caution "$f: age-inspect could not read it as an age file"; need ;;
        esac
    done
    return 0
}

run_checks() {
    read_os
    check_guidance_brief
    check_openssl
    check_tls_services
    check_tls_negotiated
    check_certificates
    check_certbot_renewal
    check_dns
    check_ssh
    check_vpn
    check_tor
    check_gpg
    check_gpgsm
    check_age_files
    check_notes
}

cmd_check() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --tls) shift; [[ "${1:-}" =~ ^(\[[0-9A-Fa-f:]+\]|[A-Za-z0-9][A-Za-z0-9.-]*):[0-9]{1,5}$ ]] || die "--tls takes HOST:PORT"
                TLS_TARGETS+=("$1") ;;
            --age) shift; [[ -f "${1:-}" ]] || die "--age takes a file: ${1:-none given}"
                AGE_FILES+=("$1") ;;
            *) die "Unknown check option: $1 (--tls HOST:PORT --age FILE)" ;;
        esac
        shift
    done
    run_checks
    echo; echo "===== Assessment Summary ====="
    if [[ $CHECKED -eq 0 ]]; then echo "[?] Could not check: no OpenSSL, SSH, TLS, VPN, or Tor setting could be read."; return 2; fi
    if [[ $RC -eq 1 ]]; then
        local msg="Recommended configuration changes: ${#PLAN[@]}. The commands to run:"
        if [[ "${_PSF_FMT:-}" == jsonl ]]; then echo "$msg"; elif [[ $HARD -eq 1 ]]; then bad "$msg"; else caution "$msg"; fi
        local c; for c in "${PLAN[@]}"; do echo "    - $c"; done
    elif [[ ${#LIMITS[@]} -eq 0 ]]; then ok "Key exchange is hybrid post-quantum with P-384 first wherever this tool can see, and certificates are P-384 or RSA-3072 and up. Run 'guidance' for the dates"
    else ok "No configuration changes recommended"; fi
    if [[ ${#LIMITS[@]} -gt 0 ]]; then
        local lm="Current transitional limitations (no stronger supported configuration is available here yet; reassess as new releases arrive):"
        if [[ "${_PSF_FMT:-}" == jsonl ]]; then echo "$lm"; else caution "$lm"; fi
        local l; for l in "${LIMITS[@]}"; do echo "    - $l"; done
    fi
    return $RC
}

cmd_plan() {
    [[ $# -eq 0 ]] || die "plan takes no options"
    run_checks >/dev/null 2>&1
    step "Commands to run"
    if [[ ${#PLAN[@]} -eq 0 ]]; then ok "No configuration changes recommended"; return 0; fi
    local c i=0
    for c in "${PLAN[@]}"; do
        i=$((i + 1))
        if [[ "${_PSF_FMT:-}" == jsonl ]]; then _psf_rec action "" "$c"; else echo "  $i. $c"; fi
    done
    return 1
}

cmd_guidance() {
    [[ $# -eq 0 ]] || die "guidance takes no options"
    if [[ "${_PSF_FMT:-}" != jsonl ]]; then guidance_text; return 0; fi
    # with --output jsonl each heading becomes a section record, and the lines wrapped for a terminal are joined
    # again into paragraphs, list items, and links, so a report shows the guidance in its parts
    local l
    while IFS= read -r l; do
        if [[ "$l" =~ ^=====\ (.*)\ =====$ ]]; then step "${BASH_REMATCH[1]}"; else echo "$l"; fi
    done < <(guidance_text | awk '
        function flush() { if (cur != "") print cur; cur = "" }
        /^===== .* =====$/ { flush(); print; next }
        /^[[:space:]]*$/ { flush(); next }
        {
            ind = match($0, /[^ ]/) - 1; txt = substr($0, ind + 1)
            item = (txt ~ /^([0-9]+\.|-) / || txt ~ /^https?:\/\// || (ind >= 4 && txt ~ /^[A-Za-z]+: /))
            ends = (cur ~ /[.!?:]["\047)]*$/ && txt ~ /^[A-Z0-9"]/)
            if (cur == "" || item || ind < base || cur ~ /^https?:\/\// || (ind == base && ends)) { flush(); cur = txt; base = ind; next }
            cur = cur " " txt
        }
        END { flush() }')
}

guidance_text() {
    cat <<'EOF'

===== Our approach to NSA guidance =====
  The NSA is in the business of breaking encryption, including yours. Its history of deliberately
  weakening cryptographic standards, stockpiling vulnerabilities, and undermining the security of
  digital communications is well-documented. It worked to weaken the Dual_EC_DRBG random number
  generator, which NIST withdrew in 2014 after documents leaked by Edward Snowden described the
  NSA's Bullrun program. It developed EternalBlue from a flaw in Windows file sharing (SMBv1) and
  kept the flaw from Microsoft for more than five years, disclosing it only after learning that
  the exploit had been stolen. After the Shadow Brokers published it in April 2017, WannaCry used
  it to infect more than 230,000 computers in more than 150 countries, and NotPetya followed.
  Microsoft's president compared the loss to "the U.S. military having some of its Tomahawk
  missiles stolen". That is precisely why we take its warnings about quantum-vulnerable
  cryptography seriously. The NSA devotes considerable resources to cryptanalysis and may know
  about weaknesses in widely deployed cryptography long before the public learns of them. On
  Dec. 3, 2026, The New York Times reported, citing people familiar with the matter, that the
  NSA had recently asked OpenAI and Anthropic to pause their cryptography research and restrict
  further work to a small team coordinating closely with the agency.
  Its record with public standards goes further. Juniper put Dual_EC_DRBG into its firewalls and
  VPNs in 2008 to meet what it later called a "customer requirement", with a value of its own whose
  origin it has never explained; in 2012 attackers swapped in their own value, which let them
  decrypt VPN traffic. Asked by Congress, the NSA said it had written a "lessons learned" report on
  Dual_EC and Juniper, never handed it over, and later said it could not find it. On Dec. 2, 2026
  the NSA told the operators of National Security Systems to move immediately, while its joint
  statement with ONCD and CISA the same day told the public there was no "immediate and widespread
  threat": an urgent call for one audience, reassurance for the other. Advice that comes as an
  approved list, not as a plain statement of what is weak, protects the people who must follow it
  and leaves everyone else to read between the lines.
  We treat the NSA's recommendations as warnings, not assurances of security. We do not endorse
  them uncritically. This tool never relies on a single algorithm: a properly constructed hybrid can
  preserve the confidentiality of session keys even if one component is compromised, whereas CNSA
  2.0 ultimately calls for ML-KEM on its own. It weighs the NSA's guidance against Germany's BSI,
  France's ANSSI, NIST's public standards process and FLOSS implementations, and it prefers P-384
  for its greater classical security margin, not because the NSA endorses it. The NIST P-curves
  were generated from seeds the NSA supplied without explanation. Their generation was
  reconstructed in October 2026, which makes a backdoor less plausible, but the selection of the
  P-256 and P-384 base points remains unexplained. P-384 key exchange therefore belongs inside a
  hybrid, not on its own.
  Sources for this section:
    https://www.nist.gov/node/395286
    https://csrc.nist.gov/projects/random-bit-generation/rbg-archive/nist-sp-800-90-historical-information
    https://www.adn.com/nation-world/2017/05/16/nsa-officials-worried-about-the-day-its-potent-hacking-tool-would-get-loose-then-it-did/
    https://thenextweb.com/news/nsa-knew-about-the-vulnerability-exploited-by-notpetya-for-over-5-years
    https://www.npr.org/sections/thetwo-way/2017/05/15/528439968/wannacry-ransomware-microsoft-calls-out-nsa-for-stockpiling-vulnerabilities
    https://www.anthropic.com/news/ecdsa-curve-origins
    https://www.reuters.com/world/us/spy-agency-ducks-questions-about-back-doors-tech-products-2020-10-28/
    https://www.wyden.senate.gov/news/press-releases/wyden-lee-booker-and-13-house-members-question-juniper-networks-over-secret-government-backdoors
    https://soghoian.net/blog/internet-needs-new-locks/
    https://www.fsf.org/blogs/community/2026-dont-panic-cryptography-machine-learning-and-software-freedom

===== NSA: "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956, Dec. 2, 2026) =====
For owners, operators and vendors of National Security Systems; a good order of work for anyone.
  1. Inventory where cryptography is used: TLS, IPsec, SSH, PKI and certificates, code signing,
     Wi-Fi and identity credentials. Flag DSA, elliptic curves other than P-384 or P-521, EdDSA,
     deprecated Diffie-Hellman groups and pairing-based cryptography. Fix internet-facing,
     long-lived-data and widely depended-on systems first.
  2. Move TLS services to TLS 1.3 with approved settings; enable post-quantum key exchange where
     available (RFC 10024 hybrids: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024). Where
     TLS 1.3 is impossible, TLS 1.2 with CNSA 1.0 algorithms.
  3. Stand up post-quantum certificate authorities and roots of trust. Roots: RSA-3072 or P-384 now.
  4. Replace or reconfigure certificates, PKI and code signing; re-sign software and firmware;
     remove old trust anchors. NSA's FAQ prefers a parallel PKI to composite certificates.
  5. Update software and firmware to enable post-quantum cryptography, test, then configure only the
     approved profile: "Do not leave non-PQC defaults in place."
  6. Triage what cannot be upgraded: a mitigation plan per system, segmentation, and live traffic
     detection for weak, legacy cryptography still in use.
  Press release: also prioritize quantum-resistant firmware signatures and hardware roots of trust
  when buying (they "may be difficult to update" later), and specify CNSA 2.0 in acquisitions.

===== CNSA 2.0 (NSA; FAQ updated October 2026) =====
  Key establishment ML-KEM-1024; signatures ML-DSA-87; software and firmware signing LMS or XMSS.
  Where we differ: LMS and XMSS are stateful. The signer must never use a one-time key twice, and a
  restored backup, a cloned signing server or a badly timed crash can do exactly that, after which
  signatures can be forged (NIST SP 800-208 allows them only with the state kept in hardware). SLH-DSA
  (FIPS 205) is stateless and rests only on hash functions; its signatures are larger and slower,
  which matters little for software and firmware. The NSA left it off CNSA 2.0. We prefer SLH-DSA for
  long-lived signing keys, LMS, or XMSS only where a hardware security module keeps the state, and
  ML-DSA-87 where signature size or speed rules SLH-DSA out.
  Jan. 1, 2027: new National Security System acquisitions must support CNSA 2.0.
  Dec. 31, 2030: equipment that cannot support it is phased out, absent an exception.
  The X25519MLKEM768 hybrid that OpenSSL, Go and Java use by default is a real gain against
  harvest-now-decrypt-later, but it is not CNSA 2.0 (CNSA 2.0 wants ML-KEM-1024).

===== ONCD, NSA, and CISA joint statement (Dec. 2, 2026) =====
  AI companies disclosed findings that "impact the security of some cryptographic systems currently
  in use". The agencies' assessment: no "immediate and widespread threat". The ask: upgrade digital
  infrastructure quickly, building on Executive Order 14412. On Dec. 2, Amazon, Anthropic, Apple,
  Cloudflare, Google, Meta, Microsoft, OpenAI, and Oracle backed moving to the NIST post-quantum
  standards.

===== Anthropic and OpenAI joint statement (Dec. 5, 2026) =====
  Unreleased AI models at both companies found weaknesses in some of the cryptography that protects
  the internet. The weaknesses "are in the underlying mathematics and have always existed"; they do
  not affect NIST's post-quantum standards and are not an immediate threat to the public. The
  algorithms are not named. On Dec. 7 The New York Times, citing people with knowledge of the
  matter, reported that the weakness is in elliptic-curve cryptography (found by Anthropic in
  October, largely replicated by OpenAI in November), without saying which curves. Both companies
  are moving their own systems to post-quantum cryptography in the first half of 2027.
  On Dec. 9 The New York Times, citing five people with knowledge of a Dec. 2 briefing,
  reported that Anthropic's researchers priced the attack at hundreds of millions to billions of
  dollars, and that the labs warned a well-resourced foreign adversary was likely close behind. That
  is within reach of national intelligence services, the parties best placed to record traffic now:
  if the estimate holds, "harvest now, decrypt later" applies to elliptic-curve key exchange before
  any quantum computer exists. A hybrid with ML-KEM stays protected while ML-KEM holds. The NSA has
  briefed banks and critical infrastructure in classified sessions; Anthropic has barred its users
  from developing "novel or improved methods to break widely used cryptography". The NSA says it is
  collaborating with the labs and denies that its conditions delay their work; Senator Ron Wyden
  objected that "security through obscurity never works".
  Source: https://www.nytimes.com/2026/12/09/us/anthropic-ai-encryption-internet-security.html

===== Anthropic's lattice papers and the CIRG statement (Nov. 30, 2026) =====
  Anthropic published four papers on lattice cryptography. One gives a quantum algorithm, faster than
  known methods as sizes grow, for some of the module-lattice problems behind ML-KEM and ML-DSA; it
  applies only at sizes far beyond those in use. Anthropic: "For real-world key sizes, the method is
  still dramatically slower than the methods that already exist", and ML-KEM and ML-DSA remain "two of
  the strongest public key algorithms available", though the result is "a limited signal that
  weaknesses in structured lattices could be found in the future". The Cryptography Incident Review
  Group found that the estimated computational requirements make the attack impractical, and
  recommends continuing the transition, choosing the highest security level each application
  supports, hybrids that combine schemes with different mathematical foundations, and systems agile
  enough to replace schemes quickly.
  Here: ML-KEM-1024 (SecP384r1MLKEM1024, mlkem1024nistp384-sha384) is the highest available level.
  ML-KEM, ML-DSA, and sntrup761 are all lattice-based, so in a hybrid the classical half is the part
  with a different foundation; for signatures, hash-based schemes (SLH-DSA, LMS, XMSS) rest on
  different mathematics.

===== Conservative choices: margin, not a known break =====
  No published attack breaks ML-KEM or ML-DSA at the sizes in use. But both rest on structured
  lattices, and replacing cryptography is slow and costly, so where a secret must last for decades a
  larger margin is cheap insurance against a second forced migration.
  Key establishment: FrodoKEM, an unstructured-lattice KEM, is the conservative alternative to ML-KEM.
  ISO standardized it in June 2026 (ISO/IEC 18033-2 Amendment 2, with ML-KEM and Classic McEliece),
  an effort Germany's BSI started; BSI recommends it, and France's ANSSI calls it a valid,
  conservative option for high-security applications. Its public keys are about 14 times larger and
  it is slower, so it suits backups, links between offices and file encryption, where both ends are
  yours and connections are few. No browser supports it, and standard OpenSSH and OpenSSL do not
  offer it; liboqs and the oqs-provider do. Classic McEliece: on Oct. 1, 2026 BSI advised against
  it in new developments, after three research groups estimated key recovery below its claimed
  level for every parameter set. BSI: no practical attack on the parameters it recommends; a hybrid
  still gives at least classical security; ML-KEM and FrodoKEM are not affected and preferred; HQC
  is not affected and will be recommended once standard; its guideline revision is due early 2027.
  Rosenpass uses it for the static keys that authenticate peers (Kyber-512 protects confidentiality),
  so Rosenpass still protects recorded traffic; follow its releases for new parameters.
  Signatures: SLH-DSA (see CNSA 2.0 above).
  Sources: https://datatracker.ietf.org/doc/draft-longa-cfrg-frodokem-security-considerations/
    https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.pdf
    https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/Classic-McEliece_261001.html
    https://datatracker.ietf.org/meeting/122/materials/slides-122-cfrg-frodokem-01

===== Browsers and Apple: ECDSA P-256 in the web PKI (Dec. 3 to 11, 2026) =====
  From March 15, 2027, 00:00 UTC, Chrome intends to stop trusting certificate authority keys on ECDSA
  P-256 (secp256r1) in chains that end at a root in the Chrome Root Store: a site whose certificate
  chains to such a CA gets a full-page warning. Chrome's Dec. 11 clarification exempts locally
  trusted private CAs. Microsoft Edge and Apple plan to stop trusting such CA keys on the same date,
  and Microsoft removes P-256 roots from Windows on Feb. 23, 2027. Apple also bars CAs in its program from
  signing subscriber certificates with P-256 keys from Jan. 15, 2027. These public trust rules do
  not apply to locally trusted private CAs. Only CA keys count, not the site's own key, and CAs on P-384 or RSA are
  unaffected. A 90-day certificate
  issued from a P-256 CA on or after Dec. 15, 2026 stops working before it expires. 'check' reads
  the chains in your TLS configuration and flags any CA on P-256, and reports a chain that does not
  lead to a root in this system's trust store as a likely private CA. Chrome also asks sites to move
  their own keys off P-256. Mozilla prefers X25519MLKEM768 for key exchange and P-384 when a hybrid
  is not available, and is weighing interim steps away from P-256 in the web PKI.
  Sources: https://blog.google/security/keeping-https-connections-safe-in-chrome/
    https://blog.mozilla.org/en/mozilla/post-quantum-transition/
    GUIDE.md has the sources for Edge, Apple, and Windows

===== NIST =====
  FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA: final (August 2024).
  FIPS 206 FN-DSA (Falcon): still a draft. HQC: chosen in 2025 as a backup to ML-KEM; draft standard.
  IR 8547 final (Oct. 27, 2026): every quantum-vulnerable signature and key-establishment
  algorithm (RSA, ECDSA, EdDSA, DH, ECDH, MQV), at every key size including RSA-3072, P-256 and
  Ed25519, is deprecated after 2030 and disallowed after 2035. ML-KEM-768 is the general default;
  hybrid key exchange has a FIPS 140 path.

===== CISA and the White House =====
  CISA, "Product Categories for Technologies That Use Post-Quantum Cryptography Standards"
  (Jan. 23, 2026): in categories where post-quantum products are widely available ("cloud"
  services, web browsers and servers, endpoint security, networking), buy only post-quantum
  capable products. Updated as more products qualify.
  Executive Order 14412 (June 22, 2026) and OMB M-26-15: federal high-value and high-impact systems
  need post-quantum key establishment by Dec. 31, 2030 and post-quantum signatures by
  Dec. 31, 2031; it asked for a proposed FAR rule by Dec. 19, 2026 that contractors meet NIST FIPS
  by Dec. 31, 2030; CISA's minimum elements for a cryptographic bill of materials are due
  March 19, 2027.
  NSPM-19 (Dec. 11, 2026) does not address cryptography but sets deadlines for federal civilian
  agencies that begin with the same inventory: internet-facing systems listed by Jan. 10, 2027,
  risk assessments by March 11, 2027, vulnerability analysis of the remaining systems by
  June 9, 2027, and end-of-life systems replaced by Dec. 11, 2027.

===== Hybrid, post-quantum only, and classical =====
  Hybrid key exchange combines ML-KEM with a classical exchange (X25519MLKEM768, SecP384r1MLKEM1024,
  mlkem768x25519-sha256): an attacker must break both. OpenSSL 3.5, OpenSSH 10, and current browsers use
  hybrids by default. Germany's BSI (TR-02102-1, 2026-01) recommends hybrids and no longer recommends
  classical key agreement alone after Dec. 31, 2031 (classical signatures alone after 2035).
  France's ANSSI strongly recommends hybrids for protection meant to last beyond 2030.
  The NSA does not require hybrids (except in IKEv2), and CNSA 2.0's end point is ML-KEM-1024 on its own;
  this tool parts from the NSA there, so no single algorithm is ever the only protection.
  No RSA or elliptic-curve key is quantum-resistant at any size. P-384 and RSA-3072 are acceptable during the transition
  for certificates and signatures and as the classical half of a
  hybrid. Key exchange with P-384 alone is still open to "harvest now, decrypt later".
  256-bit curves (P-256, X25519, Ed25519) give about 128-bit classical strength, P-384 about 192-bit.
  (CNSA allows only P-384 and P-521, and the NSA's advisory flags every other curve, but the reason
  here is strength.) The order this tool suggests:
    TLS:       SecP384r1MLKEM1024, then X25519MLKEM768 (the only hybrid browsers support), then classical
               P-384; classical X25519 only last, if old clients need it
    SSH:       mlkem1024nistp384-sha384 where OpenSSH has it (RHEL 10.2 and later), else mlkem768x25519-sha256;
               classical fallback ecdh-sha2-nistp384 ahead of curve25519-sha256
  P-384 is favored over X25519 at every level. The one exception is a hybrid ahead of a classical
  algorithm: X25519MLKEM768 before classical P-384, since a browser offered P-384 instead would get
  no post-quantum protection at all.
    IPsec:     ecp384-ke1_mlkem1024, or a required PPK (RFC 8784) where an older peer cannot use ML-KEM
    WireGuard: X25519 only, so a PresharedKey on every peer
    Keys:      ECDSA P-384 (or RSA-3072 and up) for certificates and host keys, ML-DSA-87 where accepted

===== Not post-quantum yet, and old cryptography to remove =====
  WireGuard: X25519 only. Its developer points to the 256-bit PresharedKey and is investigating a
  version 2. Rosenpass refreshes the PresharedKey with a post-quantum key exchange; Tailscale 1.106
  (Dec. 3, 2026) adds a hybrid ML-KEM-768 handshake between 1.106 devices; NetBird 0.85.0 (Dec. 7,
  2026) has an experimental ML-KEM-1024 option, off by default: prefer its strict mode, because the
  permissive one can fall back to classical keys.
  Tor: the circuit handshake (ntor v3) is X25519 and onion and relay keys are Ed25519; only the TLS
  link between relays gets ML-KEM (Tor 0.4.8.17 on OpenSSL 3.5).
  OpenVPN: post-quantum on its TLS control channel with OpenSSL 3.5 on both ends (tls-groups);
  OpenVPN Connect supports it from 3.9.0 (macOS), 3.7.2 (Android) and 3.7.4 (iOS); OpenVPN 3 Linux
  negotiates X25519MLKEM768 but not the P-384 hybrid; OpenVPN 2 clients need tls-groups in the
  profile. tls-crypt-v2 hides the handshake under a static key.
  Consumer VPN services: every VPN depends on an enormous amount of trust because it becomes an
  intermediary for your network traffic. We do not recommend any "free" VPN services, as they are
  likely untrustworthy and may collect data and logs as part of their business model. We recommend
  Obscura for the best combination of practical privacy features. Obscura splits trust (it sees
  who you are, Mullvad as the exit sees the traffic, neither sees both); its client is FLOSS and
  was audited by Cure53 in 2025, and accounts need no email and can be paid for anonymously with
  Monero. Version 1.189 (Dec. 17, 2026) adds a hybrid X25519 and ML-KEM-768 key exchange to its
  relay, and an experimental setting that extends it to the inner WireGuard tunnel to Mullvad:
  verify that it is on. For traffic that must stay secret for years, use the Mullvad app directly, which derives
  WireGuard's preshared key from ML-KEM-1024 and HQC-256 by default on all platforms (Mullvad's
  wgephemeralpeer, for static configurations, still defaults to Classic McEliece with
  ML-KEM-1024), or another VPN service such as IVPN, which describes Kyber-1024 with Classic
  McEliece.
  We do not recommend ExpressVPN: its ML-KEM protection may be sound, but it made Daniel Gericke,
  a Project Raven veteran, its chief technology officer and kept him after his 2021 deferred
  prosecution agreement with the U.S. Department of Justice over hacking services for the UAE.
  Messaging: Messaging apps offer a variety of features beyond just sending and storing data. For
  this reason, it is very unlikely any messaging app meets post-quantum readiness. Signal is
  widely recommended by guides focusing on practical privacy. It protects recorded messages with
  post-quantum key exchange; its authentication stays classical. Its service is centralized and
  only partly published, so only Signal can verify what its servers run.
  Microsoft moved its target for hybrid cryptography in critical products to the end of 2027.
  Microsoft Teams: chats and shared files are encrypted in transit and at rest but not end to
  end; end-to-end encryption covers only calls and meetings configured for it, and Microsoft
  documents no post-quantum end-to-end encryption for Teams.
  Other messengers: iMessage uses post-quantum PQ3, but only between Apple devices, its code is
  closed, and iCloud Backup keeps a copy of its key that Apple can read unless Advanced Data
  Protection is on; Meta began rolling out hybrid post-quantum end-to-end encryption for WhatsApp's
  one-to-one messages on Dec. 21, 2026, with more planned for the first half of 2027, and has
  announced none for Facebook Messenger, nor has Google for Google Messages; Telegram's ordinary chats are not end-to-end
  encrypted. No key exchange protects a compromised phone or hides who talks to whom.
  PrivacySafe Suite: its applications (Lounge, People, Treasure, and Desk with Mailbox and Library)
  use the 3NWeb protocols, whose messaging and identity still rely on classical X25519; the move to hybrid
  post-quantum cryptography is ongoing. Lounge adds a second encryption layer to messages and shared
  files, ML-KEM-1024 with P-384, once an invitation is accepted and the apps have exchanged keys.
  Library's SSH connections require hybrid key exchange by default. Voice and video calls,
  sign-in, and software signing remain classical.
  Native 3NWeb storage, which holds Treasure's items, uses XSalsa20-Poly1305 with random 256-bit
  keys, and the password becomes a key through scrypt, with no public-key step.
  PrivacySafe Locker (privacysafe.locker, released Dec. 18, 2026) encrypts content on the user's
  device with AES-256-GCM and random 256-bit secrets, so stored content does not depend on RSA or
  elliptic curves for its confidentiality. Its servers require TLS 1.3 and offer SecP384r1MLKEM1024
  first, then X25519MLKEM768, then P-384, which on its own does not stop "harvest now, decrypt later".
  GnuPG: we follow the FSF's Email Self-Defense guide and recommend RSA-4096 keys for
  classical security and compatibility; RSA-3072 is acceptable, RSA-2048 should move to stronger
  parameters, and none of them is quantum-resistant. GnuPG 2.5 adds hybrid ML-KEM (Kyber)
  encryption subkeys, not post-quantum signatures. RFC 9980 (June 2026) defines ML-KEM
  encryption and ML-DSA and SLH-DSA signatures for GPG keys; GnuPG 2.5.25 (Dec. 9, 2026) adds
  some RFC 9980 encryption support that its developers call not well-tested.
  Hardware security keys and boot firmware: phishing-resistant keys remain worth using while
  their algorithms are classical; Yubico's ML-KEM and ML-DSA YubiKey (Nov. 3, 2026) is a beta,
  not for production. A post-quantum operating system does not make its boot process
  post-quantum: coreboot's verified boot uses RSA keys. We do not recommend "Secure Boot," which
  we call Restricted Boot, and recommend only computers compatible with fully free GNU/Linux
  distributions.
  Routers: we recommend FSF RYF-certified routers running libreCMC, and favor OpenWrt devices
  (some need proprietary wireless firmware). We no longer recommend GL.iNet products: in
  November 2026 GL.iNet opened reverse shells to customers' routers while responding to a breach.
  Remove: TLS 1.0 and 1.1 (RFC 8996), SSLv3, RC4 (RFC 7465), 3DES and DES, export and NULL suites,
  MD5 and SHA-1 in MACs and signatures (ssh-rsa), CBC ciphers in SSH, SHA-1 Diffie-Hellman groups,
  Diffie-Hellman below 2048 bits, DSA keys, RSA below 3072 bits, curves other than P-256, P-384, P-521.

===== DNS: DNSSEC and encrypted DNS =====
  DNSSEC signs answers; it does not encrypt queries, so "harvest now, decrypt later" does not
  apply to it. A forged signature needs a quantum computer at the time of the attack.
  Root key: on Oct. 11, 2026 KSK-2024 (key tag 38696) replaced KSK-2017 (20326) as the key that
  signs the root zone's keys. A validating resolver must trust KSK-2024. KSK-2017 is to be
  published as revoked on Jan. 11, 2027 (IANA). systemd-resolved does not update trust anchors
  on its own; BIND 9.18.32 and later include KSK-2024 in their built-in keys.
  Signing algorithms: RFC 9904 (November 2025) moved the recommendations to the IANA registries.
  RFC 9905 forbids SHA-1 for signing (RSASHA1, algorithm 5; RSASHA1-NSEC3-SHA1, 7) and SHA-1 DS
  records (digest type 1) for delegation. This tool suggests ECDSA P-384 (14) ahead of P-256 (13)
  and Ed25519 (15), for the same reason as everywhere else; an algorithm rollover is a planned,
  staged change, because a mistake makes a zone fail validation.
  Post-quantum: ML-DSA-44 has DNSSEC algorithm number 18, and 1.1.1.1 has validated it since
  Sept. 10, 2026; its use in DNSSEC is still an Internet-Draft. A signature is 2,420 bytes
  (P-256: 64), so answers fall back to TCP, and zones publish it alongside a classical algorithm.
  MTL-ML-DSA-44, which signs many records with one Merkle tree, is an experimental draft.
  The root zone is RSA; ICANN proposed an algorithm rollover to ECDSA P-256, not post-quantum.
  Encrypted DNS: DNS over TLS or HTTPS is what hides queries, so it needs a hybrid group, as any
  other TLS service does.

===== Bitcoin, Ethereum, Solana, and other cryptocurrencies (not checked by this tool) =====
  All investments carry risk. This is not financial or investment advice.
  Bitcoin, Ethereum, Solana, and most other cryptocurrencies authorize transactions with
  elliptic-curve signatures, and none of the largest uses post-quantum signatures by default.
  Bitcoin proposals, none adopted: BIP 360 (P2MR, draft); a design by Antoine Poinsot and nine
  other authors (Dec. 7, 2026) built on SHRINCS hash-based signatures, with an optional P-521 path
  and a "Tripwire"; SHRINCS submitted as a draft BIP and Hashcover published as a smaller
  alternative (Dec. 10, 2026); BIP 361 (draft), which would freeze coins that are not migrated.
  Draft proposals with code are expected by the end of January 2027. Ethereum targets full
  post-quantum protection around 2029; Solana targets February 2027 for native ML-DSA-44
  signatures and post-quantum finality. Zcash's NU8 (active since Dec. 17, 2026) lets transparent
  addresses opt into post-quantum signatures; its shielded transactions are not post-quantum yet.
  Monero published a post-quantum roadmap on Dec. 5, 2026. Avoid reusing addresses, keep
  recovery phrases offline, and treat "quantum-safe" products as unproven. FDIC insurance and SIPC
  protection do not cover cryptocurrency holdings.
  Sources: https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
    https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338
    https://github.com/SHRINCS/shrincs-bip/blob/main/SHRINCS.md
    https://hashcover.org/
    https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki
    https://ethereum.org/roadmap/security/quantum-resistance/
    https://solana.com/news/solana-is-going-post-quantum
    https://github.com/monero-project/research-lab/issues/167

===== What this means for a typical GNU/Linux server =====
  Now: a maintained OpenSSL with post-quantum support (3.5 LTS, until April 8, 2030, or newer, or
  your distribution's backport; hybrid TLS by default), OpenSSH 9.0 or later with nothing dropping the
  post-quantum key exchange, no group or protocol setting that turns them off, WireGuard
  PresharedKeys, strongSwan proposals with ML-KEM. Run 'check' to see each on this host.
  Certificates: P-384 now. Certbot 5.11.0 (Dec. 8, 2026) made P-384 its default; a certificate whose
  Certbot renewal file names P-256 or RSA, or that reuses a P-256 key (--reuse-key), keeps it.
  Later: post-quantum certificates for internal services (ML-DSA), then the web PKI when browsers
  support it; keep certificates short-lived and keys replaceable.

Sources:
  https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
  https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
  https://www.whitehouse.gov/wp-content/uploads/2026/12/Encryption-Statement.pdf
  https://openai.com/index/joint-statement-recent-advances-cryptography/
  https://www.nytimes.com/2026/12/07/us/politics/nsa-encryption-ai.html
  https://www.nytimes.com/2026/12/03/us/cybersecurity-encryption-ai-nsa.html
  https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/
  https://csrc.nist.gov/pubs/ir/8547/final
  https://cirg.org/statements/1/
  https://www.eff.org/deeplinks/2026/12/how-eff-and-certbot-are-working-protect-websites
  https://www.cisa.gov/resources-tools/resources/product-categories-technologies-use-post-quantum-cryptography-standards
  https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf
  https://www.whitehouse.gov/presidential-actions/2026/12/national-security-presidential-memorandum-nspm-19/
  https://www.openssh.com/pq.html
  https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Informationen-und-Empfehlungen/Quantentechnologien-und-Post-Quanten-Kryptografie/quantentechnologien-und-post-quanten-kryptografie.html
  https://cyber.gouv.fr/en/technological-and-cybersecurity-challenges/post-quantum-cryptography/
  https://tailscale.com/blog/pqc-key-exchange
  https://netbird.io/knowledge-hub/post-quantum-key-exchange-ml-kem
  https://openvpn.net/as-docs/v3/tutorials/tutorial--post-quantum-cryptography/
  https://www.rfc-editor.org/rfc/rfc8996
  https://csrc.nist.gov/projects/random-bit-generation/rbg-archive/nist-sp-800-90-historical-information
  https://www.schneier.com/essays/archives/2017/05/why_the_nsa_makes_us.html
  https://www.anthropic.com/news/ecdsa-curve-origins
  https://www.iana.org/dnssec/files
  https://blog.cloudflare.com/root-ksk-2024-rollover/
  https://www.rfc-editor.org/rfc/rfc9904.html
  https://www.rfc-editor.org/rfc/rfc9905.html
  https://blog.cloudflare.com/post-quantum-dnssec-1111/
  https://www.iana.org/news/2026/proposed-root-ksk-algorithm-rollover-consultation
EOF
    echo "This summary was written on ${SCRIPT_DATE}; the help page lists later changes:"
    echo "  https://privacysafe.app/docs/security-patches/system/post-quantum/"
}

# ---------- apply ssh and rollback ------------------------------------------
reload_sshd() {
    if [[ -n "${SSHD_RELOAD:-}" ]]; then eval "$SSHD_RELOAD"; return; fi
    if [[ -d /run/systemd/system ]]; then
        local u; for u in ssh.service sshd.service; do
            systemctl is-active --quiet "$u" 2>/dev/null && { systemctl reload "$u"; return; }
        done
        return 0
    fi
    service ssh reload 2>/dev/null || service sshd reload 2>/dev/null || true
}
includes_dropins() {   # main config, folder name: does the main file include the folder, before any KexAlgorithms line?
    local main="$1" dir="$2" inc kex
    inc="$(grep -nE "^[[:space:]]*Include[[:space:]].*${dir}" "$main" 2>/dev/null | head -n1 | cut -d: -f1)"
    [[ -n "$inc" ]] || return 1
    kex="$(grep -niE '^[[:space:]]*KexAlgorithms[[:space:]]' "$main" 2>/dev/null | head -n1 | cut -d: -f1)"
    [[ -z "$kex" || "$inc" -lt "$kex" ]]
}
pq_line() {   # current list: the post-quantum algorithms this OpenSSH knows first, then the rest in their order
    local cur="$1" known a out=""
    known="$(ssh_kex_list)"
    for a in mlkem1024nistp384-sha384 mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com mlkem768nistp256-sha256; do
        grep -qxF "$a" <<<"$known" && out="${out:+$out,}$a"
    done
    [[ -n "$out" ]] || return 1
    # classical fallbacks: P-384 and P-521 ahead of X25519, then the rest in their order
    for a in ecdh-sha2-nistp384 ecdh-sha2-nistp521; do
        if [[ ",$cur," == *",$a,"* ]] || grep -qxF "$a" <<<"$known"; then out="$out,$a"; fi
    done
    for a in ${cur//,/ }; do [[ ",$out," == *",$a,"* ]] || out="$out,$a"; done
    echo "KexAlgorithms $out"
}
put_file() {   # path content
    local p="$1" b
    mkdir -p "$STATE_DIR/backup" || die "cannot create $STATE_DIR"
    b="$STATE_DIR/backup/$(tr '/' '_' <<<"$p")"
    if [[ -e "$p" && ! -e "$b" ]]; then cp -p -- "$p" "$b" || die "cannot back up $p"; fi
    printf '# Written by %s %s on %s: post-quantum SSH key exchange first.\n# Undo: %s rollback\n%s\n' "$SCRIPT_NAME" "$SCRIPT_VERSION" "$(date -u +%FT%TZ)" "$SCRIPT_NAME" "$2" >"$p" || die "cannot write $p"
    chmod 644 "$p"
    grep -qxF "$p" "$STATE_DIR/files" 2>/dev/null || echo "$p" >>"$STATE_DIR/files"
}
undo_file() {   # path
    local p="$1" b; b="$STATE_DIR/backup/$(tr '/' '_' <<<"$p")"
    if [[ -e "$b" ]]; then cp -p -- "$b" "$p" && rm -f -- "$b"; else rm -f -- "$p"; fi
    if [[ -f "$STATE_DIR/files" ]]; then grep -vxF "$p" "$STATE_DIR/files" >"$STATE_DIR/files.new"; mv -f "$STATE_DIR/files.new" "$STATE_DIR/files"; fi
}
x25519_note() {   # the KexAlgorithms line just written: warn when an X25519 hybrid had to come first
    local first; first="$(cut -d, -f1 <<<"${1#KexAlgorithms }")"
    [[ "$first" == mlkem1024nistp384-sha384 ]] && return 0
    PSF_KIND=limit caution "$first is first because this OpenSSH has no P-384 hybrid: its classical half is X25519, a 256-bit curve, but it is the only option here that resists \"harvest now, decrypt later\". A P-384 hybrid (mlkem1024nistp384-sha384) is in RHEL 10.2 and later; run apply ssh again once yours has it"
}
cmd_apply() {
    local what="" dry=0 a
    for a in "$@"; do case "$a" in --dry-run) dry=1 ;; ssh) what=ssh ;; *) die "apply: unknown argument $a (apply ssh [--dry-run])" ;; esac; done
    [[ "$what" == ssh ]] || die "apply needs what to change: apply ssh"
    [[ $dry -eq 1 ]] || need_root "apply ssh changes the SSH configuration"
    local v cur line changed=0 failed=0
    v="$(ssh_version)"; [[ -n "$v" ]] || die "OpenSSH not found (or not owned by root): nothing to change"
    ver_lt "$v" 8.5 && die "OpenSSH $v knows no post-quantum key exchange: update OpenSSH first"
    step "sshd (server)"
    if [[ ! -x "$SSHD_BIN" ]]; then inf "no sshd here"
    elif ! includes_dropins "$ETC/ssh/sshd_config" sshd_config.d; then
        caution "$ETC/ssh/sshd_config does not include sshd_config.d before its KexAlgorithms line, so a drop-in would not win. Edit that line instead, putting first: mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com"; failed=1
    else
        cur="$(server_kex)" || cur=""
        if [[ -n "$cur" ]] && best_order "$cur"; then ok "sshd already prefers $(first_of "$cur"), with P-384 ahead of X25519"
        elif ! line="$(pq_line "$cur")"; then caution "this OpenSSH lists no post-quantum key exchange (ssh -Q kex)"; failed=1
        elif [[ $dry -eq 1 ]]; then inf "would write $SSHD_DROPIN: $line"; inf "would run: $SSHD_BIN -t, then reload sshd"
        else
            put_file "$SSHD_DROPIN" "$line"
            if ! run_safe "$SSHD_BIN" -t >/dev/null; then undo_file "$SSHD_DROPIN"; caution "sshd -t rejected the new setting; undone"; failed=1
            elif [[ ! "$(first_of "$(server_kex)")" =~ $PQ_SSH_RE ]]; then undo_file "$SSHD_DROPIN"; caution "sshd -T still puts a classical algorithm first (an earlier setting wins); undone"; failed=1
            else
                reload_sshd && ok "sshd: post-quantum key exchange first; sshd reloaded (open sessions stay up)"; changed=1
                x25519_note "$line"
            fi
        fi
    fi
    step "ssh (client, every user)"
    if ! includes_dropins "$ETC/ssh/ssh_config" ssh_config.d; then
        caution "$ETC/ssh/ssh_config does not include ssh_config.d first: add at its top: KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256"; failed=1
    else
        cur="$(client_kex)" || cur=""
        if [[ -n "$cur" ]] && best_order "$cur"; then ok "ssh already offers $(first_of "$cur") first, with P-384 ahead of X25519"
        elif ! line="$(pq_line "$cur")"; then caution "this OpenSSH lists no post-quantum key exchange (ssh -Q kex)"; failed=1
        elif [[ $dry -eq 1 ]]; then inf "would write $SSH_DROPIN: $line"
        else
            put_file "$SSH_DROPIN" "$line"
            if [[ -z "${CLIENT_KEX:-}" && ! "$(first_of "$(client_kex)")" =~ $PQ_SSH_RE ]]; then undo_file "$SSH_DROPIN"; caution "ssh -G still puts a classical algorithm first; undone"; failed=1
            else ok "ssh: post-quantum key exchange first for every user (a user's own ~/.ssh/config still wins)"; changed=1; x25519_note "$line"; fi
        fi
    fi
    echo; echo "===== Result ====="
    if [[ $dry -eq 1 ]]; then inf "Dry run: nothing was changed"; return 0; fi
    if [[ $failed -eq 1 ]]; then caution "Not everything could be changed: see above"; return 2; fi
    [[ $changed -eq 1 ]] && ok "Done. To see what a connection uses: ssh -v HOST true 2>&1 | grep 'kex: algorithm'. Undo: ${SCRIPT_NAME} rollback"
    [[ $changed -eq 1 ]] || ok "Nothing to change"
    return 0
}
cmd_rollback() {
    local dry=0 a p n=0
    for a in "$@"; do case "$a" in --dry-run) dry=1 ;; *) die "rollback: unknown argument $a" ;; esac; done
    [[ $dry -eq 1 ]] || need_root "rollback changes the SSH configuration"
    step "Undo apply ssh"
    if [[ ! -s "$STATE_DIR/files" ]]; then ok "nothing to undo"; return 0; fi
    while IFS= read -r p; do
        [[ -n "$p" ]] || continue
        n=$((n + 1))
        if [[ $dry -eq 1 ]]; then inf "would restore or remove $p"; else undo_file "$p"; ok "restored or removed $p"; fi
    done < <(cat "$STATE_DIR/files")
    if [[ $dry -eq 0 && -x "$SSHD_BIN" ]]; then
        if run_safe "$SSHD_BIN" -t >/dev/null; then reload_sshd; ok "sshd reloaded"
        else caution "sshd -t fails after the rollback: check $ETC/ssh/sshd_config before restarting sshd"; return 2; fi
    fi
    return 0
}
lock_for_change "apply rollback" "$@"

main() {
    local CMD="${1:-check}"; [[ $# -gt 0 ]] && shift
    case "$CMD" in -V|--version|version) echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE})"; exit 0 ;; esac
    case "$CMD" in -h|--help|help) print_help; exit 0 ;; esac
    echo "${SCRIPT_NAME} ${SCRIPT_VERSION} (${SCRIPT_DATE}) - ${CMD} on $(hostname 2>/dev/null || echo '?') at $(date -u +%FT%TZ)"
    echo "Post-quantum readiness"
    case "$CMD" in
        check) cmd_check "$@" ;;
        plan) cmd_plan "$@" ;;
        guidance) cmd_guidance "$@" ;;
        apply) cmd_apply "$@" ;;
        rollback) cmd_rollback "$@" ;;
        *) die "Unknown command: ${CMD} (check|plan|guidance|apply|rollback|version)" ;;
    esac
}
main "$@"; exit
# Assisted-by: Claude Opus 5.5
