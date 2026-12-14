#!/usr/bin/env bash
# SPDX-License-Identifier: CC0-1.0
# Regression tests for the GnuPG key assessment in pq-readiness.sh check.
# Donate: https://privacysafe.foundation/donate
#
#   bash system/post-quantum/tests/gpg-policy-test.sh
#
# Each case runs pq-readiness.sh check in an empty environment: a temporary folder stands in for /etc,
# every other program is absent, and the keys come from colon listings (GPG_SECRET_KEYLIST and
# GPG_KEYLIST, the format of gpg --with-colons). The last cases use the gpg on this machine, if there is
# one, in temporary keyrings only, and check that the assessment writes nothing to them. Exit 0 when
# every case passes.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOL="$HERE/../pq-readiness.sh"
WORK="$(mktemp -d)"
trap 'rm -rf -- "$WORK"' EXIT
mkdir -p "$WORK/etc" "$WORK/home"
PASS=0 FAIL=0

run() {   # extra environment assignments...: the GnuPG section of a check, without colors
    env -i PATH=/usr/bin:/bin HOME="$WORK/home" LC_ALL="${TEST_LC:-C}" PSF_ETC="$WORK/etc" \
        OPENSSL_BIN=/nonexistent SSH_BIN=/nonexistent SSHD_BIN=/nonexistent SSH_KEYGEN_BIN=/nonexistent \
        TOR_BIN=/nonexistent SWANCTL_BIN=/nonexistent TAILSCALE_BIN=/nonexistent NETBIRD_BIN=/nonexistent \
        ROSENPASS_BIN=/nonexistent GPG_BIN="${TEST_GPG_BIN:-/nonexistent}" "$@" bash "$TOOL" check 2>&1 \
        | sed 's/\x1b\[[0-9;]*m//g' | awk '/===== GnuPG =====/ {f=1; next} f && /^=====|^$/ && n++ {exit} f'
}
expect() {   # name output pattern...: every pattern (grep -E) must appear; a pattern starting with ! must not
    local name="$1" out="$2" p ok=1; shift 2
    for p in "$@"; do
        if [[ "$p" == !* ]]; then grep -qE -- "${p#!}" <<<"$out" && { ok=0; echo "  unexpected: ${p#!}"; }
        else grep -qE -- "$p" <<<"$out" || { ok=0; echo "  missing: $p"; }; fi
    done
    if [[ $ok -eq 1 ]]; then PASS=$((PASS + 1)); echo "ok   $name"; else FAIL=$((FAIL + 1)); echo "FAIL $name"; printf '%s\n' "$out" | sed 's/^/     | /'; fi
}
key() {   # type validity length algo keyid caps curve [token]: one colon record (17 fields and more)
    printf '%s:%s:%s:%s:%s:1700000000::::::%s:::%s::%s::\n' "$1" "$2" "$3" "$4" "$5" "$6" "${8:-+}" "$7"
}
pubof() { sed 's/^sec:/pub:/; s/^ssb:/sub:/'; }

K="$(key sec u 4096 1 AAAA000000000001 scESC '' ; key ssb u 4096 1 AAAA00000000000E e ''; key ssb u 768 8 AAAA00000000000K e ky768_bp384)"
expect "RSA-4096 with a hybrid ML-KEM subkey" "$(run GPG_VERSION=2.5.25 GPG_SECRET_KEYLIST="$K" GPG_KEYLIST="$(pubof <<<"$K")")" \
    "RSA-4096 meets our classical GPG compatibility recommendation but is not quantum-resistant" \
    "post-quantum encryption subkey: Kyber ky768_bp384" "LibrePGP format" "signatures and certifications are classical" \
    "all 1 valid public keys" '!is weak' '!should move' '!no post-quantum encryption subkey'

K="$(key sec u 4096 1 AAAA000000000002 scESC ''; key ssb u 4096 1 AAAA00000000002E e '')"
expect "RSA-4096 alone" "$(run GPG_VERSION=2.5.25 GPG_SECRET_KEYLIST="$K")" \
    "RSA-4096 meets our classical GPG compatibility recommendation but is not quantum-resistant. Consider hybrid ML-KEM encryption where recipient software supports it" \
    'no post-quantum encryption subkey: messages and files encrypted to it are open to "harvest now, decrypt later"' \
    '!post-quantum ready' '!is weak'

K="$(key sec u 3072 1 AAAA000000000003 scESC ''; key ssb u 3072 1 AAAA00000000003E e '')"
expect "RSA-3072" "$(run GPG_VERSION=2.5.25 GPG_SECRET_KEYLIST="$K")" \
    "RSA-3072 gives acceptable classical security; for new keys that need broad compatibility, use RSA-4096" \
    "RSA-3072 is not quantum-resistant" '!is weak' '!should move'

K="$(key sec u 2048 1 AAAA000000000004 scESC ''; key ssb u 2048 1 AAAA00000000004E e '')"
expect "RSA-2048" "$(run GPG_VERSION=2.5.25 GPG_SECRET_KEYLIST="$K")" \
    "RSA-2048 should move to stronger parameters: it is not broken" '!is weak' '!broken:'

K="$(key sec u 1024 1 AAAA000000000005 scESC '')"
expect "RSA-1024" "$(run GPG_VERSION=2.5.25 GPG_SECRET_KEYLIST="$K")" "RSA-1024 is weak: replace the key with RSA-4096"

K="$(key sec u 1024 17 AAAA000000000006 scESC ''; key ssb u 2048 16 AAAA00000000006E e '')"
expect "DSA and Elgamal" "$(run GPG_VERSION=2.4.4 GPG_SECRET_KEYLIST="$K")" "DSA-1024 is weak" "this GnuPG \(2.4.4\) cannot add one"

K="$(key sec u 256 22 AAAA000000000007 scESC ed25519; key ssb u 256 18 AAAA00000000007E e cv25519)"
expect "Ed25519 and Curve25519" "$(run GPG_VERSION=2.5.25 GPG_SECRET_KEYLIST="$K")" \
    "ed25519 \(EdDSA\) is a 256-bit curve, about 128-bit classical strength" "is not quantum-resistant" '!is weak'

K="$(key sec u 384 19 AAAA000000000008 scESC nistp384; key ssb u 384 18 AAAA00000000008E e nistp384)"
expect "NIST P-384" "$(run GPG_VERSION=2.5.25 GPG_SECRET_KEYLIST="$K")" "nistp384 \(ECDSA\) gives strong classical security but is not quantum-resistant" '!256-bit'

K="$(key sec u 4096 1 AAAA000000000009 scESC ''; key ssb e 768 8 AAAA00000000009K e ky768_bp384; key ssb u 256 18 AAAA00000000009E e cv25519)"
expect "expired Kyber subkey does not count" "$(run GPG_VERSION=2.5.25 GPG_SECRET_KEYLIST="$K")" \
    "skipped 1 revoked or expired" "no post-quantum encryption subkey" "cv25519 \(ECDH\) is a 256-bit curve" '!post-quantum encryption subkey: Kyber'

K="$(key sec r 4096 1 AAAA000000000010 scESC ''; key ssb r 4096 1 AAAA00000000010E e '')"
expect "revoked key" "$(run GPG_VERSION=2.5.25 GPG_SECRET_KEYLIST="$K")" "every part is revoked or expired" '!meets our classical'

K="$(key sec u 256 27 AAAA000000000011 scESC ''; key ssb u 768 35 AAAA00000000011K e mlk768)"
expect "RFC 9980 ML-KEM-768+X25519 subkey" "$(run GPG_VERSION=2.5.25 GPG_SECRET_KEYLIST="$K")" \
    "post-quantum encryption subkey: ML-KEM-768\+X25519 \(RFC 9980\)" "RFC 9980 ML-KEM support in GnuPG is new" \
    "classical half of the hybrid is a 256-bit curve" "signatures and certifications are classical"

K="$(key sec u 4096 1 AAAA000000000012 scESC ''; key ssb u 0 30 AAAA00000000012S s mld65; key ssb u 768 8 AAAA00000000012K e ky768_bp384)"
expect "ML-DSA signing subkey reported on its own" "$(run GPG_VERSION=2.5.25 GPG_SECRET_KEYLIST="$K")" \
    "post-quantum signing key ML-DSA-65\+Ed25519" "post-quantum encryption subkey" '!signatures and certifications are classical'

K="$(key sec u 4096 1 AAAA000000000013 scESC ''; key ssb u 1024 99 AAAA00000000013X e '')"
expect "unknown algorithm is never counted as post-quantum" "$(run GPG_VERSION=2.5.25 GPG_SECRET_KEYLIST="$K")" \
    "unknown algorithm 99: this tool does not know it, so it is not counted as post-quantum" "no post-quantum encryption subkey"

K="$(key sec u 4096 1 AAAA000000000014 scESC '' 'D2760001240103040006123456780000'; key ssb u '' '' AAAA00000000014E e '' 'D2760001240103040006123456780000')"
expect "hardware key with missing details" "$(run GPG_VERSION=2.5.25 GPG_SECRET_KEYLIST="$K")" "some parts show no algorithm or size" "RSA-4096 meets"

K="$(key sec u 4096 1 AAAA000000000015 scESC ''; key ssb u 4096 1 AAAA00000000015E e ''; key sec u 2048 1 AAAA000000000016 scESC '')"
P="$(pubof <<<"$K")"$'\n'"$(key pub u 4096 1 BBBB000000000001 scESC ''; key sub u 768 8 BBBB00000000001K e ky768_bp384 '')"
expect "two keys judged separately, public keyring counted" "$(run GPG_VERSION=2.5.25 GPG_SECRET_KEYLIST="$K" GPG_KEYLIST="$P")" \
    "key AAAA000000000015: RSA-4096 meets" "key AAAA000000000016: RSA-2048 should move" "1 of 3 valid public keys"

expect "localized environment" "$(TEST_LC=de_DE.UTF-8 run GPG_VERSION=2.5.25 GPG_SECRET_KEYLIST="$(key sec u 4096 1 AAAA000000000017 scESC '')")" "RSA-4096 meets"

out="$(run)"
expect "no gpg: no GnuPG section" "$out" '!GnuPG'

expect "no keyring for this account" "$(run GPG_VERSION=2.5.25)" "no GnuPG keyring for this account"

# with the gpg on this machine, in temporary keyrings only
if command -v gpg >/dev/null 2>&1 && command -v gpgconf >/dev/null 2>&1; then
    G="$WORK/gnupg"; mkdir -m 700 "$G"
    gpg --homedir "$G" --batch --pinentry-mode loopback --passphrase '' --quick-generate-key 'Test RSA <rsa@example.org>' rsa4096 default never >/dev/null 2>&1
    gpg --homedir "$G" --batch --pinentry-mode loopback --passphrase '' --quick-generate-key 'Test Ed <ed@example.org>' ed25519 default never >/dev/null 2>&1
    before="$(cd "$G" && find . -type f ! -name 'S.*' ! -name random_seed -exec sha256sum {} + | sort)"
    out="$(TEST_GPG_BIN="$(command -v gpg)" run GNUPGHOME="$G")"
    after="$(cd "$G" && find . -type f ! -name 'S.*' ! -name random_seed -exec sha256sum {} + | sort)"
    expect "real gpg: both keys found" "$out" "RSA-4096 meets our classical GPG compatibility recommendation" "ed25519 \(EdDSA\) is a 256-bit curve"
    if [[ "$before" == "$after" ]]; then PASS=$((PASS + 1)); echo "ok   real gpg: the keyring is unchanged"; else FAIL=$((FAIL + 1)); echo "FAIL real gpg: the keyring changed"; fi
    gpgconf --homedir "$G" --kill all >/dev/null 2>&1
    out="$(TEST_GPG_BIN="$(command -v gpg)" run GNUPGHOME="$G")"
    expect "real gpg: no agent running, keys found by keygrip" "$out" "RSA-4096 meets our classical GPG compatibility recommendation" "ed25519 \(EdDSA\) is a 256-bit curve" "none of the 2 valid public keys"
    if pgrep -f "gpg-agent --homedir $G" >/dev/null 2>&1; then FAIL=$((FAIL + 1)); echo "FAIL real gpg: an agent was started"; gpgconf --homedir "$G" --kill all
    else PASS=$((PASS + 1)); echo "ok   real gpg: no agent started"; fi
else
    echo "skip real gpg: gpg or gpgconf not installed"
fi

echo "$PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]
