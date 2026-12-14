# Post-quantum mitigation report

**Status: Review.** 3 runs on 1 host: `web1.example`. Generated 2026-12-06 06:01 UTC by `psf-report.py` 1.1.3.

## Runs

| Host | Tool | Command | Result | Crit | Warn | Applies here | Time |
|---|---|---|---|---:|---:|---|---:|
| `web1.example` | [pq-readiness](https://privacysafe.app/docs/security-patches/system/post-quantum/) 1.10.24 | check | findings (earlier run) | 0 | 9 | yes | 1.01s |
| `web1.example` | [pq-readiness](https://privacysafe.app/docs/security-patches/system/post-quantum/) 1.10.24 | apply | clean | 0 | 0 | yes | 0.32s |
| `web1.example` | [pq-readiness](https://privacysafe.app/docs/security-patches/system/post-quantum/) 1.10.24 | check | findings | 0 | 4 | yes | 0.97s |

## Needs attention

- **WARN** on `web1.example`, pq-readiness check: OpenSSL 3.0.13 has no ML-KEM: TLS here can only use classical groups (X25519, P-256, P-384), so recorded sessions stay readable to a future quantum computer. Ubuntu 24.04 ships OpenSSL 3.0; Ubuntu 26.04 LTS ships 3.5 with X25519MLKEM768 on by default
  what to do: <https://privacysafe.app/docs/security-patches/system/post-quantum/>
  - Change: `Upgrade to Ubuntu 26.04 LTS (OpenSSL 3.5): sudo do-release-upgrade`
- **WARN** on `web1.example`, pq-readiness check: `/etc/letsencrypt/live/shop.example/fullchain.pem:` ECDSA P-256, expires Mar  6 18:28:13 2027 GMT: a 256-bit curve, about 128-bit classical strength against about 192-bit for P-384
  what to do: <https://privacysafe.app/docs/security-patches/system/post-quantum/>
  - Change: `Move the Certbot certificate shop.example to P-384 (this also records P-384 in its renewal file; observe Let's Encrypt's certificate issuance rate limits): sudo certbot renew --cert-name shop.example --key-type ecdsa --elliptic-curve secp384r1 --force-renewal`
- **WARN** on `web1.example`, pq-readiness check: host key `/etc/ssh/ssh_host_ed25519_key.pub` (ssh-ed25519): a 256-bit curve, weaker than P-384. Host keys sign, so recorded sessions are not at risk; the concern is forgery once a quantum computer exists, and classical strength until then
  what to do: <https://privacysafe.app/docs/security-patches/system/post-quantum/>
- **WARN** on `web1.example`, pq-readiness check: host key `/etc/ssh/ssh_host_ecdsa_key.pub` (ecdsa-sha2-nistp256): a 256-bit curve, weaker than P-384. Host keys sign, so recorded sessions are not at risk; the concern is forgery once a quantum computer exists, and classical strength until then
  what to do: <https://privacysafe.app/docs/security-patches/system/post-quantum/>
  - Change: `Once clients have learned the P-384 host key (OpenSSH 8.5 and later learn a server's other host keys on their own, with UpdateHostKeys), remove the HostKey lines for /etc/ssh/ssh_host_ed25519_key, /etc/ssh/ssh_host_ecdsa_key from the sshd configuration and reload sshd; a client that knows only a removed key then asks to confirm the P-384 one`

## Changes made

What each command that changes the host reported doing, in the order the runs started.

**`web1.example`, pq-readiness apply** (2026-12-06`T06:00:03Z`): clean

- OK: sshd: post-quantum key exchange first; sshd reloaded (open sessions stay up)
- OK: ssh: post-quantum key exchange first for every user (a user's own ~/.ssh/config still wins)
- OK: Done. To see what a connection uses: ssh -v HOST true 2\>&1 \| grep 'kex: algorithm'. Undo: `pq-readiness.sh` rollback

## Fixed since an earlier run

Findings the first run of a check reported that its newest run on the same host no longer reports.

- **FIXED** on `web1.example`, pq-readiness check (first run 2026-12-06`T06:00:00Z`): `/etc/nginx/nginx.conf:33` allows old protocol versions (TLSv1 TLSv1.1): TLS 1.0 and 1.1 are deprecated since 2021 (RFC 8996) and SSLv3 is broken
- **FIXED** on `web1.example`, pq-readiness check (first run 2026-12-06`T06:00:00Z`): this user's ssh client falls back to X25519 (curve25519-sha256) before P-384 (ecdh-sha2-nistp384) with a server that has no hybrid
- **FIXED** on `web1.example`, pq-readiness check (first run 2026-12-06`T06:00:00Z`): sshd allows weak algorithms (CBC ciphers, MD5 or SHA-1 MACs and signatures, 1024- or 2048-bit SHA-1 Diffie-Hellman): MACs `-umac-64-etm@openssh.com,hmac-sha1-etm``@openssh.com,umac-64@openssh.com,hmac-sha1`
- **FIXED** on `web1.example`, pq-readiness check (first run 2026-12-06`T06:00:00Z`): this user's ssh client allows weak algorithms: MACs `-umac-64-etm@openssh.com,hmac-sha1-etm``@openssh.com,umac-64@openssh.com,hmac-sha1`
- **FIXED** on `web1.example`, pq-readiness check (first run 2026-12-06`T06:00:00Z`): `/etc/wireguard/wg0.conf:` 1 of 2 peers have no PresharedKey. WireGuard has no post-quantum key exchange: its handshake is X25519 only, so a recorded session can be decrypted once X25519 falls. A PresharedKey on both ends mixes a symmetric secret into every handshake

## Changes to make

The changes each run listed, in its order; each is also shown under its finding.

**`web1.example`, pq-readiness check**

1. `Upgrade to Ubuntu 26.04 LTS (OpenSSL 3.5): sudo do-release-upgrade`
2. `Move the Certbot certificate shop.example to P-384 (this also records P-384 in its renewal file; observe Let's Encrypt's certificate issuance rate limits): sudo certbot renew --cert-name shop.example --key-type ecdsa --elliptic-curve secp384r1 --force-renewal`
3. `Once clients have learned the P-384 host key (OpenSSH 8.5 and later learn a server's other host keys on their own, with UpdateHostKeys), remove the HostKey lines for /etc/ssh/ssh_host_ed25519_key, /etc/ssh/ssh_host_ecdsa_key from the sshd configuration and reload sshd; a client that knows only a removed key then asks to confirm the P-384 one`

## Transitional limitations

Findings for which no stronger supported configuration is available on this host yet: the tool already uses the strongest supported option. Reassess as new releases arrive. Not counted as needing attention.

- **WARN** on `web1.example`, pq-readiness apply: `sntrup761x25519-sha512@openssh.com` is first because this OpenSSH has no P-384 hybrid: its classical half is X25519, a 256-bit curve, but it is the only option here that resists "harvest now, decrypt later". A P-384 hybrid (mlkem1024nistp384-sha384) is in RHEL 10.2 and later; run apply ssh again once yours has it
- **WARN** on `web1.example`, pq-readiness apply: `sntrup761x25519-sha512@openssh.com` is first because this OpenSSH has no P-384 hybrid: its classical half is X25519, a 256-bit curve, but it is the only option here that resists "harvest now, decrypt later". A P-384 hybrid (mlkem1024nistp384-sha384) is in RHEL 10.2 and later; run apply ssh again once yours has it
- **WARN** on `web1.example`, pq-readiness check: this user's ssh client offers: `sntrup761x25519-sha512@openssh.com,` whose classical half is X25519, a 256-bit curve. It stays first because it is the only option here that resists "harvest now, decrypt later"; a P-384 hybrid (mlkem1024nistp384-sha384) is in RHEL 10.2 and later
- **WARN** on `web1.example`, pq-readiness check: sshd prefers: `sntrup761x25519-sha512@openssh.com,` whose classical half is X25519, a 256-bit curve. It stays first because it is the only option here that resists "harvest now, decrypt later"; a P-384 hybrid (mlkem1024nistp384-sha384) is in RHEL 10.2 and later
- **WARN** on `web1.example`, pq-readiness check: `/etc/wireguard/wg0.conf:` every peer (2) has a PresharedKey, which protects recorded traffic while those keys stay secret. WireGuard itself still has no post-quantum key exchange (its developer points to the PresharedKey and is investigating a version 2): rotate the keys, or let Rosenpass refresh them

## Details

### check: pq-readiness 1.10.24 on `web1.example`

Started 2026-12-06T06:00:00Z; result findings (exit 1).

- `pq-readiness.sh` 1.10.24 (2026-12-12) - check on `web1.example` at 2026-12-06`T06:00:01Z`
- Post-quantum readiness

**The guidance in force (run 'guidance' for details and sources)**

- INFO: The NSA's mission includes breaking encryption, including yours (it worked to backdoor Dual\_EC\_DRBG, and EternalBlue was its own exploit, kept from Microsoft for five years until it leaked; 'guidance' gives the sources): its guidance is read as a warning about what a capable attacker knows, not as a guarantee, and checked against BSI, ANSSI, NIST, and open implementations
- INFO: NSA, Dec. 2, 2026 (PP-26-4956): inventory cryptography; TLS 1.3 with post-quantum settings; post-quantum CAs; re-sign code; update software; isolate what cannot be upgraded
- INFO: NIST IR 8547 (final, Oct. 27, 2026): RSA, ECDSA, EdDSA, and (EC)DH deprecated after 2030, disallowed after 2035, at every key size
- INFO: CNSA 2.0: required in new National Security Systems from Jan. 1, 2027 (ML-KEM-1024, ML-DSA-87, LMS, or XMSS for code signing). We differ on signing: LMS and XMSS break if a counter is ever reused (a restored backup or cloned signer can do it), so we prefer SLH-DSA, which the NSA left off its list
- INFO: Chrome stops trusting certificate authorities on ECDSA P-256 in chains that end at a root in the Chrome Root Store on March 15, 2027 (full-page warning); locally trusted private CAs are exempt. Firefox prefers P-384 when a hybrid is not available
- INFO: "Harvest now, decrypt later": key exchange is the part to fix now; certificates and signatures can only be forged once a quantum computer exists
- INFO: Hybrid first: a properly constructed hybrid of a post-quantum and a classical algorithm keeps the session keys confidential even if one component is compromised; Germany's BSI and France's ANSSI recommend hybrids, and OpenSSL, OpenSSH and the browsers use them by default
- INFO: 256-bit curves (P-256, X25519, Ed25519) give about 128-bit classical strength, against about 192-bit for P-384: this tool favors P-384 over X25519 at every level (hybrid against hybrid, classical against classical) and warns on each 256-bit curve. The one exception: X25519MLKEM768 stays ahead of classical P-384, because for a browser the choice is that hybrid or no post-quantum protection at all

**OpenSSL: the TLS library most services on this host use**

- WARN: OpenSSL 3.0.13 has no ML-KEM: TLS here can only use classical groups (X25519, P-256, P-384), so recorded sessions stay readable to a future quantum computer. Ubuntu 24.04 ships OpenSSL 3.0; Ubuntu 26.04 LTS ships 3.5 with X25519MLKEM768 on by default
  - Change: `Upgrade to Ubuntu 26.04 LTS (OpenSSL 3.5): sudo do-release-upgrade`
- INFO: Until then, a TLS terminator in front (a load balancer, CDN or reverse proxy on OpenSSL 3.5 or later) can give the public side post-quantum key exchange
- INFO: upstream support for OpenSSL 3.0 ended on Sept. 7, 2026; GNU/Linux distributions such as Ubuntu and Red Hat still patch their own 3.0 packages, so check yours is in support

**TLS services: settings that choose the key exchange groups**

- WARN: `/etc/nginx/nginx.conf:33` allows old protocol versions (TLSv1 TLSv1.1): TLS 1.0 and 1.1 are deprecated since 2021 (RFC 8996) and SSLv3 is broken
  - Change: `In /etc/nginx/nginx.conf line 33 write: ssl_protocols TLSv1.2 TLSv1.3;`
- INFO: `/etc/letsencrypt/ssl-dhparams.pem:` 2048-bit Diffie-Hellman parameters (only TLS 1.2 clients without ECDHE use them; below 3072 bits, about 128-bit strength)
- INFO: nginx sets no key exchange groups; after the OpenSSL upgrade, set them to put a P-384 hybrid first: ssl\_ecdh\_curve `SecP384r1MLKEM1024:X25519MLKEM768:secp384r1;`

**Certificates the services present**

- WARN: `/etc/letsencrypt/live/shop.example/fullchain.pem:` ECDSA P-256, expires Mar  6 18:28:13 2027 GMT: a 256-bit curve, about 128-bit classical strength against about 192-bit for P-384
  - Change: `Move the Certbot certificate shop.example to P-384 (this also records P-384 in its renewal file; observe Let's Encrypt's certificate issuance rate limits): sudo certbot renew --cert-name shop.example --key-type ecdsa --elliptic-curve secp384r1 --force-renewal`
- INFO: HTTPS certificates: no post-quantum web certificates exist yet, so ECDSA P-384 (or RSA-3072 and up) is the choice for now. Browsers trust RSA and ECDSA roots only, and Chrome plans post-quantum HTTPS through Merkle Tree Certificates rather than post-quantum X.509 (wider trials from Q1 2027). A forged certificate needs a quantum computer at the time of the attack, so recorded traffic is not at risk from it
- INFO: Private CAs: RSA-3072 or P-384 roots now, and a parallel ML-DSA-87 CA where you can; OpenSSL 3.5 can issue ML-DSA certificates for internal use

**Certbot renewal settings**

- INFO: `/etc/letsencrypt/renewal/shop.example.conf:` renews with Certbot's default curve, P-256 until Certbot moves its default to P-384; keep Certbot updated, or set elliptic\_curve = secp384r1 now

**DNSSEC validation: the root key**

- OK: Unbound trusts KSK-2024 (key tag 38696), the root zone's key since Oct. 11, 2026 `(/var/lib/unbound/root.key)`
- INFO: BIND validates with its built-in root keys (dnssec-validation auto); BIND 9.18.32 and later include KSK-2024. Its managed-keys database was not found, so the root key it learned was not checked
- INFO: To test a resolver from another computer: a resolver that trusts KSK-2024 answers names that start with root-key-sentinel-is-ta-38696 and returns SERVFAIL for root-key-sentinel-not-ta-38696 (RFC 8509; use a test domain that supports it). A resolver without RFC 8509 support gives no answer either way

**DNSSEC signing: the algorithms of zone keys**

- INFO: no DNSSEC signing keys found in BIND's key folders

**DNS over TLS and HTTPS: key exchange for DNS queries**

- INFO: no DNS over TLS or HTTPS found: DNSSEC signs answers but does not encrypt queries, so the names this host looks up travel in the clear. Encrypted DNS (DoT or DoH) with a hybrid group protects them from "harvest now, decrypt later"

**SSH**

- OK: OpenSSH 9.6 uses hybrid post-quantum key exchange by default
- WARN: this user's ssh client offers: `sntrup761x25519-sha512@openssh.com,` whose classical half is X25519, a 256-bit curve. It stays first because it is the only option here that resists "harvest now, decrypt later"; a P-384 hybrid (mlkem1024nistp384-sha384) is in RHEL 10.2 and later
- WARN: this user's ssh client falls back to X25519 (curve25519-sha256) before P-384 (ecdh-sha2-nistp384) with a server that has no hybrid
- WARN: sshd prefers: `sntrup761x25519-sha512@openssh.com,` whose classical half is X25519, a 256-bit curve. It stays first because it is the only option here that resists "harvest now, decrypt later"; a P-384 hybrid (mlkem1024nistp384-sha384) is in RHEL 10.2 and later
  - Change: `Put the strongest hybrid SSH key exchange first for sshd and every user: sudo system/post-quantum/pq-readiness.sh apply ssh   (preview: add --dry-run)`
- WARN: host key `/etc/ssh/ssh_host_ecdsa_key.pub` (ecdsa-sha2-nistp256): a 256-bit curve, weaker than P-384. Host keys sign, so recorded sessions are not at risk; the concern is forgery once a quantum computer exists, and classical strength until then
  - Change: `Add an ECDSA P-384 host key: sudo ssh-keygen -t ecdsa -b 384 -N '' -f /etc/ssh/ssh_host_ecdsa384_key, add 'HostKey /etc/ssh/ssh_host_ecdsa384_key' to sshd_config, and reload sshd (clients that already know another key type keep using it)`
- WARN: host key `/etc/ssh/ssh_host_ed25519_key.pub` (ssh-ed25519): a 256-bit curve, weaker than P-384. Host keys sign, so recorded sessions are not at risk; the concern is forgery once a quantum computer exists, and classical strength until then
  - Change: `Add an ECDSA P-384 host key: sudo ssh-keygen -t ecdsa -b 384 -N '' -f /etc/ssh/ssh_host_ecdsa384_key, add 'HostKey /etc/ssh/ssh_host_ecdsa384_key' to sshd_config, and reload sshd (clients that already know another key type keep using it)`
- INFO: host keys: ssh-rsa, ecdsa-sha2-nistp256, ssh-ed25519. No OpenSSH release has a post-quantum host key type yet; its post-quantum work covers key exchange
- WARN: sshd allows weak algorithms (CBC ciphers, MD5 or SHA-1 MACs and signatures, 1024- or 2048-bit SHA-1 Diffie-Hellman): MACs `-umac-64-etm@openssh.com,hmac-sha1-etm``@openssh.com,umac-64@openssh.com,hmac-sha1`
  - Change: `In /etc/ssh/sshd_config (before any Include, or in a drop-in that is read first), add: MACs -umac-64-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,hmac-sha1, then: sudo sshd -t && sudo systemctl reload ssh`
- WARN: this user's ssh client allows weak algorithms: MACs `-umac-64-etm@openssh.com,hmac-sha1-etm``@openssh.com,umac-64@openssh.com,hmac-sha1`
  - Change: `At the top of ~/.ssh/config or /etc/ssh/ssh_config, add: MACs -umac-64-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,hmac-sha1`

**VPN and overlay networks**

- WARN: `/etc/wireguard/wg0.conf:` 1 of 2 peers have no PresharedKey. WireGuard has no post-quantum key exchange: its handshake is X25519 only, so a recorded session can be decrypted once X25519 falls. A PresharedKey on both ends mixes a symmetric secret into every handshake
  - Change: `For each peer in /etc/wireguard/wg0.conf without one: wg genpsk, then add 'PresharedKey = <key>' under its [Peer] on both ends (pass the key over an already secure channel), then: sudo wg syncconf wg0 <(wg-quick strip wg0). Or run Rosenpass, which refreshes the PresharedKey with a post-quantum key exchange`

**GnuPG**

- INFO: GnuPG 2.4.4 has no post-quantum encryption; GnuPG 2.5 and later add Kyber (ML-KEM) encryption subkeys. Files encrypted to classical keys today are the harvest-now risk for data at rest

**Notes: hybrids, classical keys, and what no setting changes**

- INFO: Hybrid first: prefer a post-quantum algorithm combined with a classical one over either alone, and a P-384 hybrid (SecP384r1MLKEM1024, mlkem1024nistp384-sha384, ecp384-ke1\_mlkem1024) over a 256-bit one; X25519MLKEM768 stays second in TLS because it is the only hybrid browsers support. Post-quantum alone (ML-KEM-1024) is CNSA 2.0's end point; classical alone is what to move away from
- INFO: Classical keys: no RSA or elliptic-curve key is quantum-resistant at any size, and NIST deprecates them all after 2030. P-384 and RSA-3072 are acceptable during the transition for certificates and signatures, and as the classical half of a hybrid. 256-bit curves (P-256, X25519, Ed25519) and RSA-2048 are below that. Key exchange with P-384 alone is still open to "harvest now, decrypt later"
- INFO: Browser calls and nearby sharing (WebRTC): the browser makes its own DTLS certificate, usually ECDSA P-256, and its own key exchange; no server setting changes them
- INFO: Tor: onion addresses are Ed25519 by protocol and the circuit handshake is X25519; that changes only with the Tor protocol
- INFO: WireGuard: X25519 only, with no post-quantum key exchange; a PresharedKey (static, or refreshed by Rosenpass) is the protection, and tools built on WireGuard add their own (Tailscale 1.106 adds ML-KEM-768; NetBird's is in progress)
- INFO: Old and weak cryptography: TLS 1.0 and 1.1 (deprecated since 2021, RFC 8996), SSLv3, RC4, 3DES, DES, export and NULL suites, MD5 and SHA-1 MACs and signatures, Diffie-Hellman below 2048 bits, DSA keys: the tool warns on each where a configuration allows it
- INFO: HTTPS certificates: no post-quantum web certificates exist yet
- INFO: DNS: DNSSEC signs answers and does not encrypt them; post-quantum DNSSEC (ML-DSA-44, algorithm 18) is in testing and the root zone is signed with RSA. The names a host looks up are protected only by DNS over TLS or HTTPS, with a hybrid group
- INFO: OpenSSL version: post-quantum TLS needs OpenSSL 3.5 or later. Ubuntu 24.04 ships 3.0, so servers on it negotiate classical groups only
- INFO: Forgery risk: RSA-4096 is stronger but still not quantum-proof
- ===== Assessment Summary =====
- Recommended configuration changes: 8. The commands to run:
- - Upgrade to Ubuntu 26.04 LTS (OpenSSL 3.5): sudo do-release-upgrade
- - In `/etc/nginx/nginx.conf` line 33 write: ssl\_protocols TLSv1.2 TLSv1.3;
- - Move the Certbot certificate `shop.example` to P-384 (this also records P-384 in its renewal file; observe Let's Encrypt's certificate issuance rate limits): sudo certbot renew --cert-name `shop.example` --key-type ecdsa --elliptic-curve secp384r1 --force-renewal
- - Put the strongest hybrid SSH key exchange first for sshd and every user: sudo `system/post-quantum/pq-readiness.sh` apply ssh   (preview: add --dry-run)
- - Add an ECDSA P-384 host key: sudo ssh-keygen -t ecdsa -b 384 -N '' -f /etc/ssh/ssh\_host\_ecdsa384\_key, add 'HostKey /etc/ssh/ssh\_host\_ecdsa384\_key' to sshd\_config, and reload sshd (clients that already know another key type keep using it)
- - In /etc/ssh/sshd\_config (before any Include, or in a drop-in that is read first), add: MACs `-umac-64-etm@openssh.com,hmac-sha1-etm``@openssh.com,umac-64@openssh.com,hmac-sha1,` then: sudo sshd -t && sudo systemctl reload ssh
- - At the top of ~/.ssh/config or /etc/ssh/ssh\_config, add: MACs `-umac-64-etm@openssh.com,hmac-sha1-etm``@openssh.com,umac-64@openssh.com,hmac-sha1`
- - For each peer in `/etc/wireguard/wg0.conf` without one: wg genpsk, then add 'PresharedKey = \<key\>' under its \[Peer\] on both ends (pass the key over an already secure channel), then: sudo wg syncconf wg0 \<(wg-quick strip wg0). Or run Rosenpass, which refreshes the PresharedKey with a post-quantum key exchange
- Current transitional limitations (no stronger supported configuration is available here yet; reassess as new releases arrive):
- - SSH: X25519 hybrid (this OpenSSH has no P-384 hybrid)

### apply: pq-readiness 1.10.24 on `web1.example`

Started 2026-12-06T06:00:03Z; result clean (exit 0).

- `pq-readiness.sh` 1.10.24 (2026-12-12) - apply on `web1.example` at 2026-12-06`T06:00:03Z`
- Post-quantum readiness

**sshd (server)**

- \* Reloading OpenBSD Secure Shell server's configuration sshd
- ...done.
- OK: sshd: post-quantum key exchange first; sshd reloaded (open sessions stay up)
- WARN: `sntrup761x25519-sha512@openssh.com` is first because this OpenSSH has no P-384 hybrid: its classical half is X25519, a 256-bit curve, but it is the only option here that resists "harvest now, decrypt later". A P-384 hybrid (mlkem1024nistp384-sha384) is in RHEL 10.2 and later; run apply ssh again once yours has it

**ssh (client, every user)**

- OK: ssh: post-quantum key exchange first for every user (a user's own ~/.ssh/config still wins)
- WARN: `sntrup761x25519-sha512@openssh.com` is first because this OpenSSH has no P-384 hybrid: its classical half is X25519, a 256-bit curve, but it is the only option here that resists "harvest now, decrypt later". A P-384 hybrid (mlkem1024nistp384-sha384) is in RHEL 10.2 and later; run apply ssh again once yours has it
- ===== Result =====
- OK: Done. To see what a connection uses: ssh -v HOST true 2\>&1 \| grep 'kex: algorithm'. Undo: `pq-readiness.sh` rollback

### check: pq-readiness 1.10.24 on `web1.example`

Started 2026-12-06T06:00:05Z; result findings (exit 1).

- `pq-readiness.sh` 1.10.24 (2026-12-12) - check on `web1.example` at 2026-12-06`T06:00:06Z`
- Post-quantum readiness

**The guidance in force (run 'guidance' for details and sources)**

- INFO: The NSA's mission includes breaking encryption, including yours (it worked to backdoor Dual\_EC\_DRBG, and EternalBlue was its own exploit, kept from Microsoft for five years until it leaked; 'guidance' gives the sources): its guidance is read as a warning about what a capable attacker knows, not as a guarantee, and checked against BSI, ANSSI, NIST, and open implementations
- INFO: NSA, Dec. 2, 2026 (PP-26-4956): inventory cryptography; TLS 1.3 with post-quantum settings; post-quantum CAs; re-sign code; update software; isolate what cannot be upgraded
- INFO: NIST IR 8547 (final, Oct. 27, 2026): RSA, ECDSA, EdDSA, and (EC)DH deprecated after 2030, disallowed after 2035, at every key size
- INFO: CNSA 2.0: required in new National Security Systems from Jan. 1, 2027 (ML-KEM-1024, ML-DSA-87, LMS, or XMSS for code signing). We differ on signing: LMS and XMSS break if a counter is ever reused (a restored backup or cloned signer can do it), so we prefer SLH-DSA, which the NSA left off its list
- INFO: Chrome stops trusting certificate authorities on ECDSA P-256 in chains that end at a root in the Chrome Root Store on March 15, 2027 (full-page warning); locally trusted private CAs are exempt. Firefox prefers P-384 when a hybrid is not available
- INFO: "Harvest now, decrypt later": key exchange is the part to fix now; certificates and signatures can only be forged once a quantum computer exists
- INFO: Hybrid first: a properly constructed hybrid of a post-quantum and a classical algorithm keeps the session keys confidential even if one component is compromised; Germany's BSI and France's ANSSI recommend hybrids, and OpenSSL, OpenSSH and the browsers use them by default
- INFO: 256-bit curves (P-256, X25519, Ed25519) give about 128-bit classical strength, against about 192-bit for P-384: this tool favors P-384 over X25519 at every level (hybrid against hybrid, classical against classical) and warns on each 256-bit curve. The one exception: X25519MLKEM768 stays ahead of classical P-384, because for a browser the choice is that hybrid or no post-quantum protection at all

**OpenSSL: the TLS library most services on this host use**

- WARN: OpenSSL 3.0.13 has no ML-KEM: TLS here can only use classical groups (X25519, P-256, P-384), so recorded sessions stay readable to a future quantum computer. Ubuntu 24.04 ships OpenSSL 3.0; Ubuntu 26.04 LTS ships 3.5 with X25519MLKEM768 on by default
  - Change: `Upgrade to Ubuntu 26.04 LTS (OpenSSL 3.5): sudo do-release-upgrade`
- INFO: Until then, a TLS terminator in front (a load balancer, CDN or reverse proxy on OpenSSL 3.5 or later) can give the public side post-quantum key exchange
- INFO: upstream support for OpenSSL 3.0 ended on Sept. 7, 2026; GNU/Linux distributions such as Ubuntu and Red Hat still patch their own 3.0 packages, so check yours is in support

**TLS services: settings that choose the key exchange groups**

- INFO: `/etc/letsencrypt/ssl-dhparams.pem:` 2048-bit Diffie-Hellman parameters (only TLS 1.2 clients without ECDHE use them; below 3072 bits, about 128-bit strength)
- INFO: nginx sets no key exchange groups; after the OpenSSL upgrade, set them to put a P-384 hybrid first: ssl\_ecdh\_curve `SecP384r1MLKEM1024:X25519MLKEM768:secp384r1;`

**Certificates the services present**

- WARN: `/etc/letsencrypt/live/shop.example/fullchain.pem:` ECDSA P-256, expires Mar  6 18:28:13 2027 GMT: a 256-bit curve, about 128-bit classical strength against about 192-bit for P-384
  - Change: `Move the Certbot certificate shop.example to P-384 (this also records P-384 in its renewal file; observe Let's Encrypt's certificate issuance rate limits): sudo certbot renew --cert-name shop.example --key-type ecdsa --elliptic-curve secp384r1 --force-renewal`
- INFO: HTTPS certificates: no post-quantum web certificates exist yet, so ECDSA P-384 (or RSA-3072 and up) is the choice for now. Browsers trust RSA and ECDSA roots only, and Chrome plans post-quantum HTTPS through Merkle Tree Certificates rather than post-quantum X.509 (wider trials from Q1 2027). A forged certificate needs a quantum computer at the time of the attack, so recorded traffic is not at risk from it
- INFO: Private CAs: RSA-3072 or P-384 roots now, and a parallel ML-DSA-87 CA where you can; OpenSSL 3.5 can issue ML-DSA certificates for internal use

**Certbot renewal settings**

- INFO: `/etc/letsencrypt/renewal/shop.example.conf:` renews with Certbot's default curve, P-256 until Certbot moves its default to P-384; keep Certbot updated, or set elliptic\_curve = secp384r1 now

**DNSSEC validation: the root key**

- OK: Unbound trusts KSK-2024 (key tag 38696), the root zone's key since Oct. 11, 2026 `(/var/lib/unbound/root.key)`
- INFO: BIND validates with its built-in root keys (dnssec-validation auto); BIND 9.18.32 and later include KSK-2024. Its managed-keys database was not found, so the root key it learned was not checked
- INFO: To test a resolver from another computer: a resolver that trusts KSK-2024 answers names that start with root-key-sentinel-is-ta-38696 and returns SERVFAIL for root-key-sentinel-not-ta-38696 (RFC 8509; use a test domain that supports it). A resolver without RFC 8509 support gives no answer either way

**DNSSEC signing: the algorithms of zone keys**

- INFO: no DNSSEC signing keys found in BIND's key folders

**DNS over TLS and HTTPS: key exchange for DNS queries**

- INFO: no DNS over TLS or HTTPS found: DNSSEC signs answers but does not encrypt queries, so the names this host looks up travel in the clear. Encrypted DNS (DoT or DoH) with a hybrid group protects them from "harvest now, decrypt later"

**SSH**

- OK: OpenSSH 9.6 uses hybrid post-quantum key exchange by default
- WARN: this user's ssh client offers: `sntrup761x25519-sha512@openssh.com,` whose classical half is X25519, a 256-bit curve. It stays first because it is the only option here that resists "harvest now, decrypt later"; a P-384 hybrid (mlkem1024nistp384-sha384) is in RHEL 10.2 and later
- WARN: sshd prefers: `sntrup761x25519-sha512@openssh.com,` whose classical half is X25519, a 256-bit curve. It stays first because it is the only option here that resists "harvest now, decrypt later"; a P-384 hybrid (mlkem1024nistp384-sha384) is in RHEL 10.2 and later
- OK: host key /etc/ssh/ssh\_host\_ecdsa384\_key is ECDSA P-384
- WARN: host key `/etc/ssh/ssh_host_ed25519_key.pub` (ssh-ed25519): a 256-bit curve, weaker than P-384. Host keys sign, so recorded sessions are not at risk; the concern is forgery once a quantum computer exists, and classical strength until then
- WARN: host key `/etc/ssh/ssh_host_ecdsa_key.pub` (ecdsa-sha2-nistp256): a 256-bit curve, weaker than P-384. Host keys sign, so recorded sessions are not at risk; the concern is forgery once a quantum computer exists, and classical strength until then
  - Change: `Once clients have learned the P-384 host key (OpenSSH 8.5 and later learn a server's other host keys on their own, with UpdateHostKeys), remove the HostKey lines for /etc/ssh/ssh_host_ed25519_key, /etc/ssh/ssh_host_ecdsa_key from the sshd configuration and reload sshd; a client that knows only a removed key then asks to confirm the P-384 one`
- INFO: the P-384 host key is offered next to the 256-bit ones, and OpenSSH clients prefer Ed25519 and P-256 to P-384 when a server offers them
- INFO: host keys: ecdsa-sha2-nistp384, ssh-ed25519, ecdsa-sha2-nistp256, ssh-rsa. No OpenSSH release has a post-quantum host key type yet; its post-quantum work covers key exchange

**VPN and overlay networks**

- WARN: `/etc/wireguard/wg0.conf:` every peer (2) has a PresharedKey, which protects recorded traffic while those keys stay secret. WireGuard itself still has no post-quantum key exchange (its developer points to the PresharedKey and is investigating a version 2): rotate the keys, or let Rosenpass refresh them

**GnuPG**

- INFO: GnuPG 2.4.4 has no post-quantum encryption; GnuPG 2.5 and later add Kyber (ML-KEM) encryption subkeys. Files encrypted to classical keys today are the harvest-now risk for data at rest

**Notes: hybrids, classical keys, and what no setting changes**

- INFO: Hybrid first: prefer a post-quantum algorithm combined with a classical one over either alone, and a P-384 hybrid (SecP384r1MLKEM1024, mlkem1024nistp384-sha384, ecp384-ke1\_mlkem1024) over a 256-bit one; X25519MLKEM768 stays second in TLS because it is the only hybrid browsers support. Post-quantum alone (ML-KEM-1024) is CNSA 2.0's end point; classical alone is what to move away from
- INFO: Classical keys: no RSA or elliptic-curve key is quantum-resistant at any size, and NIST deprecates them all after 2030. P-384 and RSA-3072 are acceptable during the transition for certificates and signatures, and as the classical half of a hybrid. 256-bit curves (P-256, X25519, Ed25519) and RSA-2048 are below that. Key exchange with P-384 alone is still open to "harvest now, decrypt later"
- INFO: Browser calls and nearby sharing (WebRTC): the browser makes its own DTLS certificate, usually ECDSA P-256, and its own key exchange; no server setting changes them
- INFO: Tor: onion addresses are Ed25519 by protocol and the circuit handshake is X25519; that changes only with the Tor protocol
- INFO: WireGuard: X25519 only, with no post-quantum key exchange; a PresharedKey (static, or refreshed by Rosenpass) is the protection, and tools built on WireGuard add their own (Tailscale 1.106 adds ML-KEM-768; NetBird's is in progress)
- INFO: Old and weak cryptography: TLS 1.0 and 1.1 (deprecated since 2021, RFC 8996), SSLv3, RC4, 3DES, DES, export and NULL suites, MD5 and SHA-1 MACs and signatures, Diffie-Hellman below 2048 bits, DSA keys: the tool warns on each where a configuration allows it
- INFO: HTTPS certificates: no post-quantum web certificates exist yet
- INFO: DNS: DNSSEC signs answers and does not encrypt them; post-quantum DNSSEC (ML-DSA-44, algorithm 18) is in testing and the root zone is signed with RSA. The names a host looks up are protected only by DNS over TLS or HTTPS, with a hybrid group
- INFO: OpenSSL version: post-quantum TLS needs OpenSSL 3.5 or later. Ubuntu 24.04 ships 3.0, so servers on it negotiate classical groups only
- INFO: Forgery risk: RSA-4096 is stronger but still not quantum-proof
- ===== Assessment Summary =====
- Recommended configuration changes: 3. The commands to run:
- - Upgrade to Ubuntu 26.04 LTS (OpenSSL 3.5): sudo do-release-upgrade
- - Move the Certbot certificate `shop.example` to P-384 (this also records P-384 in its renewal file; observe Let's Encrypt's certificate issuance rate limits): sudo certbot renew --cert-name `shop.example` --key-type ecdsa --elliptic-curve secp384r1 --force-renewal
- - Once clients have learned the P-384 host key (OpenSSH 8.5 and later learn a server's other host keys on their own, with UpdateHostKeys), remove the HostKey lines for /etc/ssh/ssh\_host\_ed25519\_key, /etc/ssh/ssh\_host\_ecdsa\_key from the sshd configuration and reload sshd; a client that knows only a removed key then asks to confirm the P-384 one
- Current transitional limitations (no stronger supported configuration is available here yet; reassess as new releases arrive):
- - SSH: X25519 hybrid (this OpenSSH has no P-384 hybrid)
- - WireGuard: X25519 only (PresharedKey on every peer)

---

**PrivacySafe Security Patches** (<https://privacysafe.app>). Help and documentation: <https://privacysafe.app/docs/security-patches/>, where each tool has its page. A finding is what the tool read on the host; confirm before acting on it.

The records follow, closely rather than exactly, the joint guide Best Practices for Event Logging and Threat Detection (ASD's ACSC, CISA and international partners, 2024), the NIST SP 800-53 Rev. 5 Audit and Accountability (AU) controls and OMB Memorandum M-26-14. See the automation guide for how they line up.

Questions and other issues: <help@privacysafe.net> (GPG `7702 BD22 435B 5F3E B00C 1E78 21FB 9DF4 D742 422D`). Report security issues in these tools to <security@privacysafe.net> (GPG `7E3E C7D6 D965 CF1D 8C76 8F80 74AB DBE3 E3FB C689`).
