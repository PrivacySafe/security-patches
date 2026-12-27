# Post-quantum readiness

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="pq-readiness"></a>

## Post-quantum readiness

**Script:** [`system/post-quantum/pq-readiness.sh`](pq-readiness.sh)

**Guide:** [Practical Post-Quantum Readiness](GUIDE.md), PrivacySafe Foundation's recommendations, how to use the tools, and the technical rationale with references

**The NSA's mission includes breaking encryption, including yours. Take its recommendations seriously, but approach them with skepticism.** See [how we read the NSA's guidance](#how-we-read-the-nsas-guidance).

This tool assesses cryptographic readiness against current guidance. It does not address a single CVE. On Dec. 2, 2026 the NSA told owners and vendors of National Security Systems to "immediately accelerate" the move to post-quantum cryptography, in the advisory *Immediate Actions to Push Toward Post-Quantum* (PP-26-4956). The same day the NSA, CISA, and the White House's Office of the National Cyber Director said AI companies had disclosed findings that affect some cryptography in use today, and that these are not an immediate, widespread threat. NIST's final IR 8547 (Oct. 27, 2026) deprecates RSA, ECDSA, EdDSA, and (EC)DH at every key size after 2030 and disallows them after 2035.

The immediate concern is "harvest now, decrypt later": An adversary who records traffic protected by classical key exchange may decrypt it later if the exchange is broken. Migrate key exchange first. Migrating authentication and signatures is also necessary, particularly for firmware signing keys and hardware trust anchors that are difficult to replace. A quantum attack on a classical signature requires the capability at the time of the forgery.

### How we read the NSA's guidance

The NSA's mission includes breaking encryption, including yours. It worked to weaken a NIST standard, the Dual_EC_DRBG random number generator, which [NIST withdrew in 2014](https://www.nist.gov/node/395286) after documents leaked by Edward Snowden described the NSA's [Bullrun program](https://www.nytimes.com/2013/09/06/us/nsa-foils-much-internet-encryption.html).

The NSA also developed EternalBlue, the exploit behind WannaCry. It found a vulnerability in Windows file sharing (SMBv1), developed an exploit and [kept the flaw from Microsoft for more than five years](https://www.adn.com/nation-world/2017/05/16/nsa-officials-worried-about-the-day-its-potent-hacking-tool-would-get-loose-then-it-did/), telling Microsoft only once it learned the tool had been stolen. The Shadow Brokers published it in April 2017; within weeks WannaCry used it to [infect more than 230,000 computers in more than 150 countries](https://thenextweb.com/news/nsa-knew-about-the-vulnerability-exploited-by-notpetya-for-over-5-years), and NotPetya followed. Microsoft's president [compared it to "the U.S. military having some of its Tomahawk missiles stolen"](https://www.npr.org/sections/thetwo-way/2017/05/15/528439968/wannacry-ransomware-microsoft-calls-out-nsa-for-stockpiling-vulnerabilities). Earlier disclosure would have given Microsoft and its users more time to protect vulnerable systems.

We take the NSA's guidance seriously because EternalBlue demonstrated its willingness to withhold vulnerabilities for its own operations. The agency may know of cryptographic weaknesses long before the public does. Whether it knew about the weaknesses reported by the AI laboratories before their discoveries remains unconfirmed. We account for that possibility in our security planning. On Dec. 3, 2026 [The New York Times reported](https://www.nytimes.com/2026/12/03/us/cybersecurity-encryption-ai-nsa.html), citing people familiar with the matter, that the NSA had asked OpenAI and Anthropic to pause their cryptography research and to keep any further work to a small team coordinating closely with the agency.

We regard the NSA's advice as a warning, not an assurance of security. We prefer hybrid key exchange to the standalone ML-KEM specified by CNSA 2.0. A properly designed and implemented hybrid preserves session confidentiality if at least one component remains secure. Our recommendations draw on Germany's BSI, France's ANSSI, NIST's public standards process, and FLOSS implementations. We prefer P-384 for its greater classical security margin, not because the NSA endorses it. The full reasoning, with sources, is in [Part 3 of Practical Post-Quantum Readiness](GUIDE.md#part-3).

### Hybrid first, classical in its place

| | What the tool favors | Why |
|---|---|---|
| **Hybrid** (post-quantum plus classical) | First choice wherever both ends support it, with a P-384 classical half: `SecP384r1MLKEM1024` in TLS (then `X25519MLKEM768`, the hybrid widely supported by browsers), `mlkem1024nistp384-sha384` in SSH where OpenSSH has it (else `mlkem768x25519-sha256`), `ecp384-ke1_mlkem1024` in strongSwan (a required PPK where an older IPsec peer cannot use ML-KEM), a `PresharedKey` on WireGuard peers | A properly implemented hybrid protects session keys while either component remains secure. OpenSSL 3.5, OpenSSH 10, and current browsers use hybrids by default; Germany's BSI and France's ANSSI recommend them |
| **Post-quantum alone** (ML-KEM-1024, ML-DSA-87) | Where a profile asks for it | CNSA 2.0's end point. The NSA does not require hybrids (except in IKEv2); here we part from it, so no single algorithm is ever the only protection |
| **Classical alone** (RSA, ECDH, ECDSA, EdDSA) | Only where nothing else exists yet | No RSA or elliptic-curve key is quantum-resistant at any size, and NIST deprecates them all after 2030. P-384 and RSA-3072 remain acceptable for classical certificates and signatures during the transition. P-384 is also our preferred classical component in a hybrid key exchange. Key exchange with P-384 alone is still open to "harvest now, decrypt later" |

A bigger classical key does not change the picture: RSA-4096 is stronger than RSA-2048 against today's computers, and no safer against a quantum one.

**P-384 before anything 25519.** At every level the tool favors P-384 over X25519: the P-384 hybrid before the X25519 hybrid, and classical P-384 before classical X25519, in TLS group lists and in SSH's classical fallback. There is one exception, a hybrid ahead of a classical algorithm: `X25519MLKEM768` stays ahead of classical P-384, because a browser without another compatible hybrid offered P-384 instead would get no post-quantum protection at all.

**256-bit curves get a warning everywhere.** P-256, X25519, and Ed25519 give about 128-bit classical strength, against about 192-bit for P-384. (CNSA allows only P-384 and P-521, and the NSA's advisory flags every other curve, but the reason here is strength.) The tool warns on:

- a TLS group list that offers P-256, puts `X25519MLKEM768` ahead of `SecP384r1MLKEM1024`, or puts classical X25519 ahead of P-384; and a TLS service with no group setting (OpenSSL's default puts `X25519MLKEM768` first and also offers P-256 and X25519);
- SSH that prefers `mlkem768nistp256-sha256` (its classical half is P-256), prefers `mlkem768x25519-sha256` when this OpenSSH also has `mlkem1024nistp384-sha384`, or falls back to `curve25519-sha256` before `ecdh-sha2-nistp384`;
- P-256 and Ed25519 certificates, and RSA certificates below 3072 bits;
- a certificate chain containing a P-256 certificate authority (CRIT if the certificate would remain valid on March 15, 2027, the date from which Chrome, Edge, and Apple plan to distrust affected public chains; Microsoft removes P-256 roots from Windows on Feb. 23, 2027);
- Ed25519 and P-256 SSH host keys (signatures, so not a risk of future decryption, but weaker than P-384).

It does not warn where no stronger choice exists: `X25519MLKEM768` stays in the suggested TLS list because most browsers do not support another hybrid, `mlkem768x25519-sha256` is fine on an OpenSSH without a P-384 hybrid, WireGuard is X25519 only (the `PresharedKey` is the protection), and Tor onion addresses are Ed25519 by protocol. These are warnings, not criticals: a 256-bit curve is not broken, it is weaker than the guidance asks for.

```bash
sudo ./pq-readiness.sh check            # read-only: each finding, why it matters, and the commands to run
sudo ./pq-readiness.sh plan             # read-only: only the commands
./pq-readiness.sh guidance              # the guidance in force, how we read it, with dates and sources
sudo ./pq-readiness.sh apply ssh --dry-run
sudo ./pq-readiness.sh apply ssh        # put post-quantum SSH key exchange first, for sshd and every user
sudo ./pq-readiness.sh rollback         # undo apply ssh
```

**Certificate and TLS configuration caveats:** Chrome clarified on Dec. 11, 2026, that its planned P-256 distrust applies only to chains ending at roots in the Chrome Root Store, not locally trusted private PKIs. `check` reports a P-256 chain that does not lead to a root in the system's trust store as a likely private certificate authority, in an informational line rather than a warning. In OpenSSL 3.5, a flat colon-separated group list also does not guarantee which group the server negotiates. See [the guide on TLS 1.3](GUIDE.md#6-deploy-tls-13-with-post-quantum-key-exchange) and [the PKI transition](GUIDE.md#8-strengthen-certificates-during-the-pki-transition). The tool reports local configurations. With `check --tls HOST:PORT`, it also reports the group that one live TLS 1.3 connection negotiated.

### Transitional limitations: what has no post-quantum option yet

Some widely used tools have no post-quantum key exchange in any release yet, or only a partial one. The tool warns about each, even when nothing on the host can fix it, so nobody mistakes "configured as well as it can be" for safe from "harvest now, decrypt later":

| Tool | Where it stands | What the tool says |
|---|---|---|
| WireGuard | X25519 only. Its developer points to the 256-bit `PresharedKey` and is investigating a version 2 | WARN on every interface. Peers without a `PresharedKey` are something to change; with one on every peer (or Rosenpass refreshing it), the warning is listed as a transitional limitation |
| Tailscale | Hybrid ML-KEM-768 handshake from 1.106 (Dec. 3, 2026), between two 1.106 or later devices | WARN and update before 1.106; from 1.106, a warning that connections to older peers stay classical |
| NetBird | WireGuard with an optional preshared key; from 0.85.0 (Dec. 7, 2026) an experimental hybrid X25519 and ML-KEM-1024 key exchange, off by default, in permissive or strict mode; Rosenpass support deprecated from 0.82.0 | Reads `netbird version` and `netbird status -d`: strict mode is reported as in place; permissive mode is a WARN, because a tunnel can fall back to classical keys; off or older than 0.85.0 is a WARN with the commands to change it |
| Obscura | From 1.189 (Dec. 17, 2026), a hybrid X25519 and ML-KEM-768 key exchange to its relay, and an experimental setting for the inner tunnel | Reads the version of the installed package: WARN and update before 1.189; from 1.189, a warning that the inner tunnel's setting is experimental and not read |
| OpenVPN | Post-quantum on its TLS control channel when both ends use OpenSSL 3.5 (`tls-groups`); OpenVPN Connect supports it from 3.9.0 (macOS), 3.7.2 (Android) and 3.7.4 (iOS) | WARN without a `tls-groups` line that lists the hybrids; also old `tls-version-min`, weak `data-ciphers`, and `auth` |
| Tor | Circuit handshake (ntor v3) X25519; onion addresses and relay identities Ed25519; only the TLS link between relays gets ML-KEM (Tor 0.4.8.17 on OpenSSL 3.5) | WARN on every Tor host, listed as a transitional limitation; relays on older OpenSSL are something to change |
| SSH and TLS where only X25519 hybrids exist | OpenSSH without `mlkem1024nistp384-sha384`, and browsers, which support only `X25519MLKEM768` | The tool still puts the X25519 hybrid first, because it is the only option there that resists "harvest now, decrypt later", and warns that its classical half is a 256-bit curve |

These transitional limitations appear as WARN where they are found and again under "Current transitional limitations" in the assessment summary. On their own they do not change the exit code, so 0 still means that no configuration change available on the host today is recommended.

### Old and weak cryptography

Post-quantum readiness starts with removing what is already weak. The tool warns on:

- **TLS:** TLS 1.0 and 1.1 (deprecated since 2021, RFC 8996) and SSLv3 in nginx, Apache, HAProxy, Dovecot, Postfix, and OpenVPN; RC4 (RFC 7465), 3DES, DES, export, NULL, anonymous and MD5 suites in their cipher lists; Postfix's `export` and `low` grades; Diffie-Hellman parameters below 2048 bits; old groups (P-192, P-224, secp256k1, brainpool, ffdhe2048); `MinProtocol` below TLS 1.2 or `@SECLEVEL=0` or `1` in `openssl.cnf`; RHEL's LEGACY crypto policy; OpenSSL before 3.0 (1.1.1 ended in September 2023).
- **SSH:** CBC ciphers, MD5 and SHA-1 MACs, SHA-1 Diffie-Hellman groups, `ssh-rsa` (SHA-1) and DSA signatures, offered by sshd or the client; DSA host keys; RSA host keys below 3072 bits. The fix names the exact `Ciphers -...`, `MACs -...` lines to add.
- **IPsec:** `modp768`, `modp1024`, `modp1536`, 3DES, DES, MD5 and SHA-1 in strongSwan and Libreswan proposals.
- **Certificates:** RSA below 2048 bits (CRIT), and curves outside P-256, P-384 and P-521.
- **DNSSEC:** zone keys with RSASHA1 (algorithm 5) or RSASHA1-NSEC3-SHA1 (7), forbidden by RFC 9905, and other algorithms the IANA registry forbids for signing (CRIT); SHA-1 DS records (digest type 1) in BIND's `dsset` files.

### What `check` looks at

| Area | What it reads | What it reports |
|---|---|---|
| OpenSSL | `openssl version` and its algorithm lists | Whether TLS on this host can use the hybrid groups (OpenSSL 3.5 and later offer `SecP384r1MLKEM1024` and put `X25519MLKEM768` first by default), and the release that brings them to your distribution |
| System crypto policy | `/etc/crypto-policies` (RHEL, Fedora) | A policy that leaves ML-KEM out although OpenSSL offers it, and the post-quantum subpolicy installed |
| TLS services | nginx, Apache, HAProxy, Dovecot, and Postfix configuration | A group list (`ssl_ecdh_curve`, `SSLOpenSSLConfCmd Groups`, `curves`, `ssl_curve_list`, `tls_eecdh_auto_curves`) that leaves out the hybrids, puts a classical group or `X25519MLKEM768` first, or offers P-256; a service with no group setting; TLS 1.3 turned off; the `DEFAULT` keyword on OpenSSL 3.5.0 to 3.5.5 (CVE-2026-2673). The suggested list is `SecP384r1MLKEM1024:X25519MLKEM768:secp384r1`, with `X25519` added at the end only if old clients fail (never ahead of P-384) |
| Certificates | the certificates those services name, and Let's Encrypt's | Key type, size, and expiry; RSA below 2048 bits (CRIT); P-256, Ed25519 and RSA below 3072 bits (WARN, reissue as P-384 at renewal, with certbot's `--key-type ecdsa --elliptic-curve secp384r1`); the certificate authorities in each chain (the file itself, Apache's `SSLCertificateChainFile`, Certbot's `chain.pem`): a CA using P-256 triggers WARN, or CRIT if the certificate outlives the planned March 15, 2027, Chrome distrust date; the tool does not determine whether the chain ends at a Chrome Root Store root; without a chain, a signature by `ecdsa-with-SHA256` is reported as a likely P-256 issuer; why the web PKI has no post-quantum option yet |
| Certbot renewal settings | `/etc/letsencrypt/renewal/*.conf` and `certbot --version` | Certbot older than 5.11.0, which made P-384 the default (WARN, unless the distribution patched in the new default); a certificate pinned to P-256 (`elliptic_curve = secp256r1`) or to RSA below 3072 bits (WARN): Certbot renews with the same settings; a certificate that reuses a P-256 or RSA key (`reuse_key = True`, WARN): Certbot keeps the key and refuses to change it without `--new-key`, so the fix is `certbot renew --cert-name NAME --force-renewal --reuse-key --new-key --key-type ecdsa --elliptic-curve secp384r1` |
| SSH | `ssh -G`, `sshd -T`, `ssh -Q kex`, `ssh -V`, host key files, `ssh_config`, and the files it includes, every account's `~/.ssh/config` (as root) | The algorithm each side puts first: classical (CRIT), the P-256 hybrid `mlkem768nistp256-sha256` (WARN), `mlkem768x25519-sha256` when a P-384 hybrid is available (WARN); Ed25519 and P-256 host keys (WARN: add a P-384 host key, then, once clients know it, remove the 256-bit ones); OpenSSH older than 9.0 |
| SSH files | the same files | The file and line that put a classical algorithm first for this user's client; a line in any account's `~/.ssh/config` that does so for every host (WARN; one for a single host is reported as info), or that removes the post-quantum algorithms; pre-standard names from the Open Quantum Safe research fork of OpenSSH, such as `ecdh-nistp384-kyber-768-sha384` or `ssh-ecdsa-nistp384-dilithium3`, in client or server files (WARN: draft Kyber and Dilithium, not ML-KEM or ML-DSA, and standard OpenSSH rejects the whole file) |
| DNSSEC validation | `unbound.conf` and the files it includes, with its trust anchor files; `named.conf`, its `trust-anchors` and BIND's managed-keys database; `resolved.conf` and `/etc/dnssec-trust-anchors.d` | Whether each validating resolver trusts KSK-2024 (key tag 38696), the root zone's key since Oct. 11, 2026. A resolver that trusts only KSK-2017 (key tag 20326) can no longer validate the root zone (CRIT) |
| DNSSEC signing | BIND's key files (`K*.key`) and `dsset` files; `knot.conf`; `pdns.conf` | Each signed zone's algorithms: ECDSA P-384 (algorithm 14) is fine; P-256 (13), Ed25519 (15) and RSA below 3072 bits are WARN, with the steps for a planned algorithm rollover to P-384; SHA-1 algorithms are CRIT; ML-DSA-44 (algorithm 18) on its own is WARN. A warning in the verdict that post-quantum DNSSEC is still in testing |
| DNS over TLS and HTTPS | Unbound (`tls-service-key`, `tls-upstream`), BIND (`listen-on ... tls`, the `tls` statement), dnsdist, systemd-resolved (`DNSOverTLS`) | Whether encrypted DNS gets a hybrid key exchange: classical only on OpenSSL before 3.5 (WARN), BIND without TLS 1.3 (CRIT), and the system OpenSSL groups or OpenSSL's default otherwise |
| VPN and overlays | `/etc/wireguard`, `/etc/openvpn`, `/etc/swanctl`, `/etc/ipsec.conf`, `tailscale version`, the `netbird`, and `rosenpass` programs | See the two sections above; strongSwan older than 6.0 or IPsec proposals without ML-KEM (suggested: `ecp384-ke1_mlkem1024`). A required post-quantum preshared key (PPK, RFC 8784) is accepted as a fallback for older peers and listed as a limitation; an optional one gets a warning |
| Tor | `/etc/tor/torrc`, `tor --version`, `tor --library-versions` | Whether a relay offers the post-quantum TLS handshake (Tor 0.4.8.17 and later on OpenSSL 3.5 and later), and a warning on every Tor host about the X25519 circuit handshake and Ed25519 keys |
| GnuPG | `gpg --version`; `gpg --list-secret-keys` and `gpg --list-keys` (`--with-colons`, `--no-autostart`) for the account that runs the check | Whether this GnuPG can make a hybrid ML-KEM (Kyber) encryption subkey, and each of the account's keys judged one capability at a time. Classical strength: RSA-4096 and larger meet our recommendation for GPG (WARN: not quantum-resistant), RSA-3072 is acceptable (info), RSA-2048 should move to stronger parameters (WARN), RSA below 2048 bits and DSA are weak (CRIT), 256-bit curves such as Ed25519 and Curve25519 are WARN. Post-quantum encryption: a hybrid ML-KEM subkey in GnuPG's LibrePGP format or RFC 9980's, or WARN with the command to add one. Post-quantum signing: ML-DSA or SLH-DSA, reported on its own. Compatibility: LibrePGP and RFC 9980 subkeys are not interchangeable. An algorithm the tool does not know is reported, never counted as post-quantum; revoked and expired parts are skipped. Then how many public keys in the keyring can receive post-quantum encryption |

The assessment summary lists the commands to run, one per finding; `plan` prints only that list. A setting that turns post-quantum key exchange off although the software supports it is CRIT; software that is too old is WARN. Every check ends with the same notes on what no setting on the host changes:

- **Hybrid first:** prefer a post-quantum algorithm combined with a classical one over either alone, and a P-384 hybrid over a 256-bit one.
- **Classical keys:** no RSA or elliptic-curve key is quantum-resistant at any size; P-384 and RSA-3072 remain acceptable for classical certificates and signatures during the transition. P-384 is also our preferred classical component in a hybrid key exchange. 256-bit curves (P-256, X25519, Ed25519) and RSA-2048 are below that.
- **Browser calls and nearby sharing (WebRTC):** the browser makes its own DTLS certificate, usually ECDSA P-256, and its own key exchange.
- **Tor:** onion addresses are Ed25519 by protocol.
- **HTTPS certificates:** publicly trusted post-quantum web certificates are not yet generally available. Chrome plans post-quantum HTTPS through Merkle Tree Certificates rather than post-quantum X.509.
- **DNS:** DNSSEC signs answers and does not encrypt them; post-quantum DNSSEC (ML-DSA-44, algorithm 18) is in testing and the root zone is signed with RSA. The names a host looks up are protected only by DNS over TLS or HTTPS, with a hybrid group.
- **OpenSSL version:** post-quantum TLS needs OpenSSL 3.5 or later. Ubuntu 24.04 ships 3.0, so servers on it negotiate classical groups only, and so does Trisquel 12, which is based on it; no Trisquel release ships 3.5 yet. Ubuntu 26.04 LTS, Debian 13, Fedora 43, and RHEL 10.1 ship 3.5 with ML-KEM on by default; RHEL 9.7 ships 3.5 with ML-KEM in the PQ crypto-policy subpolicy. The tool names the upgrade for each of these from `/etc/os-release`.
- **Forgery risk:** RSA-4096 is stronger but still not quantum-resistant.

### What `apply ssh` changes

`apply ssh` writes one `KexAlgorithms` line to `/etc/ssh/sshd_config.d/00-psf-pq-kex.conf` and to `/etc/ssh/ssh_config.d/00-psf-pq-kex.conf`: the hybrid post-quantum algorithms this OpenSSH knows (`mlkem1024nistp384-sha384` first where present, then `mlkem768x25519-sha256` and `sntrup761x25519-sha512`, and the P-256 hybrid `mlkem768nistp256-sha256` last), then `ecdh-sha2-nistp384` and `ecdh-sha2-nistp521`, then every other algorithm already in use, in its order, so nothing is removed and old servers still connect. It keeps a copy of a file it replaces in `/var/lib/psf-security-patches/pq-readiness/`, runs `sshd -t` before reloading sshd (open sessions stay up), and undoes its change when `sshd -T` or `ssh -G` does not then put a post-quantum algorithm first. On a host where the strongest hybrid is already first it changes nothing. That happens when `sshd_config` has its own `KexAlgorithms` line before the `Include`: the tool then names the line to edit instead. A user's own `~/.ssh/config` still wins over the system file. `rollback` restores or removes what it wrote and reloads sshd. With `PSF_READ_ONLY=1`, both are refused. A `KexAlgorithms` line for every host in a user's `~/.ssh/config` still wins for that user; `check` lists any. On a Mac, or for one user without root, use [`ssh-pq-kex-check.sh apply`](../openssh/README.md#ssh-pq-kex-check).

### Reports

With `--output jsonl`, `check`, `plan`, `apply ssh`, `rollback`, and `guidance` write records that [`psf-report.py`](../../automation/README.md) turns into a summary, plain text, Markdown, an HTML page, or a PDF. Each finding carries the change to make for it; the report also lists the changes in order, the transitional limitations (not counted as needing attention), what `apply ssh` did, and, when the report holds an earlier `check` of the same host, the findings fixed since. `guidance` becomes a report of its own, with the status Information only.

```bash
sudo system/post-quantum/pq-readiness.sh check --output jsonl > before.jsonl
python3 automation/psf-report.py --title "Post-quantum readiness report" --format pdf --out readiness.pdf before.jsonl
```

[![The post-quantum readiness report in a browser: a Review status, the run table, and warnings, each with the change to make under it in a code box](examples/screenshots/readiness-html-light.png)](examples/screenshots/readiness-html-light.png)

[Example reports](examples/README.md), in every format, from one web server checked, changed and checked again, with the guidance.

The tool reads configuration files directly. It runs `openssl`, `ssh`, `sshd`, `tor`, `gpg` and `swanctl` only to print versions and settings, and as root only when root owns them and every folder above them. `gpg` only lists the keys of the account that runs the check, starts no agent, and never generates, exports, changes, or uploads a key; `tests/gpg-policy-test.sh` checks the GnuPG findings against sample keys and, where `gpg` is installed, temporary keyrings. For a fuller SSH check, including macOS's `crypto.conf`, see [SSH post-quantum key exchange](../openssh/README.md#ssh-pq-kex-check).

### The guidance in force (Dec. 5, 2026)

| Who | What | Dates |
|---|---|---|
| NSA, PP-26-4956 (Dec. 2, 2026) | Six actions: inventory cryptography; TLS 1.3 with post-quantum settings; post-quantum CAs and roots of trust (RSA-3072 or P-384 roots now); replace certificates and re-sign code; update software and firmware and leave no classical default in place; triage and isolate what cannot be upgraded | Now |
| NSA, CNSA 2.0 | ML-KEM-1024, ML-DSA-87, LMS, or XMSS for code signing. We prefer stateless SLH-DSA for signing, which CNSA 2.0 leaves out ([guide, recommendation 17](GUIDE.md#17-choose-conservative-algorithms-where-keys-and-secrets-must-last)). The `X25519MLKEM768` hybrid that OpenSSL uses by default helps against "harvest now, decrypt later" but is not CNSA 2.0 | New National Security Systems from Jan. 1, 2027; others phased out by Dec. 31, 2030 |
| ONCD, NSA, CISA joint statement (Dec. 2, 2026) | AI findings affect "some cryptographic systems currently in use"; not an "immediate and widespread threat"; upgrade quickly | Now |
| Anthropic and OpenAI joint statement (Dec. 5, 2026) | Unreleased AI models found weaknesses "in the underlying mathematics" of some cryptography in use; NIST's post-quantum standards are not affected; no immediate threat. The algorithms are not named; The New York Times reported on Dec. 7, citing people with knowledge of the matter, that the weakness is in elliptic-curve cryptography | Their own systems move to post-quantum cryptography in the first half of 2027 |
| The New York Times (Dec. 9, 2026) | Citing people with knowledge of a Dec. 2 briefing: Anthropic's researchers priced the elliptic-curve attack at hundreds of millions to billions of dollars, within reach of national intelligence services; the labs warned that a foreign adversary was likely close behind | Treat elliptic-curve key exchange alone as exposed to such adversaries now |
| NIST IR 8547, final (Oct. 27, 2026) | RSA, ECDSA, EdDSA, DH, ECDH and MQV, at every key size, deprecated then disallowed. FIPS 203, 204, and 205 are final; FIPS 206 (FN-DSA) and HQC are drafts | Deprecated after 2030, disallowed after 2035 |
| Germany's BSI, TR-02102-1 (2026-01) | Hybrids recommended; classical key agreement alone no longer recommended, classical signatures alone later | Dec. 31, 2031 (key agreement), Dec. 31, 2035 (signatures) |
| France's ANSSI | Hybrids strongly recommended for protection meant to last beyond 2030 | Now |
| Apple (Dec. 10, 2026) | Certificate authorities in Apple's program may not sign subscriber certificates with P-256 keys from Jan. 15, 2027, and Apple plans to distrust P-256 certificate authority keys from March 15, 2027 | Jan. 15 and March 15, 2027 |
| Microsoft | Edge plans to distrust P-256 certificate authority keys by March 15, 2027 (Dec. 4, 2026); Windows removes trust in P-256 roots on Feb. 23, 2027 | Feb. 23 and March 15, 2027 |
| Chrome and Mozilla (Dec. 3, 2026) | Chrome plans to distrust ECDSA P-256 certificate authority keys in chains ending at roots in the Chrome Root Store (full-page warning); Firefox prefers P-384 when a hybrid is unavailable | March 15, 2027 |
| ISO/IEC 18033-2 Amd 2 (June 2026), BSI, ANSSI | FrodoKEM standardized as the conservative alternative to ML-KEM; BSI advises against Classic McEliece in new developments (Oct. 1, 2026; no practical attack on the parameters it recommends; existing hybrids keep classical security). Rosenpass uses it for its static keys: `check` notes this where Rosenpass is installed | Now |
| CISA product categories (Jan. 23, 2026) | Where post-quantum products are widely available ("cloud," web browsers and servers, endpoint security, networking), buy only those | Now |
| Executive Order 14412 and OMB M-26-15 (June 2026) | Federal high-value and high-impact systems: post-quantum key establishment, then signatures. FAR rule for contractors; CISA's cryptographic bill of materials | Dec. 31, 2030 and Dec. 31, 2031; FAR proposal due Dec. 19, 2026; CBOM due March 19, 2027 |

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/system/post-quantum/pq-readiness.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/system/post-quantum/pq-readiness.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less pq-readiness.sh
   chmod +x pq-readiness.sh
   ```

3. Check this host.

   ```bash
   ./pq-readiness.sh check
   ```

### Commands

| Command | What it does |
|---|---|
| `check [--tls HOST:PORT] [--age FILE]` | Read-only: findings, why they matter, the commands to run. `--tls` connects once to each address you name and reports the TLS 1.3 group it negotiated (needs OpenSSL 3.5 or later on this host). `--age` reports the recipient types of each age file you name, without decrypting it |
| `plan` | Read-only: only the commands |
| `guidance` | The guidance in force, our approach to it, and sources |
| `apply ssh` | **Changes the host (root).** Put post-quantum SSH key exchange first (root; --dry-run to preview) |
| `rollback` | **Changes the host (root).** Undo apply ssh (root; --dry-run to preview) |
| `version` | Prints the script version |

### How to read the result

Exit codes: 0 no configuration changes recommended, 1 configuration changes recommended, 2 could not check or a change failed. A transitional limitation (WireGuard, Tor, the X25519 hybrids browsers and older OpenSSH need) is listed in the assessment summary and does not change the exit code on its own.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host. Commands that change the host take `--dry-run` first: run it, read what it would do, then run the command.

Sources: [NSA press release](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/); [NSA advisory PP-26-4956](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF); [ONCD, NSA, and CISA joint statement](https://www.whitehouse.gov/wp-content/uploads/2026/12/Encryption-Statement.pdf); [Chrome on P-256 certificate authorities](https://blog.google/security/keeping-https-connections-safe-in-chrome/); [Mozilla's post-quantum transition](https://blog.mozilla.org/en/mozilla/post-quantum-transition/); [FrodoKEM security considerations](https://datatracker.ietf.org/doc/draft-longa-cfrg-frodokem-security-considerations/); [Anthropic and OpenAI joint statement](https://openai.com/index/joint-statement-recent-advances-cryptography/); [The New York Times' report](https://www.nytimes.com/2026/12/07/us/politics/nsa-encryption-ai.html); [The New York Times on the Dec. 2 briefing](https://www.nytimes.com/2026/12/09/us/anthropic-ai-encryption-internet-security.html); [BSI's notes on Classic McEliece](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.pdf?__blob=publicationFile&v=2); [BSI's press release on Classic McEliece (German)](https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/Classic-McEliece_261001.html); [the guide on consumer VPN services](GUIDE.md#current-limitations-and-transitional-configurations); [OpenVPN Access Server: post-quantum key exchange](https://openvpn.net/as-docs/v3/tutorials/tutorial--post-quantum-cryptography/); [NSA Post-Quantum Cryptography Resource Hub](https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/); [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final); [CISA product categories](https://www.cisa.gov/resources-tools/resources/product-categories-technologies-use-post-quantum-cryptography-standards); [OMB M-26-15](https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf); [OpenSSL 3.5 release notes](https://openssl-library.org/news/openssl-3.5-notes); [OpenSSH post-quantum](https://www.openssh.com/pq.html); [Tor: post-quantum cryptography in Tor's TLS layer](https://forum.torproject.org/t/tor-relays-post-quantum-cryptography-in-tors-tls-layer-help-needed/21288); [Chrome: quantum-safe HTTPS](https://security.googleblog.com/2026/02/cultivating-robust-and-efficient.html); [strongSwan 6.0](https://strongswan.org/blog/2024/12/03/strongswan-6.0.0-released.html); [BSI on post-quantum cryptography](https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Informationen-und-Empfehlungen/Quantentechnologien-und-Post-Quanten-Kryptografie/quantentechnologien-und-post-quanten-kryptografie.html); [BSI TR-02102-1 2026-01](https://postquantum.com/security-pqc/bsi-tr-02102-cryptographic-guideline-update/); [ANSSI on post-quantum cryptography](https://cyber.gouv.fr/en/technological-and-cybersecurity-challenges/post-quantum-cryptography/); [Tailscale 1.106 post-quantum key exchange](https://tailscale.com/blog/pqc-key-exchange); [NetBird's post-quantum key exchange](https://netbird.io/knowledge-hub/post-quantum-key-exchange-ml-kem); [NetBird's Rosenpass deprecation](https://docs.netbird.io/client/post-quantum-cryptography); [Rosenpass](https://rosenpass.eu); [WireGuard's post-quantum options (Dec. 2, 2026)](https://letsdatascience.com/news/wireguard-project-outlines-post-quantum-options-and-wireguar-3f1b046b); [OpenVPN post-quantum guide](https://openvpn.net/as-docs/v3/tutorials/tutorial--post-quantum-cryptography/); [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996); [RFC 7465](https://www.rfc-editor.org/rfc/rfc7465); [Cryptography Incident Review Group statement on Anthropic's lattice results (Nov. 30, 2026)](https://cirg.org/statements/1/); [EFF on Certbot and P-384 (Dec. 4, 2026)](https://www.eff.org/deeplinks/2026/12/how-eff-and-certbot-are-working-protect-websites); [IANA: root trust anchors and rollovers](https://www.iana.org/dnssec/files); [Cloudflare on the KSK-2024 rollover](https://blog.cloudflare.com/root-ksk-2024-rollover/); [RFC 9904](https://www.rfc-editor.org/rfc/rfc9904.html); [RFC 9905](https://www.rfc-editor.org/rfc/rfc9905.html); [Cloudflare: post-quantum DNSSEC in 1.1.1.1](https://blog.cloudflare.com/post-quantum-dnssec-1111/); [Certbot 5.11.0 change log](https://github.com/certbot/certbot/blob/main/certbot/CHANGELOG.md).

<!-- rhsa:begin (generated by packaging/rhsa/rhsa.py from Red Hat's advisory list: edit placement.json or the data, not this block) -->
## Red Hat advisories

Red Hat's advisory list (security advisories released 2025-12-01 to 2026-12-24) names the CVEs below. A Red Hat build is judged by its RPM release, not by the upstream version number, because Red Hat backports fixes: the advisory names the release that fixes it. A CVE with no advisory in the list has none for that period, which is not the same as not affected. The current state is on [Red Hat's CVE database](https://access.redhat.com/security/security-updates/#/cve).

The readiness tool flags CVE-2026-2673 only when a TLS server's group list uses the DEFAULT keyword; these are Red Hat's fixed OpenSSL packages.

| Advisory | Released | Severity | Package and stream | CVEs on this page |
|---|---|---|---|---|
| [RHSA-2026:7261](https://access.redhat.com/errata/RHSA-2026:7261) | 2026-04-09 | Important | `openssl-3.5.6-0.1.hum1` (Hummingbird) | CVE-2026-2673 |
| [RHSA-2026:19066](https://access.redhat.com/errata/RHSA-2026:19066) | 2026-05-19 | Moderate | `openssl-3.5.5-2.el10_2` (RHEL 10.2) | CVE-2026-2673 |
| [RHSA-2026:22312](https://access.redhat.com/errata/RHSA-2026:22312) | 2026-06-01 | Moderate | `openssl-3.5.5-3.el9_8` (RHEL 9.8) | CVE-2026-2673 |
| [RHSA-2026:27201](https://access.redhat.com/errata/RHSA-2026:27201) | 2026-06-22 | Important |  | CVE-2026-2673 |
| [RHSA-2026:39189](https://access.redhat.com/errata/RHSA-2026:39189) | 2026-07-14 | Important |  | CVE-2026-2673 |
| [RHSA-2026:43402](https://access.redhat.com/errata/RHSA-2026:43402) | 2026-07-22 | Important |  | CVE-2026-2673 |
| [RHSA-2026:82304](https://access.redhat.com/errata/RHSA-2026:82304) | 2026-10-13 | Important | `cert-manager/jetstack-cert-manager-rhel9` (container image); `cert-manager/jetstack-cert-manager-acmesolver-rhel9` (container image) | CVE-2026-2673 |
| [RHSA-2026:82322](https://access.redhat.com/errata/RHSA-2026:82322) | 2026-10-13 | Important | `cert-manager/cert-manager-operator-rhel9` (container image) | CVE-2026-2673 |
| [RHSA-2026:82347](https://access.redhat.com/errata/RHSA-2026:82347) | 2026-10-13 | Important | `cert-manager/jetstack-cert-manager-rhel9` (container image); `cert-manager/jetstack-cert-manager-acmesolver-rhel9` (container image) | CVE-2026-2673 |
| [RHSA-2026:82354](https://access.redhat.com/errata/RHSA-2026:82354) | 2026-10-13 | Important | `cert-manager/cert-manager-istio-csr-rhel9` (container image) | CVE-2026-2673 |
| [RHSA-2026:82372](https://access.redhat.com/errata/RHSA-2026:82372) | 2026-10-13 | Important | `cert-manager/cert-manager-operator-rhel9` (container image) | CVE-2026-2673 |
| [RHSA-2026:82857](https://access.redhat.com/errata/RHSA-2026:82857) | 2026-10-14 | Important | `cert-manager/cert-manager-operator-bundle` (container image) | CVE-2026-2673 |
| [RHSA-2026:82888](https://access.redhat.com/errata/RHSA-2026:82888) | 2026-10-14 | Important | `cert-manager/cert-manager-operator-bundle` (container image) | CVE-2026-2673 |

<!-- rhsa:end -->

---

## ⚠️ Important notice

We test these scripts and use them on our production systems, but they may require adaptation for other environments. Review the source code before running a script, test changes outside production where possible, and maintain current backups. This software is provided without warranty.

## 🏛️ Support PrivacySafe Foundation

[PrivacySafe Foundation](https://privacysafe.foundation) is a 501(c)(3) nonprofit public charity supporting Free/Libre and Open Source Software (FLOSS), cybersecurity education, decentralized technology, documentation, standards work, and public-interest privacy and security research.

Security work continues long after a vulnerability is disclosed. If this repository has helped you protect your users, please support our work:

* **[Donate directly to the Foundation](https://privacysafe.foundation)**
* [Open Collective](https://opencollective.com/privacysafe)
* [Ko-fi](https://ko-fi.com/R6R1194HN7)
* [Liberapay](https://liberapay.com/PrivacySafe/donate)

The Foundation website accepts donations by card, PayPal, Venmo, cryptocurrency, check, and other methods. Donations may be tax-deductible in the U.S. Federal EIN: 41-5237617.

## 🤝 Contributing

If you find a bug or have a mitigation to contribute, please fork the repository and submit a focused pull request.

⚠️ **Do not report unpatched vulnerabilities in a public issue.** Follow our [security policy](../../SECURITY.md) instead. Never send sensitive information through ordinary direct messages or unencrypted email.

- **Contribution terms:** [`CONTRIBUTING.md`](../../CONTRIBUTING.md)
- **Code of Conduct:** [`CODE_OF_CONDUCT.md`](../../CODE_OF_CONDUCT.md)
- **AI Contribution Policy:** [`AI_POLICY.md`](../../AI_POLICY.md)
- **Security and vulnerability reporting:** [`SECURITY.md`](../../SECURITY.md)

## 🔐 More from PrivacySafe

* **[PrivacySafe](https://privacysafe.app):** Privacy-by-design software for home, teams, and organizations. Sign up free, no phone number required.
* **[Bits On Tape](https://bitsontape.com):** Our newsletter covering cybersecurity, privacy, FLOSS, AI, and digital culture.
* **[Ivy Cyber](https://ivycyber.com):** Hosting, enterprise deployment, training, and technical support, including help hardening your own infrastructure.

## ⚖️ License

<a href="https://creativecommons.org/publicdomain/zero/1.0/" rel="nofollow"><img src="https://licensebuttons.net/p/zero/1.0/88x31.png" alt="CC0" /></a>

Security patches belong to everyone. To the extent possible under law, <a href="https://ivycyber.com" rel="nofollow">Ivy Cyber LLC</a> has waived all copyright and related or neighboring rights to this repository, including its scripts and documentation, under the <a href="https://creativecommons.org/publicdomain/zero/1.0/" rel="nofollow">Creative Commons CC0 1.0 Universal Public Domain Dedication</a> (`CC0-1.0`). Feel free to copy, remix, and share. If you'd like to give back, please [donate to PrivacySafe Foundation](https://privacysafe.foundation) 501c3 nonprofit.

See [`NOTICE`](../../NOTICE) and [`LICENSE`](../../LICENSE). Third-party components retain their original copyrights and licenses.

CC0 does not waive trademark or patent rights. PrivacySafe® and 3NWeb® are registered trademarks. PrivacySafe Foundation™ and Ivy Cyber™ are pending trademarks. This dedication does not grant permission to use these marks in a manner that suggests sponsorship, endorsement, affiliation, or origin.
