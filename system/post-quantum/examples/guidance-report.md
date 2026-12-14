# Post-quantum guidance

**Status: Information only.** 1 run on 1 host: `web1.example`. Generated 2026-12-06 06:01 UTC by `psf-report.py` 1.1.3.

## Runs

| Host | Tool | Command | Result | Crit | Warn | Applies here | Time |
|---|---|---|---|---:|---:|---|---:|
| `web1.example` | [pq-readiness](https://privacysafe.app/docs/security-patches/system/post-quantum/) 1.10.24 | guidance | clean | 0 | 0 | unknown | 0.68s |

## Needs attention

Nothing. These runs printed information only; it is under Details.


## Details

### guidance: pq-readiness 1.10.24 on `web1.example`

Started 2026-12-06T06:00:08Z; result clean (exit 0).

- `pq-readiness.sh` 1.10.24 (2026-12-12) - guidance on `web1.example` at 2026-12-06`T06:00:08Z`
- Post-quantum readiness

**Our approach to NSA guidance**

- The NSA is in the business of breaking encryption, including yours. Its history of deliberately weakening cryptographic standards, stockpiling vulnerabilities, and undermining the security of digital communications is well-documented. It worked to weaken the Dual\_EC\_DRBG random number generator, which NIST withdrew in 2014 after documents leaked by Edward Snowden described the NSA's Bullrun program. It developed EternalBlue from a flaw in Windows file sharing (SMBv1) and kept the flaw from Microsoft for more than five years, disclosing it only after learning that the exploit had been stolen. After the Shadow Brokers published it in April 2017, WannaCry used it to infect more than 230,000 computers in more than 150 countries, and NotPetya followed.
- Microsoft's president compared the loss to "the U.S. military having some of its Tomahawk missiles stolen". That is precisely why we take its warnings about quantum-vulnerable cryptography seriously. The NSA devotes considerable resources to cryptanalysis and may know about weaknesses in widely deployed cryptography long before the public learns of them. On Dec. 3, 2026, The New York Times reported, citing people familiar with the matter, that the NSA had recently asked OpenAI and Anthropic to pause their cryptography research and restrict further work to a small team coordinating closely with the agency.
- Its record with public standards goes further. Juniper put Dual\_EC\_DRBG into its firewalls and VPNs in 2008 to meet what it later called a "customer requirement", with a value of its own whose origin it has never explained; in 2012 attackers swapped in their own value, which let them decrypt VPN traffic. Asked by Congress, the NSA said it had written a "lessons learned" report on Dual\_EC and Juniper, never handed it over, and later said it could not find it. On Dec. 2, 2026 the NSA told the operators of National Security Systems to move immediately, while its joint statement with ONCD and CISA the same day told the public there was no "immediate and widespread threat": an urgent call for one audience, reassurance for the other. Advice that comes as an approved list, not as a plain statement of what is weak, protects the people who must follow it and leaves everyone else to read between the lines.
- We treat the NSA's recommendations as warnings, not assurances of security. We do not endorse them uncritically. This tool never relies on a single algorithm: a properly constructed hybrid can preserve the confidentiality of session keys even if one component is compromised, whereas CNSA 2.0 ultimately calls for ML-KEM on its own. It weighs the NSA's guidance against Germany's BSI, France's ANSSI, NIST's public standards process and FLOSS implementations, and it prefers P-384 for its greater classical security margin, not because the NSA endorses it. The NIST P-curves were generated from seeds the NSA supplied without explanation. Their generation was reconstructed in October 2026, which makes a backdoor less plausible, but the selection of the P-256 and P-384 base points remains unexplained. P-384 key exchange therefore belongs inside a hybrid, not on its own.
- Sources for this section:
- `https://www.nist.gov/node/395286`
- `https://csrc.nist.gov/projects/random-bit-generation/rbg-archive/nist-sp-800-90-historical-information`
- `https://www.adn.com/nation-world/2017/05/16/nsa-officials-worried-about-the-day-its-potent-hacking-tool-would-get-loose-then-it-did/`
- `https://thenextweb.com/news/nsa-knew-about-the-vulnerability-exploited-by-notpetya-for-over-5-years`
- `https://www.npr.org/sections/thetwo-way/2017/05/15/528439968/wannacry-ransomware-microsoft-calls-out-nsa-for-stockpiling-vulnerabilities`
- `https://www.anthropic.com/news/ecdsa-curve-origins`
- `https://www.reuters.com/world/us/spy-agency-ducks-questions-about-back-doors-tech-products-2020-10-28/`
- `https://www.wyden.senate.gov/news/press-releases/wyden-lee-booker-and-13-house-members-question-juniper-networks-over-secret-government-backdoors`
- `https://soghoian.net/blog/internet-needs-new-locks/`
- `https://www.fsf.org/blogs/community/2026-dont-panic-cryptography-machine-learning-and-software-freedom`

**NSA: "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956, Dec. 2, 2026)**

- For owners, operators and vendors of National Security Systems; a good order of work for anyone.
- 1. Inventory where cryptography is used: TLS, IPsec, SSH, PKI and certificates, code signing, Wi-Fi and identity credentials. Flag DSA, elliptic curves other than P-384 or P-521, EdDSA, deprecated Diffie-Hellman groups and pairing-based cryptography. Fix internet-facing, long-lived-data and widely depended-on systems first.
- 2. Move TLS services to TLS 1.3 with approved settings; enable post-quantum key exchange where available (RFC 10024 hybrids: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024). Where TLS 1.3 is impossible, TLS 1.2 with CNSA 1.0 algorithms.
- 3. Stand up post-quantum certificate authorities and roots of trust. Roots: RSA-3072 or P-384 now.
- 4. Replace or reconfigure certificates, PKI and code signing; re-sign software and firmware; remove old trust anchors. NSA's FAQ prefers a parallel PKI to composite certificates.
- 5. Update software and firmware to enable post-quantum cryptography, test, then configure only the approved profile: "Do not leave non-PQC defaults in place."
- 6. Triage what cannot be upgraded: a mitigation plan per system, segmentation, and live traffic detection for weak, legacy cryptography still in use.
- Press release: also prioritize quantum-resistant firmware signatures and hardware roots of trust when buying (they "may be difficult to update" later), and specify CNSA 2.0 in acquisitions.

**CNSA 2.0 (NSA; FAQ updated October 2026)**

- Key establishment ML-KEM-1024; signatures ML-DSA-87; software and firmware signing LMS or XMSS.
- Where we differ: LMS and XMSS are stateful. The signer must never use a one-time key twice, and a restored backup, a cloned signing server or a badly timed crash can do exactly that, after which signatures can be forged (NIST SP 800-208 allows them only with the state kept in hardware). SLH-DSA (FIPS 205) is stateless and rests only on hash functions; its signatures are larger and slower, which matters little for software and firmware. The NSA left it off CNSA 2.0. We prefer SLH-DSA for long-lived signing keys, LMS, or XMSS only where a hardware security module keeps the state, and ML-DSA-87 where signature size or speed rules SLH-DSA out.
- Jan. 1, 2027: new National Security System acquisitions must support CNSA 2.0.
- Dec. 31, 2030: equipment that cannot support it is phased out, absent an exception.
- The X25519MLKEM768 hybrid that OpenSSL, Go and Java use by default is a real gain against harvest-now-decrypt-later, but it is not CNSA 2.0 (CNSA 2.0 wants ML-KEM-1024).

**ONCD, NSA, and CISA joint statement (Dec. 2, 2026)**

- AI companies disclosed findings that "impact the security of some cryptographic systems currently in use". The agencies' assessment: no "immediate and widespread threat". The ask: upgrade digital infrastructure quickly, building on Executive Order 14412. On Dec. 2, Amazon, Anthropic, Apple, Cloudflare, Google, Meta, Microsoft, OpenAI, and Oracle backed moving to the NIST post-quantum standards.

**Anthropic and OpenAI joint statement (Dec. 5, 2026)**

- Unreleased AI models at both companies found weaknesses in some of the cryptography that protects the internet. The weaknesses "are in the underlying mathematics and have always existed"; they do not affect NIST's post-quantum standards and are not an immediate threat to the public. The algorithms are not named. On Dec. 7 The New York Times, citing people with knowledge of the matter, reported that the weakness is in elliptic-curve cryptography (found by Anthropic in October, largely replicated by OpenAI in November), without saying which curves. Both companies are moving their own systems to post-quantum cryptography in the first half of 2027.
- On Dec. 9 The New York Times, citing five people with knowledge of a Dec. 2 briefing, reported that Anthropic's researchers priced the attack at hundreds of millions to billions of dollars, and that the labs warned a well-resourced foreign adversary was likely close behind. That is within reach of national intelligence services, the parties best placed to record traffic now: if the estimate holds, "harvest now, decrypt later" applies to elliptic-curve key exchange before any quantum computer exists. A hybrid with ML-KEM stays protected while ML-KEM holds. The NSA has briefed banks and critical infrastructure in classified sessions; Anthropic has barred its users from developing "novel or improved methods to break widely used cryptography". The NSA says it is collaborating with the labs and denies that its conditions delay their work; Senator Ron Wyden objected that "security through obscurity never works".
- Source: `https://www.nytimes.com/2026/12/09/us/anthropic-ai-encryption-internet-security.html`

**Anthropic's lattice papers and the CIRG statement (Nov. 30, 2026)**

- Anthropic published four papers on lattice cryptography. One gives a quantum algorithm, faster than known methods as sizes grow, for some of the module-lattice problems behind ML-KEM and ML-DSA; it applies only at sizes far beyond those in use. Anthropic: "For real-world key sizes, the method is still dramatically slower than the methods that already exist", and ML-KEM and ML-DSA remain "two of the strongest public key algorithms available", though the result is "a limited signal that weaknesses in structured lattices could be found in the future". The Cryptography Incident Review Group found that the estimated computational requirements make the attack impractical, and recommends continuing the transition, choosing the highest security level each application supports, hybrids that combine schemes with different mathematical foundations, and systems agile enough to replace schemes quickly.
- Here: ML-KEM-1024 (SecP384r1MLKEM1024, mlkem1024nistp384-sha384) is the highest available level.
- ML-KEM, ML-DSA, and sntrup761 are all lattice-based, so in a hybrid the classical half is the part with a different foundation; for signatures, hash-based schemes (SLH-DSA, LMS, XMSS) rest on different mathematics.

**Conservative choices: margin, not a known break**

- No published attack breaks ML-KEM or ML-DSA at the sizes in use. But both rest on structured lattices, and replacing cryptography is slow and costly, so where a secret must last for decades a larger margin is cheap insurance against a second forced migration.
- Key establishment: FrodoKEM, an unstructured-lattice KEM, is the conservative alternative to ML-KEM.
- ISO standardized it in June 2026 (ISO/IEC 18033-2 Amendment 2, with ML-KEM and Classic McEliece), an effort Germany's BSI started; BSI recommends it, and France's ANSSI calls it a valid, conservative option for high-security applications. Its public keys are about 14 times larger and it is slower, so it suits backups, links between offices and file encryption, where both ends are yours and connections are few. No browser supports it, and standard OpenSSH and OpenSSL do not offer it; liboqs and the oqs-provider do. Classic McEliece: on Oct. 1, 2026 BSI advised against it in new developments, after three research groups estimated key recovery below its claimed level for every parameter set. BSI: no practical attack on the parameters it recommends; a hybrid still gives at least classical security; ML-KEM and FrodoKEM are not affected and preferred; HQC is not affected and will be recommended once standard; its guideline revision is due early 2027.
- Rosenpass uses it for the static keys that authenticate peers (Kyber-512 protects confidentiality), so Rosenpass still protects recorded traffic; follow its releases for new parameters.
- Signatures: SLH-DSA (see CNSA 2.0 above).
- Sources: `https://datatracker.ietf.org/doc/draft-longa-cfrg-frodokem-security-considerations/`
- `https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.pdf`
- `https://www.bsi.bund.de/DE/Service-Navi/Presse/Alle-Meldungen-News/Meldungen/2026/Classic-McEliece_261001.html`
- `https://datatracker.ietf.org/meeting/122/materials/slides-122-cfrg-frodokem-01`

**Chrome and Firefox: ECDSA P-256 in the web PKI (Dec. 3 and 11, 2026)**

- From March 15, 2027, 00:00 UTC, Chrome intends to stop trusting certificate authority keys on ECDSA P-256 (secp256r1) in chains that end at a root in the Chrome Root Store: a site whose certificate chains to such a CA gets a full-page warning. Chrome's Dec. 11 clarification exempts locally trusted private CAs. Only CA keys count, not the site's own key, and CAs on P-384 or RSA are unaffected. A 90-day certificate issued from a P-256 CA on or after Dec. 15, 2026 stops working before it expires. 'check' reads the chains in your TLS configuration and flags any CA on P-256, and reports a chain that does not lead to a root in this system's trust store as a likely private CA. Chrome also asks sites to move their own keys off P-256. Mozilla prefers X25519MLKEM768 for key exchange and P-384 when a hybrid is not available, and is weighing interim steps away from P-256 in the web PKI.
- Sources: `https://blog.google/security/keeping-https-connections-safe-in-chrome/`
- `https://blog.mozilla.org/en/mozilla/post-quantum-transition/`

**NIST**

- FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA: final (August 2024).
- FIPS 206 FN-DSA (Falcon): still a draft. HQC: chosen in 2025 as a backup to ML-KEM; draft standard.
- IR 8547 final (Oct. 27, 2026): every quantum-vulnerable signature and key-establishment algorithm (RSA, ECDSA, EdDSA, DH, ECDH, MQV), at every key size including RSA-3072, P-256 and Ed25519, is deprecated after 2030 and disallowed after 2035. ML-KEM-768 is the general default; hybrid key exchange has a FIPS 140 path.

**CISA and the White House**

- CISA, "Product Categories for Technologies That Use Post-Quantum Cryptography Standards" (Jan. 23, 2026): in categories where post-quantum products are widely available (cloud services, web browsers and servers, endpoint security, networking), buy only post-quantum capable products. Updated as more products qualify.
- Executive Order 14412 (June 22, 2026) and OMB M-26-15: federal high-value and high-impact systems need post-quantum key establishment by Dec. 31, 2030 and post-quantum signatures by Dec. 31, 2031; a FAR rule proposing that contractors meet NIST FIPS by Dec. 31, 2030 is due Dec. 19, 2026; CISA's minimum elements for a cryptographic bill of materials are due March 19, 2027.
- NSPM-19 (Dec. 11, 2026) does not address cryptography but sets deadlines for federal civilian agencies that begin with the same inventory: internet-facing systems listed by Jan. 10, 2027, risk assessments by March 11, 2027, vulnerability analysis of the remaining systems by June 9, 2027, and end-of-life systems replaced by Dec. 11, 2027.

**Hybrid, post-quantum only, and classical**

- Hybrid key exchange combines ML-KEM with a classical exchange (X25519MLKEM768, SecP384r1MLKEM1024, mlkem768x25519-sha256): an attacker must break both. OpenSSL 3.5, OpenSSH 10, and current browsers use hybrids by default. Germany's BSI (TR-02102-1, 2026-01) recommends hybrids and no longer recommends classical key agreement alone after Dec. 31, 2031 (classical signatures alone after 2035).
- France's ANSSI strongly recommends hybrids for protection meant to last beyond 2030.
- The NSA does not require hybrids (except in IKEv2), and CNSA 2.0's end point is ML-KEM-1024 on its own; this tool parts from the NSA there, so no single algorithm is ever the only protection.
- No RSA or elliptic-curve key is quantum-resistant at any size. P-384 and RSA-3072 are acceptable during the transition for certificates and signatures and as the classical half of a hybrid. Key exchange with P-384 alone is still open to "harvest now, decrypt later".
- 256-bit curves (P-256, X25519, Ed25519) give about 128-bit classical strength, P-384 about 192-bit. (CNSA allows only P-384 and P-521, and the NSA's advisory flags every other curve, but the reason here is strength.) The order this tool suggests:
- TLS:       SecP384r1MLKEM1024, then X25519MLKEM768 (the only hybrid browsers support), then classical P-384; classical X25519 only last, if old clients need it
- SSH:       mlkem1024nistp384-sha384 where OpenSSH has it (RHEL 10.2 and later), else mlkem768x25519-sha256; classical fallback ecdh-sha2-nistp384 ahead of curve25519-sha256
- P-384 is favored over X25519 at every level. The one exception is a hybrid ahead of a classical algorithm: X25519MLKEM768 before classical P-384, since a browser offered P-384 instead would get no post-quantum protection at all.
- IPsec:     ecp384-ke1\_mlkem1024
- WireGuard: X25519 only, so a PresharedKey on every peer
- Keys:      ECDSA P-384 (or RSA-3072 and up) for certificates and host keys, ML-DSA-87 where accepted

**Not post-quantum yet, and old cryptography to remove**

- WireGuard: X25519 only. Its developer points to the 256-bit PresharedKey and is investigating a version 2. Rosenpass refreshes the PresharedKey with a post-quantum key exchange; Tailscale 1.106 (Dec. 3, 2026) adds a hybrid ML-KEM-768 handshake between 1.106 devices; NetBird is adding ML-KEM.
- Tor: the circuit handshake (ntor v3) is X25519 and onion and relay keys are Ed25519; only the TLS link between relays gets ML-KEM (Tor 0.4.8.17 on OpenSSL 3.5).
- OpenVPN: post-quantum on its TLS control channel with OpenSSL 3.5 on both ends (tls-groups); OpenVPN Connect supports it from 3.9.0 (macOS), 3.7.2 (Android) and 3.7.4 (iOS); OpenVPN 3 Linux negotiates X25519MLKEM768 but not the P-384 hybrid; OpenVPN 2 clients need tls-groups in the profile. tls-crypt-v2 hides the handshake under a static key.
- Consumer VPN services: every VPN depends on an enormous amount of trust because it becomes an intermediary for your network traffic. We do not recommend any "free" VPN services, as they are likely untrustworthy and may collect data and logs as part of their business model. We recommend Obscura for the best combination of practical privacy features. Obscura splits trust (it sees who you are, Mullvad as the exit sees the traffic, neither sees both); its client is FLOSS and was audited by Cure53 in 2025, and accounts need no email and can be paid for anonymously with Monero. Gap: its WireGuard tunnel to Mullvad has no preshared key, so that tunnel is X25519 only. For traffic that must stay secret for years, use the Mullvad app directly, which derives WireGuard's preshared key from ML-KEM-1024 and HQC-256 by default on all platforms (Mullvad's wgephemeralpeer, for static configurations, still defaults to Classic McEliece with ML-KEM-1024), or another VPN service such as IVPN, which describes Kyber-1024 with Classic McEliece.
- We do not recommend ExpressVPN: its ML-KEM protection may be sound, but it made Daniel Gericke, a Project Raven veteran, its chief technology officer and kept him after his 2021 deferred prosecution agreement with the U.S. Department of Justice over hacking services for the UAE.
- Messaging: Messaging apps offer a variety of features beyond just sending and storing data. For this reason, it is very unlikely any messaging app meets post-quantum readiness. Signal is widely recommended by guides focusing on practical privacy. It protects recorded messages with post-quantum key exchange; its authentication stays classical. Its service is centralized and only partly published, so only Signal can verify what its servers run.
- Other messengers: iMessage uses post-quantum PQ3, but only between Apple devices, its code is closed, and iCloud Backup keeps a copy of its key that Apple can read unless Advanced Data Protection is on; Meta has published no post-quantum key exchange for WhatsApp (only testing it) or Messenger, nor has Google for Google Messages; Telegram's ordinary chats are not end-to-end encrypted. No key exchange protects a compromised phone or hides who talks to whom.
- PrivacySafe Suite: the apps at `download.privacysafe.app` are not yet post-quantum ready: messages and files shared in Chat and Inbox rely on X25519. Treasure, Storage, and app data are quantum-resistant: they are encrypted with XSalsa20-Poly1305 under keys chained from your password through scrypt, with no public-key step. PrivacySafe Locker `(privacysafe.locker,` releasing Dec. 18, 2026) encrypts each Locker with a random 256-bit AES-256-GCM key that never passes through public-key cryptography, and its servers offer TLS 1.3 with SecP384r1MLKEM1024 first, then X25519MLKEM768, then P-384.
- Remove: TLS 1.0 and 1.1 (RFC 8996), SSLv3, RC4 (RFC 7465), 3DES and DES, export and NULL suites, MD5 and SHA-1 in MACs and signatures (ssh-rsa), CBC ciphers in SSH, SHA-1 Diffie-Hellman groups, Diffie-Hellman below 2048 bits, DSA keys, RSA below 3072 bits, curves other than P-256, P-384, P-521.

**DNS: DNSSEC and encrypted DNS**

- DNSSEC signs answers; it does not encrypt queries, so "harvest now, decrypt later" does not apply to it. A forged signature needs a quantum computer at the time of the attack.
- Root key: on Oct. 11, 2026 KSK-2024 (key tag 38696) replaced KSK-2017 (20326) as the key that signs the root zone's keys. A validating resolver must trust KSK-2024. KSK-2017 is to be published as revoked on Jan. 11, 2027 (IANA). systemd-resolved does not update trust anchors on its own; BIND 9.18.32 and later include KSK-2024 in their built-in keys.
- Signing algorithms: RFC 9904 (November 2025) moved the recommendations to the IANA registries.
- RFC 9905 forbids SHA-1 for signing (RSASHA1, algorithm 5; RSASHA1-NSEC3-SHA1, 7) and SHA-1 DS records (digest type 1) for delegation. This tool suggests ECDSA P-384 (14) ahead of P-256 (13) and Ed25519 (15), for the same reason as everywhere else; an algorithm rollover is a planned, staged change, because a mistake makes a zone fail validation.
- Post-quantum: ML-DSA-44 has DNSSEC algorithm number 18, and 1.1.1.1 has validated it since Sept. 10, 2026; its use in DNSSEC is still an Internet-Draft. A signature is 2,420 bytes (P-256: 64), so answers fall back to TCP, and zones publish it alongside a classical algorithm.
- The root zone is RSA; ICANN proposed an algorithm rollover to ECDSA P-256, not post-quantum.
- Encrypted DNS: DNS over TLS or HTTPS is what hides queries, so it needs a hybrid group, as any other TLS service does.

**Bitcoin, Ethereum, Solana, and other cryptocurrencies (not checked by this tool)**

- All investments carry risk. This is not financial or investment advice.
- Bitcoin, Ethereum, Solana, and most other cryptocurrencies authorize transactions with elliptic-curve signatures, and none of the largest uses post-quantum signatures by default.
- Bitcoin proposals, none adopted: BIP 360 (P2MR, draft); a design by Antoine Poinsot and nine other authors (Dec. 7, 2026) built on SHRINCS hash-based signatures, with an optional P-521 path and a "Tripwire"; SHRINCS submitted as a draft BIP and Hashcover published as a smaller alternative (Dec. 10, 2026); BIP 361 (draft), which would freeze coins that are not migrated.
- Draft proposals with code are expected by the end of January 2027. Ethereum targets full post-quantum protection around 2029; Solana targets March 31, 2027 for post-quantum recovery keys. Monero published a post-quantum roadmap on Dec. 5, 2026. Avoid reusing addresses, keep recovery phrases offline, and treat "quantum-safe" products as unproven. FDIC insurance and SIPC protection do not cover cryptocurrency holdings.
- Sources: `https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki`
- `https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338`
- `https://github.com/SHRINCS/shrincs-bip/blob/main/SHRINCS.md`
- `https://hashcover.org/`
- `https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki`
- `https://ethereum.org/roadmap/security/quantum-resistance/`
- `https://solana.com/news/solana-is-going-post-quantum`
- `https://github.com/monero-project/research-lab/issues/167`

**What this means for a typical GNU/Linux server**

- Now: OpenSSL 3.5 or later (hybrid TLS by default), OpenSSH 9.0 or later with nothing dropping the post-quantum key exchange, no group or protocol setting that turns them off, WireGuard PresharedKeys, strongSwan proposals with ML-KEM. Run 'check' to see each on this host.
- Certificates: P-384 now. EFF and Certbot recommend P-384 at minimum, and Certbot is moving its default from P-256 to P-384; a certificate whose Certbot renewal file names P-256 or RSA keeps it.
- Later: post-quantum certificates for internal services (ML-DSA), then the web PKI when browsers support it; keep certificates short-lived and keys replaceable.
- Sources:
- `https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/`
- `https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF`
- `https://www.whitehouse.gov/wp-content/uploads/2026/12/Encryption-Statement.pdf`
- `https://openai.com/index/joint-statement-recent-advances-cryptography/`
- `https://www.nytimes.com/2026/12/07/us/politics/nsa-encryption-ai.html`
- `https://www.nytimes.com/2026/12/03/us/cybersecurity-encryption-ai-nsa.html`
- `https://www.nsa.gov/Cybersecurity/Post-Quantum-Cryptography-Resource-Hub/`
- `https://csrc.nist.gov/pubs/ir/8547/final`
- `https://cirg.org/statements/1/`
- `https://www.eff.org/deeplinks/2026/12/how-eff-and-certbot-are-working-protect-websites`
- `https://www.cisa.gov/resources-tools/resources/product-categories-technologies-use-post-quantum-cryptography-standards`
- `https://www.whitehouse.gov/wp-content/uploads/2026/06/M-26-15-Execution-of-the-Migration-to-Post-Quantum-Cryptography.pdf`
- `https://www.whitehouse.gov/presidential-actions/2026/12/national-security-presidential-memorandum-nspm-19/`
- `https://www.openssh.com/pq.html`
- `https://www.bsi.bund.de/EN/Themen/Unternehmen-und-Organisationen/Informationen-und-Empfehlungen/Quantentechnologien-und-Post-Quanten-Kryptografie/quantentechnologien-und-post-quanten-kryptografie.html`
- `https://cyber.gouv.fr/en/technological-and-cybersecurity-challenges/post-quantum-cryptography/`
- `https://tailscale.com/blog/pqc-key-exchange`
- `https://netbird.io/knowledge-hub/post-quantum-key-exchange-ml-kem`
- `https://openvpn.net/as-docs/v3/tutorials/tutorial--post-quantum-cryptography/`
- `https://www.rfc-editor.org/rfc/rfc8996`
- `https://csrc.nist.gov/projects/random-bit-generation/rbg-archive/nist-sp-800-90-historical-information`
- `https://www.schneier.com/essays/archives/2017/05/why_the_nsa_makes_us.html`
- `https://www.anthropic.com/news/ecdsa-curve-origins`
- `https://www.iana.org/dnssec/files`
- `https://blog.cloudflare.com/root-ksk-2024-rollover/`
- `https://www.rfc-editor.org/rfc/rfc9904.html`
- `https://www.rfc-editor.org/rfc/rfc9905.html`
- `https://blog.cloudflare.com/post-quantum-dnssec-1111/`
- `https://www.iana.org/news/2026/proposed-root-ksk-algorithm-rollover-consultation`
- This summary was written on 2026-12-12; the help page lists later changes:
- `https://privacysafe.app/docs/security-patches/system/post-quantum/`

---

**PrivacySafe Security Patches** (<https://privacysafe.app>). Help and documentation: <https://privacysafe.app/docs/security-patches/>, where each tool has its page. A finding is what the tool read on the host; confirm before acting on it.

The records follow, closely rather than exactly, the joint guide Best Practices for Event Logging and Threat Detection (ASD's ACSC, CISA and international partners, 2024), the NIST SP 800-53 Rev. 5 Audit and Accountability (AU) controls and OMB Memorandum M-26-14. See the automation guide for how they line up.

Questions and other issues: <help@privacysafe.net> (GPG `7702 BD22 435B 5F3E B00C 1E78 21FB 9DF4 D742 422D`). Report security issues in these tools to <security@privacysafe.net> (GPG `7E3E C7D6 D965 CF1D 8C76 8F80 74AB DBE3 E3FB C689`).
