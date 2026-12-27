# Apereo CAS: December 2026

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="apereo-cas-check"></a>

## Apereo CAS unauthenticated code execution (theme resolution)

**Script:** [`web-apps/apereo-cas/apereo-cas-check.sh`](apereo-cas-check.sh)

Anyone who can reach the login page of a CAS 7.3 server older than 7.3.8.3 can run code on it, without authentication, no secret and no optional module: CrowdStrike describes it as Spring Expression Language (SpEL) injection in the way CAS resolves its theme. Apereo published the fix on Sept. 8, 2026 and assigned no CVE. CrowdStrike reported on Dec. 7, 2026 that one attacker, working with AI tools, broke into the CAS servers of a U.S. logistics company and two insurers through it between 4 and Oct. 9, 2026, and took TOTP MFA seeds (about 9,000 at one victim), SAML and OAuth/JWT signing keys, Kerberos keytabs, LDAP and service-account passwords and a TLS private key. An identity provider holds the keys to everything behind it, so a break-in there is a break-in everywhere it signs people in.

| | |
|---|---|
| Affected | CAS 7.3 before 7.3.8.3. Apereo's best-effort analysis says 8.0 is not affected; lines older than 7.3 are end of life and get no fixes, and Apereo does not say whether they are affected |
| Fixed | 7.3.8.3 (Sept. 8, 2026). 7.3.9 and 8.0.5 (Dec. 4, 2026) add fixes for servers acting as a SAML2 identity provider or an OAuth or OpenID Connect provider; their details are held back |
| Exploited | Yes, per CrowdStrike, in October 2026. Not on CISA's KEV list (it has no CVE) |
| Support | Apereo ends fixes for 7.3 on Dec. 31, 2026: plan the move to 8.0 |

```bash
sudo ./apereo-cas-check.sh check    # read-only: overlays and deployments, versions, provider modules
sudo ./apereo-cas-check.sh hunt     # read-only: CrowdStrike's indicators, CAS's child processes
```

`check` finds CAS by `cas.version` in an overlay's `gradle.properties`, by the `cas-server-core` jar of a deployed web application, and inside `cas*.war` files, and says what each needs: 7.3.9 for 7.3, 8.0.5 for 8.0 servers that use the SAML2 identity provider, OAuth or OpenID Connect modules, and a move to 8.0 for anything older than 7.3. It exits 1 when something needs updating. Set `CAS_ROOTS` if your overlays live elsewhere.

`hunt` looks for what CrowdStrike lists: `/tmp/poc` (also by its SHA-256 anywhere in `/tmp`, `/var/tmp` and `/dev/shm`), `/tmp/poc.log` and `/tmp/.x2`; the attacker's two SSH keys and `root@blackfyre` in any `authorized_keys`, and a `.ssh/tun` key; connections to 84.75.40.95 and a listener on 127.0.0.1:2223 (a reverse SSH tunnel in one case); shells, interpreters, and network tools started by CAS's Java process; and the server address, `KANAL-TEST-blackfyre` and `KEYON_` in logs and shell histories since Sept. 1, 2026 (`HUNT_SINCE`), with any JShell history, since the attacker used JShell to decrypt CAS's LDAP password in memory. The attacker cleaned up, and the indicators come from three cases, so a clean result is not proof.

### To update

Set `cas.version` in `gradle.properties` to 7.3.9 (or 8.0.5) and rebuild with `./gradlew clean build`. Patch releases are drop-in replacements unless your overlay overrides CAS's own Java classes. Apereo publishes no workaround. CrowdStrike also advises allowing CAS only the outbound connections it needs, watching for unusual child processes of its Java process, running it in a minimal container, and keeping JShell, Python and other interpreters away from it.

### If a 7.3 server ran without 7.3.8.3 after Sept. 8, 2026

Treat what it held as exposed, whether or not `hunt` finds anything: replace the SAML signing and encryption keys and the OAuth and OpenID Connect signing keys (and tell the services that trust them), re-enroll TOTP MFA, change the LDAP bind, database, Kerberos and service-account passwords and keys CAS could read, and the TLS key if it was on the server. If `hunt` finds signs of a break-in, keep the evidence, take CAS off the network, and rebuild it before doing so.

`check` also reads CAS inside running docker and podman containers: an overlay's build files are copied, and for a deployment only the names of its jars are listed inside the container. `hunt` looks inside each CAS container for CrowdStrike's files, keys, and markers. `SCAN_CONTAINERS=0` skips containers.

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/web-apps/apereo-cas/apereo-cas-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/web-apps/apereo-cas/apereo-cas-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less apereo-cas-check.sh
   chmod +x apereo-cas-check.sh
   ```

3. Check this host (as root, so it can read everything it needs).

   ```bash
   sudo ./apereo-cas-check.sh check
   ```

### Commands

| Command | What it does |
|---|---|
| `check` | Read-only: CAS overlays and deployments, versions, provider modules |
| `hunt` | Read-only: CrowdStrike's indicators, CAS's child processes |
| `version` | Prints the script version |

### How to read the result

Exit codes: check: 0 nothing to do, 1 affected or something to update, 2 could not check. hunt: 0 nothing found, 1 something to look at, 2 could not check. No CAS found: not applicable, exit 0.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host.

### Sources

- Apereo CAS: [vulnerability disclosures](https://apereo.github.io/) of Sept. 8 and Dec. 4, 2026, and its maintenance policy
- CrowdStrike: [LLM-Assisted Campaign Against Apereo CAS Demonstrates Iterative AI Capabilities](https://crowdstrike.com/en-us/blog/crowdstrike-observed-llm-assisted-campaign-against-apereo-cas), Dec. 7, 2026, with the indicators
- Cloud Security Alliance: [AI-Assisted Intrusions Against the Identity Provider: The Apereo CAS Campaign](https://labs.cloudsecurityalliance.org/wp-content/uploads/2026/12/CSA_research_note_llm_assisted_apereo_cas_sso_compromise_20261208-csa-styled.pdf), Dec. 8, 2026

Status current on Dec. 10, 2026.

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
