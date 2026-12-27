# Grafana: CVE-2025-4123 check, hunt and stopgap

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="grafana-check"></a>

## Grafana open redirect and cross-site scripting (CVE-2025-4123)

**Script:** [`servers/grafana/grafana-check.sh`](grafana-check.sh)

A crafted link to a Grafana server combines a path climb under `/public/` with an open redirect, so the victim's browser loads a front-end plugin from a site the attacker controls. The plugin's script then runs as the signed-in user: it can read dashboards and data, add users or API keys, and change data sources. Where the Image Renderer plugin is installed, the same redirect can make the server fetch internal addresses. No login is needed to send the link, and the default content security policy does not stop it. Grafana fixed it in May 2025; CISA added it to its Known Exploited Vulnerabilities catalog on Dec. 16, 2026.

Fixed: 10.4.18+security-01, 11.2.9+security-01, 11.3.6+security-01, 11.4.4+security-01, 11.5.4+security-01, 11.6.1+security-01, 12.0.0+security-01, and the next regular releases (10.4.19, 11.2.10, 11.3.7, 11.4.5, 11.5.5, 11.6.2, 12.0.1) and later. Lines 8.0 to 10.3, 11.0, and 11.1 got no fix: move to a supported line. The CVE record lists the +security-01 builds as the start of the affected ranges, while Grafana's own advisory lists them as fixed; the script follows Grafana.

`check` reads the version of every Grafana it finds (the `grafana` binary, the package, and running docker and podman containers with their `GF_` settings), then the settings that decide the exposure: the content security policy, anonymous access (which lets a link work without a session), overrides in environment files, and the Image Renderer. `hunt` reads the web server and Grafana logs for encoded climbs under `/public/` and redirects to other sites. `mitigate` turns on Grafana's content security policy, which blocks the foreign script, between marker comments in `grafana.ini`; `--no-anonymous` also turns off anonymous access, and `--restart` restarts Grafana. `rollback` removes exactly what was added.

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/servers/grafana/grafana-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/servers/grafana/grafana-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less grafana-check.sh
   chmod +x grafana-check.sh
   ```

3. Check this host (as root, so it can read everything it needs).

   ```bash
   sudo ./grafana-check.sh check
   ```

### Commands

| Command | What it does |
|---|---|
| `check` | Read-only: every Grafana, its version, CSP, anonymous access, Image Renderer |
| `hunt` | Read-only: the attack's paths in Grafana and proxy logs |
| `mitigate [--dry-run] [--no-anonymous] [--restart]` | **Changes the host (root).** Turn on Grafana's default Content-Security-Policy |
| `rollback [--dry-run] [--restart]` | **Changes the host (root).** Undoes what mitigate did, from its backups and manifest |
| `version` | Prints the script version |

### How to read the result

Exit codes: check: 0 nothing to do, 1 affected or exposed, 2 could not check. hunt: 0 nothing found, 1 something to look at, 2 could not check. No Grafana found: not applicable, exit 0.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host. Commands that change the host take `--dry-run` first: run it, read what it would do, then run the command.

### Sources

- Grafana Labs, [Grafana security release: CVE-2025-4123](https://grafana.com/security/security-advisories/cve-2025-4123/) (May 2025)
- CISA, [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (added Dec. 16, 2026)
- [CVE-2025-4123](https://www.cve.org/CVERecord?id=CVE-2025-4123)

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
