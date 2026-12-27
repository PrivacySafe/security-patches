# Acronis Backup plugin for cPanel & WHM and Plesk: December 2026, including the Dec. 17 fixes

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="acronis-cpanel-plugin-check"></a>

## Acronis cPanel plugin: two exploited privilege escalations and a no-login information disclosure

**Script:** [`web-apps/acronis/acronis-cpanel-plugin-check.sh`](acronis-cpanel-plugin-check.sh)

CVE-2026-152070 and CVE-2026-152079 (CVSS 8.8 each). On Dec. 17, 2026 Acronis disclosed six more flaws in its backup plugin for cPanel & WHM, two of them exploited in limited, targeted attacks. Both let a local user on the server become root: CVE-2026-152070 through improper authorization in the plugin's system log collection (SEC-12765), and CVE-2026-152079 through OS command injection (SEC-12778). CISA added both to its Known Exploited Vulnerabilities list on Dec. 18, 2026, with a federal deadline of Jan. 1, 2027. The same build fixes CVE-2026-152072 (insecure default permissions), CVE-2026-152074 and CVE-2026-152078 (symbolic link following), all 8.8, and CVE-2026-152075 (6.5). On a hosting server every cPanel account with shell or cron access is a local user. The Plesk extension is not named in this batch.

CVE-2026-87887 (CVSS 7.5). An authorization flaw in Acronis's backup plugin for cPanel & WHM and its extension for Plesk lets attackers with no login and no user action read sensitive information over the network. Acronis says it has been exploited in limited, targeted attacks on cPanel & WHM, and has seen no attacks on the Plesk extension. CISA added it to its Known Exploited Vulnerabilities list on Dec. 3, 2026, with a federal deadline of Dec. 17. Acronis has not said what leaks, which part of the plugin is reachable, or what the attacks look like, and has published no indicators.

The tool also covers CVE-2026-87886 (CVSS 7.8), a local privilege escalation through insecure file permissions in the same plugins, exploited against cPanel & WHM and on the KEV list since Sept. 16, 2026. Its fixed builds are older, so a host with the CVE-2026-87887 fix has both.

| | |
|---|---|
| Affected | cPanel & WHM plugin before 1.9.3.1039, and every 1.9.4 build; Plesk extension before 1.8.12-659 (CVE-2026-87887); all on GNU/Linux |
| Fixed | cPanel & WHM 1.9.3.1039 (1.9.3 HF5, Dec. 17, 2026); Plesk 1.8.12-659 (needs Plesk 18.0.51 or later) |
| No fix yet | cPanel & WHM 1.9.4: Acronis says to go back to 1.9.3.1039 |
| CVE-2026-87887 | Fixed in cPanel & WHM 1.9.3.1031 (1.9.3 HF4, Nov. 30, 2026); 1.9.4 affected through 1.9.4.1022 |
| CVE-2026-87886 | Fixed in cPanel & WHM 1.9.3.1021 and Plesk 1.8.11-638 |
| Exploited | Yes, all four; on CISA's KEV list (CVE-2026-152070 and CVE-2026-152079 since Dec. 18, CVE-2026-87887 since Dec. 3, CVE-2026-87886 since Sept. 16, 2026) |

`check` reads the cPanel & WHM plugin's build from the package database (`rpm -q acronis-backup-cpanel`, or dpkg's status file on Ubuntu) and the Plesk extension's version from its `meta.xml`. A build newer than those Acronis listed on Dec. 17 is reported as unconfirmed until SEC-12765 and SEC-12778 list it. `hunt` compares the plugin's files with what the package installed (`rpm -V`, or dpkg's checksums), lists files and folders in the plugin that every user can write (the CVE-2026-87886 flaw), lists scripts changed after the package was installed, and counts requests to the plugin in cPanel's access log by address. `mitigate` takes write access for every user away from each file and folder in the plugin folders, which closes the permission flaws (CVE-2026-87886 and CVE-2026-152072) until the update, and records each old mode so `rollback` can put it back. It does not touch the command injection, the log collection flaw, or the symbolic link flaws: only 1.9.3.1039 fixes those.

The fix:

```bash
# cPanel & WHM on 1.9.3 or older
yum update acronis-backup-cpanel                            # RPM-based servers
apt-get update && apt-get install --only-upgrade acronis-backup-cpanel   # Ubuntu
# cPanel & WHM on 1.9.4 (RPM-based servers; Acronis gives no command for Ubuntu), as root:
# rpm -Uvh --oldpackage with the 1.9.3.1039 package named in Acronis's update notice UPD-2612-a721-d5bc
```

On Plesk, update the extension from Extensions > Updates. If the catalog does not offer 1.8.12 yet, Acronis says to install it from the command line with `plesk bin extension -g` and the package from `download.acronis.com/plesk-extension/`, as its install guide describes.

Updating does not undo an attack. Acronis says to look in its console for unexpected changes to protection plans and for unknown pre/post commands in Backup Options. A pre/post command runs with the backup, so an unknown one means someone changed your setup: treat the server as compromised. Acronis does not say what information leaks, so it does not say what to rotate. For the December flaws, Acronis adds: if a compromise is suspected, delete the local API client and register new credentials. Because they make a local user root, also review accounts with shell access, cron entries, and new root-owned files.

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/web-apps/acronis/acronis-cpanel-plugin-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/web-apps/acronis/acronis-cpanel-plugin-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less acronis-cpanel-plugin-check.sh
   chmod +x acronis-cpanel-plugin-check.sh
   ```

3. Check this host (as root, so it can read everything it needs).

   ```bash
   sudo ./acronis-cpanel-plugin-check.sh check
   ```

### Commands

| Command | What it does |
|---|---|
| `check` | Read-only: installed builds and the fix |
| `hunt` | Read-only: changed files, writable files, log summary |
| `mitigate [--dry-run]` | **Changes the host (root).** Take write access for every user away in the plugin folders (permission flaws only) |
| `rollback [--dry-run]` | **Changes the host (root).** Put every changed mode back |
| `version` | Prints the script version |

### How to read the result

Exit codes: 0 fixed or not installed, 1 vulnerable or found something, 2 could not check.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host. Commands that change the host take `--dry-run` first: run it, read what it would do, then run the command.

Sources: [Acronis SEC-12765](https://security-advisory.acronis.com/advisories/SEC-12765); [Acronis SEC-12778](https://security-advisory.acronis.com/advisories/SEC-12778); [SecurityOnline, Dec. 17, 2026](https://securityonline.info/acronis-cpanel-plugin-flaws-cve-2026-152070-exploited/); [Acronis SEC-12645](https://security-advisory.acronis.com/advisories/SEC-12645); [Acronis SEC-10986](https://security-advisory.acronis.com/advisories/SEC-10986); [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-87887); [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-87887); [Acronis release notes, cPanel & WHM plugin](https://www.acronis.com/en-gb/support/updates/changes.html?p=41411); [Acronis: Plesk extension install and update](https://www.acronis.com/en/support/documentation/Plesk/installation-update-uninstallation.html); [tldrcve](https://tldrcve.com/acronis-backup-plugin/).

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
