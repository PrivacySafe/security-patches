# PaperCut NG/MF: targeted attacks before the Dec. 28 fix, check, hunt and stopgap

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="papercut-ngmf-check"></a>

## PaperCut NG/MF under targeted attack (no CVE yet)

**Scripts:** [`servers/papercut/papercut-ngmf-check.sh`](papercut-ngmf-check.sh) (GNU/Linux) and [`servers/papercut/papercut-ngmf-check.ps1`](papercut-ngmf-check.ps1) (PowerShell, for Windows servers)

PaperCut reports targeted attacks on internet-facing PaperCut NG and MF Application Servers that chain several flaws it has not yet named. Anthropic's security researchers saw the activity, reproduced potential exploits in a lab, and reported them to PaperCut. PaperCut published an advance notice on Dec. 24, 2026 and will release the fix at 23:00 UTC on Dec. 28, 2026 (10:00 AEDT, Dec. 29). No CVE had been assigned, and the flaws were not on CISA's KEV list as of Dec. 24.

| | |
|---|---|
| Affected | PaperCut NG and MF Application Servers, every version until the fix |
| Fixed | 26.0.8 and 25.0.15, from Dec. 28, 2026. 26.0.7 and 25.0.14 do not include everything in that release. Version 24 and earlier will get no fix: move to 26 |
| Not affected | PaperCut Hive, Pocket, Mobility Print, and Print Deploy |

Until the fix, PaperCut's advice is to take internet-facing servers off the internet: block inbound internet access at the firewall, including through a reverse proxy, and use a VPN for remote access. Changing the port or hiding the address does not protect the server. Limit access on internal networks too.

`check` finds the install (`PC_HOME`, default `/home/papercut`, or the running Application Server; on Windows the install folder and the PaperCut Application Server service), lists the ports its Java process listens on and on which addresses, and reports whether a firewall rule already refuses them from outside. PaperCut gives no file or command that prints the Application Server version, so `check` points to About > Version info in the admin interface and treats every version as affected until 26.0.8 or 25.0.15 is installed. `hunt` looks for PaperCut's indicators: files in `server/lib-ext` other than the readme (plugins an attacker can add), `server.log` missing, cut short, or edited, Application Server restarts, outbound connections to addresses outside private networks, and configuration files changed in the last 30 days. It also lists what to check in the admin interface: unknown accounts, accounts created then deleted, changed administrator rights, scan actions, Site Servers, and configuration changes in the application log.

`mitigate` on GNU/Linux adds an nftables table of its own (`inet psf_papercut`), or iptables rules marked `psf-papercut-dec2026` where nftables is missing, that accept loopback, private IPv4 and IPv6 ranges, and the addresses given with `--allow`, and refuse the Application Server's ports (detected, or `--ports`, default 9191 and 9192) from every other address. On Windows it adds Windows Firewall rules in the group `psf-papercut` that block those ports from RemoteAddress Internet, so only the local subnet, intranet, and VPN ranges reach them; a block rule wins over any allow rule. A rule on the server does not see through a reverse proxy or port forward on another machine: block those there. `rollback` removes exactly what `mitigate` added.

If `hunt` finds signs of compromise, PaperCut's advice is to wipe the server, rebuild it, and restore a backup from before the attack, then install the fixed release.

### Quick start (GNU/Linux)

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/servers/papercut/papercut-ngmf-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/servers/papercut/papercut-ngmf-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less papercut-ngmf-check.sh
   chmod +x papercut-ngmf-check.sh
   ```

3. Check this host (as root, so it can read everything it needs).

   ```bash
   sudo ./papercut-ngmf-check.sh check
   ```

### Quick start (Windows)

1. Download the script in an elevated PowerShell window and read it.

   ```powershell
   Invoke-WebRequest https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/servers/papercut/papercut-ngmf-check.ps1 -OutFile papercut-ngmf-check.ps1
   notepad papercut-ngmf-check.ps1
   ```

2. Check the server, look for indicators, and preview the firewall rules.

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\papercut-ngmf-check.ps1 check
   powershell -ExecutionPolicy Bypass -File .\papercut-ngmf-check.ps1 hunt
   powershell -ExecutionPolicy Bypass -File .\papercut-ngmf-check.ps1 mitigate -DryRun
   ```

### Commands

| Command | What it does |
|---|---|
| `check` | Read-only: the install, its listening ports and addresses, the firewall, the upgrade path |
| `hunt` | Read-only: PaperCut's indicators: lib-ext plugins, server.log, restarts, outbound connections, config changes |
| `mitigate [--allow CIDR[,CIDR]] [--ports P[,P]] [--dry-run]` | **Changes the host (root).** Refuse the Application Server's ports from every address outside private networks and `--allow` (Windows: `mitigate [-Ports P,P] [-DryRun]`, as Administrator) |
| `rollback [--dry-run]` | **Changes the host (root).** Removes the rules mitigate added |
| `version` | Prints the script version |

### How to read the result

Exit codes: check: 0 nothing found to do, 1 exposed or unverifiable, 2 could not check. hunt: 0 nothing found, 1 something to look at, 2 could not check. No PaperCut NG or MF found: not applicable, exit 0. `check` exits 1 on every install until the fixed release is out, since the version cannot be read from the server.

Every command of the GNU/Linux script also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host (the PowerShell script honors `PSF_READ_ONLY=1` too). Commands that change the host take `--dry-run` (`-DryRun`) first: run it, read what it would do, then run the command.

### Sources

- PaperCut, [advance notice: PaperCut NG/MF security update scheduled for Tuesday, Dec. 29, 2026](https://www.papercut.com/kb/Main/advance-notice-papercut-ng-mf-security-update-scheduled-for-tuesday-29-december-2026/) (Dec. 24, 2026): attacks, affected products, indicators, and the planned fixes
- PaperCut, [how to check version numbers](https://www.papercut.com/kb/Main/how-to-check-version-numbers/)
- PaperCut, [upgrade checklist](https://www.papercut.com/help/manuals/ng-mf/common/upgrade/) and [downloads](https://www.papercut.com/products/upgrade/)
- BleepingComputer, [PaperCut NG/MF servers targeted in AI-assisted zero-day attacks](https://www.bleepingcomputer.com/news/security/papercut-ng-mf-servers-targeted-in-ai-assisted-zero-day-attacks/)
- CISA, [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (checked Dec. 24, 2026)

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
