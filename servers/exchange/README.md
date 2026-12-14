# Exchange Server OWA cross-site scripting: CVE-2026-145693 check and mitigation

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="exchange-owa-xss"></a>

## Exchange OWA cross-site scripting (on-premises Exchange Server)

**Script:** [`servers/exchange/exchange-owa-xss-check.ps1`](exchange-owa-xss-check.ps1) (PowerShell, for the Exchange Management Shell)

A crafted email runs the sender's script when it is read in Outlook on the web (OWA) on an on-premises Exchange Server, so the sender can read and send mail as the reader. The attacker needs no account. Microsoft sees attacks and has no update yet. Its mitigation, **M2**, is the one it shipped in May 2026 for CVE-2026-42897, an Exchange cross-site scripting flaw that is on CISA's Known Exploited Vulnerabilities list. Exchange Online is not affected.

| | |
|---|---|
| CVE | CVE-2026-145693 (cross-site scripting; Microsoft calls it spoofing) |
| Severity | 9.3, Critical (Microsoft) |
| Affected | Exchange Server Subscription Edition (SE) at every update level. Exchange 2016 and 2019 are out of support, and Microsoft says to consider them permanently vulnerable |
| Fixed | Nothing yet. Microsoft says it will release a security update for Exchange SE, with no date given |
| Mitigation | M2, applied by the Exchange Emergency Mitigation (EM) Service, or by the Exchange On-premises Mitigation Tool (EOMT) run for `CVE-2026-42897` |
| Exploited | Yes, Microsoft says. Not on CISA's KEV list on Dec. 7, 2026 |

**What M2 does not cover.** It relies on Content Security Policy, so it does not protect OWA opened in Internet Explorer or in Edge's IE mode. It also breaks OWA's Print Calendar, can break inline images in the reading pane, can make published calendars fail with error 500, and can set off OWACalendar.Proxy health alerts, which Microsoft says to ignore.

**Which servers get M2.** Microsoft's sources disagree. Its blog says the EM Service applies it on SE servers updated to June 2026 or later. Its EM Service documentation lists M2 for SE builds from RTM up to the June 2026 SU (15.02.2562.043) only. Two administrators commenting on Microsoft's post on Dec. 6 report that on the November 2026 SU (15.02.2562.057) EOMT 26.07.21.1515 skips the server ("Code fix applied for CVE-2026-42897") and M2 stays in `MitigationsBlocked`. Until Microsoft answers, treat such a server as unmitigated unless it lists M2 as applied. That is what this tool reads.

## Quick start

1. Download the script and read it.

   ```powershell
   Invoke-WebRequest https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/servers/exchange/exchange-owa-xss-check.ps1 -OutFile exchange-owa-xss-check.ps1
   notepad exchange-owa-xss-check.ps1
   ```

2. Check, from the Exchange Management Shell on an Exchange server. This changes nothing.

   ```powershell
   .\exchange-owa-xss-check.ps1 check
   ```

3. Where M2 is missing: see the plan, then apply it, from the Exchange Management Shell opened with **Run as Administrator**. Where the EM Service cannot apply M2 (no internet, a build older than June 2026), download EOMT from [aka.ms/UnifiedEOMT](https://aka.ms/UnifiedEOMT) yourself and give its path.

   ```powershell
   .\exchange-owa-xss-check.ps1 mitigate -DryRun
   .\exchange-owa-xss-check.ps1 mitigate
   .\exchange-owa-xss-check.ps1 mitigate -EomtPath C:\Tools\EOMT.ps1
   ```

4. Run `check` again on every server. The EM Service looks for mitigations about once an hour.

## Commands

| Command | What it does |
|---|---|
| `check` (default) | For every Exchange server except Edge Transport (or those named with `-Server`): the product (SE, 2019 or 2016) and build, with the security update included for the server it runs on (from `ExSetup.exe`); whether M2 is in `MitigationsApplied` or in `MitigationsBlocked`; and the EM Service setting for the server and for the organization. On the server it runs on: the `MSExchangeMitigation` service, the IIS URL Rewrite module that the EM Service and EOMT write their rules with, and Edge's IE mode policy, with the Enterprise Mode site list read for OWA's host names when it is a file it can open. Marks SE servers newer than the June 2026 SU for a second look, and servers older than it, which cannot fetch new mitigations. Changes nothing. Exits `0` if M2 is applied everywhere, `1` if a server is exposed or needs a look, `2` if Exchange could not be read |
| `mitigate` | On the server it runs on: sets `MSExchangeMitigation` to start automatically and starts it, and turns the EM Service on for the server, so it applies M2 by itself. `-Organization` also turns it on for the whole organization. `-EomtPath` runs EOMT with `-CVE "CVE-2026-42897"`, but only after checking that the file has a valid Authenticode signature from Microsoft. Never removes M2 from `MitigationsBlocked`: someone, or Microsoft's earlier guidance, put it there. Saves the state it found under `%ProgramData%\PrivacySafe\exchange-owa-xss` first. `-DryRun` shows the plan. Needs an elevated Exchange Management Shell. Exits `0` when M2 is applied or there is nothing to do, `1` if a step failed or M2 is not applied yet, `2` for bad arguments or no rights |
| `rollback` | Puts the service and the EM settings back as the last `mitigate` found them. EOMT's URL Rewrite rule is undone with EOMT's own rollback, as Microsoft documents for EOMT. `-DryRun` shows what it would do |
| `version` | Prints the script version |

The tool never downloads anything, and runs no file that Microsoft did not sign.

## If M2 will not apply

- **Keep OWA off the internet,** or ask users to read mail in Outlook, until Microsoft ships the update.
- **Keep OWA out of IE mode.** Make sure the Enterprise Mode site list your users get does not name OWA's host names, and that nobody opens OWA in Internet Explorer.
- **Exchange 2016 and 2019:** plan the move to SE or Exchange Online. Microsoft's blog calls them permanently vulnerable; its EM Service documentation lists M2 for their builds up to the June 2026 SU.
- **Install the update when it ships.** M2 is "not a permanent security update", MSRC says.

Exchange servers also run IIS with ASP.NET, so the [NemesIIS](../iis/README.md#nemesiis) update of Dec. 8, 2026 applies to them too.

## Sources

- Microsoft MSRC: [CVE-2026-145693](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145693) and [CVE-2026-42897](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-42897)
- Exchange Team blog: [Addressing the Exchange Server December 2026 vulnerability CVE-2026-145693](https://techcommunity.microsoft.com/blog/exchange/addressing-the-exchange-server-december-2026-vulnerability-cve-2026-145693/4579588), with administrators' comments
- Microsoft Learn: [Exchange Emergency Mitigation Service](https://learn.microsoft.com/en-us/exchange/exchange-emergency-mitigation-service) and [Exchange Server build numbers](https://learn.microsoft.com/en-us/exchange/new-features/build-numbers-and-release-dates)
- CISA: [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- tl;drCVE: [Exchange OWA XSS (CVE-2026-145693) in plain English](https://tldrcve.com/exchange-owa-xss/), Dec. 7, 2026

Status current on Dec. 8, 2026.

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
