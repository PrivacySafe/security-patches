# ONLYOFFICE Workspace: CVE-2026-142119, CVE-2026-142118, and CVE-2026-142121

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="onlyoffice-workspace-check"></a>

## ONLYOFFICE Workspace ViewState code execution on Mono (CVE-2026-142119)

**Script:** [`web-apps/onlyoffice/onlyoffice-workspace-check.sh`](onlyoffice-workspace-check.sh)

ONLYOFFICE Workspace, the self-hosted collaboration suite whose server side is the CommunityServer ASP.NET Web Forms application, shipped with ViewState message authentication turned off (`enableViewStateMac="false"`) and no `machineKey`. Microsoft's .NET Framework ignores that setting; Mono, which runs Workspace on GNU/Linux, obeys it. So the sign-in page (`/Auth.aspx`, or `/Wizard.aspx` on a portal not yet set up) deserializes any `__VIEWSTATE` an attacker posts, and an attacker with no account runs commands as the ONLYOFFICE service account. Airbus Security Lab found it during a real intrusion and rates it 9.8. A Nuclei template exists, and CISA added it to its Known Exploited Vulnerabilities catalog on Dec. 15, 2026, with a deadline of Dec. 18. ONLYOFFICE Docs, the document editors, is a different product.

| | |
|---|---|
| Affected | Workspace 12.8.0 and earlier on Mono: the `onlyoffice-communityserver` package, and Docker `onlyoffice/communityserver` up to 12.8.0.1971 |
| Fixed | 12.9.0 (Nov. 18, 2026; Docker 12.9.0.1980), which turns the check on and makes a key per install in `/etc/onlyoffice/communityserver/web.machinekey.config`. It needs Node.js 24.22.1 or later for its bundled services, and users sign in again after the update |
| Also fixed | CVE-2026-142118 (9.8): every install signed its sign-in tokens with the same default key. CVE-2026-142121: the `onlyoffice` account in the Docker image had broad passwordless `sudo`, a path from the first flaw to root in the container |
| Exploited | CVE-2026-142119, yes; on CISA's KEV list since Dec. 15, 2026 |

`check` reads the version (the package, or `version.number` in `WebStudio/web.appsettings.config`), whether `Web.config` still turns the check off, whether it has a `machineKey` and whether that key is still the `AutoGenerate` placeholder, and the `sudo` rule for `onlyoffice`, on the host and in running containers. A leftover `Web.config` with the check off brings the bug back after an update, so `check` reads the file whatever the version. `hunt` reads the logs for `POST /Auth.aspx` answered 500 (a failed deserialization usually ends in an error) and for posts to `/Wizard.aspx`, lists shells and download tools running as `onlyoffice`, pages, handlers, configs, and DLLs changed since Oct. 1, 2026, and the indicators from one intrusion: `/tmp/.ol219` and 46[.]8[.]102[.]144. Other attackers will likely use other infrastructure.

`mitigate` is the interim fix: in `WebStudio/Web.config`, and in `ASC.Web.Upload/Web.config` when present, it sets `enableViewStateMac="true"` and adds a `machineKey` with random keys made on this server with `openssl rand`, after a copy of each file. The result must be well-formed XML, or the copy is put back. Never reuse a key from another install or a forum post. Changing `Web.config` restarts the application, which clears its record of requests: if a break-in is suspected, capture memory first. `rollback` puts each file back. It does not fix CVE-2026-142118, which needs 12.9.0; until the update, also keep the portal behind a VPN or an address allowlist. In a container, update the image instead, since a change inside is lost when the container is recreated.

### If `hunt` finds signs of a break-in

Capture memory, then keep the logs and the container (`docker diff` shows what changed in it). Rotate the database credentials in `WebStudio/web.connections.config`, LDAP or Active Directory bind accounts, mail and integration credentials stored in the portal, and the ViewState key (delete `/etc/onlyoffice/communityserver/web.machinekey.config` on 12.9 and restart `monoserve` to make a new one). Rebuild a container from a fresh 12.9.1 image, and drop `--privileged`, `--cgroupns=host`, and a writable `/sys/fs/cgroup` mount if the deployment works without them.

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/web-apps/onlyoffice/onlyoffice-workspace-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/web-apps/onlyoffice/onlyoffice-workspace-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less onlyoffice-workspace-check.sh
   chmod +x onlyoffice-workspace-check.sh
   ```

3. Check this host (as root, so it can read everything it needs).

   ```bash
   sudo ./onlyoffice-workspace-check.sh check
   ```

### Commands

| Command | What it does |
|---|---|
| `check` | Read-only: version, ViewState MAC, machineKey, sudo rule, on the host and in containers |
| `hunt` | Read-only: POST /Auth.aspx and /Wizard.aspx in the logs, processes, files, known indicators |
| `mitigate [--restart] [--dry-run]` | **Changes the host (root).** Turn ViewState MAC on with a machineKey unique to this server, in Web.config |
| `rollback [--restart] [--dry-run]` | **Changes the host (root).** Undoes what mitigate did, from its backups and manifest |
| `version` | Prints the script version |

### How to read the result

Exit codes: check: 0 nothing to do, 1 affected, 2 could not check. hunt: 0 nothing found, 1 something to look at, 2 could not check. No Workspace found: not applicable, exit 0.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host. Commands that change the host take `--dry-run` first: run it, read what it would do, then run the command.

### Sources

- ONLYOFFICE, [ONLYOFFICE Workspace 12.9](https://www.onlyoffice.com/blog/2026/11/onlyoffice-workspace-12-9) (Nov. 18, 2026)
- CISA, [Known Exploited Vulnerabilities Catalog: CVE-2026-142119](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-142119) (added Dec. 15, 2026)
- [CVE-2026-142119](https://www.cve.org/CVERecord?id=CVE-2026-142119), [CVE-2026-142118](https://www.cve.org/CVERecord?id=CVE-2026-142118), and [CVE-2026-142121](https://www.cve.org/CVERecord?id=CVE-2026-142121)
- Corgea, [CVE-2026-142119: ONLYOFFICE Workspace Mono ViewState RCE](https://corgea.com/research/cve-2026-142119-onlyoffice-workspace-mono-viewstate-rce-kev-december-2026): the configuration before and after the fix, the interim fix, and the indicators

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
