# vBulletin: December 2026

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="vbulletin2shell-check"></a>

## vBulletin2Shell: no-login code execution

**Script:** [`web-apps/vbulletin/vbulletin2shell-check.sh`](vbulletin2shell-check.sh)

CVE-2026-137330, with CVE-2026-137328 and CVE-2026-137329. One guest request to `/ajax/render/contententry_editor`, without authentication, can hand vBulletin's BBCode parser fake attachment settings that reach PHP's `unserialize()` with no class restriction; classes bundled with vBulletin turn that into running any command as the web server user (CVSS 9.8). The same patch of Nov. 19, 2026 fixes two no-login leaks of private messages (7.5) and search results (6.5). A working one-request exploit has been public since Dec. 1, 2026; no attacks were reported as of Dec. 3, and it is not on CISA's KEV list. vBulletin Cloud is patched by vBulletin and safe.

| | |
|---|---|
| Affected | Every self-hosted version before 6.2.2 Patch Level 1, and 6.2.3 and 6.2.4 before their own Patch Level 1 |
| Fixed | 6.2.2, 6.2.3 and 6.2.4 Patch Level 1, from members.vbulletin.com/patches.php |
| No patch | 6.2.1 and older, 6.1.x included: upgrade to 6.2.4 Patch Level 1 |

```bash
sudo ./vbulletin2shell-check.sh check    # read-only: installs and their versions
./vbulletin2shell-check.sh check --url https://forum.example.com   # also the home page's generator tag
sudo ./vbulletin2shell-check.sh hunt     # read-only: access logs for the exploited route, new PHP files
```

`check` finds installs by vBulletin's `version_vbulletin.php`. The files show the version but not the patch level, so on 6.2.2, 6.2.3 or 6.2.4 it asks you to confirm the patch level in the AdminCP; run it again with `VB_PATCHED=1` once you have. `check --url` also reads the `generator` tag on a forum's home page, a quick look from outside: it shows the version but not the patch level, and a forum can hide or change it, so confirm in the AdminCP. `hunt` counts requests naming the route in the web server's access logs and lists PHP files in the forum changed since Dec. 1, which include any the patch replaced.

A separate, earlier no-login code execution through the same `ajax/render` route, CVE-2026-61511, was fixed in 6.2.2, with a patch for 6.2.1, 6.2.0, and 6.1.6. vBulletin's older `ajax/render` bugs, CVE-2019-16759 and CVE-2020-17496, are on CISA's KEV list. Upgrading to 6.2.4 Patch Level 1 covers them all.

Until you can patch: block `POST` requests to `/ajax/render/contententry_editor` at your WAF or reverse proxy, and block `routestring=ajax/render/contententry_editor` in the query string and the request body too. This is a stopgap, not a fix. Patching does not undo an attack: the exploit can read the forum's config file and through it the database, with private messages, email addresses, and password hashes. If you find signs, treat the server as compromised and change the database password.

`mitigate` writes the stopgap for you on Apache or nginx: a 403 for the path `/ajax/render/contententry_editor` and for a query string naming `routestring=ajax/render/contententry_editor` (slashes plain or `%2F`). Apache gets `psf-vbulletin2shell.conf`, checked with `configtest`; nginx gets a snippet and an include as the first line of every PHP-serving server block, checked with `nginx -t`. If the web server rejects the result, everything is undone at once, and `rollback` puts back every file it changed. Neither server reads POST bodies here, so a `routestring` sent in the body of a POST to `/index.php` still gets through: block it at a WAF that reads bodies too. `check` and `hunt` also read forums inside running docker and podman containers (`SCAN_CONTAINERS=0` skips them).

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/web-apps/vbulletin/vbulletin2shell-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/web-apps/vbulletin/vbulletin2shell-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less vbulletin2shell-check.sh
   chmod +x vbulletin2shell-check.sh
   ```

3. Check this host.

   ```bash
   ./vbulletin2shell-check.sh check
   ```

### Commands

| Command | What it does |
|---|---|
| `check` | Read-only: installs and their versions |
| `check --url https://forum.example.com` | Also the home page's generator tag |
| `hunt` | Read-only: access logs for the exploited route, new PHP files |
| `mitigate [--web auto\|apache\|nginx] [--dry-run] [--reload] [--force]` | **Changes the host (root).** Refuse the exploited route at Apache or nginx |
| `rollback [--dry-run] [--reload]` | **Changes the host (root).** Undoes what mitigate did, from its backups and manifest |
| `version` | Prints the script version |

### How to read the result

Exit codes: check: 0 nothing to do, 1 affected, or patch level unconfirmed, 2 could not check. hunt: 0 nothing found, 1 something to look at, 2 could not check. No vBulletin found: not applicable, exit 0.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host. Commands that change the host take `--dry-run` first: run it, read what it would do, then run the command.

Sources: [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-137330); [VulnCheck advisory](https://www.vulncheck.com/advisories/vbulletin-before-6.2.2-patch-level-1-6.2.3-patch-level-1-and-6.2.4-patch-level-1-unauthenticated-rce-via-php-object-injection-vbulletin2shell); [researcher write-up](https://vbulletin2shell.com/); [vBulletin announcement](https://forum.vbulletin.com/forum/vbulletin-announcements/vbulletin-announcements_aa/4513670-security-patch-released-for-self-hosted-vbulletin-6-2-4-6-2-3-and-6-2-2); [Ostorlab](https://blog.ostorlab.co/vbulletin2shell-vbulletin-bbcode-rce-cve-2026-137330.html); [CVE-2026-137328](https://www.cve.org/CVERecord?id=CVE-2026-137328); [CVE-2026-137329](https://www.cve.org/CVERecord?id=CVE-2026-137329).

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
