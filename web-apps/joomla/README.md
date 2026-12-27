# Joomla core, September 2026 security release (CVE-2026-90915, CVE-2026-92222 and others), and Regular Labs Library on Joomla 3 (CVE-2026-149344)

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="joomla-check"></a>

## Joomla core check

**Script:** [`web-apps/joomla/joomla-check.sh`](joomla-check.sh)

Joomla 5.4.9 and 6.1.4, released on Sept. 29, 2026, fix 16 core security issues (CVE-2026-90906 to CVE-2026-92232). The Joomla Security Strike Team rates two of them High and thirteen Moderate.

| CVE | Severity | What | Affected |
|---|---|---|---|
| CVE-2026-90915 | High | Arbitrary directory deletion. The cache purge action (System, Clear Cache) did not confine the cache group name, so a path traversal in the file-based cache could delete any directory the web server can write to | 4.0.0 to 5.4.8, 6.0.0 to 6.1.3 |
| CVE-2026-92222 | High | Server-side request forgery through URL fields (feed and request URLs) in several core extensions. Needs a Manager account or above | 3.0.0 and later |
| CVE-2026-92227 | Moderate, high impact | A multi-factor authentication bypass through remember-me cookies issued too early. Needs the password first | 4.0.0 to 5.4.8, 6.0.0 to 6.1.3 |
| CVE-2026-90916 | | Improper access checks in the content history comparison view | 4.0.0 to 5.4.8, 6.0.0 to 6.1.3 |
| CVE-2026-90906, CVE-2026-92224 | | Cross-site scripting in `HTMLHelper::link` and the link toolbar | |
| CVE-2026-90917 | | A flaw in tagged items | |
| CVE-2026-92231, CVE-2026-92232 | | Two `InputFilter` bypasses (HTML5 entity decoding, whitespace in data URIs) | |
| CVE-2026-90913, CVE-2026-92226 | | Access-control fixes in the Joomla API | |

The release also fixes issues that the sources used here describe without an identifier, including unauthorized account creation while registration is disabled. The table lists only the identifiers those sources name.

| | |
|---|---|
| Affected | Joomla 6.0.0 to 6.1.3, and 4.0.0 to 5.4.8. The SSRF flaw reaches back to 3.0.0, one XSS flaw to 1.5.0 |
| Fixed | 5.4.9 and 6.1.4 |
| Move to | 5.4.9 or later, or 6.1.4 or later. 3.x, 4.x and 5.0 to 5.3 are past security support |
| Exploited | No exploitation reported in the sources used. Most of the flaws need a logged-in account |

## How the script reads an install

`libraries/src/Version.php` holds the version as constants (`MAJOR_VERSION`, `MINOR_VERSION`, `PATCH_VERSION`). The script also reads one file the fix changed, `libraries/src/Cache/Storage/FileStorage.php`: the cache-purge fix adds `Path::check($dir, $this->_root)`. That signature confirms the High cache flaw and catches a partial update, a fixed version number on a file that still has the old code, or the reverse. The other fifteen fixes are judged by the version.

## Quick start

```bash
curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/web-apps/joomla/joomla-check.sh
less joomla-check.sh
chmod +x joomla-check.sh
./joomla-check.sh check
```

By default it searches `/var/www /srv /home /opt /usr/share`. Pass directories to narrow it. Everything is read-only.

## Commands

| Command | What it does |
|---|---|
| `check` (default) | Finds each Joomla by `libraries/src/Version.php`, reads the version and the cache-purge signature, and reports. Exit `0` nothing exposed, `1` exposed or unclear |
| `mitigate --allow LIST [--web auto\|apache\|nginx] [--dir DIR] [--server-name NAME] [--dry-run] [--reload] [--force]` | **Changes the host (root).** The project's suggestion, not Joomla's: restricts `/administrator` to the addresses or CIDRs in `LIST` (comma separated) plus loopback; every other address gets a 403. Acts only when an exposed Joomla is found. `--allow` is mandatory, because without it everyone would be locked out. Apache: `psf-joomla-admin-allow.conf` with `Require ip`, checked with a configtest. nginx: a `geo` and `map` block included right after `http {` and an include at the top of every PHP-serving server block, checked with `nginx -t`. If the web server rejects the result, everything is undone at once. Reloads nothing unless you add `--reload` |
| `rollback [--dry-run] [--reload]` | Removes what `mitigate` added and restores the files it edited |
| `version` | Prints the script version |

Commands that change the host need root. Run them with `sudo` from an admin account, not from a root login, so the change is recorded against a person. The script stops and prints the exact command if you forget:

```bash
sudo ./joomla-check.sh mitigate --allow 203.0.113.0/24 --dry-run
sudo ./joomla-check.sh mitigate --allow 203.0.113.0/24
sudo ./joomla-check.sh rollback
```

## Mitigation: restrict the administrator path

Most of these flaws need a logged-in account, so limiting who can reach the login reduces the exposure. Run `./joomla-check.sh mitigate --allow 203.0.113.0/24 --dry-run`, then again without `--dry-run` and with `--reload`. Verified on nginx 1.24: from an address outside the list, `/administrator/index.php`, `/administrator/`, and `/ADMINISTRATOR/index.php` get 403. From loopback the request still reaches the PHP handler. `/index.php` and static files are unaffected; `rollback` restores the original behavior. On Apache 2.4.58 the same restriction answered 403 from a non-allowed address and 200 from loopback on every virtual host.

If a proxy or CDN sits in front of the server, the address the web server sees is the proxy's, so the rule would lock everyone out or let everyone in. Make sure real client addresses reach the web server first, and keep a second way in, such as a second session or console access. This is PrivacySafe's recommendation. The fix is to update to 5.4.9 or 6.1.4 or newer.

## Update

Update from the administrator (System, Update, Joomla) or with the update package. Joomla documents no workaround. Until then the project suggests limiting who holds Manager or higher and restricting the administrator path by address, since most of these flaws need a logged-in account. That is not Joomla's guidance.

## Sources

- [Joomla security center](https://developer.joomla.org/security-centre.html)
- [mySites.guru: Joomla 5.4.9 and 6.1.4 security release](https://mysites.guru/blog/joomla-5-4-9-and-6-1-4-security-release/)
- [Joomla 5.4.9 release](https://github.com/joomla/joomla-cms/releases/tag/5.4.9)

<a name="joomla-regularlabs-check"></a>

## Regular Labs Library on Joomla 3, exploited (CVE-2026-149344)

**Script:** [`web-apps/joomla/joomla-regularlabs-check.sh`](joomla-regularlabs-check.sh)

The System - Regular Labs Library plugin on Joomla 3 can load a local file a visitor chooses; with a suitable PHP file already on the server, such as PEAR's `pearcmd.php`, that lets the visitor run code. No login is needed. Attackers used it to leave web shells on Joomla 3 sites on Dec. 5 to 8 and again on Dec. 16, 2026, as mySites.guru reported, and Joomla says the flaw is exploited. No public exploit was verified, and it was not on CISA's KEV list on Dec. 17.

| | |
|---|---|
| Affected | The library plugin 1.0.0 through 23.9.3039, the last release for Joomla 3, on Joomla 3. The Joomla 4, 5, and 6 builds use a different handler, so a matching version number there does not mean exposure |
| Fixed | None for Joomla 3, which is unsupported. Move to Joomla 5 or 6 with the current Regular Labs Library |
| Other stopgaps | The community plugin System - Cybersalt RL Guard 1.0.1 (1.0.0 had a gap), or mySites.guru's code patch (reinstalling the library undoes it). None of them closes a separate Joomla 3 gap that shows a visitor the administrator's username and numeric ID |

`check` finds Joomla sites, including in running containers, reads each one's major version (Joomla 3.0 to 3.10, and 4 and later), and reports Joomla 3 sites with the library plugin as exposed. `hunt` reads the access logs for the two signs mySites.guru reported (requests to `option=com_ajax&plugin=regularlabs` or `/component/ajax/` whose query string holds both `rlatt_` and `&+`, and any query string naming `pearcmd` or `config-`), lists PHP files changed since Dec. 5 in each site's top folder, and prints the SQL that lists administrator accounts by registration date.

`mitigate` refuses, with a 403, any query string naming `pearcmd`, and, outside `/administrator/`, a request whose query string names `plugin=regularlabs` together with an `rlatt_` parameter. `--strict` refuses every request outside `/administrator/` that names `plugin=regularlabs`, which also stops a variant without `rlatt_` but may break a front-end feature of a Regular Labs extension. The rule is checked by Apache or nginx, undone at once if rejected, and reversed by `rollback`. It matches the raw query string, so an attacker who percent-encodes the parameter names gets past it: it is a stopgap while you migrate, and it does not remove a web shell already planted.

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/web-apps/joomla/joomla-regularlabs-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/web-apps/joomla/joomla-regularlabs-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less joomla-regularlabs-check.sh
   chmod +x joomla-regularlabs-check.sh
   ```

3. Check this host.

   ```bash
   ./joomla-regularlabs-check.sh check [DIR ...]
   ```

### Commands

| Command | What it does |
|---|---|
| `check [DIR ...]` | Read-only: Joomla sites, their major version, the library plugin |
| `hunt [DIR ...]` | Read-only: attack requests in the access logs, new PHP files in site roots |
| `mitigate [--web auto\|apache\|nginx] [--strict] [--dry-run] [--reload] [--force]` | **Changes the host (root).** Refuse the attack requests at Apache or nginx |
| `rollback [--dry-run] [--reload]` | **Changes the host (root).** Undoes what mitigate did, from its backups and manifest |
| `version` | Prints the script version |

### How to read the result

Exit codes: check: 0 nothing to do, 1 an exposed site, 2 could not check. hunt: 0 nothing found, 1 something to look at, 2 could not check. No Joomla found: not applicable, exit 0.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host. Commands that change the host take `--dry-run` first: run it, read what it would do, then run the command.

Sources: [tldrcve: Joomla 3 library](https://tldrcve.com/joomla-regular-labs/) (Dec. 18, 2026), from the Joomla CVE record and mySites.guru's report on the attacks and the stopgaps; [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

## Before you run it

- The fix. Update to 5.4.9 or later in 5.x, or to 6.1.4 or later. Sites on 3.x, 4.x or 5.0 to 5.3 move to 5.4.9 or 6.1.4 or later: those branches are past security support.
- Two flaws are rated High. CVE-2026-90915 (arbitrary directory deletion through the cache purge action) and CVE-2026-92222 (server-side request forgery, which needs a Manager account or above). The SSRF flaw reaches back to 3.0.0.
- The release is broader than the CVE list. 5.4.9 and 6.1.4 fix 16 core issues. The script names the ones in its README, and the same update fixes the rest.
- There is no hunt. No indicators of exploitation have been published.
- It also checks running docker and podman containers, unless you name a directory or set `SCAN_CONTAINERS=0`. The check finds installs inside running docker and podman containers by their marker file, copies only the files it reads into a private temporary directory, and judges them like a host install. A path shown as `.../docker_NAME_PATH` is the PATH inside the container NAME. It never runs anything in a container beyond `find` and a file copy, never copies `.env` or `wp-config.php`, never keeps a staged symlink, and is skipped when you name directories yourself.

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
