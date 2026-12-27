# facileManager: CVE-2026-159152 SSH key leak check, hunt and stopgap

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="facilemanager-check"></a>

## facileManager SSH private key leak without login (CVE-2026-159152)

**Script:** [`web-apps/facilemanager/facilemanager-check.sh`](facilemanager-check.sh)

facileManager is a web console for managing BIND, ISC DHCP, firewalls, and wireless access points across many servers. The client installer branch of its `admin-servers.php` runs before any session check, gated only by an account key that is the same default on every install. If an administrator generated an SSH key pair (Settings > General > SSH Key Pair), anyone who can reach the web console can read the private key and then log in to every managed server as the update account (`fm_user`), whose sudo rule leads to root. Public exploit code exists; no attacks were reported as of Dec. 24, 2026, and the flaw was not on CISA's KEV list.

| | |
|---|---|
| Affected | facileManager core 6.0.10 and earlier |
| Fixed | Core 6.0.11, which also fixes a database exposure and agent authentication bypass (GHSA-jxhm-pv2j-ggcg) and a PHP file inclusion (GHSA-qcv6-j3qw-78gr). A separate client registration flaw (GHSA-5qxh-hgqp-268p) can expose the same key until the modules are updated too: fmDNS 7.4.8, fmDHCP 0.12.4, fmFirewall 3.4.2, fmWifi 0.9.5 |

`check` reads the core version from `fm-includes/version.php` and each module's version from `fm-modules/<module>/variables.inc.php`, under the usual web roots and in running containers. On a managed server it reports the client in `/usr/local/facileManager`, the keys in the update account's `authorized_keys`, and a `/etc/sudoers.d/99_fm*` rule that keeps the caller's environment (`!env_reset`). It never prints a key or the API credentials. `hunt` counts requests for `admin-servers.php` with `ssh=` in the web server logs, by address (the request that returns the key), and on managed servers lists the addresses `fm_user` logged in from and root-run `client.php` calls with dump-zone arguments.

`mitigate` writes a web server rule that answers 403 to any request for `admin-servers.php` whose query names the `ssh` parameter, after the advisory's advice to block outside requests to `admin-servers.php`. Restricting the whole console to administrators' networks is better still, since the database exposure fixed in the same release stays open. Apache must accept the rule (configtest), and nginx too (`nginx -t`), or it is undone at once; `rollback` removes it. After the update, generate a new key pair, remove the old public key from every managed server, change console passwords and API credentials, and allow SSH for `fm_user` only from the console.

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/web-apps/facilemanager/facilemanager-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/web-apps/facilemanager/facilemanager-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less facilemanager-check.sh
   chmod +x facilemanager-check.sh
   ```

3. Check this host (as root, so it can read everything it needs).

   ```bash
   sudo ./facilemanager-check.sh check
   ```

### Commands

| Command | What it does |
|---|---|
| `check [DIR ...]` | Read-only: core and module versions on the console; fm_user, its key, and sudo rule on clients |
| `hunt` | Read-only: admin-servers.php requests with ssh= in the logs; fm_user logins and sudo use on clients |
| `mitigate [--web auto\|apache\|nginx] [--dry-run] [--reload] [--force]` | **Changes the host (root).** Refuse admin-servers.php requests that ask for an ssh_ option, checked by configtest or nginx -t |
| `rollback [--dry-run] [--reload]` | **Changes the host (root).** Undoes what mitigate did, from its backups and manifest |
| `version` | Prints the script version |

### How to read the result

Exit codes: check: 0 nothing to do, 1 affected, 2 could not check. hunt: 0 nothing found, 1 something to look at, 2 could not check. No facileManager: not applicable, exit 0.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host. Commands that change the host take `--dry-run` first: run it, read what it would do, then run the command.

### Sources

- facileManager, [GHSA-5v84-fh5m-7446](https://github.com/facileManager/facileManager/security/advisories/GHSA-5v84-fh5m-7446): affected versions and lab results
- facileManager, [GHSA-5qxh-hgqp-268p](https://github.com/facileManager/facileManager/security/advisories/GHSA-5qxh-hgqp-268p) (client registration), [GHSA-jxhm-pv2j-ggcg](https://github.com/facileManager/facileManager/security/advisories/GHSA-jxhm-pv2j-ggcg) (database exposure), and [GHSA-qcv6-j3qw-78gr](https://github.com/facileManager/facileManager/security/advisories/GHSA-qcv6-j3qw-78gr) (PHP file inclusion)
- facileManager, [6.0.11 release notes](https://github.com/facileManager/facileManager/releases/tag/v6.0.11-complete) and [upgrading the core, modules, and clients](https://docs.facilemanager.com/getting-started/update/)
- CWA Security, [facileManager GHSA-5v84-fh5m-7446](https://cwasecurity.com/research/facilemanager-ghsa-5v84-fh5m-7446/): exposure conditions, key replacement, and access review
- [CVE-2026-159152](https://www.cve.org/CVERecord?id=CVE-2026-159152) (VulnCheck)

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
