# Forgejo Actions: exploit warning check, hunt and stopgap

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="forgejo-actions-check"></a>

## Forgejo Actions exploit warning (no CVE)

**Script:** [`developer/forgejo/forgejo-actions-check.sh`](forgejo-actions-check.sh)

On Dec. 22, 2026, Codeberg reported that a Forgejo contributor used an exploit in Forgejo Actions against the Forgejo organization on Codeberg. Codeberg disabled Actions and recommends that public Forgejo hosts do the same until a fix is in place. It said no other users or organizations on its service were affected, and its notice does not describe the exploit, the permissions it needs, or whether any release was affected. Actions is on by default from Forgejo 1.21 when `app.ini` does not set it.

| | |
|---|---|
| Affected | Not published. Treat any Forgejo with Actions on as exposed, public servers first |
| Fixed | None announced as of Dec. 23, 2026. 17.0.4 and 15.0.14 LTS (Dec. 17) predate the warning |

`check` finds Forgejo by its binary and reads `forgejo --version`, then reads the active `app.ini` (the `--config` of the running process, then the usual places), the `FORGEJO__actions__ENABLED` and `GITEA__actions__ENABLED` overrides in the running process's environment, and `app.ini` files in running containers. Actions counts as on when `[actions] ENABLED` says so, or says nothing on 1.21 or later. It also notes a runner installed on the host. It never prints a secret or token. `hunt` lists commits in the last 30 days (`--days N`) that changed `.forgejo/workflows`, `.gitea/workflows`, or `.github/workflows` in every hosted repository, with author and date, and lists runner registrations and runner job activity in the journal. Review job logs and releases in Site Administration too, including activity before Actions was turned off. Workflows can read stored secrets, so revoke and replace any secret a job may have exposed.

`mitigate` sets `ENABLED = false` under `[actions]` in the active `app.ini`, adding the section if it is missing and changing no other line, keeps the original, and with `--restart` restarts the `forgejo` (or `gitea`) systemd unit; Forgejo reads `app.ini` only at start. Where an environment override turns Actions on, or Forgejo runs in a container, it says to set `FORGEJO__actions__ENABLED=false` and recreate the container. `rollback` puts `app.ini` back byte for byte, and refuses if something else changed the file since (`--force` overrides). Tell teams whose builds and releases depend on Actions before the pause, and switch it back on only after Forgejo announces a fix.

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/developer/forgejo/forgejo-actions-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/developer/forgejo/forgejo-actions-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less forgejo-actions-check.sh
   chmod +x forgejo-actions-check.sh
   ```

3. Check this host (as root, so it can read everything it needs).

   ```bash
   sudo ./forgejo-actions-check.sh check
   ```

### Commands

| Command | What it does |
|---|---|
| `check` | Read-only: Forgejo version, whether Actions is on (app.ini, the default, environment overrides), runners, containers |
| `hunt [--days N]` | Read-only: workflow file changes in hosted repositories, runners and their recent jobs |
| `mitigate [--dry-run] [--restart]` | **Changes the host (root).** Set [actions] ENABLED = false in the active app.ini (backed up first), then restart Forgejo |
| `rollback [--dry-run] [--restart] [--force]` | **Changes the host (root).** Put app.ini back byte for byte, if nothing else changed it since |
| `version` | Prints the script version |

### How to read the result

Exit codes: check: 0 nothing to do, 1 Actions is on (or cannot be ruled out), 2 could not check. hunt: 0 nothing found, 1 something to look at, 2 could not check. No Forgejo: not applicable, exit 0.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host. Commands that change the host take `--dry-run` first: run it, read what it would do, then run the command.

### Sources

- Codeberg, [notice of Dec. 22, 2026](https://social.anoxinon.de/@Codeberg/117831508891479730): exploitation and advice to public Forgejo operators
- Forgejo, [Actions administration](https://forgejo.org/docs/latest/admin/actions/) (default setting and how to disable it) and [configuration cheat sheet](https://forgejo.org/docs/latest/admin/config-cheat-sheet/) (restart requirement)
- Forgejo, [Actions security](https://forgejo.org/docs/latest/user/actions/security/) (secrets and logs)
- Forgejo, [releases](https://forgejo.org/releases/) and [security announcements](https://codeberg.org/forgejo/security-announcements/issues)
- CISA, [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (checked Dec. 22, 2026)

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
