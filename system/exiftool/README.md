# ExifTool: CVE-2026-151084 check, hunt and GitLab stopgap

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="exiftool-check"></a>

## ExifTool runs Perl code hidden in image metadata (CVE-2026-151084)

**Script:** [`system/exiftool/exiftool-check.sh`](exiftool-check.sh)

Apps that take image uploads often strip the hidden metadata first, so a customer does not publish the location of their home by accident. GitLab does, and so do many other apps, with ExifTool. In ExifTool 13.20 through 13.67, a JSON object hidden in an image's metadata can be taken for one of ExifTool's own Perl expressions and run, with the rights of the process that handles the image. For a web app that process can usually read `.env`: the database password and the API keys. ExifTool fixed it in 13.68 on Dec. 10, 2026, and the CPAN Security Group announced it on Dec. 13. Ubuntu rates it 9.8. It was not on CISA's KEV list as of Dec. 18, 2026, and no attacks had been reported.

Having ExifTool installed is not enough to be exposed. The CPAN advisory names two cases: copying metadata with `-tagsFromFile`, even from an image to itself (which is how metadata is stripped), or reading with the `Struct` option on.

| | Affected | Fixed |
|---|---|---|
| ExifTool | 13.20 to 13.67 | 13.68 (Dec. 10, 2026) |
| GitLab self-managed | 18.7.0 to 19.4.12, 19.5.0 to 19.5.10, 19.6.0 to 19.6.3 | 19.4.13, 19.5.11, 19.6.4 (Dec. 15, 2026; GitLab.com is already fixed) |
| `exiftool-vendored` (npm) | 29.2.0 to 39.5.x | 39.6.0 (Dec. 16, 2026, with ExifTool 13.69; needs Node.js 22 or later) |
| Immich | 3.4.3 pins `exiftool-vendored` 39.0.1 | 4.0.0 (Dec. 18, 2026) has 39.6.0 |

`exiftool-vendored` brings its own ExifTool, so an updated system ExifTool does not help an app that uses it, and it reads with `struct=1` by default: an app that only reads the date a photo was taken is in the second case above. `npm audit` reported nothing for an affected version on Dec. 20, and `npm update` does not cross major versions, so install `exiftool-vendored@latest`. Distribution packages on Dec. 20: Debian 13 (trixie) 13.25, Ubuntu 26.04 13.50, Alpine 3.22 13.30, and Alpine 3.23 on ARM 13.55 are affected; Alpine 3.23 on Intel and AMD has 13.68; Ubuntu 22.04 and 24.04 carry 12.x, below the affected range. Debian's tracker also lists Debian 12's 12.57 as affected, unlike the upstream advisory, so `check` reports it for review.

`check` reads every `exiftool` on `PATH`, every copy of the `Image::ExifTool` module (the one each `exiftool` loads, bundled copies included), the package changelog (a backport shows there), a GitLab Omnibus install (its `VERSION` and the embedded `exiftool`), and every `node_modules/exiftool-vendored`, on the host and in running containers. `hunt` reads GitLab's and the system's logs for Perl evaluation errors from ExifTool, the trace metadata taken for code leaves, and looks for processes started by a running `exiftool`. `mitigate --gitlab-signup` turns off GitLab's open sign-up until the update, so strangers cannot get an account and upload an image, and records the old value for `rollback`.

### For apps that only strip metadata

If an app calls ExifTool only to remove the location and turn the image the right way up, and already has `sharp`, re-encoding does both, and the new file carries no metadata by default:

```js
await sharp(upload).autoOrient().jpeg({ quality: 85 }).toFile(clean)
```

An app that still needs to read metadata should run the fixed ExifTool in its own container that cannot read the app's secrets. On a Debian-based image, ExifTool 13.68 can be installed from its source tag (remove `libimage-exiftool-perl` from the old Dockerfile):

```dockerfile
RUN apt-get update && apt-get install -y --no-install-recommends perl curl ca-certificates \
 && mkdir -p /opt/exiftool \
 && curl -fsSL https://github.com/exiftool/exiftool/archive/refs/tags/13.68.tar.gz \
  | tar xz -C /opt/exiftool --strip-components=1 \
 && ln -s /opt/exiftool/exiftool /usr/local/bin/exiftool \
 && rm -rf /var/lib/apt/lists/*
```

The same Dockerfile can give different ExifTool versions on ARM and on Intel or AMD (Alpine 3.23 above), so check the version inside each built image.

### If an app took images from strangers while affected

Update first, then restart. Look for unknown processes, cron entries, systemd units, and SSH keys. Keep any suspicious image: copy it aside rather than delete it, since it is the only record of what ran. If anything looks wrong, rotate every secret the image process could read: database passwords, API keys, deploy tokens, and on GitLab also CI/CD variables and runner tokens. GitLab's advisory includes its own detection pattern; run it too.

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/system/exiftool/exiftool-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/system/exiftool/exiftool-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less exiftool-check.sh
   chmod +x exiftool-check.sh
   ```

3. Check this host (as root, so it can read everything it needs).

   ```bash
   sudo ./exiftool-check.sh check
   ```

### Commands

| Command | What it does |
|---|---|
| `check [DIR ...]` | Read-only: exiftool, Image::ExifTool, GitLab, exiftool-vendored, on the host and in containers |
| `hunt` | Read-only: Perl eval errors from ExifTool in GitLab and app logs, and what to review |
| `mitigate --gitlab-signup [--container NAME] [--dry-run]` | **Changes the host (root).** GitLab: turn off open sign-up until the update (records the old value) |
| `rollback [--container NAME] [--dry-run]` | **Changes the host (root).** Turns open sign-up back on, if mitigate turned it off |
| `version` | Prints the script version |

### How to read the result

Exit codes: check: 0 nothing to do, 1 affected, 2 could not check. hunt: 0 nothing found, 1 something to look at, 2 could not check. Nothing found: not applicable, exit 0.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host. Commands that change the host take `--dry-run` first: run it, read what it would do, then run the command.

### Sources

- CPAN Security Group, [CVE-2026-151084: Image::ExifTool evaluates Perl code from a JSON object in image metadata](https://lists.security.metacpan.org/) (Dec. 13, 2026)
- GitLab, [Critical patch release: 19.6.4, 19.5.11, 19.4.13](https://about.gitlab.com/releases/categories/releases/) (Dec. 15, 2026)
- [ExifTool version history](https://exiftool.org/history.html) (13.68, Dec. 10, 2026)
- PhotoStructure, [exiftool-vendored releases](https://github.com/photostructure/exiftool-vendored.js/releases) (39.6.0, Dec. 16, 2026)
- [Ubuntu CVE tracker](https://ubuntu.com/security/CVE-2026-151084) and [Debian security tracker](https://security-tracker.debian.org/tracker/CVE-2026-151084)
- Bảo Mật AI, "Ảnh JPEG giấu mã trong phần EXIF" (Dec. 20, 2026): the version tests of distribution images, `exiftool-vendored`, and Immich cited above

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
