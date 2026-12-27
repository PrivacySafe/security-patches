# anacron: CVE-2026-159651 backdoor check, hunt and stopgap

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="anacron-backdoor-check"></a>

## anacron backdoor (CVE-2026-159651)

**Script:** [`system/anacron/anacron-backdoor-check.sh`](anacron-backdoor-check.sh)

A commit to Debian's anacron in December 2025, presented as a fix that added hash checking for anacron files, hid a backdoor. A local user who writes a 4,096-byte file named `/tmp/anacron-XXXXXXX` whose SHA-256 matches a digest hidden in one of anacron's error messages gets that file run as root, through anacron's mail command, and the hidden job is left out of anacron's log messages. The payload is unknown; Google Security, which found the backdoor during an audit of Debian packages, presumes it is a stager that runs more code. It reported the backdoor to Debian on Dec. 23, 2026 and made it public on Dec. 24. The CVE record rates it 7.0 (local access, high attack complexity).

| | |
|---|---|
| Affected | anacron 2.3-46 through 2.3-53: Debian testing and unstable since December 2025, Ubuntu 26.10 (2.3-50ubuntu1), Kali rolling, and Raspbian testing |
| Fixed | 2.3-53.1, which reverts the code: Debian unstable on Dec. 24, 2026, Debian testing and Kali rolling on Dec. 25. Ubuntu 26.10: 2.3-50ubuntu1.1 (USN-9926-1, Dec. 25). Ubuntu's next release, in development: 2.3-53.1ubuntu1 |
| Not affected | Debian 13 (trixie, 2.3-43) and Ubuntu 26.04 LTS and older (versions before 2.3-46) |

`check` decides by the binary as well as the version: the backdoored build carries the hidden digest (a base64 string starting `AAAAAAABKCDX8ts7Ik86X`) and the text "Hash for anacrontab" of the fake hash feature. A version in the range whose binary has neither is reported as a distribution fix that kept the version number, and a binary that has them is affected whatever its version. Running containers are checked by their binary. `hunt` looks in `/tmp` and `/var/tmp` for `anacron-XXXXXXX` files, compares each with the payload's SHA-256 (`d7f2db3b...4d01d`) and with the payload marker Apiiro reported after disclosure, flags any file of exactly 4,096 bytes, lists processes anacron started that are not `run-parts`, and lists root-owned files changed since December 2025 in places a stager would use. It also reads `/var/log/dpkg.log` and its rotated copies for an affected version installed in the past, because a host that is fixed today, or no longer has anacron, may have run the backdoored one since Dec. 18, 2025. Check older images and backups too. The trigger file can be deleted after use, so an empty result is not proof.

`mitigate` removes the execute bits from `/usr/sbin/anacron` and stops and disables `anacron.timer` and `anacron.service`, so the backdoor cannot run. Debian's `/etc/crontab` runs `cron.daily`, `cron.weekly`, and `cron.monthly` itself when anacron is not executable (`test -x /usr/sbin/anacron ||`), so scheduled jobs keep running on a machine that is on at those times; `mitigate` checks for that line first and warns when it is missing. `rollback` restores the old mode and units. Updating to a fixed version replaces the binary and ends the stopgap. If the digest or the marker matched, the payload ran as root: rebuild the host rather than clean it.

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/system/anacron/anacron-backdoor-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/system/anacron/anacron-backdoor-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less anacron-backdoor-check.sh
   chmod +x anacron-backdoor-check.sh
   ```

3. Check this host (as root, so it can read everything it needs).

   ```bash
   sudo ./anacron-backdoor-check.sh check
   ```

### Commands

| Command | What it does |
|---|---|
| `check` | Read-only: the package version and the backdoor code in the binary, on the host and in containers |
| `hunt` | Read-only: trigger files in /tmp, the payload's digest and marker, affected versions installed in the past, what anacron ran |
| `mitigate [--force] [--dry-run]` | **Changes the host (root).** Make /usr/sbin/anacron non-executable and stop its timer and service; cron then runs cron.daily itself |
| `rollback [--dry-run]` | **Changes the host (root).** Undoes what mitigate did, from its backups and manifest |
| `version` | Prints the script version |

### How to read the result

Exit codes: check: 0 nothing to do, 1 affected, 2 could not check. hunt: 0 nothing found, 1 something to look at, 2 could not check. No anacron: not applicable, exit 0.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host. Commands that change the host take `--dry-run` first: run it, read what it would do, then run the command.

### Sources

- Google Security, [backdoor in upstream anacron since Dec 2025](https://www.openwall.com/lists/oss-security/2026/12/24/12), oss-security (Dec. 24, 2026)
- [CVE-2026-159651](https://www.cve.org/CVERecord?id=CVE-2026-159651)
- [Debian anacron package](https://tracker.debian.org/pkg/anacron) (2.3-53.1 in unstable and testing)
- Ubuntu, [USN-9926-1](https://ubuntu.com/security/notices/USN-9926-1) (Dec. 25, 2026)
- tldrcve, [CVE-2026-159651](https://tldrcve.com/CVE-2026-159651)
- The Cyber Sec Guru, [Anacron backdoor (CVE-2026-159651)](https://thecybersecguru.com/news/anacron-backdoor-cve-2026-159651): distribution versions, the Ubuntu status, and Apiiro's payload marker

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
