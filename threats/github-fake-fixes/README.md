# GitHub fake fixes: malware in replies to bug reports

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="fake-fix-check"></a>

## GitHub fake fixes

**Scripts:** [`threats/github-fake-fixes/fake-fix-check.ps1`](fake-fix-check.ps1) for Windows, and [`threats/github-fake-fixes/fake-fix-check.sh`](fake-fix-check.sh) for GNU/Linux, macOS, and repository maintainers

Attackers reply to GitHub bug reports, within minutes and quoting the exact error and version, with a PowerShell command that "fixes" the bug: it downloads and runs malware. They targeted users of Codex and Claude Code among others. BleepingComputer (Dec. 19, 2026) counted 50 such comments from 36 accounts across 45 repositories, among them Audacity (issue 13144), Bambu Studio, and v2rayN, and tied the command to the domain `syslog[.]sbs` and a download that starts `runtime.exe`. What the malware installs, and how the attackers got the accounts, were not known. Reading an issue runs nothing; pasting the command does. No CVE: this is an incident.

| | |
|---|---|
| Indicators | The domain `syslog[.]sbs`; a download that starts `runtime.exe`. Many legitimate programs ship a file of that name: it is a lead, not proof |
| Who | Anyone who pasted a command from a stranger's reply to a GitHub issue, mostly on Windows. Users of AI coding tools were named targets |
| If it ran | Disconnect the computer. On a work computer, call the security team from another device with the issue link and the time, and keep the evidence. From a clean device, change the GitHub password, replace every token and SSH key the computer could use, and review GitHub's security log, authorized apps, collaborators, and recent commits |

`fake-fix-check.ps1 hunt` (the default) reads every profile's PowerShell history for `syslog.sbs` and for commands that download and run code (`iwr` or `irm` into `iex`, `DownloadString`, `-EncodedCommand`); looks for `runtime.exe` in folders users can write, in Prefetch, in Run keys, and in scheduled tasks; reads the DNS cache, the hosts file, the PowerShell script block log, the DNS client log, and Sysmon DNS events for the domain; and lists Microsoft Defender's recent detections and the AI coding tools whose tokens to replace. `check` shows whether the domain is blocked and whether PowerShell script block logging, which records what a pasted command ran, is on. `mitigate` blocks the domain in the hosts file and flushes the DNS cache; with `-Logging` it also turns on script block logging. `rollback` undoes both.

`fake-fix-check.sh hunt` does the same on GNU/Linux and macOS: bash, zsh, fish, and PowerShell histories, the hosts file, the journal and common logs, `runtime.exe` in home folders (Wine and Proton prefixes too), and AI tool folders. `scan-repo OWNER/REPO` reads a repository's issue comments of the last 30 days (`--days N`) through the GitHub CLI, flags those that name the domain or tell readers to download and run code, and shows each link, author, and the author account's age; with `--minimize` it hides each flagged comment as spam, asking first unless `--yes`. `mitigate` and `rollback` block and unblock the domain in `/etc/hosts`.

A hosts entry stops one domain, and other campaigns use other names. The defense that lasts is never to run a command a stranger posts in a bug report: check the project's documentation, or ask a maintainer.

### Quick start on Windows

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```powershell
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   Invoke-WebRequest -UseBasicParsing -OutFile fake-fix-check.ps1 https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/threats/github-fake-fixes/fake-fix-check.ps1
   ```

2. Read it before running it. It saves the file; it runs nothing it downloads.

   ```powershell
   notepad .\fake-fix-check.ps1
   ```

3. Hunt this computer, as Administrator to read every profile.

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\fake-fix-check.ps1 hunt
   ```

### Commands on Windows

| Command | What it does |
|---|---|
| `hunt` (default) | Read-only: PowerShell histories, `runtime.exe`, Run keys, scheduled tasks, DNS cache, hosts file, event logs, Defender detections, AI tool folders |
| `check` | Read-only: whether `syslog.sbs` is blocked, and whether PowerShell script block logging is on |
| `mitigate [-Logging] [-DryRun]` | **Changes the computer (Administrator).** Block the domain in the hosts file and flush the DNS cache; `-Logging` also turns on script block logging |
| `rollback [-DryRun]` | **Changes the computer (Administrator).** Remove the marked hosts entries and put script block logging back as it was |
| `version` | Prints the script version |

Options: `-Users alice,bob` (hunt only these profiles), `-Days 30` (how far back hunt reads event logs), `-StateDir`. Exit codes: `0` nothing found or done, `1` something to look at or a step failed, `2` something could not be read, or no rights.

### Quick start on GNU/Linux and macOS

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/threats/github-fake-fixes/fake-fix-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/threats/github-fake-fixes/fake-fix-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less fake-fix-check.sh
   chmod +x fake-fix-check.sh
   ```

3. Hunt this computer (as root to read every account), or scan a repository you maintain.

   ```bash
   ./fake-fix-check.sh check
   ```

### Commands on GNU/Linux and macOS

| Command | What it does |
|---|---|
| `hunt` | Read-only: shell histories, hosts file, logs, runtime.exe, AI tool folders |
| `scan-repo OWNER/REPO [--days N]` | Read-only: issue comments that tell readers to download and run code (needs gh) |
| `scan-repo OWNER/REPO --minimize [--yes]` | Hide the flagged comments as spam (needs gh with write access) |
| `mitigate [--dry-run]` | **Changes the host (root).** Block syslog.sbs in /etc/hosts |
| `rollback [--dry-run]` | **Changes the host (root).** Undoes what mitigate did, from its backups and manifest |
| `version` | Prints the script version |

### How to read the result

Exit codes: hunt and scan-repo: 0 nothing found, 1 something to look at, 2 could not check. mitigate and rollback: 0 done, 1 a step failed, 2 bad arguments or no rights.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host. Commands that change the host take `--dry-run` first: run it, read what it would do, then run the command.

### Sources

- [BleepingComputer](https://www.bleepingcomputer.com/), Dec. 19, 2026: the comments, the accounts, `syslog[.]sbs`, and `runtime.exe`
- [Audacity issue 13144](https://github.com/audacity/audacity/issues/13144): a PowerShell reply flagged and removed on Dec. 19, 2026
- [tldrcve: GitHub fake fixes](https://tldrcve.com/github-fake-fixes/), Dec. 20, 2026
- GitHub documentation on [reporting abuse](https://docs.github.com/en/communities/maintaining-your-safety-on-github/reporting-abuse-or-spam) and [managing disruptive comments](https://docs.github.com/en/communities/moderating-comments-and-conversations/managing-disruptive-comments)

## Before you run it

- `hunt` and `scan-repo` change nothing. `mitigate` edits the hosts file (and, on Windows with `-Logging`, one policy value), keeps a copy, and marks every line it adds; `rollback` removes only those lines.
- Run `hunt` as root or Administrator: other accounts' histories, Prefetch, and some logs are unreadable otherwise, and the script says so.
- A clean result covers the indicators in one report. It does not prove a computer is clean.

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
