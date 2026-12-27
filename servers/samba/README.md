# Samba: CVE-2026-125632 check, hunt and mitigation

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="samba-svcctl-check"></a>

## Samba leaks password hashes without a login (CVE-2026-125632, CVE-2026-135113, CVE-2026-151236)

**Script:** [`servers/samba/samba-svcctl-check.sh`](samba-svcctl-check.sh)

Anyone who can connect to a Samba server in its default configuration can read up to 8 KiB of its memory per request, without logging in, through the `QueryServiceStatusEx` call of the `svcctl` RPC service. Thoughtful, which reported the flaw, used it to steal password hashes, a domain controller's machine account password (and with it every hash in the domain, `krbtgt` included), and other users' SMB session keys. The flaw dates from Samba 3.4.0 (July 2009). Samba rates it 9.8, while Ubuntu and Red Hat rate it 7.5. A public exploit has been on GitHub since Dec. 21, 2026. No exploitation had been reported, and it was not on CISA's KEV list as of Dec. 22.

The same Samba releases fix two related flaws. CVE-2026-135113 (9.8) is a heap overflow in the LDAP server of Active Directory domain controllers, in 64-bit builds since 4.0.0. It needs no login, may run code as root, and has no workaround. CVE-2026-151236 (8.1) is the talloc truncation behind it, fixed in talloc 2.6.0: rebuild a Samba you built yourself against the system's talloc.

| | |
|---|---|
| Affected | Every Samba version since 3.4.0 that lacks the fix, in its default configuration |
| Fixed upstream | 4.25.4, 4.24.11, and 4.23.15 (Dec. 17, 2026) |
| Debian | 13: `2:4.22.11+dfsg-0+deb13u3` (DSA-6719-1); testing and unstable: `2:4.25.4+dfsg-1`. Debian 12 had no fix on Dec. 25 |
| Ubuntu (USN-9885-1, Dec. 18) | 26.04 LTS: `2:4.23.6+dfsg-1ubuntu2.8`; 24.04 LTS: `2:4.19.5+dfsg-4ubuntu9.12`; 22.04 LTS: `2:4.15.13+dfsg-0ubuntu1.17`; 20.04, 18.04, 16.04, and 14.04 LTS through Ubuntu Pro. Ubuntu 26.10 had no fix on Dec. 25 |
| Red Hat | `libtalloc` updates for CVE-2026-151236 only (see [Red Hat advisories](#red-hat-advisories)). Its list of Dec. 24 has no update for CVE-2026-125632; its mitigations are restricting the ports and `restrict anonymous = 2` |

`check` finds `smbd` and decides by the package as well as the version: a package changelog that names the CVE, or a package at or above the distribution's fixed release, counts as fixed whatever the upstream version says. It reports Samba processes that still run the code from before an update, the server role, whether anonymous access is refused, and the addresses Samba listens on, and it checks running containers. `hunt` looks for crashes of the RPC process `rpcd_classic`, for RPC logins with a wrong password (the attack uses one to load an account's hash into memory), and for addresses with many anonymous sessions. Samba's default log level records little of this, so an empty result is not proof.

`mitigate` adds `restrict anonymous = 2` to `smb.conf` between marker comments, after `testparm` has read the new file, and reloads Samba. That stops the attack without a login, but any user with an account can still read memory, some older clients need anonymous access, guest shares can stop working, and it does nothing for CVE-2026-135113. With `--allow`, it also adds an nftables table of its own (`inet psf_samba`) that accepts TCP 139 and 445, and on a domain controller the LDAP ports 389, 636, 3268, and 3269, only from loopback and the addresses you name. That table is not saved, so a reboot removes it. `rollback` undoes both.

### If you suspect the flaw was used

Update and restart Samba first, because an update does not take back what was stolen. Then change the passwords of the accounts that signed in to the server. On Active Directory, also change the domain controllers' machine account passwords, and `krbtgt` twice, with the waiting period between the two changes.

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/servers/samba/samba-svcctl-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/servers/samba/samba-svcctl-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less samba-svcctl-check.sh
   chmod +x samba-svcctl-check.sh
   ```

3. Check this host (as root, so it can read everything it needs).

   ```bash
   sudo ./samba-svcctl-check.sh check
   ```

4. Until the fixed package is installed, preview the mitigation with your own networks, then apply it.

   ```bash
   sudo ./samba-svcctl-check.sh mitigate --allow 192.0.2.0/24 --dry-run
   sudo ./samba-svcctl-check.sh mitigate --allow 192.0.2.0/24
   ```

### Commands

| Command | What it does |
|---|---|
| `check` | Read-only: the version and package fix, the server role, anonymous access, listening ports, old code still running, and containers |
| `hunt` | Read-only: crashes of the RPC process, and failed RPC logins and anonymous sessions in Samba's logs |
| `mitigate [--allow CIDR[,CIDR]] [--dry-run]` | **Changes the host (root).** Sets `restrict anonymous = 2`; with `--allow`, also refuses the Samba ports from every other address |
| `rollback [--dry-run]` | **Changes the host (root).** Undoes what mitigate did, from its backup and records |
| `version` | Prints the script version |

### How to read the result

Exit codes: check: 0 nothing to do, 1 affected, 2 could not check. hunt: 0 nothing found, 1 something to look at, 2 could not check. No Samba server: not applicable, exit 0.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host. Commands that change the host take `--dry-run` first: run it, read what it would do, then run the command.

### Sources

- Samba, [CVE-2026-125632](https://www.samba.org/samba/security/CVE-2026-125632.html), [CVE-2026-135113](https://www.samba.org/samba/security/CVE-2026-135113.html), and [CVE-2026-151236](https://www.samba.org/samba/security/CVE-2026-151236.html); [4.25.4 release notes](https://www.samba.org/samba/history/samba-4.25.4.html) (Dec. 17, 2026)
- Thoughtful, [analysis of the flaw](https://thoughtfullab.com/samba-security-risk.html)
- Ubuntu, [CVE-2026-125632](https://ubuntu.com/security/CVE-2026-125632); Debian, [CVE-2026-125632](https://security-tracker.debian.org/tracker/CVE-2026-125632); Red Hat, [CVE-2026-125632](https://access.redhat.com/security/cve/CVE-2026-125632)

<!-- rhsa:begin (generated by packaging/rhsa/rhsa.py from Red Hat's advisory list: edit placement.json or the data, not this block) -->
## Red Hat advisories

Red Hat's advisory list (security advisories released 2025-12-01 to 2026-12-24) names the CVEs below. A Red Hat build is judged by its RPM release, not by the upstream version number, because Red Hat backports fixes: the advisory names the release that fixes it. A CVE with no advisory in the list has none for that period, which is not the same as not affected. The current state is on [Red Hat's CVE database](https://access.redhat.com/security/security-updates/#/cve).

These are libtalloc packages. Red Hat's list of Dec. 24, 2026 names CVE-2026-125632 and CVE-2026-135113 in no advisory.

| Advisory | Released | Severity | Package and stream | CVEs on this page |
|---|---|---|---|---|
| [RHSA-2026:121381](https://access.redhat.com/errata/RHSA-2026:121381) | 2026-12-22 | Important | `libtalloc-2.4.4-2.el9_9` (RHEL 9.9) | CVE-2026-151236 |
| [RHSA-2026:121481](https://access.redhat.com/errata/RHSA-2026:121481) | 2026-12-22 | Important | `libtalloc-2.4.3-100.el10_2.1` (RHEL 10.2) | CVE-2026-151236 |
| [RHSA-2026:121482](https://access.redhat.com/errata/RHSA-2026:121482) | 2026-12-22 | Important | `libtalloc-2.4.2-106.el10_0.1` (RHEL 10.0) | CVE-2026-151236 |
| [RHSA-2026:121483](https://access.redhat.com/errata/RHSA-2026:121483) | 2026-12-22 | Important | `libtalloc-2.4.3-1.el9_8.1` (RHEL 9.8) | CVE-2026-151236 |

<!-- rhsa:end -->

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
