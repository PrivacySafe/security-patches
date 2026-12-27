# Dropbear SSH: ECDSA key leak

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="dropbear-ecdsa-check"></a>

## Dropbear ECDSA timing leak

**Script:** [`system/dropbear/dropbear-ecdsa-check.sh`](dropbear-ecdsa-check.sh)

CVE-2026-146431. Dropbear, the small SSH server and client used in many routers and embedded devices, signs with ECDSA through LibTomCrypt in a way that leaks timing, and enough signatures can expose the private key. The server signs with its host key during key exchange, before anyone logs in, so anyone who can connect can collect signatures; a stolen host key lets someone impersonate the server, though it does not by itself let them log in. A stolen ECDSA user key that `dbclient` used with an untrusted server could let someone sign in wherever that key is trusted; a passive observer should not see user signatures inside the encrypted session. With ideal timing measurements, Dropbear estimates that a P-256 key could leak after 1,300 to 2,000 signatures on a 32-bit system, or 1.3 to 2 million on a 64-bit system. No public exploit and no attacks were reported as of Dec. 14, 2026, and it is not on CISA's KEV list.

| | |
|---|---|
| Affected | Dropbear 2013.62 up to, but excluding, 2026.95, signing with an ECDSA host key or user key |
| Fixed | Dropbear 2026.95 (Dec. 9, 2026) fixes its bundled LibTomCrypt. A build that uses the system's LibTomCrypt needs that library patched too |
| Debian | Debian 12: `dropbear` 2022.83-1+deb12u4 and `libtomcrypt` 1.18.2-6+deb12u1. Debian 13: both listed as vulnerable on Dec. 14, 2026 |
| OpenWrt | 24.10.8 and 25.12.6 build Dropbear without ECDSA by default; check custom builds and older snapshots. The main branch enabled ECDSA by default, except on small-flash devices, before it took the fix on Dec. 10, 2026 |
| Not affected | A build without ECDSA support, and servers and clients that never sign with an ECDSA key |

```bash
sudo ./dropbear-ecdsa-check.sh check                      # read-only
./dropbear-ecdsa-check.sh check --host router.lan:22      # also ask a remote server, from any host with ssh-keyscan
sudo ./dropbear-ecdsa-check.sh mitigate --restart         # sign with Ed25519 and RSA host keys only
sudo ./dropbear-ecdsa-check.sh rollback --restart         # put the configuration back
sudo ./dropbear-ecdsa-check.sh update                     # upgrade dropbear and libtomcrypt with the package manager
sudo ./dropbear-ecdsa-check.sh rotate                     # after patching: a new ECDSA host key
```

### What `check` looks at

| Area | What it reads | What it reports |
|---|---|---|
| Version | `dropbear -V`, `dbclient -V`, the `dropbear` or `dropbear-bin` package | Before 2026.95 (CRIT), a Debian 12 package before the fix (CRIT), another distribution's package (WARN: compare with its advisory) |
| Key types | `dropbearkey -h` | A build without ECDSA: not affected |
| Library | `ldd` on `dropbear`, the `libtomcrypt` package | A Dropbear that uses the system LibTomCrypt, which needs its own fix |
| Host keys in use | each running server's command line in `/proc`: its `-r` files, or the default files in `/etc/dropbear`; `-R` | An ECDSA host key, or `-R`, which makes keys of any type on demand |
| What it offers | `ssh-keyscan -t ecdsa` against each port it listens on | A port that offers an ECDSA host key to anyone who connects |
| User keys | `~/.ssh/id_*` and Dropbear identity files under `/root` and `/home` | ECDSA user keys to replace if `dbclient` used them repeatedly with an untrusted server |
| A remote server (`--host`) | `ssh-keyscan` | The server's version banner and whether it offers an ECDSA host key, for routers and appliances you cannot log in to |

### What `mitigate` changes

`mitigate` makes Dropbear sign only with Ed25519 and RSA host keys, making an Ed25519 key with `dropbearkey` if there is none. On OpenWrt it sets `list keyfile` in `/etc/config/dropbear` for every Dropbear instance; on Debian and Ubuntu it sets `DROPBEAR_EXTRA_ARGS` in `/etc/default/dropbear` to name the keys with `-r`, keeping your other options. It also removes `-R`: in our tests with Dropbear 2022.83, a server started with `-R` still offered an ECDSA host key even when `-r` named only an Ed25519 key. It warns if the systemd unit itself passes `-R`. With `--restart` it restarts Dropbear and asks each port, with `ssh-keyscan`, whether it still offers ECDSA. The ECDSA key file is left where it is. Clients that pinned the ECDSA host key will ask to accept the Ed25519 one: check its fingerprint with the server's owner before accepting.

Every file it changes is copied first to `/var/backups/psf-security-patches/dropbear-ecdsa/`, and `rollback` restores them and removes any key `mitigate` made. Elsewhere, start Dropbear with `-r` for each Ed25519 or RSA key file and without `-R`. On a router whose stock firmware has no shell, use the vendor's firmware update.

`update` runs the package manager (apt, dnf, yum, apk, or opkg) for Dropbear and LibTomCrypt and checks again. `rotate` replaces the ECDSA host key with a new P-256 key once Dropbear and its library are fixed, keeping the old one in the backup folder; publish the new fingerprint. Replace ECDSA user keys yourself, and remove the old public keys from the accounts that trust them. A key that an affected Dropbear never signed with does not need replacing.

Tested against Dropbear 2022.83 on Ubuntu 24.04 (Debian layout), and against a stand-in `uci` for the OpenWrt layout.

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/system/dropbear/dropbear-ecdsa-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/system/dropbear/dropbear-ecdsa-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less dropbear-ecdsa-check.sh
   chmod +x dropbear-ecdsa-check.sh
   ```

3. Check this host (as root, so it can read everything it needs).

   ```bash
   sudo ./dropbear-ecdsa-check.sh check
   ```

### Commands

| Command | What it does |
|---|---|
| `check` | Read-only: versions, library, host keys in use, user keys |
| `check --host HOST[:PORT]` | Also ask a remote SSH server (needs ssh-keyscan) |
| `mitigate [--dry-run] [--restart]` | **Changes the host (root).** Sign with Ed25519 and RSA host keys only |
| `rollback [--dry-run] [--restart]` | **Changes the host (root).** Put the configuration back |
| `update [--dry-run]` | **Changes the host (root).** Upgrade dropbear and libtomcrypt with the package manager |
| `rotate [--dry-run] [--force]` | **Changes the host (root).** After patching: a new ECDSA host key |
| `version` | Prints the script version |

### How to read the result

Exit codes: check: 0 nothing to do, 1 affected or a key to replace, 2 could not check. No Dropbear found: not applicable, exit 0.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host. Commands that change the host take `--dry-run` first: run it, read what it would do, then run the command.

Sources: [CVE record and CISA assessment](https://cveawg.mitre.org/api/cve/CVE-2026-146431); [Dropbear 2026.95 release notes](https://github.com/mkj/dropbear/releases/tag/DROPBEAR_2026.95); [Dropbear maintainer on the bundled and system library fixes (Dec. 11, 2026)](https://lists.ucc.gu.uwa.edu.au/pipermail/dropbear/2026q4/002409.html); [LibTomCrypt fix](https://github.com/libtom/libtomcrypt/commit/e019291702c064459ee8cbff57fab2098f7f518c); [Debian security tracker](https://security-tracker.debian.org/tracker/CVE-2026-146431); [OpenWrt 25.12.6 build options](https://github.com/openwrt/openwrt/blob/v25.12.6/package/network/services/dropbear/Config.in#L864-L877); [OpenWrt 25.12 update](https://github.com/openwrt/openwrt/pull/27306); [OpenWrt main branch update](https://github.com/openwrt/openwrt/pull/27374); [OpenWrt's Dropbear init script](https://github.com/openwrt/openwrt/blob/main/package/network/services/dropbear/files/dropbear.init); [Dropbear maintainer on passive observers](https://news.ycombinator.com/item?id=50884872); [RFC 4253, section 8](https://www.rfc-editor.org/rfc/rfc4253.html#section-8); [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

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
