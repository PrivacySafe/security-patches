# OpenSSH: post-quantum key exchange

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="ssh-pq-kex-check"></a>

## SSH post-quantum key exchange

**Script:** [`system/openssh/ssh-pq-kex-check.sh`](ssh-pq-kex-check.sh)

No CVE: a configuration check of the SSH client of the user who runs it, on macOS or GNU/Linux, and, as root, of what this host's sshd accepts. The client part needs no root and runs with the bash that macOS ships (3.2). To change sshd and every account on a GNU/Linux server, use [`pq-readiness.sh apply ssh`](../post-quantum/README.md#pq-readiness).

OpenSSH 9.0 and later use a hybrid post-quantum key exchange by default (`sntrup761x25519-sha512`, and `mlkem768x25519-sha256` from OpenSSH 10), but the client uses the first algorithm in its own list that the server also supports. macOS 26 ships `/etc/ssh/crypto.conf`, included from `/etc/ssh/ssh_config.d/100-macos.conf`, with:

```
KexAlgorithms ^ecdh-sha2-nistp256
```

The `^` moves classical ECDH on P-256 to the front, and nearly every SSH server supports it, so nearly every SSH connection from a Mac, `git` over SSH included, uses classical key exchange even when the server offers post-quantum ([Sudolabs, Dec. 3, 2026](https://sudolabs.nz/blog/macos-ssh-post-quantum-key-exchange-fix)). Hardening guides, old dotfiles and crypto policies can do the same on GNU/Linux.

### What `check` looks at

| Area | What it reads | What it reports |
|---|---|---|
| This computer | `uname`, `sw_vers` or `/etc/os-release`, `ssh -V`, `ssh -Q kex` | OpenSSH before 9.0 (WARN, no post-quantum key exchange by default) |
| Key exchange this ssh offers | `ssh -G`, `~/.ssh/config`, `/etc/ssh/ssh_config`, and every file they include | The algorithm offered first, and the file and line that decide it: classical first (WARN; CRIT if no post-quantum algorithm is left although OpenSSH has one), an X25519 hybrid where this OpenSSH has `mlkem1024nistp384-sha384`, X25519 before P-384 in the classical fallback. A configuration ssh rejects (CRIT: no connection works) |
| Hosts named in `~/.ssh/config` | `ssh -G HOST` for each literal host name | A host for which a `Host` block puts a classical algorithm first, with the line to edit |
| Pre-standard algorithm names | the same files | Names from the Open Quantum Safe research fork of OpenSSH (WARN) |
| Server (as root) | `sshd -T` | sshd accepting no post-quantum key exchange (CRIT): a `KexAlgorithms` line in `sshd_config` drops it. The client's order decides which algorithm a session uses, so the server only has to accept one |
| Your SSH keys | `~/.ssh/id_*.pub` | RSA below 2048 bits and DSA (WARN); Ed25519, P-256 and RSA keys as information: they sign only, so a recording is not at risk from them, and P-384 is the stronger classical choice |

`test HOST` connects (`ssh -v HOST true`, with `BatchMode` so it never prompts) and reports the key exchange the two sides agreed on: hybrid post-quantum or classical, and, if classical, whether this ssh or the server is the reason.

### What `apply` writes

`apply` adds a `Host *` block at the end of `~/.ssh/config`, between two marker lines, with one `KexAlgorithms` line: the post-quantum hybrids this OpenSSH knows, the P-384 one first where it has it, then classical P-384 and P-521 ahead of X25519, then every algorithm already allowed, so no server stops connecting. ssh reads your own file before the system files and uses the first value it finds, so the block wins over `/etc/ssh/crypto.conf` without changing anything under `/etc`, and it survives macOS updates. At the end of the file it leaves a `KexAlgorithms` line that you set for one host in charge of that host.

A `KexAlgorithms` line near the top of `~/.ssh/config`, outside any `Host` block, still wins over the block. `apply` then names that line, puts the file back as it was and stops. It also checks the result with `ssh -G` and puts the file back if a post-quantum algorithm is not first. A copy of the file as it was before the first `apply` is kept in `~/.local/state/psf-security-patches/ssh-pq-kex-check/`. A symbolic link to a dotfiles folder stays a link, and a new file is created readable by you only. `rollback` removes the block and gives the file back as it was.

### Pre-standard names: Kyber and Dilithium are not ML-KEM and ML-DSA

Some tutorials, such as [IBM Developer's quantum-safe SSH tutorial](https://developer.ibm.com/tutorials/set-up-a-quantum-safe-ssh-connection/), use [OQS-OpenSSH](https://github.com/open-quantum-safe/openssh), the Open Quantum Safe project's research fork of OpenSSH, with names like `ecdh-nistp384-kyber-768-sha384` and `ssh-ecdsa-nistp384-dilithium3`. Those are draft versions of the schemes NIST later standardized as ML-KEM and ML-DSA, not the standards themselves; the fork's pure ML-KEM names (such as `mlkem768-sha256`) and names ending in `@openquantumsafe.org` are not in standard OpenSSH either. The project calls the fork experimental and says not to rely on it to protect sensitive data. Standard OpenSSH does not know the names and rejects the whole configuration file, so no SSH connection works. `ssh-pq-kex-check.sh` and `pq-readiness.sh` both flag them; use `mlkem768x25519-sha256` (OpenSSH 10), or `mlkem1024nistp384-sha384` where OpenSSH has it.

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/system/openssh/ssh-pq-kex-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/system/openssh/ssh-pq-kex-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less ssh-pq-kex-check.sh
   chmod +x ssh-pq-kex-check.sh
   ```

3. Check this host.

   ```bash
   ./ssh-pq-kex-check.sh check
   ```

### Commands

```bash
./ssh-pq-kex-check.sh check           # read-only: what ssh offers, why, and what to run
sudo ./ssh-pq-kex-check.sh check      # also what this host's sshd accepts
./ssh-pq-kex-check.sh test HOST       # connect and report the key exchange agreed with HOST
./ssh-pq-kex-check.sh apply --dry-run # show the block apply would add
./ssh-pq-kex-check.sh apply           # post-quantum first, in ~/.ssh/config
./ssh-pq-kex-check.sh rollback        # remove the block
```

Run `check`, `apply`, and `rollback` as each user whose SSH you want to check: as root they check and change root's own `~/.ssh/config`, and `check` adds sshd. `psf-run` runs `check` nightly as root. Exit codes for `check` and `test`: `0` post-quantum first, `1` configuration changes recommended, `2` could not check. `--output jsonl` needs bash 4 or later (on macOS, `brew install bash`).

### How to read the result

Exit codes: check and test: 0 post-quantum first, 1 configuration changes recommended, 2 could not check. apply and rollback: 0 done, 2 failed (the file is put back as it was).

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host.

Sources: [OpenSSH 9.0 release notes](https://www.openssh.com/txt/release-9.0); [OpenSSH 10.0 release notes](https://www.openssh.com/txt/release-10.0); [Sudolabs: your Mac is quietly turning off post-quantum SSH (Dec. 3, 2026)](https://sudolabs.nz/blog/macos-ssh-post-quantum-key-exchange-fix); [OpenSSH post-quantum](https://www.openssh.com/pq.html); [Open Quantum Safe: OQS-OpenSSH](https://github.com/open-quantum-safe/openssh); [IBM Developer: set up a quantum-safe SSH connection](https://developer.ibm.com/tutorials/set-up-a-quantum-safe-ssh-connection/); [Red Hat: post-quantum SSH in RHEL 10.2](https://www.redhat.com/en/blog/advancing-post-quantum-capabilities-ssh-red-hat-enterprise-linux).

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
