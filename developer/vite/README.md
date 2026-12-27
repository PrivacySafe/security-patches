# Vite: CVE-2026-140097 check, hunt and port stopgap

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="vite-dev-server-check"></a>

## Vite dev server code execution (CVE-2026-140097)

**Script:** [`developer/vite/vite-dev-server-check.sh`](vite-dev-server-check.sh)

One unauthenticated request to a Vite dev server reachable over the network reads files outside the project and runs code as the developer who started it. Only a dev server exposed with `--host` or `server.host` is affected; the default, `localhost`, is not, but a dev script, a container, or a remote development setup often adds `--host`. Vite fixed it on Nov. 9, 2026 and published advisory GHSA-p4f5-76q4-ffq7 the next day (CVSS 9.1). CISA added it to its Known Exploited Vulnerabilities catalog on Dec. 11, 2026.

The attacks go after developers' logins. Lupovis saw an in-memory backdoor that patches the Node HTTP server, answers a `POST` to any path ending in `/_sw_rpc` with code it runs, and ignores SIGINT, SIGTERM, and SIGHUP, so only `kill -9` stops it. It reads Claude Code's `~/.claude/.credentials.json` and `~/.claude.json`, Codex's `~/.codex/auth.json`, Google tokens from Gemini CLI and Antigravity, `.env` files, `~/.aws`, `~/.kube/config`, and `/proc/*/environ`, then adds an operator SSH key, appends each user's own key with the private half sent out, writes a `NOPASSWD` file to `/etc/sudoers.d/99-*`, and uses a privileged Docker container for root. A second family, `LILITH_VITE_V3`, triggers on a fake AWS trace header instead.

| Package | Affected | Fixed |
|---|---|---|
| `vite` | 4.0.0 to 6.4.5 | 6.4.6 (no 4.x or 5.x fix) |
| `vite` | 7.0.0 to 7.3.7 | 7.3.8 |
| `vite` | 8.0.0 to 8.1.6 | 8.1.7 (with `rolldown` 1.1.7) |
| `vite` | 8.2.0 to 8.2.4 | 8.2.5, published as 8.2.6 (with `rolldown` 1.2.17) |
| `vite` | 8.3.0 to 8.3.6 | 8.3.7 (with `rolldown` 1.2.17) |
| `vite-plus` | 1.5.0 and earlier | 1.5.1 |

On Vite 8 the fix is in Rolldown, so an upgrade that leaves an older `rolldown` in the lockfile fixes nothing; `check` compares the two.

`check` reads `vite`, `vite-plus`, and `rolldown` in every project and running container, finds `--host` in `package.json` scripts, `server.host` set to `true` or `0.0.0.0` in `vite.config` files, and `--host` or `0.0.0.0` next to `vite` in Dockerfiles, compose files, and dev container settings, and lists node processes listening on a dev server port (5173 to 5199, and 4173 to 4180 for `vite preview`) on an address other than loopback. `hunt` looks for node processes that ignore all three signals, the operator key (ending `IlzpWhlT3hHat`) in `authorized_keys` files, `/etc/sudoers.d/99-*` files with `NOPASSWD`, `/_sw_rpc` posts and `__vite-browser-external` backtick payloads in proxy logs, and hooks and MCP servers in `~/.claude`, `~/.codex`, `~/.cursor`, and `mcp*.json` files changed since Nov. 9 that run something from `/tmp`, a download, or base64. `hunt --self-test` sends the published harmless probe (`return "alive"`) to each local dev server; an infected one answers `RCE_B64:YWxpdmU=`. A restart wipes the in-memory backdoor but not its persistence, so a clean self-test does not clear a machine.

`mitigate` adds an nftables table of its own (`inet psf_vite`), or iptables rules with a comment where `nft` is missing, that refuse the dev server ports from every interface but loopback; `--allow` keeps listed IPv4 networks working. It is not saved, so a reboot removes it, and `rollback` deletes it. The fixes are to update Vite, stop binding dev servers to `--host`, and reach a remote dev server through an SSH tunnel instead.

### If `hunt` finds signs of the attack

In this order: `kill -9` the dev server, update Vite, and bind it to localhost. Remove the operator key from every `authorized_keys`, delete unknown `/etc/sudoers.d/99-*` files, and take users out of the `docker` group who do not need it. Treat every SSH private key on the machine as stolen: make new pairs and remove the old public keys from other servers and Git hosts. Revoke the AI logins: for Claude Code, log out its sessions under Settings > Account on claude.ai and revoke any `claude setup-token` token and Anthropic API keys on the machine; for Codex, run `codex logout` before deleting anything, then replace the OpenAI API keys; for Gemini CLI and Antigravity, find `oauth_creds.json`, sign out, and remove access at `myaccount.google.com/linkedapps`. Then rotate AWS keys, the kubeconfig credentials on the cluster side, and every secret in `.env`, compose, and configuration files.

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/developer/vite/vite-dev-server-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/developer/vite/vite-dev-server-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less vite-dev-server-check.sh
   chmod +x vite-dev-server-check.sh
   ```

3. Check this host (as root, so it can read everything it needs).

   ```bash
   sudo ./vite-dev-server-check.sh check
   ```

### Commands

| Command | What it does |
|---|---|
| `check [DIR ...]` | Read-only: vite, vite-plus, rolldown; --host in scripts, configs, Dockerfiles; listening dev servers |
| `hunt [--self-test]` | Read-only: the backdoor, its persistence, logs, and the AI tool settings it could change |
| `mitigate [--allow CIDR[,CIDR]] [--dry-run]` | **Changes the host (root).** Refuse dev server ports (5173-5199, 4173-4180) from anywhere but this machine |
| `rollback [--dry-run]` | **Changes the host (root).** Undoes what mitigate did, from its backups and manifest |
| `version` | Prints the script version |

### How to read the result

Exit codes: check: 0 nothing to do, 1 affected, 2 could not check. hunt: 0 nothing found, 1 something to look at, 2 could not check. No Vite project found: not applicable, exit 0.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host. Commands that change the host take `--dry-run` first: run it, read what it would do, then run the command.

### Sources

- Vite, [GHSA-p4f5-76q4-ffq7](https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7) (Nov. 10, 2026)
- CISA, [Known Exploited Vulnerabilities Catalog: CVE-2026-140097](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-140097) (added Dec. 11, 2026)
- SSD Nodes, [Exposed Vite dev servers and stolen AI logins](https://www.ssdnodes.com/learn/exposed-vite-dev-servers-and-stolen-ai-logins): the Lupovis and Unit 42 findings, the hunt commands, and the revocation steps
- StepSecurity, [Vite CVE-2026-140097: dev server flaw lets attackers run code and steal developer credentials](https://www.stepsecurity.io/blog/vite-cve-2026-140097-dev-server-rce)
- OX Security, [CVE-2026-140097: Critical Vite dev server flaw exploited to steal developer credentials](https://www.ox.security/blog/cve-2026-140097-critical-vite-dev-server-flaw-exploited-to-steal-developer-credentials/)

<!-- rhsa:begin (generated by packaging/rhsa/rhsa.py from Red Hat's advisory list: edit placement.json or the data, not this block) -->
## Red Hat advisories

Red Hat's advisory list (security advisories released 2025-12-01 to 2026-12-24) names the CVEs below. A Red Hat build is judged by its RPM release, not by the upstream version number, because Red Hat backports fixes: the advisory names the release that fixes it. A CVE with no advisory in the list has none for that period, which is not the same as not affected. The current state is on [Red Hat's CVE database](https://access.redhat.com/security/security-updates/#/cve).

These are Red Hat container images that bundle Vite, not RHEL packages.

| Advisory | Released | Severity | Package and stream | CVEs on this page |
|---|---|---|---|---|
| [RHSA-2026:109535](https://access.redhat.com/errata/RHSA-2026:109535) | 2026-12-07 | Important | `rhtas/rhtas-console-ui-rhel9` (container image); `rhtas/rhtas-console-rhel9` (container image) | CVE-2026-140097 |
| [RHSA-2026:116197](https://access.redhat.com/errata/RHSA-2026:116197) | 2026-12-16 | Important | `ansible-automation-platform-26/lightspeed-chatbot-rhel9` (container image); `ansible-automation-platform-26/lightspeed-rhel9` (container image); `ansible-automation-platform-26/lightspeed-rhel9-operator` (container image); and 27 more | CVE-2026-140097 |
| [RHSA-2026:116233](https://access.redhat.com/errata/RHSA-2026:116233) | 2026-12-16 | Important | `ansible-automation-platform/platform-operator-bundle` (container image); `ansible-automation-platform-27/mcp-server-rhel9` (container image); `ansible-automation-platform-27/aap-must-gather-rhel9` (container image); and 27 more | CVE-2026-140097 |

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
