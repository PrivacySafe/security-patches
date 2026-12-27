# Palo Alto Networks PAN-OS: SAML

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="panos-saml-check"></a>

## PAN-OS SAML signature flaw

**Script:** [`servers/paloalto/panos-saml-check.sh`](panos-saml-check.sh)

CVE-2026-0342, with CVE-2026-0343. PAN-OS can mishandle the signature on a SAML sign-in response, so someone with no login can knock a firewall offline (repeated attempts reboot it into maintenance mode) or make it contact internal services. Palo Alto Networks reports exploit attempts against unpatched devices with no mitigations, and CISA added it to its KEV list on Dec. 10, 2026, with a due date of Dec. 24, 2026 for U.S. federal civilian agencies; CISA's list includes attempted exploitation, and in our reading neither report says an attack succeeded. The same hotfixes fix CVE-2026-0343, which lets a logged-in administrator with network access run code as root; Palo Alto Networks reports no attacks on it.

| | |
|---|---|
| Affected | PA-Series and VM-Series firewalls and Panorama (virtual and M-Series) below the fixed build, with a SAML authentication profile that an active service uses: GlobalProtect portals (Clientless VPN included) and gateways, firewall or Panorama management sign-in, Captive Portal, or authentication policy rules. A saved profile alone does not count |
| 12.2 | 12.2.4-h5 |
| 12.1 | 12.1.4-h16, 12.1.7-h16, 12.1.10-h7, 12.1.11-h1 |
| 11.2 | 11.2.4-h26, 11.2.7-h26, 11.2.10-h20, 11.2.13-h7, 11.2.16-h4 |
| 11.1 | 11.1.4-h41, 11.1.6-h43, 11.1.7-h15, 11.1.10-h39, 11.1.13-h19, 11.1.16-h8 |
| 10.2 | 10.2.7-h42, 10.2.10-h46, 10.2.13-h30, 10.2.16-h15, 10.2.18-h16 |
| Expected Dec. 16, 2026 | 11.2.4-h26, 11.2.13-h7, 11.1.4-h41, 11.1.7-h15, 10.2.7-h42, 10.2.13-h30, 10.2.16-h15: until then, move to a fixed build on the same branch |
| Not affected | Cloud NGFW. Prisma Access is covered by its default vulnerability profiles; ask Support to schedule an upgrade if you still need one |

```bash
./panos-saml-check.sh check --host fw.example.com                  # read-only: build, content, SAML profiles, and where they are used
./panos-saml-check.sh plan --host fw.example.com                   # read-only: every step for this device, in order
./panos-saml-check.sh fix --host fw.example.com --content --yes    # latest Applications and Threats content
./panos-saml-check.sh fix --host fw.example.com --hotfix --yes     # the fixed hotfix for this build, installed, no reboot
```

It runs from any GNU/Linux or macOS host with `curl` and `python3`, against the XML API of a firewall or Panorama, over HTTPS with certificate checks on (`--cacert FILE` for a private CA). Put the API key in `~/.config/psf-security-patches/panos.key` with mode 600, or name another file with `PANOS_API_KEY_FILE`. The key is sent in a header read from a private temporary file, never on the command line, where other accounts could see it. `check` and `plan` need an administrator role with XML API configuration and operational access only; `fix` needs one that may install software and content. Without `--yes`, `fix` only says what it would do.

`check` reads the PAN-OS version, the model, the content version, and the uptime with `show system info`, and the merged configuration (or the running one). It lists every SAML authentication profile and every place one is used, by name and configuration path: GlobalProtect portals and gateways, management sign-in, administrator accounts, Captive Portal, and authentication policy rules through their authentication enforcement objects (disabled rules are skipped). `plan` turns that into steps for the device. On a firewall that Panorama manages, run it against Panorama too.

`fix --content` downloads and installs the newest Applications and Threats content; version 9183-10399 and later carry Threat IDs 510056, 510059, and 510060. Set them to block in a Vulnerability Protection profile on the rules for traffic to GlobalProtect portals and gateways, and on PAN-OS 12.2.4 and later enable PAN-OS Shield. The signatures need SSL decryption only for management traffic, and they do not cover Captive Portal: patch it, or switch it to another authentication method. `fix --hotfix` downloads and installs the fixed hotfix for the device's maintenance release and stops; reboot in a maintenance window, then run `check` again. For a build whose fix is still pending it names the fixed build on the same branch instead. On an HA pair, upgrade each peer in turn as Palo Alto Networks describes.

If you cannot patch, replace every active SAML reference that `plan` lists with a non-SAML authentication profile: changing one service can leave another exposed. Restricting management and Captive Portal to trusted internal addresses reduces the risk only partly, and does not protect GlobalProtect. On 12.2.4 and 12.2.5, Frontier Virtual Patching can interrupt GlobalProtect SAML sign-in (PAN-341106); Palo Alto Networks says to keep profiles with it off the rules for client traffic to GlobalProtect, which also removes its protection for that traffic, so rely on the hotfix and the Threat Prevention signatures with PAN-OS Shield.

Tested against a stand-in XML API server, not against a PAN-OS device.

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/servers/paloalto/panos-saml-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/servers/paloalto/panos-saml-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less panos-saml-check.sh
   chmod +x panos-saml-check.sh
   ```

3. Check a firewall or Panorama through its XML API, from any GNU/Linux or macOS host.

   ```bash
   ./panos-saml-check.sh check --host FW
   ```

### Commands

| Command | What it does |
|---|---|
| `check --host FW` | Read-only: build, content, SAML profiles, and where they are used |
| `plan --host FW` | Read-only: every step for this device, in order |
| `fix --host FW --content --yes` | **Changes the firewall.** Download and install the latest Applications and Threats content |
| `fix --host FW --hotfix --yes` | **Changes the firewall.** Download and install the fixed hotfix for this build (no reboot) |
| `version` | Prints the script version |

### How to read the result

Exit codes: check: 0 nothing to do, 1 affected, 2 could not check.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses `fix`. Run `plan` first: it lists every step for the device, and `fix` does nothing without `--yes`.

Sources: [Palo Alto Networks advisory for CVE-2026-0342 (Dec. 9, 2026, updated Dec. 11)](https://security.paloaltonetworks.com/CVE-2026-0342); [Palo Alto Networks advisory for CVE-2026-0343](https://security.paloaltonetworks.com/CVE-2026-0343); [CISA KEV entry](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-0342); [CISA KEV criteria](https://www.cisa.gov/known-exploited-vulnerabilities-catalog/reducing-significant-risk-known-exploited-vulnerabilities); [CISA BOD 26-04](https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk); [CVE record](https://cveawg.mitre.org/api/cve/CVE-2026-0342); [PAN-OS 12.2.4-h5 addressed issues](https://docs.paloaltonetworks.com/ngfw/release-notes/12-2/pan-os-12-2-4-known-and-addressed-issues/pan-os-12-2-4-h5-addressed-issues); [PAN-OS 12.2.4 known issues](https://docs.paloaltonetworks.com/ngfw/release-notes/12-2/pan-os-12-2-4-known-and-addressed-issues/pan-os-12-2-4-known-issues); [PAN-OS 12.2.5 known issues](https://docs.paloaltonetworks.com/ngfw/release-notes/12-2/pan-os-12-2-5-known-and-addressed-issues/pan-os-12-2-5-known-issues); [PAN-OS Shield](https://docs.paloaltonetworks.com/ngfw/administration/security-settings/panos-shield); [Microsoft on GlobalProtect with Entra ID and SAML](https://learn.microsoft.com/en-us/entra/identity/saas-apps/palo-alto-networks-globalprotect-tutorial).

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
