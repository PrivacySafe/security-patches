# MediaTek mt_wifi: Wi-Fi access point driver

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="mt-wifi-check"></a>

## MediaTek mt_wifi authentication bypass, key recovery, and crashes

**Script:** [`system/mediatek-wifi/mt-wifi-check.sh`](mt-wifi-check.sh)

No CVE IDs for the new issues; the related WPA2 frame injection is CVE-2025-20674. mt_wifi is MediaTek's proprietary Wi-Fi access point driver, shipped in the stock firmware of routers from GL.iNet, ASUS, Xiaomi, TP-Link, Cudy, and others. Unlike mt76, the FLOSS driver that OpenWrt uses, it runs authentication, the 4-way handshake, SAE, and WPS inside the kernel instead of hostapd. On Dec. 12, 2026, researcher Mohammed al-Ramadany published the flaws below without prior coordination with MediaTek, after testing them over the air against his own GL.iNet GL-MT6000 on firmware 4.11.4 (mt_wifi 7.6.7.1), and released proof-of-concept code for most of them. An attacker must be within Wi-Fi range. No attacks were reported as of Dec. 14, 2026.

| Issue | What the researcher describes |
|---|---|
| Authentication bypass | A nearby device that does not know the password joins a WPA2 or WPA3 network, with a visible network name, and gets a DHCP lease. WPS does not have to be enabled |
| Stale WPA3 login | Associating with the address of a WPA3 client that has left is accepted with no SAE exchange |
| Frame injection | Unencrypted frames are accepted before the handshake ends (on WPA2, CVE-2025-20674); in testing they reached a laptop on the wired LAN |
| WPA3 key recovery | The SAE random values come from a 32-bit generator seeded once, so a captured WPA3 login can be decrypted in about 10 seconds without the password |
| Predictable group key | The group master key equals the group nonce |
| Disconnecting clients | One spoofed frame disconnects a client even with protected management frames (related: CVE-2024-20137) |
| Crashes before authentication | Two NULL pointer dereferences reboot the router; OWE does not have to be enabled |
| Management frame protection bypass | A category byte with its top bit set skips the robustness check |
| 47 further issues | Found by fuzzing and reading the driver, 17 of them memory-safety bugs; some match MediaTek CVEs whose fixes are mostly absent from shipped firmware |

None of the firmware images the researcher examined fixes the bypasses, the key recovery, the crashes, or the frame-protection bypass, and some fixes in MediaTek's own source (7.6.7.3, 8.3.1.2) never reached vendor firmware. MediaTek's December 2026 bulletin (Dec. 7, 2026) predates the disclosure. The researcher's advice is to install vendor updates when they arrive and to move to OpenWrt and its mt76 driver. Turning off WPS or OWE does not prevent the attacks.

```bash
./mt-wifi-check.sh check --router root@192.168.8.1                   # read-only, over SSH
./mt-wifi-check.sh mitigate --router root@192.168.8.1 --disable-wifi # show the change
./mt-wifi-check.sh mitigate --router root@192.168.8.1 --disable-wifi --yes
./mt-wifi-check.sh mitigate --router root@192.168.8.1 --hide-ssid --yes   # partial
./mt-wifi-check.sh rollback --router root@192.168.8.1 --yes
```

It runs from any GNU/Linux or macOS host with SSH access to the router by key (`ssh-copy-id root@192.168.8.1` first), and sends the router only BusyBox shell commands, so the router needs no bash. It can also run on an OpenWrt-based router that has bash. `check` reads the model, the GL.iNet or OpenWrt firmware version, which Wi-Fi kernel modules are loaded (mt_wifi or mt76), and, where the firmware uses uci, each radio, each network's security, whether its name is broadcast, and WPS. It also reports a bridge that joins Wi-Fi and wired ports. A router whose radios use mt76 is reported as not affected.

### What `mitigate` changes

`--disable-wifi` turns off the radios that mt_wifi drives (`uci set wireless.RADIO.disabled=1`, then `wifi reload`). It is the only change that removes the exposure: use wired connections, or a separate access point running OpenWrt with mt76, until a fixed firmware or OpenWrt is installed. `--hide-ssid` stops broadcasting the names of the networks on those radios. It is partial: the researcher's first bypass needs a network with a visible name, but clients reveal a hidden name in their probe requests, the other issues remain, and we have not tested it against the proof-of-concept code. Every change first saves the router's `/etc/config/wireless` both on the router and in `~/.local/state/psf-security-patches/mt-wifi/` on this computer, and `rollback` writes the saved copy back. Without `--yes` it only shows the commands. Run it over a wired connection: turning Wi-Fi off ends any session that uses it. On stock firmware without uci (most ASUS, TP-Link, and Xiaomi firmware), `check` still reports the driver, and the same settings are in the router's web interface.

Tested against a stand-in router over a stand-in SSH, with uci output in the layout GL.iNet firmware uses, not against a router.

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/system/mediatek-wifi/mt-wifi-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/system/mediatek-wifi/mt-wifi-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less mt-wifi-check.sh
   chmod +x mt-wifi-check.sh
   ```

3. Check a router over SSH, or run it on the router itself.

   ```bash
   ./mt-wifi-check.sh check --router root@192.168.8.1
   ```

### Commands

| Command | What it does |
|---|---|
| `check --router root@192.168.8.1` | Read-only, over SSH |
| `check` | Read-only, run on the router itself |
| `mitigate --router R --disable-wifi [--yes]` | **Changes the router.** Turn off the radios mt_wifi drives |
| `mitigate --router R --hide-ssid [--yes]` | **Changes the router.** Stop broadcasting network names (partial) |
| `rollback --router R [--yes]` | **Changes the router.** Put the Wi-Fi settings back |
| `version` | Prints the script version |

### How to read the result

Exit codes: check: 0 nothing found, 1 mt_wifi in use, 2 could not check. A router without mt_wifi: not applicable, exit 0.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host.

Sources: [researcher's message to a public security mailing list hosted by Openwall (Dec. 12, 2026)](https://www.openwall.com/lists/oss-security/2026/12/12/5); [researcher's write-up](https://subjective.work/blog/saenguine/en.html); [MediaTek Product Security Bulletin, December 2026](https://www.mediatek.com/product-security-bulletin/December-2026); [CVE-2025-20674](https://www.cve.org/CVERecord?id=CVE-2025-20674); [CVE-2024-20137](https://www.cve.org/CVERecord?id=CVE-2024-20137); [CVE-2023-32831](https://www.cve.org/CVERecord?id=CVE-2023-32831); [OpenWrt](https://openwrt.org/).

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
