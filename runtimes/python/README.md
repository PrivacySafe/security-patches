# Python: orjson

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="orjson-check"></a>

## orjson field mix-up and memory corruption

**Script:** [`runtimes/python/orjson-check.sh`](orjson-check.sh)

CVE-2026-111182, CVE-2026-111186, CVE-2026-111189, CVE-2026-120505, and CVE-2026-120506. orjson, a fast JSON library for Python used directly and by many packages, has five flaws and no upstream fix. Reading JSON, `loads()` can put a value under the wrong key, even across requests in the same process, so an app can verify a token's signature and still read the wrong access level (CVE-2026-111182, 2.0.10 through 3.13.0). Writing JSON, `dumps()` can corrupt memory with nested arrays and NumPy arrays (CVE-2026-120505, CVE-2026-120506), and in 3.12.0 and 3.13.0 even a mixed list or tuple of strings and numbers can cause a crash, a data leak, or code execution (CVE-2026-111186). Passing a released `memoryview` to `loads()` can crash the app or expose another request's data (CVE-2026-111189, 3.5.0 through 3.13.0). CERT/CC described the two array bugs on Dec. 8, 2026; Trail of Bits and OpenAI published the other three on Dec. 10, with working code for the field mix-up. No attacks were reported as of Dec. 13, 2026, and none of the five is on CISA's KEV list.

| | |
|---|---|
| Affected | Every orjson release; the latest, 3.13.0, has all five flaws |
| Fixed | No orjson release. meteorjson, Trail of Bits' fork with the orjson 3.13 API, carries the fixes, with security support until May 31, 2027 |
| Home Assistant | Core and Supervisor 2026.12.2 switched to meteorjson. Nabu Casa disabled Home Assistant Link remote access on 2026.12.1 and older as a precaution; it works again on 2026.12.2 |
| Music Assistant | 2.10.16 (beta 2.11.0rc6) |
| ESPHome | Device Builder 2026.11.3 (beta 2026.12.0b3), Desktop App 1.4.0. Devices running ESPHome firmware are not affected |
| meteorjson itself | 3.13.0 has two advisories of its own: memory held by temporary dataclasses on CPython 3.12 and later (GHSA-qqhf-38q8-r27p), and a crash on a time zone offset error (GHSA-qrww-563p-hxwh). Both were fixed on its main branch on Dec. 11, 2026, in no release as of Dec. 13 |

```bash
sudo ./orjson-check.sh check                               # read-only: every orjson, meteorjson, Home Assistant, Music Assistant, ESPHome
./orjson-check.sh check --root /srv/myapp                  # only under one folder
./orjson-check.sh mitigate --venv /srv/myapp/.venv         # meteorjson in one Python environment
./orjson-check.sh mitigate --venv /srv/myapp/.venv --remove-orjson
./orjson-check.sh rollback --venv /srv/myapp/.venv         # put the environment back
sudo ./orjson-check.sh update-ha                           # Home Assistant OS or Supervised: update Supervisor and Core
```

`check` finds every installed orjson by its `.dist-info` folder under `/usr`, `/opt`, `/srv`, `/home`, `/root`, `/var/lib`, and `/config` (set `ORJSON_ROOTS` or `--root`), with the packages in the same environment that require it. It reports Home Assistant Core, Music Assistant, and ESPHome installed with pip, Home Assistant through the `ha` command, and Home Assistant and ESPHome containers under Docker or Podman by their image version label. An orjson that the `meteorjson-orjson` shim replaces is reported as handled.

### What `mitigate` changes

`mitigate --venv DIR` installs `meteorjson[orjson]` with the environment's own pip. That extra installs the `meteorjson-orjson` shim, which sends every `import orjson` in the environment, dependencies' own included, to meteorjson. It then imports orjson in the environment and reports which library answered; in our test with orjson 3.13.0 and meteorjson 3.13.0 from PyPI, it was meteorjson. If orjson still answers, change the app's imports to `meteorjson`, or to Python's built-in `json`. `--remove-orjson` also uninstalls orjson. The environment's package list before the change is kept, and `rollback` removes meteorjson and the shim and puts back the orjson version that was there. Run the app's tests after either, and do not downgrade orjson: no older release is fixed. With uv, Trail of Bits also suggests `exclude-dependencies = ["orjson"]` under `[tool.uv]` so that nothing pulls orjson back in. For parsing alone, Trail of Bits also suggests `jiter`.

`update-ha` runs `ha supervisor update` and `ha core update` on Home Assistant OS and Supervised, or upgrades Home Assistant Core with pip in its own environment (run it as the account that owns the environment). For Home Assistant Container, pull `ghcr.io/home-assistant/home-assistant:stable` and recreate the container. Update Music Assistant and ESPHome from their own add-on or container.

Until you switch, CERT/CC recommends validating inputs before `dumps()`, keeping nesting below 200 levels, checking NumPy array sizes and values, and limiting and isolating the app's privileges. Those precautions do not cover the field mix-up in `loads()`. Never pass a released `memoryview` to `loads()`.

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/runtimes/python/orjson-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/runtimes/python/orjson-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less orjson-check.sh
   chmod +x orjson-check.sh
   ```

3. Check this host.

   ```bash
   ./orjson-check.sh check
   ```

### Commands

| Command | What it does |
|---|---|
| `check` | Read-only: every orjson, meteorjson, Home Assistant, Music Assistant, ESPHome |
| `check --root DIR` | Look only under DIR (repeat for more) |
| `mitigate --venv DIR [--remove-orjson] [--dry-run]` | **Changes that environment.** Meteorjson in one Python environment |
| `rollback --venv DIR [--dry-run]` | **Changes that environment.** Put that environment back |
| `update-ha [--dry-run]` | **Changes the host.** Home Assistant OS or Supervised: update Supervisor and Core |
| `version` | Prints the script version |

### How to read the result

Exit codes: check: 0 nothing to do, 1 affected, 2 could not check. No orjson and none of the products above: not applicable, exit 0.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host. Commands that change the host take `--dry-run` first: run it, read what it would do, then run the command.

Sources: [Trail of Bits and OpenAI (Dec. 10, 2026, updated Dec. 11)](https://blog.trailofbits.com/2026/12/10/unpatched-critical-vulnerabilities-in-orjson/); [CERT/CC VU#691395](https://www.kb.cert.org/vuls/id/691395); [CERT/CC CSAF advisory](https://www.kb.cert.org/vuls/api/691395/csaf/); [CVE-2026-111182](https://cveawg.mitre.org/api/cve/CVE-2026-111182); [CVE-2026-111186](https://cveawg.mitre.org/api/cve/CVE-2026-111186); [CVE-2026-111189](https://cveawg.mitre.org/api/cve/CVE-2026-111189); [CVE-2026-120506](https://cveawg.mitre.org/api/cve/CVE-2026-120506); [CVE-2026-120505 status](https://cveawg.mitre.org/api/cve-id/CVE-2026-120505); [meteorjson on PyPI](https://pypi.org/project/meteorjson/); [GHSA-qqhf-38q8-r27p](https://github.com/trailofbits/meteorjson/security/advisories/GHSA-qqhf-38q8-r27p); [GHSA-qrww-563p-hxwh](https://github.com/trailofbits/meteorjson/security/advisories/GHSA-qrww-563p-hxwh); [Home Assistant 2026.12.2](https://www.home-assistant.io/blog/2026/12/11/critical-security-update-in-home-assistant-2026-12-2/); [Nabu Casa](https://www.nabucasa.com/news/2026-12-10-remote-access-security-update/); [Music Assistant 2.10.16](https://www.music-assistant.io/blog/2026/12/11/critical-security-update-in-music-assistant-2-10-16/); [ESPHome 2026.11.3](https://esphome.io/blog/2026/12/11/critical-security-update-in-esphome-2026-11-3/); [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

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
