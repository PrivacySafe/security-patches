# GeoServer: November 2026

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="geoserver-chain-check"></a>

## GeoServer unauthenticated code execution chain

**Script:** [`web-apps/geoserver/geoserver-chain-check.sh`](geoserver-chain-check.sh)

Six CVEs that, chained, let someone with no login run code on an unpatched GeoServer in its default setup. GeoServer published the advisories on Nov. 23, 2026; the fixed releases were announced on Oct. 19. A public proof of concept runs a command as root on the official Docker image, attackers are probing servers, and CISA added CVE-2026-120705 and CVE-2026-129243 to KEV on Nov. 27, 2026 (federal deadline Nov. 30).

| CVE | Step in the chain |
|---|---|
| CVE-2026-129244 | Leaks the data directory path |
| CVE-2026-129243 | Saves a stored query without logging in, through `service=x/WFS` (KEV) |
| CVE-2026-120705 | Reads the admin password digest and the remember-me key through XML injection (KEV) |
| CVE-2026-129245 | Forges an admin cookie with that key, which shipped as `geoserver` |
| CVE-2026-129242 | Runs commands through an uploaded database (JDBC user services) |
| CVE-2026-120704 | Another last step: SQLite JDBC extension loading |

| | |
|---|---|
| Affected | 2.27.6 and earlier, 2.28.0 to 2.28.5, 3.0.0 to 3.0.1 |
| Fixed | 3.0.2, 2.28.6, 2.27.7 (2.27 is end of life: use 2.27.7 as a stopgap and move to 2.28 or 3.0) |
| No fix | 2.26 and older |

```bash
sudo ./geoserver-chain-check.sh check    # read-only: version, WFS, remember-me, SQLite JDBC
sudo ./geoserver-chain-check.sh hunt     # read-only: stored queries, JDBC services, access logs
```

`check` finds installs by their `gs-main` jar and exits 1 for an affected version; it also notes WFS left on, the `rememberme` filter in a filter chain, existing stored queries and a SQLite JDBC driver. `hunt` lists stored queries in `wfs/query` and `workspaces/*/wfs/query`, JDBC user or role services, database files added since Oct. 19, and access-log requests whose `service` parameter contains a slash. A clean result proves nothing: the public exploit removes its stored query and JDBC service, and one route creates no stored query.

GeoServer's stopgaps until you update: block requests whose `service` parameter contains `/` (in the query string, or the `service` attribute of an XML request) at a proxy in front of GeoServer; remove `rememberme` from the `web` filter chain (Security > Authentication); limit `/rest/resource` and `/rest/security` to trusted networks; turn off WFS if you do not need it; do not install JDBC drivers you do not need, such as SQLite. Changing the remember-me key alone does not help. Fixed releases make a new random remember-me key at every start unless `GEOSERVER_REMEMBERME_KEY` is set; in a cluster, set the same long value on every node. If you suspect exposure, change admin passwords.

Sources: GeoServer advisories [GHSA-hgm3-wq4h-8vvq](https://github.com/geoserver/geoserver/security/advisories/GHSA-hgm3-wq4h-8vvq), [GHSA-39mw-5chv-jh47](https://github.com/geoserver/geoserver/security/advisories/GHSA-39mw-5chv-jh47), [GHSA-rv5g-g2r9-58rj](https://github.com/geoserver/geoserver/security/advisories/GHSA-rv5g-g2r9-58rj), [GHSA-9wf2-fcgq-vxhq](https://github.com/geoserver/geoserver/security/advisories/GHSA-9wf2-fcgq-vxhq), [GHSA-4v26-c537-jvxc](https://github.com/geoserver/geoserver/security/advisories/GHSA-4v26-c537-jvxc), [GHSA-wc3v-48j7-xf57](https://github.com/geoserver/geoserver/security/advisories/GHSA-wc3v-48j7-xf57); [GeoServer 3.0.2 release](https://geoserver.org/announcements/vulnerability/2026/10/19/geoserver-3-0-2-released.html); [CryptoCat write-up](https://cryptocat.me/blog/research/analysis/geoserver_preauth_rce/); [Eye Security](https://labs.eye.security/unauthenticated-remote-code-execution-vulnerability-in-geoserver/); [watchTowr FAQ](https://watchtowr.com/intelligence/geoserver-cve-2026-129245-faq/); [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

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
