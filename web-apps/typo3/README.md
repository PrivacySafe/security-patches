# TYPO3: November 2026

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="typo3-form-upload-check"></a>

## TYPO3 Form Framework upload folder leak

**Script:** [`web-apps/typo3/typo3-form-upload-check.sh`](typo3-form-upload-check.sh)

CVE-2026-125160, with CVE-2026-125163. When saving a form upload fails, for example because the file name is too long, the TYPO3 Form Framework (`typo3/cms-form`) showed the raw error with the "unguessable" folder the file went to, so an attacker can find files they upload (Medium, 6.3). With CVE-2026-125163, where an upload field with no file types set accepted any file except PHP-related ones, HTML and SVG included, that becomes stored cross-site scripting on the site's own domain. No login is needed. TYPO3 calls CVE-2026-125160 actively exploited, and CISA added it to KEV on Nov. 30, 2026 (federal deadline Dec. 14). No public exploit is reported.

| | |
|---|---|
| Affected | 10.0.0 to 10.4.62, 11.0.0 to 11.5.56, 12.0.0 to 12.4.51, 13.0.0 to 13.4.39, 14.0.0 to 14.3.11 |
| Fixed, free | 14.3.12 and 13.4.40 (LTS, Nov. 17, 2026) |
| Fixed, paid | 12.4.52, 11.5.57, and 10.4.63 are ELTS releases: without ELTS, move to 13.4 or 14.3 |
| The XSS also needs | A public form with an upload field that accepts HTML or SVG, and an upload folder served without TYPO3's restrictive Content-Security-Policy |

```bash
sudo ./typo3-form-upload-check.sh check    # read-only: version, upload fields, CSP on fileadmin
sudo ./typo3-form-upload-check.sh hunt     # read-only: HTML and SVG files in the upload folder
```

`check` reads the `typo3/cms-form` version from `composer.lock`, or for a classic install from TYPO3's version file, and judges it against the fixed releases. In `fileadmin/form_definitions` it flags upload fields with no allowed types (open before the fix, refusing every upload after it) and fields that accept HTML, SVG or XML, and it checks whether `fileadmin/.htaccess` sends TYPO3's CSP. On nginx and other web servers the CSP is set elsewhere, so check one upload by hand with `curl -sI https://SITE/fileadmin/user_upload/FILE | grep -i content-security-policy`. Forms shipped inside extensions live elsewhere and need a look by hand. `hunt` lists HTML, SVG, and XML files in `fileadmin/user_upload`: updating does not remove files already planted.

Until you can update: give every FileUpload and ImageUpload field explicit allowed types that browsers do not run, and send TYPO3's CSP on fileadmin (the `fileadmin/.htaccess` that TYPO3's installer writes does this on Apache with `mod_headers`). After the update, set at least one allowed type on each upload field, or it refuses all uploads. TYPO3 offers the feature toggle `security.form.allowUnrestrictedFileUploadMimeTypes` to bring back the old behavior and does not recommend it; `check` flags it when `settings.php`, `additional.php`, or the older `LocalConfiguration.php` and `AdditionalConfiguration.php` turn it on.

The same releases fix eight other flaws, among them CVE-2026-119623 ([TYPO3-CORE-SA-2026-027](https://news.typo3.com/security/advisory/typo3-core-sa-2026-027)), a Critical flaw that could let the TYPO3 installer be re-enabled. TYPO3 does not call it exploited. TYPO3's core packages share one version, so the version `check` reads covers it too.

Sources: [TYPO3-CORE-SA-2026-029](https://news.typo3.com/security/advisory/typo3-core-sa-2026-029); [TYPO3-CORE-SA-2026-032](https://news.typo3.com/security/advisory/typo3-core-sa-2026-032); [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-125160); [TYPO3 security releases](https://news.typo3.com/article/typo3-14312-13440-12452-11557-and-10463-security-releases-published); [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-125160); [TYPO3 ELTS](https://typo3.com/elts).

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
