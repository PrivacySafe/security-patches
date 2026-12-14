# Example post-quantum reports

These examples show the reports `psf-report.py` generates from the JSONL records written by `pq-readiness.sh --output jsonl`. They include an initial web server assessment, the changes made and a follow-up assessment, as well as the published guidance.

| Report | Made from | What it shows |
|---|---|---|
| Readiness: [`readiness-report.html`](readiness-report.html), [`.pdf`](readiness-report.pdf), [`.md`](readiness-report.md), [`.txt`](readiness-report.txt), [`readiness-summary.txt`](readiness-summary.txt) | [`check-before.jsonl`](check-before.jsonl) | The first `check`: each finding with the change to make under it, the numbered list of changes, and the transitional limitations |
| Mitigation: [`mitigation-report.html`](mitigation-report.html), [`.pdf`](mitigation-report.pdf), [`.md`](mitigation-report.md), [`.txt`](mitigation-report.txt), [`mitigation-summary.txt`](mitigation-summary.txt) | [`check-before.jsonl`](check-before.jsonl), [`apply-ssh.jsonl`](apply-ssh.jsonl), [`check-after.jsonl`](check-after.jsonl) | The first `check`, `apply ssh`, and the `check` after the changes: what is left, what `apply ssh` did, and what was fixed since the first run |
| Guidance: [`guidance-report.html`](guidance-report.html), [`.pdf`](guidance-report.pdf), [`.md`](guidance-report.md), [`.txt`](guidance-report.txt), [`guidance-summary.txt`](guidance-summary.txt) | [`guidance.jsonl`](guidance.jsonl) | `guidance`: our approach to NSA guidance, the guidance in force and its sources, set as a document |

To make the same reports for a host of your own:

```bash
sudo system/post-quantum/pq-readiness.sh check --output jsonl > check-before.jsonl
python3 automation/psf-report.py --title "Post-quantum readiness report" --format html --out readiness.html check-before.jsonl
sudo system/post-quantum/pq-readiness.sh apply ssh --output jsonl > apply-ssh.jsonl
sudo system/post-quantum/pq-readiness.sh check --output jsonl > check-after.jsonl
python3 automation/psf-report.py --title "Post-quantum mitigation report" --format pdf --out mitigation.pdf check-before.jsonl apply-ssh.jsonl check-after.jsonl
system/post-quantum/pq-readiness.sh guidance --output jsonl > guidance.jsonl
python3 automation/psf-report.py --title "Post-quantum guidance" --format pdf --out guidance.pdf guidance.jsonl
```

The file names are examples. When a report includes multiple runs of the same check on a host, the most recent run determines which findings still require attention. Findings no longer present are listed under "Fixed since an earlier run."

## Screenshots

**The readiness report, light and dark** (the page follows the browser's setting):

[![The readiness report in light mode: the PrivacySafe logo on a dark band, the title Post-quantum readiness report, a Review status, the run table, and the first warnings, each with the change to make under it in a code box](screenshots/readiness-html-light.png)](screenshots/readiness-html-light.png)

[![The same readiness report in dark mode](screenshots/readiness-html-dark.png)](screenshots/readiness-html-dark.png)

**The mitigation report:** three runs, the four warnings left after the changes, and the five findings fixed since the first run:

[![The mitigation report: the run table with the first check marked as an earlier run, then apply and the second check, the warnings left with their changes, and a Fixed since an earlier run section with green bars](screenshots/mitigation-html.png)](screenshots/mitigation-html.png)

**The guidance report:** the status Information only, and the guidance in its sections:

[![The guidance report: the status Information only, and the section How we read this guidance as paragraphs, followed by its sources](screenshots/guidance-html.png)](screenshots/guidance-html.png)

**The PDF reports:** the first page of the readiness report, the second page of the mitigation report, and the first page of the guidance:

[![The first page of the readiness PDF: the status Review, the run table, help and documentation, and the first warnings with colored bars and CHANGE lines in Courier](screenshots/readiness-pdf-page-1.png)](screenshots/readiness-pdf-page-1.png)

[![The second page of the mitigation PDF: Changes made by apply ssh, then Fixed since an earlier run with green bars](screenshots/mitigation-pdf-page-2.png)](screenshots/mitigation-pdf-page-2.png)

[![The first page of the guidance PDF: the status Information only, then the guidance set as paragraphs under its headings](screenshots/guidance-pdf-page-1.png)](screenshots/guidance-pdf-page-1.png)

`packaging/report-screenshots.py --write` takes them again; `--check` fails when a report or the code they show has changed since they were taken.

## How they were made

The records contain output from `pq-readiness.sh` 1.10.24, run as root on a test machine: Ubuntu 24.04 with OpenSSL 3.0.13 and OpenSSH 9.6, set up for the purpose. It had nginx serving `shop.example` with an ECDSA P-256 certificate using Certbot's directory layout (with Certbot's renewal file and TLS settings), Ubuntu's default `ssl_protocols` line in `nginx.conf`, a WireGuard interface with two peers and one PresharedKey, Unbound set to validate DNSSEC with the KSK-2024 root key, and sshd with Ubuntu's default host keys. Only the host name (now `web1.example`) and the times (now Dec. 6, 2026 from 06:00 UTC, with the intervals within each run preserved) were replaced. The findings, changes, counts and exit codes are those reported by the tool.

Between `apply ssh` and the second `check`, four changes from the first report's list were made by hand: `ssl_protocols TLSv1.2 TLSv1.3;` in `nginx.conf`, a PresharedKey for the second WireGuard peer, an ECDSA P-384 host key, and the `MACs` lines for sshd and the ssh client. The OpenSSL upgrade and migration of the Certbot certificate to P-384 were deferred, so the follow-up report still lists them.

To make the reports again after a change to `psf-report.py`:

```bash
python3 packaging/report-examples.py --write     # render every example report from its records
python3 packaging/report-examples.py --check     # exit 1 if an example differs from what psf-report gives now
```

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

⚠️ **Do not report unpatched vulnerabilities in a public issue.** Follow our [security policy](../../../SECURITY.md) instead. Never send sensitive information through ordinary direct messages or unencrypted email.

- **Contribution terms:** [`CONTRIBUTING.md`](../../../CONTRIBUTING.md)
- **Code of Conduct:** [`CODE_OF_CONDUCT.md`](../../../CODE_OF_CONDUCT.md)
- **AI Contribution Policy:** [`AI_POLICY.md`](../../../AI_POLICY.md)
- **Security and vulnerability reporting:** [`SECURITY.md`](../../../SECURITY.md)

## 🔐 More from PrivacySafe

* **[PrivacySafe](https://privacysafe.app):** Privacy-by-design software for home, teams, and organizations. Sign up free, no phone number required.
* **[Bits On Tape](https://bitsontape.com):** Our newsletter covering cybersecurity, privacy, FLOSS, AI, and digital culture.
* **[Ivy Cyber](https://ivycyber.com):** Hosting, enterprise deployment, training, and technical support, including help hardening your own infrastructure.

## ⚖️ License

<a href="https://creativecommons.org/publicdomain/zero/1.0/" rel="nofollow"><img src="https://licensebuttons.net/p/zero/1.0/88x31.png" alt="CC0" /></a>

Security patches belong to everyone. To the extent possible under law, <a href="https://ivycyber.com" rel="nofollow">Ivy Cyber LLC</a> has waived all copyright and related or neighboring rights to this repository, including its scripts and documentation, under the <a href="https://creativecommons.org/publicdomain/zero/1.0/" rel="nofollow">Creative Commons CC0 1.0 Universal Public Domain Dedication</a> (`CC0-1.0`). Feel free to copy, remix, and share. If you'd like to give back, please [donate to PrivacySafe Foundation](https://privacysafe.foundation) 501c3 nonprofit.

See [`NOTICE`](../../../NOTICE) and [`LICENSE`](../../../LICENSE). Third-party components retain their original copyrights and licenses.

CC0 does not waive trademark or patent rights. PrivacySafe® and 3NWeb® are registered trademarks. PrivacySafe Foundation™ and Ivy Cyber™ are pending trademarks. This dedication does not grant permission to use these marks in a manner that suggests sponsorship, endorsement, affiliation, or origin.
