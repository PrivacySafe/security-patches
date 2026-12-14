# Example agentic attack reports

What `psf-report.py` makes from the records `agentic-attack-check.sh` writes with `--output jsonl`: one web server checked and hunted, cleaned up, then checked and hunted again, in every format.

⚠️ **Every indicator in these reports was planted on a test machine** to show what the reports look like. No framework touched it; the log lines, the file and the settings were written by hand. The address `102.220.160.54` is one of the ARTEX addresses in the [indicator list](../indicators.tsv), used here only as the source of the planted log lines.

| Report | Made from | What it shows |
|---|---|---|
| Findings: [`findings-report.html`](findings-report.html), [`.pdf`](findings-report.pdf), [`.md`](findings-report.md), [`.txt`](findings-report.txt), [`findings-summary.txt`](findings-summary.txt) | [`check-before.jsonl`](check-before.jsonl), [`hunt-before.jsonl`](hunt-before.jsonl) | The first `check` and `hunt`: each finding marked as a sign of compromise, an indicator or an exposure, with the step to take under it, and the numbered list of steps for each run |
| Follow-up: [`follow-up-report.html`](follow-up-report.html), [`.pdf`](follow-up-report.pdf), [`.md`](follow-up-report.md), [`.txt`](follow-up-report.txt), [`follow-up-summary.txt`](follow-up-summary.txt) | the two above, [`check-after.jsonl`](check-after.jsonl), [`hunt-after.jsonl`](hunt-after.jsonl) | The same, then `check` and `hunt` after the cleanup: what was fixed since the first runs, and the log lines that stay in the logs and still need reading |

To make the same reports for a host of your own:

```bash
sudo threats/agentic-attacks/agentic-attack-check.sh check --output jsonl > check-before.jsonl
sudo threats/agentic-attacks/agentic-attack-check.sh hunt --output jsonl > hunt-before.jsonl
python3 automation/psf-report.py --title "Agentic attack findings report" --format html --out findings.html check-before.jsonl hunt-before.jsonl
# after the cleanup
sudo threats/agentic-attacks/agentic-attack-check.sh check --output jsonl > check-after.jsonl
sudo threats/agentic-attacks/agentic-attack-check.sh hunt --output jsonl > hunt-after.jsonl
python3 automation/psf-report.py --title "Agentic attack follow-up report" --format pdf --out follow-up.pdf check-before.jsonl hunt-before.jsonl check-after.jsonl hunt-after.jsonl
```

The file names are only examples. When a report holds several runs of the same command on the same host, the newest one decides what needs attention, and the earlier one's findings that are gone are listed under Fixed since an earlier run. Log lines are history: cleaning up does not remove them, so `hunt` keeps reporting them for `HUNT_DAYS` (120 by default) until the logs rotate away.

## Screenshots

**The findings report, light and dark** (the page follows the browser's setting):

[![The findings report in light mode: the PrivacySafe logo on a dark band, the title Agentic attack findings report, a Signs of compromise status, the run table, and the first findings, each with the step to take under it in a code box](screenshots/findings-html-light.png)](screenshots/findings-html-light.png)

[![The same findings report in dark mode](screenshots/findings-html-dark.png)](screenshots/findings-html-dark.png)

**The follow-up report:** four runs, the log lines left to read, and the four findings fixed since the first runs:

[![The follow-up report: the run table with the first check and hunt marked as earlier runs, the ARTEX log lines still needing attention, and a Fixed since an earlier run section](screenshots/follow-up-html.png)](screenshots/follow-up-html.png)

**The PDF reports:** the first page of each:

[![The first page of the findings PDF: the status Signs of compromise, the run table, help and documentation, and the first findings with red bars and CHANGE lines in Courier](screenshots/findings-pdf-page-1.png)](screenshots/findings-pdf-page-1.png)

[![The first page of the follow-up PDF](screenshots/follow-up-pdf-page-1.png)](screenshots/follow-up-pdf-page-1.png)

`packaging/report-screenshots.py --write` takes them again; `--check` fails when a report or the code they show has changed since they were taken.

## How they were made

The records are real output of `agentic-attack-check.sh` 2.2.1, run as root on a test machine: Ubuntu 24.04 with nginx serving `shop.example` from `/var/www/shop`, and docker installed with its service stopped (so the report lists the images and containers as not checked). On it were planted:

- six lines in nginx's `access.log` from `102.220.160.54` with the ARTEX user agents `artex-agent` and `artex-audit/1.0`, asking for the ARTEX probe paths `/zzz-nonexistent-xyz123` and `/callback?code=AAAA&state=notvalidb64!!` and for `/.env`, the runtime configuration and the source map, among ordinary visitors' lines
- a file named like an ARTEX probe, `artex-probe-7f3a.txt`, in the web folder
- a source map, `main.js.map`, and a runtime configuration file, `assets/config.json`, holding an internal address
- a MySQL setting, `general_log_file`, pointing the query log at `q.php` in the web folder
- a Cursor setting (`/root/.cursor/mcp.json`) that adds the HexStrike AI MCP server

Between the first and second runs the cleanup the first report asks for was done: the probe file copied out as evidence and removed from the web folder, the source map and the MySQL setting removed, the HexStrike server taken out of Cursor's settings, and the internal address taken out of `config.json`. The log lines were left, as they would be. Only the host name (now `shop-web1`) and the times of the runs (now Dec. 8, 2026 from 07:00 UTC, each run's own spacing kept) were replaced. Every finding, step, count, and exit code is what the tool reported.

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
