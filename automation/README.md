# Output for automation

The scripts in this collection print a report for a person. For monitoring, a watchdog, a ticket system, or a language model, they can also write **JSON Lines**: one record per line, every record self-describing. `psf-report.py` turns those records, from one run or hundreds, from one host or many, into a summary, a Markdown report, an HTML page, or a PDF.

**Status:** every check writes records. All 83 bash tools carry the block: `psf-run` runs 77 of them on its own, and the other 6 need something a nightly run cannot give (a site's address, the names of servers or modules, or macOS), so `psf-run show-config` lists them, with the reason, to run by hand. Two scripts are outside it: `php2shell-watch.sh` follows logs live and never ends in a verdict, and the two PowerShell tools for Windows do not write records yet.

| File | What it is |
|---|---|
| `output-block.bash` | The block each script carries: `--output`, the records, read-only mode |
| `psf-output.py` | Keeps that block identical in every script (`--check`, `--write`) |
| `psf-report.py` | Renders records as a summary, plain text, Markdown, HTML, or PDF; needs only Python 3 |
| `psf-status.py` | Shows, at a terminal, what the newest records say, like `systemctl status` |
| `psf-logs.py` | Lists the log folder, removes days past their retention, and clears it |
| `psf-run.py` | Runs the configured checks every night: records, reports, retention, and alerts |
| `psf.conf.example` | The settings, explained: copy it to `/etc/psf-security-patches/psf.conf` |
| `examples/` | [Example reports](examples/README.md) in every format, made from real runs on a test machine |

## Quick start

An example, with two of the tools that write records (Magento and Expat) run from a checkout of the repository. The file names `magento.jsonl`, `expat.jsonl`, and `report.*` are only examples: choose your own, and run the tools that fit your host.

```bash
# example: run two checks, keeping their records
sudo web-apps/magento/magento-check.sh check --output jsonl > magento.jsonl
sudo system/expat/expat-check.sh check --output jsonl > expat.jsonl
python3 automation/psf-report.py magento.jsonl expat.jsonl                     # a short plain-text summary
python3 automation/psf-report.py --format text --out report.txt *.jsonl        # the whole report as plain text
python3 automation/psf-report.py --format md   --out report.md   *.jsonl        # Markdown
python3 automation/psf-report.py --format html --out report.html *.jsonl        # one self-contained web page
python3 automation/psf-report.py --format pdf  --out report.pdf  .              # a PDF of every *.jsonl here
python3 automation/psf-report.py --fail-on crit *.jsonl                          # exit 1 on a critical finding
python3 automation/psf-report.py --format ecs --out records.ecs.ndjson *.jsonl  # Elastic Common Schema, for a log platform
```

`PSF_OUTPUT=jsonl` in the environment does the same as `--output jsonl`. Without either, a script prints exactly what it always printed.

## The records

Every record carries `schema` (1), `seq` (1, 2, 3, and on, in output order), `type`, `run` (the same for every record of one run), `tool`, `version`, `host`, `command`, `ts` (UTC, ISO 8601) and `msg`. `run` and `seq` together identify a record, for correlation and for dropping duplicates. Records are written when the command ends, in the order the script produced them.

| `type` | What it is | Fields of its own |
|---|---|---|
| `start` | The first record of a run | `script_date`, `euid`, `read_only` |
| `section` | A heading in the script's report | |
| `event` | Something the script judged | `level`, `cve`, and on a warning or a critical finding `kind`, `code`, `path`, `fix` |
| `applicable` | The script found nothing on this host to check | |
| `action` | A change to make: a command or a step, written just after the finding it fixes | |
| `text` | Any other line the script printed (banners, tables, advice) | |
| `verdict` | The last record of a run | `result`, `exit`, `applicable`, `duration_s`, `counts` |

`level` is `crit`, `warn`, `ok`, `info`, or `error` (the script could not do what it was asked). `cve` lists the CVE IDs named in the message. `kind` says what a finding is: `vulnerability` (a flawed version), `exposure` (a setting or a missing guard that lets a flaw be reached), `compromise` (signs that someone already got in), `indicator` (a lead from `hunt` that needs a person to look), `config`, or `limit` (a transitional limitation: no stronger supported configuration is available on this host yet, the script already uses the strongest supported option, and a report lists it apart, under Transitional limitations, not as needing attention); a script that has not tagged a finding leaves it out. `code` is a stable name for the finding (`MAGENTO_UPLOAD_PHP`) that stays the same while the wording of `msg` improves. `path` is the file or install it is about. `fix` is the page that says what to do.

`result` in the verdict is `clean` (exit 0), `findings` (exit 1) or `undecided` (exit 2: something could not be read or decided, or the command was refused). `applicable` is `false` when the script found nothing on the host to check, `true` when it judged something, and `null` when it cannot tell. `counts` holds the number of events at each level and of text lines.

```json
{"schema":1,"seq":7,"type":"event","run":"web1-magento-check-20261124T221701Z-4711","tool":"magento-check","version":"4.1.0","host":"web1","command":"check","ts":"2026-11-24T22:17:01Z","ts_ms":"2026-11-24T22:17:01.412Z","level":"crit","msg":"1 file(s) in pub/media/custom_options/ are PHP or carry PHP code: treat the store as compromised and run hunt","cve":[],"kind":"compromise","code":"MAGENTO_UPLOAD_PHP","path":"/var/www/shop","fix":"https://privacysafe.app/docs/security-patches/web-apps/magento/"}
{"schema":1,"seq":22,"type":"verdict","run":"web1-magento-check-20261124T221701Z-4711","tool":"magento-check","version":"4.1.0","host":"web1","command":"check","ts":"2026-11-24T22:17:01Z","ts_ms":"2026-11-24T22:17:01.412Z","msg":"findings","cve":[],"result":"findings","exit":1,"applicable":true,"duration_s":0.16,"counts":{"crit":2,"warn":5,"ok":0,"info":4,"error":0,"text":6}}
```

A reader should ignore fields and record types it does not know and treat a missing `kind`, `code` or `path` as unknown. An `action` record belongs to the warning or critical finding written before it (passing over `limit` warnings); one that follows anything else belongs to the run's list of changes alone. `pq-readiness.sh` and `ssh-pq-kex-check.sh` write `action` and `limit` records.

## Logging practice

The records are meant to sit well in a security logging program. They follow, closely rather than exactly, three references:

- the joint guide *Best Practices for Event Logging and Threat Detection* (ASD's ACSC with CISA, the FBI, the NSA and international partners, August 2024);
- the Audit and Accountability (AU) family of NIST SP 800-53 Rev. 5;
- OMB Memorandum M-26-14 (May 22, 2026), which rescinded M-21-31 and asks U.S. federal agencies for risk-based, prioritized logging, with CISA's Logging Reference Architecture (Aug. 20, 2026) as its implementation guide.

"Closely" means the record format takes on what these ask of an event record; "not exactly" means a check script is a source of security events, not a logging platform, and some of what they ask is the operator's to do.

| What the guidance asks | What the records do |
|---|---|
| A structured, consistent format | One JSON object per line, the same fields from every tool, a versioned schema |
| Each record says what happened, when, where, who and with what outcome (AU-3) | `type`, `level`, `msg`, `code`, and `kind`: what; `ts`: when; `host`, `tool`, `path`: where; `euid` in the start record: who ran it; `result`, `exit`, and `counts` in the verdict: the outcome |
| Time stamps in UTC from a synchronized clock (AU-8) | `ts` (to the second) and `ts_ms` (to the millisecond) are UTC in ISO 8601. The clock is the host's: keep NTP or chrony running |
| A unique identifier per event, for correlation and deduplication | `run` and `seq` |
| Logging that does not itself weaken the host | Records go to standard output; nothing is written outside a private temporary file that is removed before output. `PSF_READ_ONLY=1` keeps scheduled runs to reading |
| No secrets in logs (AU-3(3) and privacy) | The tools are written not to print credentials or the contents of files they read, beyond the evidence a finding needs. Records can still hold paths, account names, addresses, and quoted log lines: restrict who reads them |

What stays yours, as the operator of the logging platform: collecting the records centrally and in time (AU-6), protecting them from change and deletion (AU-9), keeping them long enough (AU-11; M-26-14 sets retention baselines for U.S. federal agencies, so check its current text if they apply to you), and reviewing them.

Where the records stop short, on purpose or for now:

- Every record carries its time three ways, from one reading of the clock (see [Times](#times)). Records from earlier releases have `ts` alone, and every reader takes them.
- Records are written when a command ends, not streamed as it runs.
- Records carry no signature or hash chain; integrity is the job of the pipeline that stores them.
- The field names are this format's own, not Elastic Common Schema or OCSF. To get ECS names, use `psf-report --format ecs`, or add `ecs` to `FORMATS` in `psf.conf` so `psf-run` writes `records.ecs.ndjson` beside each day's records. The mapping: `ts` to `@timestamp`, `host` to `host.name`, `tool` to `event.provider`, `command` to `event.action`, `code` to `event.code`, `seq` to `event.sequence`, `level` to `log.level`, `msg` to `message`, `cve` to `vulnerability.id`, `path` to `file.path`, and `fix` to `event.reference`; each document also gets `event.id` (the run and its sequence number), `event.module`, `event.dataset` (the record type) and `ecs.version` (8.11.0), and every field ECS has no place for is kept under `psf`. The native records stay the source: ECS is written from them.

## Times

Every record carries the same instant three ways, so whatever reads it can take the form it handles best:

| Field | Example | Use it for |
|---|---|---|
| `ts` | `2026-11-26T06:00:00Z` | Anything written for earlier releases: the same field and form records always had |
| `ts_ms` | `2026-11-26T06:00:00.412Z` | Ordering and correlating events to the millisecond, as the joint logging guide prefers |
| `ts_epoch_ms` | `1795672800412` | Tools that want a number: milliseconds since 1970, an integer |

`ts` and `ts_ms` are RFC 3339 (and so ISO 8601) in UTC, with `Z`. All three come from the host's clock, so keep NTP or chrony running. On a shell without bash 5's clock, the milliseconds are `000`. `psf-report`, `psf-status`, and `psf-run` read times leniently: an offset such as `+00:00` instead of `Z`, any number of fraction digits, or epoch seconds or milliseconds, so records that another tool has passed along still sort and count correctly. The ECS output puts `ts_ms` in `@timestamp`. Day folders and the names of a same-day rerun's records file use the UTC date and time.

```bash
# examples: the newest record's time as a Unix timestamp, and every critical finding after a given moment
jq -s 'max_by(.ts_epoch_ms) | .ts_epoch_ms / 1000 | floor' records.jsonl
jq -c 'select(.level == "crit" and .ts_epoch_ms >= 1795672800000)' records.jsonl
```

In Elasticsearch or OpenSearch, map `ts_epoch_ms` as a `date` with the format `epoch_millis`, or use the ECS output, whose `@timestamp` needs no mapping.

## Accessibility

The HTML report meets WCAG 2.2 AA in light and dark mode and reflows to a phone's width. The PDF report is tagged, so a screen reader reads its headings, paragraphs, tables and links in order, and skips the decoration. In a terminal, set `NO_COLOR=1` (see no-color.org) and no tool, nor `psf-status` or `psf-logs`, prints color codes.

## Accepted risks

Some findings are known and accepted: a CVE that cannot be reached on this host, or a folder kept on purpose. Put them in a list, with a reason, and point `ACCEPT_FILE` (or `psf-report --accept FILE`) at it:

```yaml
# an example accepted-risk list: the CVE, path and reasons are examples
ignore:
  cves:
    CVE-0000-0000:
      reason: The module is disabled on these hosts; reviewed 2026-11-26
exclude:
  paths:
    - /srv/archive/old-shop
```

A critical finding or warning is accepted when every CVE it names is under `ignore: cves:`, or when its path contains one of the `exclude: paths:` entries (plain substring matching, no wildcards). An accepted finding is still listed, in an Accepted section of every report with its reason and the list it came from; it is not counted as needing attention, does not raise an alert, and does not make `--fail-on` fail. A run whose every finding is accepted shows the result `accepted`. A finding of kind `compromise`, a sign of an attack, is never accepted, whatever the list says.

Other top-level sections in the file are not read, so a repository's `.aikido` file, whose `ignore`, and `exclude` sections use this same shape, can serve as the list as it is. Like the settings, the list decides what stops raising alerts, so as root it must be root's and writable by no other account. A list that cannot be read never stops a run: `psf-run` checks everything, accepts nothing, and reports the problem.

## Read-only mode

`PSF_READ_ONLY=1` refuses every command that changes the host (`mitigate`, `rollback`, `harden`, and the like), with or without `--dry-run`, before it starts: exit 2, nothing changed, and with `--output jsonl` an `error` event and a verdict say so. Commands that only read (`check`, `hunt`, `list`, `version`, help) run as usual. It holds in two places. The block refuses those change commands by name, and `lock_for_change`, the function that takes the change lock, refuses at the moment it would take the lock, so a command the script itself treats as a change is stopped even when the block does not know its name. Set it for anything scheduled.

## Reports: psf-report

`psf-report.py` turns records into a report in the format you need. Every report says where to get help: each tool in it links to its page at [privacysafe.app/docs/security-patches](https://privacysafe.app/docs/security-patches/), from the `docs` field of the run's start record, and the footer names the documentation site.

| Format | Kind | For |
|---|---|---|
| `summary` (default) | Terminal | A terminal, a mail, a chat message: the status, one line per run, every finding that needs attention |
| `text` | Terminal | The whole report as plain text, wrapped at 100 columns: for a log folder, `less`, `grep`, or a mail body |
| `html` | HTML | One self-contained page, light and dark, that prints cleanly |
| `pdf` | PDF | A printable report (`--paper letter` or `a4`) made with Python alone: no fonts, libraries, or programs are needed on the host |
| `md` | Data | A ticket, a wiki, or the context for a language model: status, the run table, findings with their CVE, code, path and link, a CVE index and, unless `--no-details`, every event |
| `jsonl` | Data | The records again, merged and checked, for passing on |
| `ecs` | Data | The records with Elastic Common Schema field names, one JSON document per line, for Elasticsearch, OpenSearch, or another log platform that reads ECS |

The status at the top is the most serious thing any run found: **Signs of compromise**, **Action needed** (a critical finding), **Review** (a warning), **Incomplete** (a run could not decide), **Clean**, or **Information only** (runs that printed information and judged nothing, such as `pq-readiness.sh guidance`). Findings are listed most serious first: signs of compromise, then critical, error and warning, each by kind.

When the records hold several runs of the same command of the same tool on the same host, the newest one decides: a rerun after a fix replaces the earlier result, as in `psf-status` and `psf-run`. The earlier run stays in the run table, marked as an earlier run, and the findings of the first run that the newest no longer reports are listed under **Fixed since an earlier run**. `--fail-on` looks at the newest runs too.

Besides the findings, a report can have these parts, each only when there is something in it:

| Part | What it lists |
|---|---|
| Changes to make | The `action` records of each run, in order: a numbered list to work through. Each is also shown under the finding it fixes, as **Change** |
| Transitional limitations | Warnings of kind `limit` (no stronger supported configuration on the host yet), not counted as needing attention |
| Changes made | For each run of a command that changes the host (`mitigate`, `apply`, `rollback`, `harden`, and the like), what it reported doing |
| Fixed since an earlier run | The findings described above |

`--fail-on crit` (or `warn`) makes psf-report exit 1 when any run found something at that level, so a cron job or a CI step can act on it. A line that is not a record is counted and skipped. psf-report reads no network and runs no program.

Records come from hosts that may be compromised, so psf-report treats every field as hostile text. Every format escapes it, and only addresses on the documentation site become links (a tool's page at privacysafe.app/docs/security-patches) along with the two mail addresses; any other address in a record, `javascript:` and `data:` included, never does. The HTML page runs no script and loads nothing: its content security policy allows inline styles and nothing else, it sends no referrer, and its links open with `noopener`. In Markdown, any address in record text (a URL, `www.`, an email address, or a word that passes for a domain such as `magento-check.sh`) is set as code, so no renderer turns it into a link. A line over 1 MB is skipped, and a message over 4,000 characters is shortened in reports; the `jsonl` format passes records on whole. The logo is the one in `packaging/img/privacysafe-logo.svg`, built into psf-report by `packaging/report-logo.py`, so the report needs no file beside it.

[Example reports](examples/README.md) has every format and the records they were made from; the [post-quantum example reports](../system/post-quantum/examples/README.md) show a check, a mitigation and the guidance.

### Terminal and plain text

The `summary` format is what a terminal, a cron mail or a chat alert should show: the status, one line per run and every finding that needs attention, ending with the documentation site and both contacts. The `text` format is the whole report without markup, and lists each tool's help page under **HELP AND DOCUMENTATION**, after the runs.

[![psf-report's summary in a terminal: the status, one line per run, the findings that need attention, and the help and documentation line](examples/screenshots/psf-report-summary.png)](examples/screenshots/psf-report-summary.png)

The tools themselves print plain text at a terminal too, ending in a Verdict, and [psf-status](#at-a-glance-psf-status) shows the newest checks at a glance; their screenshots are in those sections.

### HTML reports

`--format html` writes one self-contained page: no scripts, nothing loaded from other sites, light or dark to match the reader's setting, and it prints cleanly. In the run table, each tool's name links to its help page. The page meets WCAG 2.2 AA and fits a phone's width.

[![The HTML report: the PrivacySafe logo on a dark band, a red Status: Signs of compromise label, the run table with each tool's name linking to its help page, and the first findings](examples/screenshots/html-report-light.png)](examples/screenshots/html-report-light.png)

The same page follows the reader's light or dark setting:

[![The same HTML report in dark mode: the dark band, the red Status: Signs of compromise label, the run table and the findings on a dark background, with the links in a lighter orange](examples/screenshots/html-report-dark.png)](examples/screenshots/html-report-dark.png)

### PDF reports

`--format pdf --out report.pdf` writes a printable report on U.S. letter or, with `--paper a4`, A4. After the run table, a **Help and documentation** list links each tool to its page, and each finding links to what to do. The PDF is tagged (PDF/UA): a screen reader reads its headings, paragraphs, tables and links in order and skips the decoration, and it carries its language and title. It opens with its bookmarks shown: one for each section, each run under **Details**, and, for a report of guidance, each of the guidance's sections under its run.

[![The first page of the PDF report: the PrivacySafe logo, the status, the run table, the Help, and documentation list linking each tool's page, and the first findings with colored bars and links](examples/screenshots/pdf-report-page-1.png)](examples/screenshots/pdf-report-page-1.png)

The last page says how the report was made and ends with the documentation site and both contacts:

[![The last page of the PDF report: About this report, the logging note, the two contacts, and Help and documentation with the address of every tool's page](examples/screenshots/pdf-report-last-page.png)](examples/screenshots/pdf-report-last-page.png)

The HTML page and the PDF carry the PrivacySafe logo and colors, links to [privacysafe.app](https://privacysafe.app) (the logo is one), the logging note above, and both contacts as mail links, as in [SECURITY.md](../SECURITY.md): questions and other issues to `help@privacysafe.net` (GPG `7702 BD22 435B 5F3E B00C 1E78 21FB 9DF4 D742 422D`), security issues in these tools to `security@privacysafe.net` (GPG `7E3E C7D6 D965 CF1D 8C76 8F80 74AB DBE3 E3FB C689`). The PDF's document properties (and the matching XMP metadata) give the report's title; a subject with its status, the number of runs and hosts, and the host names; keywords with its status, the tools and the CVEs; PrivacySafe Security Patches as author; and `psf-report.py` with its version as creator and producer.

### Markdown, JSON Lines and ECS

`md` gives a ticket, a wiki page or a language model the status, the run table with each tool's name linking to its help page, and the findings. `jsonl` passes the records on, merged and checked. `ecs` renames the fields for a log platform; see [A log platform or SIEM](#a-log-platform-or-siem).

## For system administrators

### Which output for what

| Output | Made by | Use it for |
|---|---|---|
| Plain text (the default) | Each tool | Reading at a terminal; `> tool.txt` keeps one tool's full report as a text file |
| JSON Lines | Each tool, `--output jsonl` | The record of a run: keep it, query it with `jq`, ship it to a log platform or SIEM, give it to a language model, render it with psf-report |
| Short plain text | `psf-report.py` (`summary`) | Cron mail, a chat alert, a ticket title: the status and what needs attention |
| Full plain text | `psf-report.py --format text` | A log folder, `less`, `grep`, a mail body: everything, without markup |
| Markdown | `psf-report.py --format md` | A ticket, a wiki page, the context for a language model |
| HTML | `psf-report.py --format html` | One file to open in a browser or attach to a mail |
| PDF | `psf-report.py --format pdf` | Printing, an archive, an auditor, or a customer |
| Status at a glance | `psf-status` | Logging in to a host: what the newest checks found, how long ago, and whether they still run |
| The log folder itself | `psf-logs` | How much is kept, for how long, and clearing it |
| The nightly run | `psf-run` | The checks, records, reports, retention, and alerts, from one settings file |

From the packages, the tools are under `/opt/psf-security-patches/`, and `psf-status` and `psf-report` are on the `PATH` (links in `/usr/bin` to `/opt/psf-security-patches/automation/`); from a checkout, the paths are the same relative to the repository. Calling psf-report through `python3`, as the examples here do, also works where `/opt` is mounted `noexec`. Run the tools as root (`sudo`) so they can read everything they check.

### Querying the JSON

Each line is one JSON object, so line tools work on it. With `jq`:

```bash
jq -c 'select(.level == "crit") | {host, tool, msg}' *.jsonl                      # every critical finding
jq -r 'select(.type == "verdict") | [.host, .tool, .result, .exit] | @tsv' *.jsonl   # one line per run
jq -s '.' run.jsonl > run.json        # one JSON array, for a program that cannot read JSON Lines
```

Without `jq`, `grep '"level":"crit"' *.jsonl` finds the same lines.

### A daily check: psf-run

`psf-run` runs the checks, keeps their records and the reports you choose, removes logs past their retention, and alerts when something needs attention. Run it every night (this example at 03:15; pick a quiet time on your host) from `/etc/cron.d/psf-security-patches`:

```
15 3 * * * root /usr/bin/psf-run --quiet
```

With no configuration it runs every tool that writes records, keeps 90 days in `/var/log/psf-security-patches`, writes `summary.txt`, `report.txt` and `report.pdf` beside the records, and prints an alert (which cron mails to root) when a check finds something critical or a tool fails. On an ordinary night `--quiet` prints nothing. Each day gets its own folder; a second run the same day adds new records files, and the reports, `psf-status` and `psf-logs` count only the newest run of each tool on each host.

[![psf-run in a terminal: psf-run show-config lists every setting with the file and line it came from and the five tools of its TOOLS list, and sudo psf-run --dry-run shows the retention, the new day folder, each tool with --output jsonl, the reports, and the alert command](examples/screenshots/psf-run.png)](examples/screenshots/psf-run.png)

```bash
sudo psf-run --dry-run          # what a run would do, changing nothing
sudo psf-run                    # a run now, saying what each tool found
psf-run show-config             # every setting, where its value came from, the tools a run would use
```

### Settings: where logs go, how long they stay, which reports

The settings live in `/etc/psf-security-patches/psf.conf`, which `psf-run`, `psf-status` and `psf-logs` all read. Start from the example, which explains each one:

```bash
sudo install -D -m 0644 /opt/psf-security-patches/automation/psf.conf.example /etc/psf-security-patches/psf.conf
```

| Setting | Default | What it does |
|---|---|---|
| `LOG_DIR` | `/var/log/psf-security-patches` | Where the logs go: a real folder (not a link) that only root can write |
| `KEEP_DAYS` | `90` | Days of logs to keep; older days are removed at the start of each run |
| `FORMATS` | `summary text pdf` | Reports beside the records: `summary`, `text`, `md`, `html`, `pdf`, and `ecs` (the records with Elastic Common Schema names); the `.jsonl` records are always kept |
| `TOOLS` | `auto` | The checks: every tool that writes records, or a list such as `web-apps/magento/magento-check.sh threats/agentic-attacks/agentic-attack-check.sh:hunt`. With `auto`, a tool can say how to run it in a `# psf-run:` line near its top: a command other than `check` (`# psf-run: audit`), `none` for no command, or `manual (reason)` to stay out of the nightly run because it needs input; `show-config` lists those with their reason |
| `ALERT_ON` | `crit` | `crit`, `warn`, or `never`; a tool that fails is always reported |
| `ALERT_COMMAND` | none | A command that also gets the alert on its input, run without a shell: `mail -s "Security check on %h: %s" root` (`%h` host, `%s` status) |
| `TIMEOUT` | `900` | Seconds one tool may run before it is stopped and reported |
| `ACCEPT_FILE` | (none) | An accepted-risk list (see [Accepted risks](#accepted-risks)): its findings are listed as accepted, with their reason, and raise no alert |
| `ENV` | none | Settings for the tools, such as `SCAN_CONTAINERS=0 HUNT_DAYS=14` |

The file is read, never run: one `NAME = value` per line, and a misspelled or repeated name is an error rather than a setting quietly ignored. `PSF_LOG_DIR` overrides `LOG_DIR` for one command, and `PSF_CONFIG` (or `psf-run --config FILE`) points at another file. To write the logs somewhere else, set `LOG_DIR` once and every command follows.

To run the tools yourself instead, run each with `--output jsonl` into a folder per day and render it with `psf-report`; `psf-status` and `psf-logs` read any folder in that layout.

### Running as root

The checks need root to read everything they look at, and the logs are root's, so `psf-run`, `psf-status`, and `psf-logs` are normally run as root, and `psf-report` sometimes. Each one, run as root at a terminal, says why it needs root and what it does with it, and says so again when you are logged in as the root account itself rather than through `sudo`, which records who made a change. `PSF_NO_ROOT_NOTE=1` hides the notes; they never appear in cron or in a pipe. What keeps a run as root safe:

- **Only root's code runs as root.** Each of these programs, the `psf-report.py` it loads, every tool `psf-run` starts and the program `ALERT_COMMAND` names must be root's, with every folder above it root's and writable by no other account (a sticky folder such as `/tmp` excepted). Otherwise it refuses, naming the file, because whoever can change that file would control the run. Install the package, whose files are root's, or run a copy as the account that owns it.
- **The settings file is treated like code.** As root it must be root's and writable by no other account. `ENV` cannot set `PATH`, `LD_*`, `HOME`, `TMPDIR`, `PSF_READ_ONLY` or similar; `TOOLS` can name only tools inside the collection.
- **The checks only read.** `psf-run` starts every tool with `PSF_READ_ONLY=1`, a fixed `PATH`, no input and its own time limit; a tool that runs too long is stopped with everything it started.
- **Nothing is written through a link.** The log folder must be a real folder that only its owner can write; each day's records go into a new private folder and each records file is created new. A report written with `psf-report --out` goes through a new file of an unguessable name, readable by its owner only, renamed into place.
- **Records cannot be forged through a tool's output.** Each run marks its own records with a secret made for that run, so a line a tool prints (a file name or a log line an intruder chose) stays text, however much it looks like a record.
- **Untrusted files cannot stall a reader.** In a log folder only regular files are read (not links, devices or pipes), and a file over 256 MB is skipped.

### At a glance: psf-status

`sudo psf-status` reads the newest day in `/var/log/psf-security-patches` and shows what it found, the way `systemctl status` shows a service: one line of status, when the checks last ran, one line per tool, the findings most serious first, and how the earlier days went.

[![psf-status in a terminal: a red dot and the status Signs of compromise, when the checks last ran, one line per tool with colored dots, the critical findings in red and the warnings in yellow, and the earlier days](examples/screenshots/psf-status.png)](examples/screenshots/psf-status.png)

When all is well it is short and green:

[![psf-status in a terminal when everything is clean: a green dot, the status Clean, the runs, and earlier clean days](examples/screenshots/psf-status-clean.png)](examples/screenshots/psf-status-clean.png)

Without colors, as in a mail or a file, the same screen reads:

```
● Security checks on 2 hosts: Signs of compromise
      Logs: /var/log/psf-security-patches/2026-11-25 (4 runs), newest of 3 days
  Last run: Wed 2026-11-25 06:00:07 UTC; 2h 9min ago
     Hosts: db1.example, web1.example
   Summary: 5 critical findings, 6 warnings in 2 of 4 runs; 1 found nothing to check here

    TOOL                        COMMAND  RESULT     CRIT  WARN  WHEN      HOST
  ● expat-check 1.2.0           check    findings      3     1  06:00:05  db1.example
  ● magento-check 4.1.0         check    findings      2     5  06:00:00  web1.example
  ● agentic-attack-check 2.1.0  hunt     clean         0     0  06:00:07  db1.example
  ○ nginx-oct2026-check 1.1.0   check    clean         0     0  06:00:03  web1.example  nothing to check here

Needs attention, most serious first (3 of 11):
  CRIT  (compromise) web1.example magento-check: 1 file(s) in pub/media/custom_options/ are PHP ...
  CRIT  (exposure) web1.example magento-check: pub/media/custom_options/.htaccess is missing ...
  CRIT  db1.example expat-check: /usr/lib/x86_64-linux-gnu/libexpat.so.1.9.1: expat 2.6.1 is ...

Earlier: 2026-11-24 Clean · 2026-11-23 Signs of compromise (5 crit, 6 warn)

Full report: psf-report --format text /var/log/psf-security-patches/2026-11-25
```

On a terminal the dots and the status are colored (red, yellow, magenta, green; gray for a tool that found nothing to check) and long lines are cut to its width; `-l` shows them whole, and `NO_COLOR` or `--color never` turns color off. When the newest run is older than 36 hours (`--stale HOURS`), it says the logs are stale and asks whether the daily check still runs.

| Option | What it does |
|---|---|
| `-n N` | List N findings (default 10; 0 for none) |
| `--days N` | Earlier days on the history line (default 7) |
| `--tool NAME`, `--host NAME` | Only those runs (repeatable) |
| `FOLDER` or `FILE ...` | Another log folder, or `.jsonl` files, instead of `/var/log/psf-security-patches` |
| `PSF_LOG_DIR=FOLDER` | Where to look when no folder is given (default `/var/log/psf-security-patches`) |

It exits 0 when the newest runs are clean and recent, 1 when something needs attention (a finding, an error, an undecided run, or stale logs), 2 on a usage or read error, and 3 when there are no records (as on a host where the daily check has not run yet), so `psf-status -n 0 >/dev/null || ...` works in a script or a login message. The logs are readable by root only, so run it with `sudo`; it says so when it cannot read them. The example in [examples/](examples/README.md) is `example-status.txt`.

### Keeping and clearing logs

`psf-logs` looks after the log folder: how much there is, how long it stays, and clearing it.

```bash
sudo psf-logs list                                 # every day: its status, runs, files and size, and the total
sudo psf-logs prune --keep-days 90 --dry-run       # what would go
sudo psf-logs prune --keep-days 90                 # remove the days older than 90 (the default)
sudo psf-logs clear --dry-run                      # what clearing would remove
sudo psf-logs clear --yes                          # remove every day of logs
```

`--keep-days N` keeps today and the N-1 days before it. Choose N from your own risk assessment, contracts and the law that applies to you, not from this default: logs that would show how an intruder got in are worth keeping longer than the time an intrusion can go unnoticed, and records schedules or privacy law can require a longer or a shorter period. For U.S. federal agencies, OMB M-26-14 sets retention baselines; check its current text. `psf-run` prunes at the start of every run, so retention is one setting (`KEEP_DAYS` in `psf.conf`).

It removes only what `psf-run` writes: day folders named `YYYY-MM-DD` that hold plain files. Anything else in the folder, a day folder that holds another folder, and every symbolic link are reported and left alone; a link inside a day folder is removed as a link, and what it points to is never touched. It refuses a log folder that is itself a link, that accounts other than its owner can write to, or, run as root, that root does not own. Every removal is written to syslog (facility `authpriv`) as well as to its output, because removing logs is itself a security event. `PSF_READ_ONLY=1` refuses `prune` and `clear`, and `clear` needs `--yes`. It exits 0 when done, 1 when something was left in place, and 2 on a usage error or a refusal. `--quiet` prints only what needs a person (a folder left in place, an error), so a cron mail stays empty on an ordinary night; removals still go to syslog. `--dir FOLDER` or `PSF_LOG_DIR` points it at another log folder.

[![psf-logs in a terminal: psf-logs list shows each day's status, runs, findings, files and size and the total, and psf-logs prune --keep-days 90 --dry-run shows which old day would be removed](examples/screenshots/psf-logs.png)](examples/screenshots/psf-logs.png)

### Several hosts

Each host keeps its own folder. Copy them to one machine and render one report over all of them. In this example the hosts are named `web1` and `db1`, the copies go to `/srv/psf`, and the day is Nov. 25, 2026; use your own names, folder and date:

```bash
rsync -a web1:/var/log/psf-security-patches/ /srv/psf/web1/
rsync -a db1:/var/log/psf-security-patches/  /srv/psf/db1/
python3 automation/psf-report.py --format html --out fleet.html /srv/psf/*/2026-11-25
```

### A log platform or SIEM

Point the log shipper the host already runs at `/var/log/psf-security-patches/*/*.jsonl` as a JSON-lines input. `run` and `seq` identify each record; [Logging practice](#logging-practice) maps the fields to the Elastic Common Schema.

### What it needs

- **JSON Lines from the tools:** Bash and seven basic commands the block calls (`cat`, `date`, `dirname`, `mktemp`, `awk`, `rm`, `uname`), besides what each tool needs for its own checks.
- **Every report, `psf-run`, `psf-status`, and `psf-logs`:** Python 3.7 or newer and its standard library, nothing else: no packages to install, no network access, no other program.
- **HTML:** one file with its styles and the logo inside it. It loads nothing from anywhere and runs no script: its content security policy forbids both.
- **PDF:** one file. It uses Helvetica and Courier, two of the standard fonts every PDF viewer supplies, so the fonts are not embedded; a viewer may draw them with an equivalent font of the same widths. Archiving as PDF/A would need embedded fonts, which this report does not do. The PDF holds no script, form, attachment, or remote content; its only links are to privacysafe.app and the two mail addresses.
- **Plain text, Markdown, and the summary:** UTF-8 text with every control character removed, so a record from a compromised host cannot send commands to the terminal that shows it.

## How a script writes them

The block sits right after the script's own output helpers and redefines them in jsonl mode: `ok` and `pass` become `ok` events, `info`, `inf`, `note` and `tip` `info`, `warn` and `caution` `warn`, `bad` and `fail` `crit`, `die` an `error`, `step` and `section` a section. A finding can carry more by setting variables on the call, which the text output ignores:

```bash
PSF_KIND=compromise PSF_CODE=MAGENTO_UPLOAD_PHP PSF_PATH="$root" bad "1 file(s) in pub/media/custom_options/ are PHP"
psf_not_applicable "no Magento install found on the host or in running containers"
```

A change to make goes in its own record, written right after its finding (`_psf_rec` exists in jsonl mode only):

```bash
[[ "${_PSF_FMT:-}" == jsonl ]] && _psf_rec action "" "In /etc/nginx/nginx.conf line 33 write: ssl_protocols TLSv1.2 TLSv1.3;"
```

A command that changes the host and is not a dry run takes the change lock in `lock_for_change`. In text mode the script runs again under `flock(1)`; with `--output jsonl` it takes the lock itself instead, so the run that writes the records is the one that makes the change.

In jsonl mode the script's output goes to a private temporary file (made with `mktemp`, mode 0600) that is opened and removed before the records are written, so nothing is left behind even if the reader stops early. The script's own `EXIT` traps still run. Nothing is executed again and no other program is started.

To add the block to a script, or refresh it after `output-block.bash` changes (the script named here is an example of one that does not have the block yet):

```bash
python3 automation/psf-output.py --write web-apps/drupal/drupal-core-check.sh
python3 automation/psf-output.py --check          # every script that has the block carries the current one
```

## Before you run it

The records say what a script read on the host, exactly as its text report does: a finding is a reason to look, not proof. Keep the JSON Lines files private where they name paths or accounts you would not publish.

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

⚠️ **Do not report unpatched vulnerabilities in a public issue.** Follow our [security policy](../SECURITY.md) instead. Never send sensitive information through ordinary direct messages or unencrypted email.

- **Contribution terms:** [`CONTRIBUTING.md`](../CONTRIBUTING.md)
- **Code of Conduct:** [`CODE_OF_CONDUCT.md`](../CODE_OF_CONDUCT.md)
- **AI Contribution Policy:** [`AI_POLICY.md`](../AI_POLICY.md)
- **Security and vulnerability reporting:** [`SECURITY.md`](../SECURITY.md)

## 🔐 More from PrivacySafe

* **[PrivacySafe](https://privacysafe.app):** Privacy-by-design software for home, teams, and organizations. Sign up free, no phone number required.
* **[Bits On Tape](https://bitsontape.com):** Our newsletter covering cybersecurity, privacy, FLOSS, AI, and digital culture.
* **[Ivy Cyber](https://ivycyber.com):** Hosting, enterprise deployment, training, and technical support, including help hardening your own infrastructure.

## ⚖️ License

<a href="https://creativecommons.org/publicdomain/zero/1.0/" rel="nofollow"><img src="https://licensebuttons.net/p/zero/1.0/88x31.png" alt="CC0" /></a>

Security patches belong to everyone. To the extent possible under law, <a href="https://ivycyber.com" rel="nofollow">Ivy Cyber LLC</a> has waived all copyright and related or neighboring rights to this repository, including its scripts and documentation, under the <a href="https://creativecommons.org/publicdomain/zero/1.0/" rel="nofollow">Creative Commons CC0 1.0 Universal Public Domain Dedication</a> (`CC0-1.0`). Feel free to copy, remix, and share. If you'd like to give back, please [donate to PrivacySafe Foundation](https://privacysafe.foundation) 501c3 nonprofit.

See [`NOTICE`](../NOTICE) and [`LICENSE`](../LICENSE). Third-party components retain their original copyrights and licenses.

CC0 does not waive trademark or patent rights. PrivacySafe® and 3NWeb® are registered trademarks. PrivacySafe Foundation™ and Ivy Cyber™ are pending trademarks. This dedication does not grant permission to use these marks in a manner that suggests sponsorship, endorsement, affiliation, or origin.
