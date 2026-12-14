# Agentic attack follow-up report

**Status: Review.** 4 runs on 1 host: shop-web1. Generated 2026-12-08 07:02 UTC by `psf-report.py` 1.1.3.

## Runs

| Host | Tool | Command | Result | Crit | Warn | Applies here | Time |
|---|---|---|---|---:|---:|---|---:|
| shop-web1 | [agentic-attack-check](https://privacysafe.app/docs/security-patches/threats/agentic-attacks/) 2.2.1 | check | findings (earlier run) | 1 | 3 | yes | 45.61s |
| shop-web1 | [agentic-attack-check](https://privacysafe.app/docs/security-patches/threats/agentic-attacks/) 2.2.1 | hunt | findings (earlier run) | 1 | 0 | yes | 22.89s |
| shop-web1 | [agentic-attack-check](https://privacysafe.app/docs/security-patches/threats/agentic-attacks/) 2.2.1 | check | findings | 0 | 1 | yes | 19.31s |
| shop-web1 | [agentic-attack-check](https://privacysafe.app/docs/security-patches/threats/agentic-attacks/) 2.2.1 | hunt | clean | 0 | 0 | unknown | 8.45s |

## Needs attention

- **WARN (exposure)** on shop-web1, agentic-attack-check check: runtime configuration files in web folders `(/var/www/shop/assets/config.json),` which the agents read first: check they hold nothing secret
  what to do: <https://privacysafe.app/docs/security-patches/threats/agentic-attacks/>
  - Change: `Read each runtime configuration file in the web folders and move any key, token or internal address out of what the web server serves`

## Fixed since an earlier run

Findings the first run of a check reported that its newest run on the same host no longer reports.

- **FIXED** on shop-web1, agentic-attack-check check (first run 2026-12-08`T07:00:00Z`): `/root/.cursor/mcp.json:` an AI client configured with an offensive framework (hexstrike)
- **FIXED** on shop-web1, agentic-attack-check check (first run 2026-12-08`T07:00:00Z`): 1 source map(s) in web folders `(/var/www/shop/static/js/main.js.map):` served to visitors, they hand an agent your internal API routes; keep them off production
- **FIXED** on shop-web1, agentic-attack-check check (first run 2026-12-08`T07:00:00Z`): `/etc/mysql/conf.d/zz-debug.cnf:` general\_log\_file = `/var/www/shop/media/q.php:` a MySQL log written into a web folder or as a script file, the way the agents planted web shells
- **FIXED** on shop-web1, agentic-attack-check hunt (first run 2026-12-08`T07:00:48Z`): `/var/www/shop/media/artex-probe-7f3a.txt:` a file name artex left (2026-12-04 03:12)

## Changes to make

The changes each run listed, in its order; each is also shown under its finding.

**shop-web1, agentic-attack-check check**

1. `Read each runtime configuration file in the web folders and move any key, token or internal address out of what the web server serves`

## Transitional limitations

Findings for which no stronger supported configuration is available on this host yet: the tool already uses the strongest supported option. Reassess as new releases arrive. Not counted as needing attention.

- **WARN** on shop-web1, agentic-attack-check check: docker: present but not answering: its service is not running, so its images and containers were not checked

## Details

### check: agentic-attack-check 2.2.1 on shop-web1

Started 2026-12-08T07:00:00Z; result findings (exit 1).

- `agentic-attack-check.sh` 2.2.1 (2026-12-12) - check on shop-web1 at 2026-12-08`T07:00:45Z`
- AI-driven attack frameworks: ARTEX, CAIRN, CyberStrikeAI, HexStrike AI, PentAGI, and others (no CVE)

**Images and containers**

- WARN: docker: present but not answering: its service is not running, so its images and containers were not checked
- INFO: no image or container of these frameworks in docker or podman

**Consoles answering on this host**

- INFO: no framework console answers on this host's web ports

**Processes**

- INFO: no running process names a framework

**Files and folders**

- INFO: no framework file or folder under /root /home /opt /srv /app /usr/local /tmp /var/tmp /dev/shm

**Published hashes**

- INFO: hashed 1510 file(s) under /root /home /opt /srv /app /usr/local /tmp /var/tmp /dev/shm; 0 match a published hash

**AI clients wired to offensive tools**

- WARN: `/root/.cursor/mcp.json:` an AI client configured with an offensive framework (hexstrike)
  - Change: `Take the offensive MCP server or provider out of /root/.cursor/mcp.json unless an authorized test needs it, and find out who added it`

**Accounts**

- INFO: no account named after a framework

**Weaknesses the agents look for on this host**

- WARN: 1 source map(s) in web folders `(/var/www/shop/static/js/main.js.map):` served to visitors, they hand an agent your internal API routes; keep them off production
  - Change: `Take the source maps off the production web server (build without them, or delete the .map files from the web folders), or refuse requests for *.map in the web server`
- INFO: `/var/www/shop/static/js/main.js.map`
- WARN: runtime configuration files in web folders `(/var/www/shop/assets/config.json),` which the agents read first: check they hold nothing secret
  - Change: `Read each runtime configuration file in the web folders and move any key, token or internal address out of what the web server serves`
- INFO: `/var/www/shop/assets/config.json`
- CRIT: `/etc/mysql/conf.d/zz-debug.cnf:` general\_log\_file = `/var/www/shop/media/q.php:` a MySQL log written into a web folder or as a script file, the way the agents planted web shells
  - Change: `In /etc/mysql/conf.d/zz-debug.cnf point general_log_file at a file outside every web folder (under /var/log/mysql, say) and restart MySQL; keep a copy of /var/www/shop/media/q.php as evidence, remove it from the web folder, and run 'hunt' for web shells written through it`

**Verdict**

- 1 finding(s). A framework or its console nobody can account for is an intruder or an insider; a backdoored image or a published implant means the host is someone else's: keep the evidence, take it off the network, and rebuild it.

### hunt: agentic-attack-check 2.2.1 on shop-web1

Started 2026-12-08T07:00:48Z; result findings (exit 1).

- `agentic-attack-check.sh` 2.2.1 (2026-12-12) - hunt on shop-web1 at 2026-12-08`T07:01:10Z`
- AI-driven attack frameworks: ARTEX, CAIRN, CyberStrikeAI, HexStrike AI, PentAGI, and others (no CVE)

**Web access logs (last 120 days)**

- INFO: nothing from the indicator list in the logs read

**Web folders**

- CRIT: `/var/www/shop/media/artex-probe-7f3a.txt:` a file name artex left (2026-12-04 03:12)
  - Change: `Keep a copy of /var/www/shop/media/artex-probe-7f3a.txt as evidence, take it out of the web folder, and find how it got there (an upload, a MySQL log, a stolen account); if it runs commands, keep the evidence (logs, the journal, shell histories, the files involved), take the host off the network, rebuild it and rotate every secret it held`

**Shell histories, cron, and systemd units**

- INFO: nothing from the indicator list in histories, cron or units

**Running now**

- INFO: no shell under a web or database service, no connection to a published address

**Verdict**

- 1 lead(s). Keep the logs first. A request is reconnaissance; a shell, an implant or a new account is an incident: remove it, rotate every secret on the host, and report it (the FBI asks for ARTEX reports at `ic3.gov).`

### check: agentic-attack-check 2.2.1 on shop-web1

Started 2026-12-08T07:01:12Z; result findings (exit 1).

- `agentic-attack-check.sh` 2.2.1 (2026-12-12) - check on shop-web1 at 2026-12-08`T07:01:32Z`
- AI-driven attack frameworks: ARTEX, CAIRN, CyberStrikeAI, HexStrike AI, PentAGI, and others (no CVE)

**Images and containers**

- WARN: docker: present but not answering: its service is not running, so its images and containers were not checked
- INFO: no image or container of these frameworks in docker or podman

**Consoles answering on this host**

- INFO: no framework console answers on this host's web ports

**Processes**

- INFO: no running process names a framework

**Files and folders**

- INFO: no framework file or folder under /root /home /opt /srv /app /usr/local /tmp /var/tmp /dev/shm

**Published hashes**

- INFO: hashed 1510 file(s) under /root /home /opt /srv /app /usr/local /tmp /var/tmp /dev/shm; 0 match a published hash

**AI clients wired to offensive tools**

- INFO: no AI client on this host is wired to an offensive MCP server or provider

**Accounts**

- INFO: no account named after a framework

**Weaknesses the agents look for on this host**

- WARN: runtime configuration files in web folders `(/var/www/shop/assets/config.json),` which the agents read first: check they hold nothing secret
  - Change: `Read each runtime configuration file in the web folders and move any key, token or internal address out of what the web server serves`
- INFO: `/var/www/shop/assets/config.json`
- INFO: no MySQL log file in a web folder in the configuration files

**Verdict**

- 1 item(s) to look at (above): a framework here may be an authorized tester's. Find out who runs it. Then run 'hunt'.

### hunt: agentic-attack-check 2.2.1 on shop-web1

Started 2026-12-08T07:01:34Z; result clean (exit 0).

- `agentic-attack-check.sh` 2.2.1 (2026-12-12) - hunt on shop-web1 at 2026-12-08`T07:01:42Z`
- AI-driven attack frameworks: ARTEX, CAIRN, CyberStrikeAI, HexStrike AI, PentAGI, and others (no CVE)

**Web access logs (last 120 days)**

- INFO: nothing from the indicator list in the logs read

**Web folders**

- INFO: no framework file name or marker under /var/www /srv /usr/share/nginx /opt /home/\*/public\_html /home/\*/www

**Shell histories, cron, and systemd units**

- INFO: nothing from the indicator list in histories, cron or units

**Running now**

- INFO: no shell under a web or database service, no connection to a published address

**Verdict**

- INFO: Nothing from the indicator list was found. That does not prove these frameworks never reached this host.

---

**PrivacySafe Security Patches** (<https://privacysafe.app>). Help and documentation: <https://privacysafe.app/docs/security-patches/>, where each tool has its page. A finding is what the tool read on the host; confirm before acting on it.

The records follow, closely rather than exactly, the joint guide Best Practices for Event Logging and Threat Detection (ASD's ACSC, CISA and international partners, 2024), the NIST SP 800-53 Rev. 5 Audit and Accountability (AU) controls and OMB Memorandum M-26-14. See the automation guide for how they line up.

Questions and other issues: <help@privacysafe.net> (GPG `7702 BD22 435B 5F3E B00C 1E78 21FB 9DF4 D742 422D`). Report security issues in these tools to <security@privacysafe.net> (GPG `7E3E C7D6 D965 CF1D 8C76 8F80 74AB DBE3 E3FB C689`).
