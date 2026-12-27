# Apache HTTP Server security releases and the mod_rewrite flaw on CISA KEV

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="mod-http2"></a>

## mod_http2: CVE-2026-137827 (h2oodwink), CVE-2026-130807, and CVE-2026-119618

**Script:** [`servers/apache/apache-mod-http2-check.sh`](apache-mod-http2-check.sh)

Apache HTTP Server 2.4.72, released Dec. 9, 2026, fixes 14 flaws, so 2.4.71 is no longer a safe release. The most severe is CVE-2026-137827, which its finder, Bartlomiej Dmitruk of striga.ai, calls "h2oodwink": Apache rates it critical. Missing synchronization in `mod_http2` lets concurrent HTTP/2 requests to a resource that requires a reverse DNS lookup of the client address corrupt heap memory and crash a child process, possibly leading to remote code execution. Only servers with HTTP/2 enabled in a configuration that looks up client host names, such as `Require host` or `HostnameLookups On`, are affected. It affects 2.4.17 through 2.4.71 and every release of the standalone `mod_h2` from GitHub. Red Hat says code execution was shown only in a laboratory configuration with ASLR disabled, and that the reliably shown impact is a crash; it advises disabling HTTP/2 until a fix is installed. CVE-2026-130807, rated important and found by Google Cloud's Vulnerability Research team and Assetnote, is a use-after-free flaw in `mod_ssl`: a TLS protocol error sent on an HTTP/2 connection while requests are in progress lets an unauthenticated client crash a child process or possibly run code, in 2.4.17 through 2.4.71. For CVE-2026-137827 alone, turning reverse lookups off (`HostnameLookups Off`, and access rules by IP address instead of `Require host`) also closes it and keeps HTTP/2.

Red Hat fixed CVE-2026-137827 on Dec. 10 and 11 for RHEL 8, 9, and 10 (the advisories are listed below). Distributions backport fixes without changing the upstream version, so `check` judges by the upstream version and says so when httpd is an RPM or Debian package: compare the package release with the vendor's advisory, on RHEL with `rhsa.py verify --rpm httpd mod_http2` (the packages install it as `/opt/psf-security-patches/rhsa/rhsa.py`).

Apache HTTP Server 2.4.71, released Nov. 11, 2026, fixes CVE-2026-119618, a critical (CVSS 3.1 9.8, CWE-362) flaw in `mod_http2`: two HTTP/2 worker threads can race on a connection-level memory allocator in `assign_headers()`, corrupting heap memory in a way public research says reliably leads to code execution. It was discovered by Anthropic's OSS Scanner and Google Cloud's Vulnerability Research team, and needs nothing beyond HTTP/2 being turned on: no authentication, no application behind the server, no specific request handler. Affected versions are httpd 2.4.55 through 2.4.70. The standalone `mod_h2` project on GitHub, the same vulnerable code before it was merged into httpd itself, covers versions 2.0.8 through 2.0.42 and was archived by its owner on June 9, 2026; it has received no fix, and moving off it entirely is the only remedy for a site still using it.

Loading `mod_http2` is not, by itself, enough to be exposed: Apache's own documentation says HTTP/2 must also be turned on with a `Protocols` directive naming `h2` or `h2c`, at server level or inside a `VirtualHost`. Both conditions are common in practice, since several distributions' own "enable HTTP/2" instructions, and `a2enmod http2`'s own shipped configuration on Debian and Ubuntu, set `Protocols h2 h2c http/1.1` as part of turning the module on.

For CVE-2026-119618, Red Hat's own httpd packaging for RHEL 9 and RHEL 10 allocates each HTTP/2 stream from a separate allocator, which Red Hat says substantially raises the bar to exploit it, without calling it fixed there. RHEL 8 ships an older `mod_http2` (1.15, in the `httpd:2.4` module), outside that flaw's range, but Red Hat's advisories fix CVE-2026-137827 on RHEL 8 too.

`check` and `hunt` change nothing and need no privilege. `check` reports the Apache version, whether `mod_http2` is loaded (preferring the live module list from `apache2ctl -M` / `apachectl -M` when the server is running, falling back to the config files otherwise), whether an active, uncommented `Protocols` directive anywhere in the config tree it walks offers `h2` or `h2c`, and whether the configuration looks up client host names (`HostnameLookups On` or `Double`, `Require host`). Any version from 2.4.17 to 2.4.71 with HTTP/2 enabled is reported as exposed, because CVE-2026-130807 needs nothing more; the host-name lookups decide only whether CVE-2026-137827 is reachable too. `hunt` greps the error log for the worker-crash and APR allocator-corruption signatures public write-ups associate with this flaw; finding none is not proof nothing happened, since a successful exploit need not crash a worker or log anything. `mitigate` and `rollback` change the host and require root, stopping with a clear message (and a `sudo` suggestion) otherwise; `mitigate --dry-run` doesn't change anything and so doesn't require it. `mitigate` comments out every active `LoadModule http2_module` line and every active `Protocols` directive naming `h2`/`h2c` across the config tree (resolving Debian/Ubuntu's `conf-enabled`/`mods-enabled` symlinks to the real file first, so it edits `conf-available`/`mods-available` rather than silently turning a symlink into a plain file), backs up every file it touches, verifies the result with `apache2ctl -t` / `apachectl -t`, and rolls back automatically if the test fails. `rollback` restores every backed-up file. Neither command reloads the server unless you pass `--reload` (graceful, via `systemctl reload` where that unit exists, otherwise `apache2ctl -k graceful`); without it, reload the server yourself once you're satisfied with the result.

No configuration workaround keeps HTTP/2 usable and closes all three. The fix is upgrading to 2.4.72; `mitigate` is for buying time until you can, at the cost of dropping every client to HTTP/1.1.

Verified on Apache 2.4.58 (Ubuntu): with `mod_http2` and `Protocols h2 h2c http/1.1` both off, `check` reported CLEAR (exit 0); after `a2enmod http2` plus a `Protocols` directive, it correctly reported EXPOSED (exit 1), finding the directive through both a conf file and `a2enmod`'s own shipped `mods-available/http2.conf`. `mitigate` commented out all three directives, `apache2ctl -t` passed, and the re-check returned to CLEAR; `rollback` restored all three files to their original content and the exposed state returned exactly as before. Version 1.4.0, for 2.4.72, was checked against stand-in `apache2` and `apache2ctl` programs reporting 2.4.58, 2.4.71, and 2.4.72, not on a live server. A server with `mod_http2` loaded but no matching `Protocols` directive is reported as undetermined, not clear, since this script's config-file walk is not a full guarantee of what an unusually structured include tree resolves to. A non-root user running `mitigate` or `rollback` is stopped with a clear message instead of a raw permission error; `mitigate --reload` and `rollback --reload` were each verified to actually reload a running Apache (starting it first when it wasn't running) and leave the server answering requests afterward.

### mod_http2 quick start

1. Download the script.

   ```sh
   curl -O https://codeberg.org/PrivacySafe/security-patches/raw/branch/main/servers/apache/apache-mod-http2-check.sh
   chmod +x apache-mod-http2-check.sh
   ```

2. Check whether you're exposed.

   ```sh
   ./apache-mod-http2-check.sh check
   ```

3. If you can upgrade to 2.4.72, do that and skip the rest. If not, mitigate:

   ```sh
   sudo ./apache-mod-http2-check.sh mitigate --dry-run
   sudo ./apache-mod-http2-check.sh mitigate --reload
   ```

4. Once you've upgraded, undo the mitigation:

   ```sh
   sudo ./apache-mod-http2-check.sh rollback --reload
   ```

### mod_http2 commands

| Command | Changes the system? | What it does |
|---|---|---|
| `check` | no | Version, module, and `Protocols` directive audit; exit 0 clear, 1 exposed, 2 undetermined |
| `hunt` | no | Greps the error log for crash/corruption signatures |
| `mitigate [--dry-run] [--reload]` | yes (unless `--dry-run`) | Comments out `LoadModule http2_module` and any `Protocols h2`/`h2c` line; backs up first, tests the config, rolls back on failure. `--reload` gracefully reloads the server afterward |
| `rollback [--dry-run] [--reload]` | yes (unless `--dry-run`) | Restores every file `mitigate` backed up; `--dry-run` lists what it would restore; `--reload` gracefully reloads the server afterward |
| `rules` | no | Prints the explanation above |
| `version` | no | Prints the script's version |

Environment override: `APACHE_HTTP2_FIXED` (default `2.4.72`) if you need to compare against a different fixed version, such as a vendor backport with its own numbering. `PSF_BACKUP_DIR` (default `/var/backups/psf-security-patches/apache-mod-http2`) to change where `mitigate` keeps its backups.

What this script can't see: a `Protocols` directive reached only through an `Include` this script's config-tree walk does not follow (it reads the standard Debian/Ubuntu and RHEL/Fedora/SUSE layouts directly, plus one level of symlink resolution, but does not recursively resolve arbitrary nested `Include`/`IncludeOptional` chains), and a server started with a non-standard `-f`/`-d` path. In either case `check` says the result is undetermined rather than reporting clear.

<a name="apache-rewrite-check"></a>

## mod_rewrite encoded question mark (CVE-2024-38474)

**Script:** [`servers/apache/apache-rewrite-check.sh`](apache-rewrite-check.sh)

Before 2.4.60, mod_rewrite put an encoded question mark (`%3F`) from the request path into the rewritten target in a way that cut the path short. A `RewriteRule` that captures part of the URL and puts it into a file path can then be made to run scripts in directories the configuration allows but no URL is meant to reach, or to send the source of a script meant to run only as CGI. Fixed in 2.4.60 (July 2024), the flaw was added to CISA's Known Exploited Vulnerabilities catalog on Dec. 16, 2026.

Affected: Apache HTTP Server 2.4.59 and earlier, with mod_rewrite loaded and a rule in server or virtual host context that substitutes captured text. Debian, Ubuntu, and Red Hat backported the fix into older version numbers, so on a packaged Apache the changelog decides; the script reads it. After the update, a rule that really needs an encoded question mark fails until it gets the new `UnsafeAllow3F` flag, and `check` warns about every rule that sets it, since the flag turns the protection back off for that rule.

`check` reads the version, the package changelog, whether mod_rewrite is loaded, and every active rule whose substitution uses a backreference, on the host and in running containers. `hunt` reads the access logs for `%3F` in the path part of a request. `mitigate` writes `psf-apache-rewrite-3f.conf`, an `If` on the request line that answers 403 when its path holds `%3F`; `configtest` must accept it or it is removed at once. A query string with `%3F` is not affected. Real links almost never encode a question mark in the path; a site that does should test first.

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/servers/apache/apache-rewrite-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/servers/apache/apache-rewrite-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less apache-rewrite-check.sh
   chmod +x apache-rewrite-check.sh
   ```

3. Check this host (as root, so it can read everything it needs).

   ```bash
   sudo ./apache-rewrite-check.sh check
   ```

### Commands

| Command | What it does |
|---|---|
| `check` | Read-only: version, backport, mod_rewrite, rules that substitute captured text, UnsafeAllow3F |
| `hunt` | Read-only: requests with an encoded question mark in the path, in the access logs |
| `mitigate [--dry-run] [--reload] [--force]` | **Changes the host (root).** Refuse requests whose path (not query) holds %3F, checked with configtest |
| `rollback [--dry-run] [--reload]` | **Changes the host (root).** Undoes what mitigate did, from its backups and manifest |
| `version` | Prints the script version |

### How to read the result

Exit codes: check: 0 nothing to do, 1 affected, 2 could not check. hunt: 0 nothing found, 1 something to look at, 2 could not check. No Apache found: not applicable, exit 0.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host. Commands that change the host take `--dry-run` first: run it, read what it would do, then run the command.

### Sources

- Apache Software Foundation, [Apache HTTP Server 2.4 vulnerabilities](https://httpd.apache.org/security/vulnerabilities_24.html) (2.4.60, July 1, 2024)
- CISA, [Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (added Dec. 16, 2026)
- [CVE-2024-38474](https://www.cve.org/CVERecord?id=CVE-2024-38474)

<!-- rhsa:begin (generated by packaging/rhsa/rhsa.py from Red Hat's advisory list: edit placement.json or the data, not this block) -->
## Red Hat advisories

Red Hat's advisory list (security advisories released 2025-12-01 to 2026-12-24) names the CVEs below. A Red Hat build is judged by its RPM release, not by the upstream version number, because Red Hat backports fixes: the advisory names the release that fixes it. A CVE with no advisory in the list has none for that period, which is not the same as not affected. The current state is on [Red Hat's CVE database](https://access.redhat.com/security/security-updates/#/cve).

Red Hat ships HTTP/2 support as the separate mod_http2 package; the JBoss Core Services and Dev Spaces advisories are for builds that bundle their own httpd.

| Advisory | Released | Severity | Package and stream | CVEs on this page |
|---|---|---|---|---|
| [RHSA-2026:98953](https://access.redhat.com/errata/RHSA-2026:98953) | 2026-11-11 | Important | `mod_http2-2.0.29-2.el10_0.3` (RHEL 10.0) | CVE-2026-119618 |
| [RHSA-2026:98954](https://access.redhat.com/errata/RHSA-2026:98954) | 2026-11-11 | Important | `mod_http2-2.0.26-4.el9_6.3` (RHEL 9.6) | CVE-2026-119618 |
| [RHSA-2026:98968](https://access.redhat.com/errata/RHSA-2026:98968) | 2026-11-11 | Important | `mod_http2-2.0.26-2.el9_4.4` (RHEL 9.4) | CVE-2026-119618 |
| [RHSA-2026:98978](https://access.redhat.com/errata/RHSA-2026:98978) | 2026-11-11 | Important | `mod_http2-2.0.29-5.el10_3.1` (RHEL 10.3) | CVE-2026-119618 |
| [RHSA-2026:98979](https://access.redhat.com/errata/RHSA-2026:98979) | 2026-11-11 | Important | `mod_http2-2.0.29-4.el10_2.3` (RHEL 10.2) | CVE-2026-119618 |
| [RHSA-2026:98981](https://access.redhat.com/errata/RHSA-2026:98981) | 2026-11-11 | Important | `mod_http2-2.0.26-7.el9_9.1` (RHEL 9.9) | CVE-2026-119618 |
| [RHSA-2026:98982](https://access.redhat.com/errata/RHSA-2026:98982) | 2026-11-11 | Important | `mod_http2-2.0.26-6.el9_8.3` (RHEL 9.8) | CVE-2026-119618 |
| [RHSA-2026:100552](https://access.redhat.com/errata/RHSA-2026:100552) | 2026-11-17 | Critical |  | CVE-2026-119618 |
| [RHSA-2026:100550](https://access.redhat.com/errata/RHSA-2026:100550) | 2026-11-18 | Critical | `jbcs-httpd24-httpd-2.4.62-19.el8jbcs` (RHEL 8 (el8jbcs)); `jbcs-httpd24-mod_http2-2.0.29-16.el8jbcs` (RHEL 8 (el8jbcs)); `jbcs-httpd24-mod_jk-1.2.50-20.redhat_1.el8jbcs` (RHEL 8 (el8jbcs)); and 3 more | CVE-2026-119618 |
| [RHSA-2026:100811](https://access.redhat.com/errata/RHSA-2026:100811) | 2026-11-20 | Critical | `devspaces/code-rhel9` (container image); `devspaces/code-sshd-rhel9` (container image); `devspaces/configbump-rhel9` (container image); and 13 more | CVE-2026-119618 |
| [RHSA-2026:102591](https://access.redhat.com/errata/RHSA-2026:102591) | 2026-11-23 | Critical | `openshift-gitops-1/argo-rollouts-rhel9` (container image); `openshift-gitops-1/argocd-rhel9` (container image); `openshift-gitops-1/argocd-agent-rhel9` (container image); and 11 more | CVE-2026-119618 |
| [RHSA-2026:102593](https://access.redhat.com/errata/RHSA-2026:102593) | 2026-11-23 | Critical | `openshift-gitops-1/argo-rollouts-rhel9` (container image); `openshift-gitops-1/argocd-rhel9` (container image); `openshift-gitops-1/argocd-agent-rhel9` (container image); and 8 more | CVE-2026-119618 |
| [RHSA-2026:102596](https://access.redhat.com/errata/RHSA-2026:102596) | 2026-11-23 | Critical | `openshift-gitops-1/argo-rollouts-rhel9` (container image); `openshift-gitops-1/argocd-rhel9` (container image); `openshift-gitops-1/argocd-agent-rhel9` (container image); and 8 more | CVE-2026-119618 |
| [RHSA-2026:112718](https://access.redhat.com/errata/RHSA-2026:112718) | 2026-12-10 | Important | `httpd-2.4.72-0.1.hum1` (Hummingbird) | CVE-2026-130807 |
| [RHSA-2026:112930](https://access.redhat.com/errata/RHSA-2026:112930) | 2026-12-10 | Critical | `mod_http2-2.0.29-5.el10_3.2` (RHEL 10.3); `httpd-2.4.63-13.el10_3.9` (RHEL 10.3) | CVE-2026-137827 |
| [RHSA-2026:113232](https://access.redhat.com/errata/RHSA-2026:113232) | 2026-12-11 | Critical | `mod_http2-2.0.26-7.el9_9.2` (RHEL 9.9); `httpd-2.4.62-13.el9_9.10` (RHEL 9.9) | CVE-2026-137827 |
| [RHSA-2026:113680](https://access.redhat.com/errata/RHSA-2026:113680) | 2026-12-11 | Critical | `httpd-2.4.37-65.module+el8.10.0+25535+bfebd4b2.14` (RHEL 8.10); `mod_http2-1.15.7-10.module+el8.10.0+25535+bfebd4b2.8` (RHEL 8.10); `mod_md-2.0.8-8.module+el8.10.0+24941+3af7c60a.4` (RHEL 8.10) | CVE-2026-137827 |
| [RHSA-2026:113681](https://access.redhat.com/errata/RHSA-2026:113681) | 2026-12-11 | Critical | `mod_http2-2.0.26-2.el9_4.5` (RHEL 9.4); `httpd-2.4.57-11.el9_4.6` (RHEL 9.4) | CVE-2026-137827 |
| [RHSA-2026:113682](https://access.redhat.com/errata/RHSA-2026:113682) | 2026-12-11 | Critical | `httpd-2.4.62-13.el9_8.10` (RHEL 9.8); `mod_http2-2.0.26-6.el9_8.4` (RHEL 9.8) | CVE-2026-137827 |
| [RHSA-2026:113683](https://access.redhat.com/errata/RHSA-2026:113683) | 2026-12-11 | Critical | `mod_http2-1.15.19-4.el9_2.9` (RHEL 9.2); `httpd-2.4.53-11.el9_2.16` (RHEL 9.2) | CVE-2026-137827 |
| [RHSA-2026:113684](https://access.redhat.com/errata/RHSA-2026:113684) | 2026-12-11 | Critical | `mod_http2-2.0.29-4.el10_2.4` (RHEL 10.2); `httpd-2.4.63-13.el10_2.10` (RHEL 10.2) | CVE-2026-137827 |
| [RHSA-2026:113732](https://access.redhat.com/errata/RHSA-2026:113732) | 2026-12-11 | Critical | `httpd-2.4.63-1.el10_0.6` (RHEL 10.0); `mod_http2-2.0.29-2.el10_0.4` (RHEL 10.0) | CVE-2026-137827 |
| [RHSA-2026:113766](https://access.redhat.com/errata/RHSA-2026:113766) | 2026-12-11 | Critical | `httpd-2.4.62-4.el9_6.7` (RHEL 9.6); `mod_http2-2.0.26-4.el9_6.4` (RHEL 9.6) | CVE-2026-137827 |
| [RHSA-2026:113768](https://access.redhat.com/errata/RHSA-2026:113768) | 2026-12-11 | Critical | `httpd-2.4.37-56.module+el8.8.0+25545+9a6cb166.14` (RHEL 8.8); `mod_http2-1.15.7-8.module+el8.8.0+25545+9a6cb166.9` (RHEL 8.8); `mod_md-2.0.8-8.module+el8.8.0+23840+d7e7db80.1` (RHEL 8.8) | CVE-2026-137827 |
| [RHSA-2026:113783](https://access.redhat.com/errata/RHSA-2026:113783) | 2026-12-11 | Critical | `httpd-2.4.37-39.module+el8.4.0+25548+668373b3.14` (RHEL 8.4); `mod_http2-1.15.7-3.module+el8.4.0+25548+668373b3.7` (RHEL 8.4); `mod_md-2.0.8-8.module+el8.4.0+23842+00253415.1` (RHEL 8.4) | CVE-2026-137827 |
| [RHSA-2026:113785](https://access.redhat.com/errata/RHSA-2026:113785) | 2026-12-11 | Critical | `httpd-2.4.37-47.module+el8.6.0+25547+497d811f.15` (RHEL 8.6); `mod_http2-1.15.7-5.module+el8.6.0+25547+497d811f.7` (RHEL 8.6); `mod_md-2.0.8-8.module+el8.6.0+23843+c27a5dc4.1` (RHEL 8.6) | CVE-2026-137827 |
| [RHSA-2026:115664](https://access.redhat.com/errata/RHSA-2026:115664) | 2026-12-15 | Critical | `openshift-gitops-1/argo-rollouts-rhel9` (container image); `openshift-gitops-1/argocd-rhel9` (container image); `openshift-gitops-1/argocd-agent-rhel9` (container image); and 8 more | CVE-2026-137827 |
| [RHSA-2026:115665](https://access.redhat.com/errata/RHSA-2026:115665) | 2026-12-15 | Critical | `openshift-gitops-1/argo-rollouts-rhel9` (container image); `openshift-gitops-1/argocd-rhel9` (container image); `openshift-gitops-1/argocd-agent-rhel9` (container image); and 11 more | CVE-2026-137827 |
| [RHSA-2026:115147](https://access.redhat.com/errata/RHSA-2026:115147) | 2026-12-16 | Critical | `jbcs-httpd24-httpd-2.4.62-21.el8jbcs` (RHEL 8 (el8jbcs)); `jbcs-httpd24-mod_http2-2.0.29-18.el8jbcs` (RHEL 8 (el8jbcs)); `jbcs-httpd24-mod_jk-1.2.50-22.redhat_1.el8jbcs` (RHEL 8 (el8jbcs)); and 3 more | CVE-2026-130807, CVE-2026-137827 |
| [RHSA-2026:115150](https://access.redhat.com/errata/RHSA-2026:115150) | 2026-12-16 | Critical |  | CVE-2026-130807, CVE-2026-137827 |
| [RHSA-2026:118846](https://access.redhat.com/errata/RHSA-2026:118846) | 2026-12-18 | Critical | `devspaces/code-rhel9` (container image); `devspaces/code-sshd-rhel9` (container image); `devspaces/configbump-rhel9` (container image); and 13 more | CVE-2026-137827 |
| [RHSA-2026:119836](https://access.redhat.com/errata/RHSA-2026:119836) | 2026-12-21 | Important | `httpd-2.4.37-65.module+el8.10.0+25622+223086c1.15` (RHEL 8.10); `mod_http2-1.15.7-10.module+el8.10.0+25590+dd17ee21.9` (RHEL 8.10); `mod_md-2.0.8-8.module+el8.10.0+25590+dd17ee21.5` (RHEL 8.10) | CVE-2026-130807 |
| [RHSA-2026:119901](https://access.redhat.com/errata/RHSA-2026:119901) | 2026-12-21 | Important | `httpd-2.4.62-18.el9_9.1` (RHEL 9.9) | CVE-2026-130807 |
| [RHSA-2026:119902](https://access.redhat.com/errata/RHSA-2026:119902) | 2026-12-21 | Important | `httpd-2.4.63-20.el10_3.1` (RHEL 10.3) | CVE-2026-130807 |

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
