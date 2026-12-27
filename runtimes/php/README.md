# PHP: December 2026 release, PHP2Shell, and session audit

Part of the [PrivacySafe Security Patches](../../README.md) collection.

## PHP2Shell Mitigation

**Script:** [`runtimes/php/php2shell-mitigate.sh`](php2shell-mitigate.sh)

This script was published before upstream fixes became available for two zero-day vulnerabilities in PHP. It adds two layers of defense to every installed PHP-FPM from 7.0 through 8.5:

1. An ini drop-in that turns off `session.upload_progress`. It is one layer of protection. The patched PHP release is the complete fix.
2. An AppArmor profile that stops FPM from executing shells and other binaries. This is the layer that keeps a successful exploit from turning into remote code execution. The profile is built from each version's own FPM config (log paths, sessions, sockets, extension directory), so it fits your server instead of a generic template. It lets FPM signal readiness to systemd, which every Debian, Ubuntu and sury unit requires (`Type=notify`). Where the parser supports it (AppArmor 3.0 and later), it declares `abi <abi/3.0>`, so the rules mean the same thing on Ubuntu and Debian 13.

The script includes checks and rollback procedures intended to reduce the risk of service disruption. It syntax-checks each profile before installing it. Then it tests FPM with a config check, a restart, a reload, and a socket check. Under systemd it also checks that the unit didn't restart itself during the test. PHP 8.4 and later units use `Restart=on-failure`, which can make a crash-looping FPM look active. If FPM won't come up, it falls back to complain mode, and if that still fails, it unloads the profile. Each PHP version is handled on its own, so a problem with one never blocks the others.

### PHP2Shell quick start

1. Download it. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/runtimes/php/php2shell-mitigate.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/runtimes/php/php2shell-mitigate.sh
   ```

2. Read it before running it. Always.

   ```bash
   less php2shell-mitigate.sh
   ```

3. Make it executable.

   ```bash
   chmod +x php2shell-mitigate.sh
   ```

4. Check the environment. This changes nothing and needs no root.

   ```bash
   ./php2shell-mitigate.sh check
   ```

5. Apply, to every installed PHP-FPM, in complain mode.

   ```bash
   sudo ./php2shell-mitigate.sh
   ```

The repository lives on [GitHub](https://github.com/PrivacySafe/security-patches) and [Codeberg](https://codeberg.org/PrivacySafe/security-patches). To confirm both serve the same script, compare checksums:

```bash
sha256sum php2shell-mitigate.sh
curl -fsSL https://codeberg.org/PrivacySafe/security-patches/raw/branch/main/runtimes/php/php2shell-mitigate.sh | sha256sum
```

Every command begins with an environment check and refuses to proceed on unsupported systems. See [Environment check](#php2shell-environment-check).

New profiles start in **complain mode**, which logs but does not block. Let real traffic run, then review and enforce:

```bash
sudo ./php2shell-mitigate.sh status     # what the profile would have blocked
sudo ./php2shell-mitigate.sh enforce    # start blocking
```

If `status` lists paths your app legitimately needs, such as an uploads or cache directory, add them to `/etc/apparmor.d/local/usr.sbin.php-fpm<version>` and rerun the script. That file is never overwritten.

### PHP2Shell commands

| Command | What it does |
|---|---|
| `check` | Environment report only. Changes nothing and doesn't need root. Exits `0` if clear, `1` on a hard blocker, `2` if `--ignore-env` would be needed |
| `apply` (default) | Installs the drop-in and profile, then tests FPM |
| `status` | Shows mitigation state and the AppArmor events logged under the current profile (since it was last written, at most 24 hours) |
| `enforce` | Switches to enforce mode. Refuses if complain mode logged accesses you haven't handled (override with `--force`) |
| `complain` | Switches back to log-only mode |
| `hunt` | Read-only log triage. Scans PHP-FPM, Apache, and nginx logs for the memory-corruption crashes these bugs cause (including AddressSanitizer/debug-build double-free and use-after-free backtraces, and crashes through the built-in CLI server, `php -S`), and for signs of exploitation. Changes nothing, doesn't need root. Exits `0` if nothing matched, `1` if it found something to look at |
| `version` | Prints the script version. Every other command prints it on its first line too |
| `cleanup` | Removes the ini drop-in once you're patched, except `session.upload_progress.enabled = Off`, which stays until the build is also fixed for both CVE-2026-115560 and [CVE-2026-126714](#php2shell-phpaftershell) (set `PATCHED_115560_X_Y`/`PATCHED_126714_X_Y` once a real fix for your branch exists; `--force` removes it anyway). CVE-2026-126714 has no known fixed release as of this script's writing, so in practice this stays off even on a build patched for CVE-2026-115560. The AppArmor profile is left loaded, since it confines FPM against the next bug too (the patch doesn't). Once patched, either switch it on for real with `enforce`, or take it out with `remove` |
| `remove` | Removes the AppArmor profile entirely: unloads it from the kernel, deletes the profile, the `local/` override, and any disable symlink, then confirms `aa-status` no longer lists FPM. Leaves the ini drop-in (that's `cleanup`'s job) and needs no patch. Refuses to touch a profile this script didn't create |

Add `--php 8.2` to any command to act on a single version.

### PHP2Shell environment check

Before changing anything, the script checks your server in this order and prints what it found:

1. Operating system. Debian, Ubuntu and Trisquel are supported, and so is any derivative. The check recognizes Linux Mint, Pop!_OS, elementary OS, Zorin OS, KDE neon, Kali, Raspberry Pi OS, PureOS, Parrot, deepin, TUXEDO OS, Devuan, MX Linux, antiX, SparkyLinux, Q4OS, Peppermint, BunsenLabs, and siduction by name. It also accepts anything else whose `ID_LIKE` names Debian or Ubuntu, or that has `/etc/debian_version`. A derivative never stops the run. The check also reports the base release and the PHP version it ships.
2. PHP. Every PHP-FPM under `/usr/sbin`, its package version, whether it came from your distro or the ondrej/sury repository, and whether it's patched (see [Patch detection](#php2shell-patch-detection)). It flags PHP it can't protect: versions outside `SUPPORTED_VERS`, PHP-FPM built outside dpkg, LiteSpeed's `lsphp`, and Ubuntu 14.04's `php5` packages (reported against the ESM Legacy fix). Where no package fix is coming, it points to a third-party extension. See [Know before you run it](#before-you-run-it).
3. Web servers. Apache and nginx (plus angie, lighttpd and caddy), whether each is running, and which PHP-FPM version each one actually sends traffic to.
4. System. Root, the init system, containers, AppArmor in the kernel, SELinux, and required tools. Without systemd (sysvinit or OpenRC, as on Devuan, MX, and antiX), the script uses `service` and the PHP-FPM init scripts. It reads AppArmor events from `audit.log`, `kern.log`, and `dmesg`.

Problems fall into two groups. **Hard blockers** always stop the run: a distribution that isn't Debian-based, no way to restart FPM (no systemd and no init script), no AppArmor in the kernel for `apply`, `enforce` or `complain`, not running as root, or no supported PHP-FPM. **Soft blockers** stop the run until you've looked at them, and `--ignore-env` lets you proceed:

- Apache running an **unpatched** mod_php. PHP inside Apache is not covered by this script, so you'd get a clean summary while Apache stays exposed. The report prints the upgrade and a one-line drop-in. Patched mod_php is only reported.
- Your running web server only uses PHP-FPM versions this run won't touch, for example nginx serving everything from PHP 8.4.

`--ignore-env` doesn't affect `--force`, and `--force` doesn't skip the environment check.

### PHP2Shell patch detection

For each PHP version, the report, `status`, and `cleanup` say whether the installed package is fixed. Three checks run in order, and any one is enough:

1. Upstream version. The package is at or above the first fixed release: 8.2.35, 8.3.36, 8.4.27, or 8.5.12. This covers Debian, which ships the new upstream release (for example `8.4.27-1~deb13u1` in DSA-6574-1), and the sury repository.
2. Known distro backport. Ubuntu backports fixes without changing the upstream version, so `8.3.6-0ubuntu0.24.04.13` is fixed even though it says 8.3.6. The script carries the fixed builds from USN-8948 for 16.04 through 26.10 and compares the full version. On 14.04, whose `php5` packages Ubuntu also fixed (`5.5.9+dfsg-1ubuntu4.29+esm18`, ESM Legacy), the environment check reports whether `php5-fpm`, `libapache2-mod-php5`, and `php5-cgi` carry the fix, but doesn't mitigate them. Add builds as they're published with `FIXED_BUILDS`.
3. Changelog. The package changelog names both CVEs. This catches backports the script doesn't know about. The changelog only counts if its newest entry is the installed version.

If none of those finds a fix, a build below the first fixed release counts as *not patched* unless it's an Ubuntu build. sury and Debian ship the new upstream release rather than backporting. Their older upstream versions are therefore unfixed even when there is no changelog to read, as on Docker images.

The result is *patched*, *not patched*, or *unknown*. *Unknown* usually means an Ubuntu build on a minimized image that dropped `/usr/share/doc`, with no entry in the table. Package dates aren't used: distributions prepare embargoed fixes before the public release, and a later unrelated rebuild doesn't contain the fix.

A patched package isn't enough on its own, because a running FPM keeps executing the old binary until it restarts. The script checks for FPM processes still running a binary that dpkg has replaced, and for Apache holding an old `libphp*.so`, and tells you which service to restart.

### PHP2Shell hunting for exploitation

These vulnerabilities affect PHP below the application layer, so application logs may contain little evidence. Possible indicators include memory-corruption crashes and unexpected commands executed by PHP worker processes. `hunt` reads your logs (never changes anything) and reports both:

```bash
sudo ./php2shell-mitigate.sh hunt
```

It looks for crashed PHP-FPM and Apache workers (segfault, abort, bus error), allocator panics, and crash backtraces that name the Zend allocator (`attempting double-free`, `heap-use-after-free`, the `__zend_free`, and `_efree` frames in `zend_alloc.c`). It also looks for crashes in PHP's built-in CLI server, bursts of `memory_limit` fatals (php2shell's out-of-memory trigger), the `PHP_SESSION_UPLOAD_PROGRESS` field, PHP processes that ran a shell or download tool, and, if a profile from this script is loaded, any exec attempt it logged. A `double free detected` message can also come from a separate unpatched PHP bug. Where log lines are dated it prints a rough before/after split around the disclosure date, so a spike stands out.

It also covers the serialized-object variant of the upload-progress attack seen on 2026-10-21, where a PHP gadget chain is sent in the upload-progress field, lands in the session file, and fires on the next page load. The object travels in the POST body and sits in the session file, and a log tailer can see neither. So `hunt` and `php2shell-watch.sh` catch this one only when it surfaces an error. That can be the `p2s:s` campaign marker reaching a log (the broken probe command echoes it under bash), a shell spawned by a worker that then fails, or the object failing to deserialize (`unserialize()` errors, incomplete-class, and session-decode failures). A silent, successful chain leaves nothing in the logs. The payload in the session file is the ground truth, so check `session.save_path` directly if you suspect this.

A separate crash signature turned up on 2026-10-22: the same allocator double-free (`free` -> `__zend_free` -> `_efree` in `zend_alloc.c`), reported by AddressSanitizer and reproduced through PHP's built-in CLI server (`php -S`) with a crafted POST body. Two things make it easy to miss. First, a sanitizer or debug build phrases the double-free differently from the `double free detected` line a release build prints, so the older allocator pattern didn't catch it. `hunt` now matches the ASan verdict lines and the Zend allocator frames as well. Second, the CLI server writes its crash backtrace to the process's **stderr** rather than a logfile, so neither `hunt` nor the watcher sees it unless you redirect `php -S` (or FPM) stderr into one of the scanned files. Most important, it reproduced on **8.5.12**, the release this script otherwise treats as fixed. It is unconfirmed on a stock release build and may be a distinct bug, so the script's patched baseline is unchanged. If you want your hosts to stop reading 8.5.12 as safe, set `PATCHED_8_5=8.5.13` (or the real fixed release once one ships) and the mitigations stay applied. The AppArmor layer confines PHP-FPM only. It does not wrap the `php` CLI binary, so on the dev server the only real defenses are patching PHP and not exposing `php -S` to untrusted traffic.

That crash can also come from a PHP bug that has nothing to do with php2shell. php-src issue [24488](https://github.com/php/php-src/issues/24488) describes a double free in the garbage collector involving SimpleXML objects. A third party's release notes put it on 8.4.27 and 8.5.12, the two releases that carry the Oct. 21 fixes, call it introduced there, and say PHP has approved a fix. It is not established that it is the same defect as the double free above. So a double-free crash on 8.4.27 or 8.5.12 deserves a look but is not by itself evidence of exploitation, and it is not a reason to go back to an unfixed PHP. If a `hunt` hit names SimpleXML, start with that issue, and check it for its current status. The same notes mention a use-after-free in `unserialize()` when a destructor calls `unserialize()` or `session_decode()` (php-src issue 24481) on current releases; its status is not established.

A match tells you exactly where to look. Buggy extensions crash workers too, and the upload-progress field appears in legitimate forms. Compare the counts against a quiet period, correlate crashes with memory-limit fatals, and multipart POSTs from the same client, and check the web root for new files. Applying this script's AppArmor profile in complain mode first makes `hunt` more useful, because it turns any FPM attempt to run a binary into a logged signal.

`hunt` also checks the indicators from a Oct. 24, 2026 honeypot report by the phpot project ([the phpot report](https://github.com/0x4D31/honeypot-data/blob/main/reports/php2shell/2026-10-24-confirmed-rce.md)) that tied 35 Apache-parent `/bin/sh` starts to complete HTTP requests on single-worker Apache `mod_php` running PHP 8.4.26, which is below the 8.4.27 fix. Read them as leads ordered by strength. The strongest are process-level: a shell or fetch tool running now under a web or PHP worker (with its TCP peers), repeated pre-script out-of-memory errors from one client, and proof-style files (`id` output) in temp directories and web roots. Weaker signals are the request fingerprint, traffic from known source addresses, and leak-sized responses. The fingerprint is `?q0=v&q1=v&q2=v...` in its short form or `?q0000000=v&q0000001=v...` in its long form, and both are matched. The addresses are the two the phpot report confirmed (`HUNT_IPS`) and two that sent exploit-shaped requests with no shell seen (`HUNT_ATTEMPT_IPS`, attempt indicators only). A leak-sized response is a `PHPSESSID` value thousands of characters long (the disclosure stage returned one of 819,200 bytes decoded, about 2 MB on the wire) or a POST whose logged response is half a megabyte or more. The size lead works only in a log that counts header bytes (Apache `%O`, which is the Debian and Ubuntu default, or nginx `$bytes_sent`), and `hunt` never prints a cookie value, because it is leaked process memory. On nginx, whose default access log cannot show response header size, the matching lead is the `upstream sent too big header` error in its error log. If the auditd rule from [`runtimes/php/detect/`](detect/README.md) is loaded, `hunt` also reads the program starts it recorded, the one way to see a shell that started and exited between process samples.

None of these is proof on its own. The phpot report's final request could fail to reach the access log because the worker died, so a missing line is not evidence that nothing ran, and an HTTP 200 on one stage is not evidence the attempt failed.

### Watching live

`hunt` is a one-shot scan. To watch continuously, the standalone [`runtimes/php/php2shell-watch.sh`](php2shell-watch.sh) follows the same logs with `tail -F` and prints one line per hit, so a sysadmin can leave it running and watch the output:

```bash
sudo nohup ./php2shell-watch.sh >/var/log/php2shell-watch.log 2>&1 &
tail -f /var/log/php2shell-watch.log
```

It survives log rotation, prints a count summary on stop, and changes nothing. A [systemd unit](php2shell-watch.service) is included for running it as a managed service (`journalctl -fu php2shell-watch`). The same caveat applies: a hit is a lead to investigate.

Since 2026-10-23 it also carries two signals ReliaQuest reported from lab reproduction of CVE-2026-109618. First, a memory error that ends with `in Unknown on line 0`. During exploitation PHP reports the failure before an application file is in scope, so the error names no file. That is a stronger tell than an ordinary memory-limit fatal, and because the failed allocation can be small, the signal does not depend on its size. Second, a correlation: a POST that returns HTTP 500 followed within a few seconds by the worker that handled it crashing, tied together by the worker PID appearing in both logs. The watch arms a PID when an access-log line shows a POST with a 500 status, and raises an `ALERT` if a same-PID crash (`zend_mm_heap corrupted`, `AH00052`, an abort/segfault signal, or `in Unknown on line 0`) lands within `CORRELATE_WINDOW` seconds (default 10). This needs an access log that records the PID among the watched files. For Apache that means `%P` in the `LogFormat`. With no access log present the correlation stays off and the per-line signatures still work. The default log set now includes the common access-log paths for this reason.

The watcher also runs a process watch: it samples `/proc` once a second and reports a new shell or tool (`sh`, `curl`, `wget`, PHP CLI and similar) whose ancestry includes a web server or PHP worker, which was the phpot report's strongest signal. It is a poller, so it can miss a process that lives less than the interval, and a shell whose worker has already died is re-parented and no longer links to it (the phpot report's worker crashed about 0.7 seconds after starting the shell). The auditd rule in [`runtimes/php/detect/`](detect/README.md) has no such gap. Set `PROCS=0` to turn the watch off, or `PROC_ALLOW` to ignore an application that legitimately shells out. A flagged process shows its TCP peers, for example `[tcp: SYN-SENT->203.0.113.9:8080]`. Two more signals work from logs and need no access-log line: a pre-script out-of-memory error followed by a crash of the same worker (the shape of the confirmed chain), and repeated pre-script out-of-memory errors from one client. It also matches the short numbered request fingerprint, raises a `LEAD` for a POST with a very large response or a `PHPSESSID` value thousands of characters long, and flags the edge cookie guard's log line and nginx's `upstream sent too big header` error.

Two of those alerts, the per-client burst and the same-worker chain, need the error-log line to carry the worker PID and the client address. Apache's own error log does. PHP's own `error_log` file format (`[23-Oct-2026 09:08:35 UTC] PHP Fatal error: ...`) carries neither, so those two alerts cannot fire from it, although the single-line signature still does. Under `mod_php`, leave `error_log` unset so PHP errors go to Apache's error log. The watcher prints a one-time `NOTE` when it sees an out-of-memory line it cannot attribute, and `hunt` says how many such lines it could not count.

### PHP2Shell configuration

| Variable | Default | Purpose |
|---|---|---|
| `WEB_ROOTS` | `/var/www /srv/www` | Read-only document roots |
| `WRITABLE_PATHS` | *(empty)* | Paths your app writes to, such as uploads |
| `PATCHED_X_Y` (for example `PATCHED_8_4`) | `8.2.35`, `8.3.36`, `8.4.27`, `8.5.12`; empty for 7.0-8.1 | First fixed upstream release for each branch |
| `PHP_VER` | *(empty)* | The same as `--php X.Y`. An exported `PHP_VER` in your environment therefore limits the run to that version |
| `GUARD_HINT` | `1` | Set to `0` to stop the environment check pointing to the third-party extension for PHP this script can't cover |
| `PATCHED_115560_X_Y` | `8.2.36` `8.3.37` `8.4.28` `8.5.13` | First release fixing CVE-2026-115560 for branch X.Y (shipped Nov. 19, 2026). A changelog naming the CVE also counts |
| `PATCHED_126714_X_Y` | *(empty)* | First release fixing [CVE-2026-126714](#php2shell-phpaftershell) for branch X.Y. No default: no release is known to fix it. Set this yourself only once you've confirmed a real fix, not from a changelog CVE mention alone |
| `SUPPORTED_VERS` | `7.0 7.1 7.2 7.3 7.4 8.0 8.1 8.2 8.3 8.4 8.5` | Versions the script will touch |
| `FIXED_BUILDS` | *(empty)* | Extra fixed distro builds, space-separated full versions, for example a Debian LTS 7.4 update |
| `HUNT_IPS` | `15.204.59.70 162.35.99.94` | Source addresses reported in confirmed exploitation. An aging indicator: a hit means the address touched you, not what it did. Empty turns it off |
| `HUNT_ATTEMPT_IPS` | `104.28.208.84 144.48.4.242` | Addresses that sent exploit-shaped requests with no shell seen: attempt indicators, not confirmed RCE, and shared addresses are possible. Empty turns it off |
| `PROOF_SINCE` | `2026-10-01` | `hunt`'s proof-file scan ignores older files |
| `HUNT_PROC_ALLOW` | `rotatelogs\|cronolog\|logger` | Regex on the command line: `hunt`'s live process check ignores matches |
| `COOKIE_MAX` | `4096` | Flag a `PHPSESSID` value this many characters long, in a log that records response cookies. `0` turns it off. Also read by `php2shell-watch.sh` |
| `RESP_BYTES_MAX` | `500000` | Flag a POST whose logged response is this many bytes. Needs a log that counts header bytes. `0` turns it off. Also read by `php2shell-watch.sh` |

`php2shell-watch.sh` reads its own variables, each documented at the top of the script: `LOGS`, `WATCH_IPS`, `PROCS`, `PROC_INTERVAL`, `PROC_CMD_MAX`, `PROC_ALLOW`, `CORRELATE_WINDOW`, `CHAIN_WINDOW`, `OOM_CLIENT_THRESHOLD`, `OOM_CLIENT_WINDOW`, `COOKIE_MAX`, and `RESP_BYTES_MAX`.

When no upstream fixed version is set for a branch, the script checks your distro's changelog for both CVEs instead. That catches backported fixes from Ubuntu, Debian, and the ondrej/sury PPAs, which often keep the old version number.

### PHP2Shell on cPanel (EasyApache 4)

`php2shell-mitigate.sh` assumes Debian-family packages and does not touch a cPanel server's EasyApache 4 PHP (`/opt/cpanel/ea-php74` to `ea-php85`). `php2shell-cpanel-mitigate.sh` covers it, under any handler (`mod_php`, PHP-FPM, CGI, or LSAPI). It writes one drop-in per PHP version, named so that it loads after every other file in that version's `php.d` directory and therefore wins over `php.ini` and the MultiPHP INI Editor. It never edits `php.ini`.

1. Download it. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/runtimes/php/php2shell-cpanel-mitigate.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/runtimes/php/php2shell-cpanel-mitigate.sh
   ```

2. Read it before running it. Always.

   ```bash
   less php2shell-cpanel-mitigate.sh
   ```

3. Make it executable.

   ```bash
   chmod +x php2shell-cpanel-mitigate.sh
   ```

4. See what you have. This changes nothing.

   ```bash
   sudo ./php2shell-cpanel-mitigate.sh check
   ```

5. If a version is unpatched and you cannot update the `ea-php` packages today, apply the drop-in. This restarts Apache and any running `ea-php` FPM pools. Add `--no-restart` to do that yourself at a time you choose.

   ```bash
   sudo ./php2shell-cpanel-mitigate.sh apply
   ```

| Command | What it does |
|---|---|
| `check` (default) | Read-only report, and the file `apply` would write for each version |
| `apply` | Writes the drop-in for every version, confirms PHP reports the values, and restarts Apache and FPM |
| `status` | What is in place now, and whether any web server or FPM process still runs with the old settings |
| `restore` | Removes the drop-ins this script wrote |
| `cleanup` | Once a version is patched, reduces its drop-in to the single line CVE-2026-115560 and [CVE-2026-126714](#php2shell-phpaftershell) still need (`--force` does this for an unpatched version too) |

The options are `--post-max SIZE`, `--upload-max SIZE`, `--memory-unlimited`, `--no-restart`, `--no-scan`, and `--force`; `--help` describes each.

What the drop-in sets:

| Setting | When | Why |
|---|---|---|
| `session.upload_progress.enabled = 0` | Every version, including those upgraded to the Nov. 19 fix (8.2.36 / 8.3.37 / 8.4.28 / 8.5.13) | Closes CVE-2026-115560 on an unpatched build, and closes [CVE-2026-126714](#php2shell-phpaftershell) on every build, patched or not, since no release fixes that one yet |
| `fatal_error_backtraces = 0` | PHP 8.5, unpatched builds only | Removes the fatal-error-backtrace variant |
| `memory_limit = -1` | Only with `--memory-unlimited`, unpatched builds only | PHP's own protective measure; it trades the remote code execution for denial of service, so pair it with a request body cap (see [`runtimes/php/edge/`](edge/README.md)) |
| `post_max_size`, `upload_max_filesize` | Only with `--post-max` (and `--upload-max`) | Capped to the smaller of the current value and your ceiling; never raised. A chunked request can pass `post_max_size`, so this narrows the exposure and does not close it |

Besides the version table, `check` reports:

- the PHP handler of each version, read from WHM when `whmapi1` is present (a version it cannot place shows as `unknown`);
- whether each version is patched, by version number or because its package changelog names both CVEs. An end-of-life branch counts as unpatched unless a changelog names both;
- settings elsewhere that can undo the drop-in: FPM pool entries, and `.htaccess` `php_value` and `php_flag` lines and `.user.ini` files under the home directories (a `php.ini` in a home directory loads before the drop-in, so the drop-in wins over it);
- Apache `RLimitMEM` and `RLimitCPU`. They limit processes Apache itself forks (CGI, suEXEC, suPHP), and PHP's advisory warns against an address-space limit as a memory cap, because a failed allocation sends PHP down the vulnerable path. WHM regenerates `httpd.conf`, so change them in WHM, not by hand.

`check` exits 0 when every version is patched and nothing needs review, 1 when an unpatched version is present, and 2 when everything is patched but something above is worth a look.

Limits:

- `check` prints the exact plan before `apply` makes any change, and `restore` reverts a drop-in it wrote.
- The drop-in loses to settings applied later: `.htaccess` and `.user.ini` values, and FPM pool values. `check` lists them. The script does not change them.
- `apply` restarts Apache through cPanel's `restartsrv_httpd`, which interrupts connections briefly. LiteSpeed's own workers are not restarted: restart LiteSpeed yourself.
- The [Apache edge guard](edge/README.md) can be added through WHM's Apache include editor, so that cPanel keeps it when it regenerates `httpd.conf`.
- A release candidate, beta or dev build is never treated as the fixed release. A build reporting `8.4.27RC1`, `8.4.27beta2`, or `8.4.27-dev` comes before 8.4.27, so it reads as unpatched. Only a build above the fixed number, or one whose package changelog names both CVEs, reads as patched.

### Edge guards and detection content

Two optional folders sit beside the scripts. Both are compensating controls, not fixes. [`runtimes/php/edge/`](edge/README.md) has Apache (server configuration or `.htaccess`) and nginx guards, and a curl-based tester for them (`php2shell-edge-test.sh`). The guards reject a multipart POST to a path that takes no uploads (log-only until you enforce) and, on Apache, replace an oversized `Set-Cookie`, plus guidance on a request body size limit, measured against the phpot report's stage sizes. They were verified with real PHP handlers (Apache 2.4.58 with `mod_php`, nginx 1.24.0 with PHP-FPM). They matter most for Apache `mod_php`, which the AppArmor layer does not confine. [`runtimes/php/detect/`](detect/README.md) has an auditd rule that records every program the web-server account starts, a Tetragon filter for the same signal, a log-only outbound-connection rule, and a table of how strong each signal is. The auditd rule and the nftables rule load on a live kernel.

### How exploitable is it, and since when

PHP's advisory says complete remote code execution for CVE-2026-109618 was validated over HTTP against Apache `mod_php` with default PHP input and memory limits, and that PHP validated remote code execution against PHP-FPM for CVE-2026-109619 (as quoted by HeroDevs and Rescana). Wiz demonstrated chains against stock WordPress, Drupal, and Joomla images (as summarized by Corgea), and the phpot honeypot report recorded 35 Apache-parent shell starts on single-worker `mod_php` running PHP 8.4.26. The phpot report found the observed chain consistent with CVE-2026-109618 and did not establish a CVE-2026-109619 path. Early claims that the public proofs of concept were fake or hard to use did not hold up.

Exploitation may have begun before the release. Amazon Threat Intelligence reported a PHP2Shell exploitation attempt in its MadPot honeypot telemetry dating to Oct. 17, 2026, four days before the Oct. 21 fix ([AWS Security Blog](https://aws.amazon.com/blogs/security/amazon-threat-intelligence-identifies-php2shell-exploitation-prior-to-public-disclosure-in-madpot/)). Treat Oct. 17 as the start of exploitation and start log hunting there, not on Oct. 21. `hunt`'s dated before and after split uses Oct. 17 as its baseline (set `HUNT_SINCE` to change it), so a count from before that date is your quiet baseline.

### PHP protective measures and what they cost

PHP's advisories name protective measures beyond the ones `php2shell-mitigate.sh` applies. PHP says they "reduce exposure to specific attack paths but do not make an installation safe", and its releases state that updating is the only complete fix. The table lists each measure, what it addresses, what it costs, and whether this script applies it. The details come from PHP's advisories ([CVE-2026-109618](https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w) and [CVE-2026-109619](https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp)) as summarized by HeroDevs and Corgea. Check the advisories for their exact wording before relying on a setting.

| Measure | What it addresses | Cost or risk | Applied by this script? |
|---|---|---|---|
| `memory_limit = -1`, set administratively (`php_admin_value` or the main `php.ini`, not `.user.ini`), every worker restarted, and confirmed that no pool, directory or application setting restores a finite limit | Removes the out-of-memory condition CVE-2026-109618 depends on | Trades the RCE for denial of service: one request can consume all memory. Pair it with a body cap | No. A host-wide memory decision is yours |
| `session.upload_progress.enabled = 0` | The upload-progress producer and consumer paths, and the cookie-disclosure path | Breaks upload progress bars | Yes (the drop-in) |
| `fatal_error_backtraces = 0` (PHP 8.5) | The fatal-error-backtrace variant | Loses backtraces in fatal errors | Yes, on 8.5 |
| A conservative `post_max_size`, plus a cap on the decoded body at the web server | A multipart request with no usable `Content-Length` can pass `post_max_size` | Refuses large uploads | Guidance in [`runtimes/php/edge/`](edge/README.md) |
| A lower `max_input_nesting_level`; bounds on `max_input_vars`, multipart parts, and headers per part | Limits the structures that consume memory cheaply. `max_file_uploads` does not count empty file controls | May break unusual forms | No |
| Block `multipart/form-data` where the application takes none | Removes the request shape the out-of-memory producers use | Breaks uploads | The multipart guard in `runtimes/php/edge/`, log-only first |
| Remove per-request INI overrides that emit diagnostics (`.htaccess` `php_value`, `PHP_VALUE`) | A consumer of stale error state before request initialization | Per-application changes | No |
| `pm.max_requests = 1` on FPM pools that can absorb it | Limits stale state surviving across requests | A large performance cost | No |

**Do not** use `RLIMIT_AS`, `RLIMIT_DATA`, `ulimit -v`, or systemd `LimitAS` as a replacement for `memory_limit`. Per the same summaries they make `mmap()` fail, which sends PHP back down the vulnerable `longjmp()` path. This project sets no such limit. The advisories do not address cgroup memory limits, so test one before relying on it.

Which server API is exposed: for CVE-2026-109618, PHP says complete remote code execution was validated over HTTP against Apache `mod_php`, and that source analysis supports PHP-FPM as susceptible, with no complete FPM exploit at publication. For CVE-2026-109619, PHP says it validated remote code execution against PHP-FPM as well (as quoted by Rescana). Treat FPM as exposed, and `mod_php` as the higher priority.

### Before you run it

- This is not a patch. PHP released fixes on Oct. 21, 2026 in 8.5.12, 8.4.27, 8.3.36 and 8.2.35, and distributions are shipping backports under their own version numbers. Upgrade, then run `cleanup`.
- The profile blocks `mail()` , because PHP runs sendmail through `/bin/sh`. It also blocks ImageMagick delegates. If your app sends mail, use SMTP from PHP.
- PHP 7.0 through 8.1 are past upstream end of life. PHP fixed only 8.2 through 8.5. For older branches a fix can only come as a distro or PPA backport, such as Debian LTS, Ubuntu ESM, or the sury PPA. Without one, this mitigation is permanent, so plan your upgrade.
- PHP 5.x is reported affected but not covered. The environment check flags it, and on Ubuntu 14.04 tells you whether the ESM Legacy fix is installed.
- Checking by hand, check the package your server actually runs. `apt list '?installed ?name(^php[0-9.]+$)'` lists the `php8.3`-style metapackages, which a server with only `php8.3-fpm` or `libapache2-mod-php8.3` may not have installed. Query those packages directly: `dpkg-query -W 'php*-fpm' 'libapache2-mod-php*'`.
- Debian, Ubuntu, Trisquel, and their derivatives only , with systemd, sysvinit, or OpenRC. RHEL, Remi, and other SELinux-based layouts need a different approach. The environment check refuses to run on them.
- PHP-FPM only. Apache mod_php and LiteSpeed lsphp are reported but not mitigated. mod_php is a demonstrated exploitation surface for this bug, and the AppArmor profile cannot reach PHP running inside Apache, so on a mod_php host the fix is to upgrade `libapache2-mod-php<version>` and restart Apache, not this profile. On a cPanel server with EasyApache 4 PHP, use [the cPanel script](#php2shell-on-cpanel-easyapache-4).
- For PHP nothing here covers and no package will fix (an end-of-life branch with no distro backport, PHP 5, unpatched mod_php, PHP built outside dpkg), the environment check points to [php_uploadprogress_guard](https://github.com/HOSTED-POWER/php_uploadprogress_guard), a third-party PHP extension (5.4 to 8.5, any SAPI) that removes the session upload-progress handler and carries a fixed multipart parser. It's not part of this project and it has not been reviewed for this collection. It runs inside every PHP process, so read the source, build it yourself rather than installing the prebuilt binaries, and test on staging. Upgrading remains the fix. `GUARD_HINT=0` turns the pointer off.
- Every server API that serves web requests is in scope , not only PHP-FPM and `mod_php`: PHP's advisory names `php-cgi`, FrankenPHP and LiteSpeed as well. What this project covers is limited to what its scripts and guards say they cover.
- PHP inside other products (control panels, network and security appliances, management consoles, container images) can bundle its own copy. Updating the system PHP package does not touch it, and `php2shell-mitigate.sh` only reads packages. The fix there is the vendor's update or a rebuilt image, so check the vendor's advisory, and look for PHP binaries outside the package manager.
- Rely on the crash and error-log signatures `hunt` looks for, and on patching. The demonstrated exploits run against stock production settings with `display_errors` off, so a successful attempt need not surface as a visible PHP error in a response or an application log.
- Backups of everything the script touches go to `/var/backups/php2shell/<timestamp>-<pid>/<version>/`. The process id keeps two runs in the same second from sharing a directory and overwriting the first backup. `remove` keeps the profile, your local override and any disable link under separate names (`usr.sbin.php-fpmX.Y`, `local.usr.sbin.php-fpmX.Y`, `disable.usr.sbin.php-fpmX.Y`), so the site-specific rules you added to the local override survive the removal.
- If the AppArmor profile fails to parse during `apply`, no profile is installed or changed, but the `session.upload_progress` drop-in written in step 1 stays in place: it only turns a feature off, so it is left on purpose.

### Why `cleanup` leaves the AppArmor profile loaded

That's deliberate. The patch fixes these bugs. The profile confines PHP-FPM against the next one, which no patch does. After `cleanup` you choose: `enforce` to start blocking (review `status` first), or `remove` to unload the profile and delete its files. Until you pick one, it stays in complain mode and only logs.

### `php -v` and backported fixes

`php -v` reports PHP's upstream version, never the distro build, so Ubuntu's `8.3.6-0ubuntu0.24.04.13` shows as plain 8.3.6. The script reads the package build with dpkg and prints it in every patch verdict. To check by hand: `dpkg-query -W -f='${Version}\n' php8.3-fpm` (or `libapache2-mod-php8.3` for mod_php).

<a name="php-session-audit-cve-2026-115560"></a>

## PHP Session Audit (CVE-2026-115560)

**Script:** [`runtimes/php/php-session-audit.sh`](php-session-audit.sh)

CVE-2026-115560 needs three things at once: `session.serialize_handler` set to `php_binary` or `php_serialize` in config, application code switching it to `php` at runtime before `session_start()`, and session upload progress left on. Turning upload progress off closes it, and `php2shell-mitigate.sh` does that.

PHP published an informational advisory for this CVE on Oct. 23, 2026 and shipped the actual fix on Nov. 19, in **8.2.36, 8.3.37, 8.4.28, 8.5.13, and the new 8.6.0**, as part of a broader release fixing 17 advisories (18 counting a bundled `uriparser` update, CVE-2026-48841) in total (see the table near the top of this file and PHP's own [8.5.13 changelog](https://www.php.net/ChangeLog-8.php#8.5.13)). PHP's own Nov. 18 notice says every critical one needs a non-default setting or an uncommon setup, and none is reported exploited; four have public lab or test exploits. The most severe is **CVE-2026-129289**, a critical (CVSS 9.2) PHP-FPM request-smuggling flaw: with a persistent connection between the web server and PHP-FPM (`fastcgi_keep_conn` on nginx, `enablereuse=on` for Apache's `mod_proxy_fcgi`, or an equivalent HAProxy or LSAPI setup) and an application path that opens `php://input` without reading it to the end, an unauthenticated request can run PHP code as the FPM worker. Standard nginx and Apache configurations that close the FastCGI connection after each request are not exposed to the demonstrated attack. [phpAfterShell (CVE-2026-126714)](#php2shell-phpaftershell), covered in its own section above, is also part of this release.

Four more critical bugs in the same release are worth naming even though neither `php2shell-mitigate.sh` nor this script audits for any of them, since the fix for all of them is upgrading (or, for the two marked incomplete-fix below, waiting for a later release, since PHP says code execution through either hasn't been demonstrated yet):

- **CVE-2026-129474** (timezone cache use-after-free): every branch, but only on a non-thread-safe build (PHP-FPM, Apache `mod_php`, or CGI) whose `error_log` writes to a file, with a startup warning written there (for example an invalid `date.timezone`), hit by a request to a fresh worker.
- **CVE-2026-129496** (use-after-free in magic method backtraces): PHP 8.5 only, and only with `fatal_error_backtraces` on (the built-in 8.5 default, though `php.ini-production` turns it off, which blocks this) and `zend.exception_ignore_args` off.
- **CVE-2026-129481** (use-after-free after interrupted session cleanup, an incomplete fix for CVE-2026-109619): PHP 8.3 to 8.5 workers that serve many requests, with an app callback that runs during session cleanup and that an attacker can make hit a fatal error.
- **CVE-2026-129182** (fatal-error backtrace refilled after shutdown, an incomplete fix for the same October issue): PHP 8.5 only, needing per-directory settings that change `max_memory_limit` or zlib output compression. Workaround if you can't upgrade: `fatal_error_backtraces = 0`.

One high-severity bug, **CVE-2026-129291** (PHP-FPM worker to master privilege escalation), is directly checkable: someone who can already run PHP code in an FPM worker can run commands with the FPM master's privileges, commonly root, when `catch_workers_output` is on in the pool config. `php-session-audit.sh` audits for exactly this: it scans every FPM pool config for a bare, active `catch_workers_output` directive and flags any pool that has it on alongside an otherwise-unpatched PHP-FPM.

This read-only script checks each installed PHP's package version against the fixed releases above (`PATCHED_115560_X_Y` overrides a branch's fixed version if you need to) and separately against [CVE-2026-126714](#php2shell-phpaftershell), which no release fixes, then tells you whether the other two CVE-2026-115560 conditions exist, so you know whether you were exposed even on a host you haven't upgraded yet:

- the configured handler and upload-progress setting for every PHP-FPM version and pool, and for mod_php;
- per-directory overrides in Apache config, `.htaccess`, and `.user.ini`;
- code under `WEB_ROOTS` that switches the serializer through `ini_set()` or `session_start([...])`;
- a `session.save_path` shared by pools with different serializers.

```bash
WEB_ROOTS="/var/www /srv" ./php-session-audit.sh
```

Exits `0` if nothing matched, `1` if all three conditions are present, `2` for a partial match worth reviewing, or for upload progress being on with no known fix for CVE-2026-126714 below. The code scan is a grep: it finds literal switches, and flags non-literal ones for you to check. The version check reads the installed dpkg package, the same way `php2shell-mitigate.sh` does, so it needs Debian or Ubuntu packaging to report a version; other distributions get a caution to check by hand.

<a name="php2shell-phpaftershell"></a>

## phpAfterShell (CVE-2026-126714)

depthfirst published "phpAfterShell" on Nov. 19, 2026: the same RFC1867 upload-progress callback this whole page is about still writes the session file with `pwrite()` followed by `ftruncate()`, and those two syscalls aren't atomic. Killing the worker mid-write (an OOM kill, or a timeout landing in the gap between the two calls, depending on which runs first) can leave the file holding a prefix of one session value spliced to the tail of another. Both source sessions are ordinary, valid ones; the splice is only malformed at the storage boundary. The next request's `session_start()` decodes that splice as trusted state, which the researchers chained through PHP's own native deserialization into remote code execution. It's CVSS 9.2, assigned to the same CVE PHP's Nov. 19 changelog lists as fixed (CVE-2026-126714), and that is the catch: depthfirst's own affected-version table, published that same day, shows the fix changed only which of the two syscalls runs first, which changes which interruption window is exploitable, not whether one exists. Every current branch is listed as vulnerable, 8.4.28 and 8.5.13 included; the only versions depthfirst calls safe are the dedicated 7.4/8.0/8.1 end-of-life mitigation branches, where the callback never opens the session file at all.

This script treats CVE-2026-126714 as having no known fixed release, regardless of what a changelog says, because the researchers' own testing contradicts the changelog on the one thing that matters: whether the vulnerable window is actually closed. `PATCHED_126714_X_Y` exists so you can override this yourself once you've verified a real fix for your branch, but the default is deliberately an empty table.

The mitigation is unchanged: this CVE needs the upload-progress callback to open and rewrite the session file at all, and `session.upload_progress.enabled = Off` removes that code path entirely, the same way it already closes CVE-2026-115560. If you've been running `php2shell-mitigate.sh` since the original incident, you were already protected against this before depthfirst published it; the change in this release is that `cleanup` no longer turns the setting back on just because a host is patched for CVE-2026-115560, since that alone no longer means it's safe to.

<a name="php-dec2026-check"></a>

## PHP December 2026 security release (15 CVEs)

**Script:** [`runtimes/php/php-dec2026-check.sh`](php-dec2026-check.sh)

PHP released 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1 on Dec. 17, 2026, fixing 15 advisories: five Critical, three High, and seven Medium. PHP showed command execution in tests on Apache with `mod_php`; no public exploit code and no attacks were reported, and none of the 15 is on CISA's KEV list as of Dec. 18.

| CVE | Rating | What, and when it applies |
|---|---|---|
| CVE-2026-151113 | Critical | `mod_php`: an internal redirect to a PHP `ErrorDocument` (400, or 500 with specific application behavior) frees memory the first request still uses. No login needed |
| CVE-2026-150630 | Critical | `mod_php`: an interrupted include through `virtual()` or server-side includes |
| CVE-2026-128988 | Critical | `escapeshellcmd()` and the fifth argument of `mail()` fail under GBK, Shift_JIS, and other legacy multibyte locales |
| CVE-2026-151070 | Critical | `mysqlnd` with a `gb18030` connection: escaping, `PDO::quote()`, and emulated prepares (PDO MySQL's default) can be bypassed |
| CVE-2026-150691 | Critical | OPcache JIT with several processes sharing the cache: an interrupted compilation keeps crashing workers |
| CVE-2024-8928, CVE-2026-150185, CVE-2026-150739 | High | Abandoned upload and body temp files fill the disk (CGI, PHP-FPM, LiteSpeed); thread hangs on thread-safe builds; `DateTimeZone::getTransitions()` exhausts CPU or memory |
| CVE-2026-150387 and six more | Medium | The PHP-FPM sample `status.html` runs scripts in an operator's browser (replace copies you serve); SOAP, mysqlnd, Firebird, OPcache, and session flaws |

PHP 8.2's security support ends Dec. 31, 2026, and 8.1 and older get no upstream fixes. A distribution package counts as fixed when its changelog names these CVEs: Red Hat shipped backports from Dec. 17, among them `php` 8.0.30 for RHEL 9, the `php:8.2` and `php:7.4` module streams for RHEL 8, and `php` 5.4.16-48.el7_9.4 for RHEL 7. Ondřej Surý's Ubuntu PPA (`ppa:ondrej/php`) is frozen: its packages now come from `packages.sury.org/php`, and a host still on the PPA gets no fixes.

`check` finds every PHP build (distribution, Remi, cPanel EasyApache, Plesk, LiteSpeed) and PHP in running containers, and judges each version, accepting a package whose changelog names the CVEs. It reports `mod_php` with PHP error documents, SSI, and `virtual()` calls; JIT settings; `gb18030` settings and legacy shell locales; copies of PHP-FPM's `status.html` in web folders; and the frozen PPA. `hunt` looks for abandoned PHP temporary files and for PHP and Apache worker crashes in the logs.

`mitigate` writes `99-psf-php-dec2026.ini` into every PHP configuration scan directory: `opcache.jit=disable` and `opcache.jit_buffer_size=0`, PHP's own advice for CVE-2026-150691 before the update. With `--mail` it also sets `mail.force_extra_parameters` to `-i`, which replaces any fifth argument an application passes to `mail()` (CVE-2026-128988); an application that sets the envelope sender that way loses it, so it is not the default. `--restart` reloads PHP-FPM and Apache. Nothing else in the release has a setting: with `mod_php`, use static error pages and avoid `virtual()` and SSI, or move to PHP-FPM; for `gb18030` connections use `utf8mb4`, or set `PDO::ATTR_EMULATE_PREPARES` to `false`; keep a C or UTF-8 locale. `migrate-ppa` runs Ondřej Surý's published migration (nothing is removed or downgraded), and `update` upgrades the installed PHP packages and shows the versions again.

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/runtimes/php/php-dec2026-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/runtimes/php/php-dec2026-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less php-dec2026-check.sh
   chmod +x php-dec2026-check.sh
   ```

3. Check this host (as root, so it can read everything it needs).

   ```bash
   sudo ./php-dec2026-check.sh check
   ```

### Commands

| Command | What it does |
|---|---|
| `check` | Read-only: every PHP, mod_php, ErrorDocument, SSI, JIT, gb18030, status.html, the PPA |
| `hunt` | Read-only: abandoned temp files, worker crashes in the logs |
| `mitigate [--dry-run] [--jit] [--mail] [--restart]` | **Changes the host (root).** Turn JIT off; with --mail fix mail()'s extra parameters |
| `rollback [--dry-run] [--restart]` | **Changes the host (root).** Undoes what mitigate did, from its backups and manifest |
| `migrate-ppa [--dry-run]` | Ubuntu: move from the frozen PPA to packages.sury.org |
| `update [--dry-run] [--restart]` | **Changes the host (root).** Upgrade the installed PHP packages |
| `version` | Prints the script version |

### How to read the result

Exit codes: 0 nothing to do, 1 affected, exposed, or a finding, 2 could not check. No PHP found: not applicable, exit 0.

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host. Commands that change the host take `--dry-run` first: run it, read what it would do, then run the command.

Sources: [PHP 8.4.29 release announcement](https://www.php.net/releases/8_4_29.php) and the [PHP 8 ChangeLog](https://www.php.net/ChangeLog-8.php) (Dec. 17, 2026); [tldrcve: PHP Dec release](https://tldrcve.com/php-2026-12-17/); [Ondřej Surý's PPA page](https://launchpad.net/~ondrej/+archive/ubuntu/php); [packages.sury.org/php](https://packages.sury.org/php/); Red Hat advisories RHSA-2026:118078 to RHSA-2026:119053; [CISA KEV catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog).

<!-- rhsa:begin (generated by packaging/rhsa/rhsa.py from Red Hat's advisory list: edit placement.json or the data, not this block) -->
## Red Hat advisories

Red Hat's advisory list (security advisories released 2025-12-01 to 2026-12-24) names the CVEs below. A Red Hat build is judged by its RPM release, not by the upstream version number, because Red Hat backports fixes: the advisory names the release that fixes it. A CVE with no advisory in the list has none for that period, which is not the same as not affected. The current state is on [Red Hat's CVE database](https://access.redhat.com/security/security-updates/#/cve).

| Advisory | Released | Severity | Package and stream | CVEs on this page |
|---|---|---|---|---|
| [RHSA-2026:100821](https://access.redhat.com/errata/RHSA-2026:100821) | 2026-11-20 | Critical | `php8.4-8.4.28-1.el10_3` (RHEL 10.3) | CVE-2026-115560 |
| [RHSA-2026:101251](https://access.redhat.com/errata/RHSA-2026:101251) | 2026-11-21 | Critical | `php8.4-8.4.28-1.el10_2` (RHEL 10.2) | CVE-2026-115560 |
| [RHSA-2026:101252](https://access.redhat.com/errata/RHSA-2026:101252) | 2026-11-21 | Critical | `php-8.3.37-1.module+el9.8.0+25384+2f93d83a` (RHEL 9.8); `php-pecl-apcu-5.1.23-1.module+el9.8.0+24343+756b4fcd` (RHEL 9.8); `php-pecl-redis6-6.1.0-3.module+el9.8.0+24343+756b4fcd` (RHEL 9.8); and 3 more | CVE-2026-115560 |
| [RHSA-2026:101253](https://access.redhat.com/errata/RHSA-2026:101253) | 2026-11-21 | Critical | `php-8.2.36-1.module+el9.8.0+25385+5e0193ee` (RHEL 9.8); `php-pecl-apcu-5.1.23-1.module+el9.7.0+24111+199d2cc4` (RHEL 9.7); `php-pecl-rrd-2.0.3-4.module+el9.7.0+24111+199d2cc4` (RHEL 9.7); and 2 more | CVE-2026-115560 |
| [RHSA-2026:101276](https://access.redhat.com/errata/RHSA-2026:101276) | 2026-11-22 | Critical | `libzip-1.7.3-1.module+el8.10.0+20770+a5eca186` (RHEL 8.10); `php-8.2.36-1.module+el8.10.0+25372+eaf0dd36` (RHEL 8.10); `php-pear-1.10.14-1.module+el8.10.0+20770+a5eca186` (RHEL 8.10); and 4 more | CVE-2026-115560 |
| [RHSA-2026:101658](https://access.redhat.com/errata/RHSA-2026:101658) | 2026-11-22 | Critical | `php-8.5.13-0.1.hum1` (Hummingbird) | CVE-2026-115560 |
| [RHSA-2026:102226](https://access.redhat.com/errata/RHSA-2026:102226) | 2026-11-23 | Critical | `php-8.3.37-1.module+el9.9.0+25378+b62b08c9` (RHEL 9.9); `php-pecl-apcu-5.1.23-1.module+el9.8.0+24343+756b4fcd` (RHEL 9.8); `php-pecl-redis6-6.1.0-3.module+el9.8.0+24343+756b4fcd` (RHEL 9.8); and 3 more | CVE-2026-115560 |
| [RHSA-2026:102255](https://access.redhat.com/errata/RHSA-2026:102255) | 2026-11-23 | Critical | `php-8.4.28-1.module+el9.9.0+25379+ae24289e` (RHEL 9.9); `php-pecl-apcu-5.1.27-2.module+el9.9.0+24551+b05e3fee` (RHEL 9.9); `php-pecl-redis6-6.2.0-3.module+el9.9.0+24551+b05e3fee` (RHEL 9.9); and 3 more | CVE-2026-115560 |
| [RHSA-2026:102261](https://access.redhat.com/errata/RHSA-2026:102261) | 2026-11-23 | Critical | `php-8.2.36-1.module+el9.9.0+25365+396707ba` (RHEL 9.9); `php-pecl-apcu-5.1.23-1.module+el9.7.0+24111+199d2cc4` (RHEL 9.7); `php-pecl-rrd-2.0.3-4.module+el9.7.0+24111+199d2cc4` (RHEL 9.7); and 2 more | CVE-2026-115560 |
| [RHSA-2026:102300](https://access.redhat.com/errata/RHSA-2026:102300) | 2026-11-23 | Critical | `php-8.3.37-1.el10_3` (RHEL 10.3) | CVE-2026-115560 |
| [RHSA-2026:102684](https://access.redhat.com/errata/RHSA-2026:102684) | 2026-11-23 | Critical | `php-8.3.37-1.module+el9.6.0+25401+07615e0b.1` (RHEL 9.6); `php-pecl-apcu-5.1.23-1.module+el9.6.0+22647+1741ae35` (RHEL 9.6); `php-pecl-redis6-6.1.0-2.module+el9.6.0+22647+1741ae35` (RHEL 9.6); and 3 more | CVE-2026-115560 |
| [RHSA-2026:102695](https://access.redhat.com/errata/RHSA-2026:102695) | 2026-11-23 | Critical | `php-8.2.36-1.module+el9.4.0+25392+4784b66b` (RHEL 9.4); `php-pecl-apcu-5.1.23-1.module+el9.4.0+20748+b46899d2` (RHEL 9.4); `php-pecl-rrd-2.0.3-4.module+el9.4.0+20748+b46899d2` (RHEL 9.4); and 2 more | CVE-2026-115560 |
| [RHSA-2026:102696](https://access.redhat.com/errata/RHSA-2026:102696) | 2026-11-23 | Critical | `php-8.2.36-1.module+el9.6.0+25402+2a3e4d3b.1` (RHEL 9.6); `php-pecl-apcu-5.1.23-1.module+el9.4.0+20748+b46899d2` (RHEL 9.4); `php-pecl-rrd-2.0.3-4.module+el9.4.0+20748+b46899d2` (RHEL 9.4); and 2 more | CVE-2026-115560 |
| [RHSA-2026:102302](https://access.redhat.com/errata/RHSA-2026:102302) | 2026-11-24 | Critical | `php-8.3.37-1.el10_2` (RHEL 10.2) | CVE-2026-115560 |
| [RHSA-2026:102934](https://access.redhat.com/errata/RHSA-2026:102934) | 2026-11-24 | Critical | `php-8.3.37-1.el10_0` (RHEL 10.0) | CVE-2026-115560 |
| [RHSA-2026:103521](https://access.redhat.com/errata/RHSA-2026:103521) | 2026-11-25 | Critical | `devspaces/code-rhel9` (container image); `devspaces/code-sshd-rhel9` (container image); `devspaces/configbump-rhel9` (container image); and 13 more | CVE-2026-115560 |
| [RHSA-2026:118078](https://access.redhat.com/errata/RHSA-2026:118078) | 2026-12-17 | Important | `php-8.2.37-1.module+el9.9.0+25611+26cf1462` (RHEL 9.9); `php-pecl-apcu-5.1.23-1.module+el9.7.0+24111+199d2cc4` (RHEL 9.7); `php-pecl-rrd-2.0.3-4.module+el9.7.0+24111+199d2cc4` (RHEL 9.7); and 2 more | CVE-2026-150691, CVE-2026-150739 |
| [RHSA-2026:118120](https://access.redhat.com/errata/RHSA-2026:118120) | 2026-12-17 | Important | `php-8.4.29-1.module+el9.9.0+25607+dc3e2e08` (RHEL 9.9); `php-pecl-apcu-5.1.27-2.module+el9.9.0+24551+b05e3fee` (RHEL 9.9); `php-pecl-redis6-6.2.0-3.module+el9.9.0+24551+b05e3fee` (RHEL 9.9); and 3 more | CVE-2026-150691, CVE-2026-150739 |
| [RHSA-2026:118121](https://access.redhat.com/errata/RHSA-2026:118121) | 2026-12-17 | Important | `php-8.3.38-1.module+el9.9.0+25608+c68051c4` (RHEL 9.9); `php-pecl-apcu-5.1.23-1.module+el9.8.0+24343+756b4fcd` (RHEL 9.8); `php-pecl-redis6-6.1.0-3.module+el9.8.0+24343+756b4fcd` (RHEL 9.8); and 3 more | CVE-2026-150691, CVE-2026-150739 |
| [RHSA-2026:118122](https://access.redhat.com/errata/RHSA-2026:118122) | 2026-12-17 | Important | `libzip-1.7.3-1.module+el8.10.0+20770+a5eca186` (RHEL 8.10); `php-8.2.37-1.module+el8.10.0+25610+cc68b0a2` (RHEL 8.10); `php-pear-1.10.14-1.module+el8.10.0+20770+a5eca186` (RHEL 8.10); and 4 more | CVE-2026-150630, CVE-2026-150691, CVE-2026-150739, CVE-2026-151113 |
| [RHSA-2026:118123](https://access.redhat.com/errata/RHSA-2026:118123) | 2026-12-17 | Important | `php-8.3.38-1.el10_3` (RHEL 10.3) | CVE-2026-150691, CVE-2026-150739 |
| [RHSA-2026:118124](https://access.redhat.com/errata/RHSA-2026:118124) | 2026-12-17 | Important | `php-8.0.30-8.el9_9.3` (RHEL 9.9) | CVE-2026-150691 |
| [RHSA-2026:118125](https://access.redhat.com/errata/RHSA-2026:118125) | 2026-12-17 | Important | `libzip-1.6.1-1.module+el8.10.0+22485+a3539972` (RHEL 8.10); `php-7.4.33-10.module+el8.10.0+25613+e54aa3a7` (RHEL 8.10); `php-pear-1.10.13-1.module+el8.10.0+22485+a3539972` (RHEL 8.10); and 4 more | CVE-2026-150630, CVE-2026-151113 |
| [RHSA-2026:118126](https://access.redhat.com/errata/RHSA-2026:118126) | 2026-12-17 | Important | `php8.4-8.4.29-1.el10_3` (RHEL 10.3) | CVE-2026-150691, CVE-2026-150739 |
| [RHSA-2026:118190](https://access.redhat.com/errata/RHSA-2026:118190) | 2026-12-17 | Important | `php-8.5.14-0.1.hum1` (Hummingbird) | CVE-2026-150185, CVE-2026-150630, CVE-2026-150691, CVE-2026-150739, CVE-2026-151113 |
| [RHSA-2026:118672](https://access.redhat.com/errata/RHSA-2026:118672) | 2026-12-18 | Important | `php-5.4.16-48.el7_9.4` (RHEL 7.9) | CVE-2026-150630, CVE-2026-151113 |
| [RHSA-2026:118750](https://access.redhat.com/errata/RHSA-2026:118750) | 2026-12-18 | Important | `php-8.3.38-1.module+el9.6.0+25618+4f5fa873` (RHEL 9.6); `php-pecl-apcu-5.1.23-1.module+el9.6.0+22647+1741ae35` (RHEL 9.6); `php-pecl-redis6-6.1.0-2.module+el9.6.0+22647+1741ae35` (RHEL 9.6); and 3 more | CVE-2026-150691, CVE-2026-150739 |
| [RHSA-2026:118808](https://access.redhat.com/errata/RHSA-2026:118808) | 2026-12-18 | Important | `php-8.0.30-8.el9_8.3` (RHEL 9.8) | CVE-2026-150691 |
| [RHSA-2026:118809](https://access.redhat.com/errata/RHSA-2026:118809) | 2026-12-18 | Important | `php-8.0.30-1.el9_2.4` (RHEL 9.2) | CVE-2026-150691 |
| [RHSA-2026:118811](https://access.redhat.com/errata/RHSA-2026:118811) | 2026-12-18 | Important | `php-8.0.30-1.el9_4.4` (RHEL 9.4) | CVE-2026-150691 |
| [RHSA-2026:118840](https://access.redhat.com/errata/RHSA-2026:118840) | 2026-12-18 | Important | `php-8.0.30-3.el9_6.4` (RHEL 9.6) | CVE-2026-150691 |
| [RHSA-2026:118854](https://access.redhat.com/errata/RHSA-2026:118854) | 2026-12-18 | Important | `libzip-1.6.1-1.module+el8.3.0+6678+b09f589e` (RHEL 8.3); `php-7.4.19-4.module+el8.6.0+25625+13fde7f3.5` (RHEL 8.6); `php-pear-1.10.13-1.module+el8.6.0+16577+0788886f` (RHEL 8.6); and 4 more | CVE-2026-150630, CVE-2026-151113 |
| [RHSA-2026:118855](https://access.redhat.com/errata/RHSA-2026:118855) | 2026-12-18 | Important | `libzip-1.6.1-1.module+el8.3.0+6678+b09f589e` (RHEL 8.3); `php-7.4.6-5.module+el8.4.0+25626+a9030e1a.5` (RHEL 8.4); `php-pear-1.10.13-1.module+el8.4.0+16578+ed65e99e` (RHEL 8.4); and 4 more | CVE-2026-150630, CVE-2026-151113 |
| [RHSA-2026:118858](https://access.redhat.com/errata/RHSA-2026:118858) | 2026-12-18 | Important | `php8.4-8.4.29-1.el10_2` (RHEL 10.2) | CVE-2026-150691, CVE-2026-150739 |
| [RHSA-2026:118859](https://access.redhat.com/errata/RHSA-2026:118859) | 2026-12-18 | Important | `php-8.3.38-1.el10_2` (RHEL 10.2) | CVE-2026-150691, CVE-2026-150739 |
| [RHSA-2026:119021](https://access.redhat.com/errata/RHSA-2026:119021) | 2026-12-19 | Important | `php-8.3.38-1.el10_0` (RHEL 10.0) | CVE-2026-150691, CVE-2026-150739 |
| [RHSA-2026:119027](https://access.redhat.com/errata/RHSA-2026:119027) | 2026-12-19 | Important | `php-8.2.37-1.module+el9.6.0+25620+868e30e9` (RHEL 9.6); `php-pecl-apcu-5.1.23-1.module+el9.4.0+20748+b46899d2` (RHEL 9.4); `php-pecl-rrd-2.0.3-4.module+el9.4.0+20748+b46899d2` (RHEL 9.4); and 2 more | CVE-2026-150691, CVE-2026-150739 |
| [RHSA-2026:119028](https://access.redhat.com/errata/RHSA-2026:119028) | 2026-12-19 | Important | `php-8.2.37-1.module+el9.8.0+25619+f451ed84` (RHEL 9.8); `php-pecl-apcu-5.1.23-1.module+el9.7.0+24111+199d2cc4` (RHEL 9.7); `php-pecl-rrd-2.0.3-4.module+el9.7.0+24111+199d2cc4` (RHEL 9.7); and 2 more | CVE-2026-150691, CVE-2026-150739 |
| [RHSA-2026:119046](https://access.redhat.com/errata/RHSA-2026:119046) | 2026-12-19 | Important | `php-8.2.37-1.module+el9.4.0+25621+386b6956` (RHEL 9.4); `php-pecl-apcu-5.1.23-1.module+el9.4.0+20748+b46899d2` (RHEL 9.4); `php-pecl-rrd-2.0.3-4.module+el9.4.0+20748+b46899d2` (RHEL 9.4); and 2 more | CVE-2026-150691, CVE-2026-150739 |
| [RHSA-2026:119052](https://access.redhat.com/errata/RHSA-2026:119052) | 2026-12-19 | Important | `php-8.3.38-1.module+el9.8.0+25632+f1502e87.1` (RHEL 9.8); `php-pecl-apcu-5.1.23-1.module+el9.8.0+24343+756b4fcd` (RHEL 9.8); `php-pecl-redis6-6.1.0-3.module+el9.8.0+24343+756b4fcd` (RHEL 9.8); and 3 more | CVE-2026-150691, CVE-2026-150739 |
| [RHSA-2026:119053](https://access.redhat.com/errata/RHSA-2026:119053) | 2026-12-19 | Important | `libzip-1.6.1-1.module+el8.3.0+6678+b09f589e` (RHEL 8.3); `php-7.4.33-1.module+el8.8.0+25624+95022e18.4` (RHEL 8.8); `php-pear-1.10.13-1.module+el8.7.0+15127+a450a8db` (RHEL 8.7); and 4 more | CVE-2026-150630, CVE-2026-151113 |

- [CVE-2026-109618](https://access.redhat.com/security/cve/CVE-2026-109618): 21 advisories, 2026-10-21 to 2026-11-11; 20 important, 1 critical; by stream, RHEL 8 5, RHEL 9 10, RHEL 10 4, Hummingbird 1, container image 1; most often `php` (13), `libzip` (5), `php8.4` (2), `devspaces/code-rhel9` (1). All of them: [Red Hat's CVE page](https://access.redhat.com/security/cve/CVE-2026-109618).
- [CVE-2026-109619](https://access.redhat.com/security/cve/CVE-2026-109619): 22 advisories, 2026-10-21 to 2026-11-11; 21 important, 1 critical; by stream, RHEL 7 1, RHEL 8 5, RHEL 9 10, RHEL 10 4, Hummingbird 1, container image 1; most often `php` (14), `libzip` (5), `php8.4` (2), `devspaces/code-rhel9` (1). All of them: [Red Hat's CVE page](https://access.redhat.com/security/cve/CVE-2026-109619).
- [CVE-2026-126714](https://access.redhat.com/security/cve/CVE-2026-126714): 26 advisories, 2026-11-20 to 2026-11-25; 26 critical; by stream, RHEL 7 1, RHEL 8 5, RHEL 9 13, RHEL 10 5, Hummingbird 1, container image 1; most often `php` (18), `libzip` (5), `php8.4` (2), `devspaces/code-rhel9` (1). All of them: [Red Hat's CVE page](https://access.redhat.com/security/cve/CVE-2026-126714).
- [CVE-2026-129289](https://access.redhat.com/security/cve/CVE-2026-129289): 26 advisories, 2026-11-20 to 2026-11-25; 26 critical; by stream, RHEL 7 1, RHEL 8 5, RHEL 9 13, RHEL 10 5, Hummingbird 1, container image 1; most often `php` (18), `libzip` (5), `php8.4` (2), `devspaces/code-rhel9` (1). All of them: [Red Hat's CVE page](https://access.redhat.com/security/cve/CVE-2026-129289).
- [CVE-2026-129291](https://access.redhat.com/security/cve/CVE-2026-129291): 25 advisories, 2026-11-20 to 2026-11-25; 25 critical; by stream, RHEL 7 1, RHEL 8 5, RHEL 9 13, RHEL 10 5, Hummingbird 1; most often `php` (18), `libzip` (5), `php8.4` (2). All of them: [Red Hat's CVE page](https://access.redhat.com/security/cve/CVE-2026-129291).
- [CVE-2024-8928](https://access.redhat.com/security/cve/CVE-2024-8928): 21 advisories, 2026-12-17 to 2026-12-19; 21 important; by stream, RHEL 8 2, RHEL 9 13, RHEL 10 5, Hummingbird 1; most often `php` (17), `libzip` (2), `php8.4` (2). All of them: [Red Hat's CVE page](https://access.redhat.com/security/cve/CVE-2024-8928).
- [CVE-2026-128988](https://access.redhat.com/security/cve/CVE-2026-128988): 25 advisories, 2026-12-17 to 2026-12-19; 25 important; by stream, RHEL 7 1, RHEL 8 5, RHEL 9 13, RHEL 10 5, Hummingbird 1; most often `php` (18), `libzip` (5), `php8.4` (2). All of them: [Red Hat's CVE page](https://access.redhat.com/security/cve/CVE-2026-128988).
- [CVE-2026-150387](https://access.redhat.com/security/cve/CVE-2026-150387): 21 advisories, 2026-12-17 to 2026-12-19; 21 important; by stream, RHEL 8 2, RHEL 9 13, RHEL 10 5, Hummingbird 1; most often `php` (17), `libzip` (2), `php8.4` (2). All of them: [Red Hat's CVE page](https://access.redhat.com/security/cve/CVE-2026-150387).
- [CVE-2026-151070](https://access.redhat.com/security/cve/CVE-2026-151070): 24 advisories, 2026-12-17 to 2026-12-19; 24 important; by stream, RHEL 8 5, RHEL 9 13, RHEL 10 5, Hummingbird 1; most often `php` (17), `libzip` (5), `php8.4` (2). All of them: [Red Hat's CVE page](https://access.redhat.com/security/cve/CVE-2026-151070).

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
