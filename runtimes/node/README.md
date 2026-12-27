# Node.js: JSON.parse memory corruption (CVE-2026-143945) and Brotli decoder guard (CVE-2026-111497)

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="nodejs-october-2026-mitigation"></a>

## Node.js October 2026 Mitigation

**Scripts:** [`runtimes/node/node-oct2026-mitigate.sh`](node-oct2026-mitigate.sh), [`runtimes/node/brotli-guard.cjs`](brotli-guard.cjs)

Node.js 22.23.4, 24.22.1, and 26.12.1 (Oct. 21, 2026) fix ten CVEs. The serious one is **CVE-2026-111497**, an out-of-bounds write in the Brotli decoder that can lead to remote code execution. Any code that decodes attacker-controlled Brotli reaches it, and on an unfixed runtime that includes every `fetch()`, because fetch decodes `Content-Encoding: br` responses on its own. Node lines 25 and older are end of life: move to 22.23.4, 24.22.1, or 26.12.1.

CISA added CVE-2026-111497 to its Known Exploited Vulnerabilities catalog on Oct. 27, 2026, with a due date of Nov. 10, 2026 for federal agencies. The same releases fix three more CVEs that Node.js rates high: CVE-2026-105482 (`dns.resolve` truncates a name that contains a NUL character), CVE-2026-105483 (a TLS certificate hostname check passed with an IP address written in fullwidth digits; 22.x is not affected) and CVE-2026-106069 (a TLS hostname check passed with a host name that loosely resolves to an IP address). The version check below covers all four, because they share the fixed releases; the Brotli guard covers only CVE-2026-111497.

CVE-2026-111497 is also known as Broccoli2Shell (it was first called Node2Shell). It is rated High by Node.js and 9.2 Critical by GitHub. Three kinds of code reach it on an unfixed runtime:

- Anything that fetches a URL. Built-in `fetch()` decodes the response, so any server you talk to can send the payload.
- Anything that accepts request bodies. Express 5.0.0 to 5.3.0 and body-parser 2.0.0 to 2.3.0 inflate Brotli request bodies in parsers such as `raw()` and `json()`. Express and body-parser do not contain the bug, so upgrading them does not help. A bare `node:http` server does not decode bodies by itself.
- Anything that calls the decoder directly: `zlib.brotliDecompress*()` and `createBrotliDecompress()`, including libraries that use them on archives, caches or queue messages.

Node.js bundles its own Brotli, so the system `libbrotli` does not matter for Node. Only the Node.js version does. You can read the bundled version with `node -p "process.versions.brotli"`. The Imperva Red Team has run attacker-supplied code on the official, unmodified Node.js 24.22.0 arm64 GNU/Linux image, through both a fetched response and an Express request body, so treat this as exploitable. Node.js has published no workaround of its own: upgrading the runtime is the only complete fix, and the guard below is a PrivacySafe protective measure for services you cannot upgrade yet. After upgrading, restart every process and rebuild every container image, because a running process keeps the old decoder until it restarts.

These were written for Node services that could not be upgraded the same day. There are two parts:

1. `brotli-guard.cjs` is a small file Node loads before your application, through `--require`. It makes Node's Brotli decoder refuse to run, for CommonJS and ES modules alike, and stops `fetch()` asking servers for `br`. Compression keeps working, and so do gzip and deflate. A blocked decode fails the way corrupt input does, so code that already copes with a bad compressed body copes with this too. On a fixed runtime it goes idle by itself.
2. `node-oct2026-mitigate.sh` finds every Node runtime and process on the host, tells you which are exposed, finds the code that decodes Brotli, and loads the guard into systemd services for you. It checks the guard works on each service's own runtime before installing it, and rolls back if the service won't start with it.

### Node.js quick start

1. Download both files into the same directory. The script looks for `brotli-guard.cjs` next to itself. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/runtimes/node/node-oct2026-mitigate.sh" -fLO "$BASE/runtimes/node/brotli-guard.cjs"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/runtimes/node/node-oct2026-mitigate.sh \
        -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/runtimes/node/brotli-guard.cjs
   ```

2. Read them before running them. Always.

   ```bash
   less node-oct2026-mitigate.sh brotli-guard.cjs
   ```

3. Make the script executable.

   ```bash
   chmod +x node-oct2026-mitigate.sh
   ```

4. See what's exposed. This changes nothing. Root is optional, but without it you won't see other users' runtimes and processes.

   ```bash
   sudo ./node-oct2026-mitigate.sh check
   ```

5. Find what in your applications decodes Brotli, and any single executable applications or startup snapshots you'll need to rebuild. Also read-only.

   ```bash
   sudo ./node-oct2026-mitigate.sh scan
   ```

6. Test the guard on your runtime. Every check should pass.

   ```bash
   node brotli-guard.cjs --self-test
   ```

7. Guard each systemd service you can't upgrade yet.

   ```bash
   sudo ./node-oct2026-mitigate.sh guard --unit myapp
   ```

To confirm GitHub and Codeberg serve the same files, compare checksums:

```bash
sha256sum node-oct2026-mitigate.sh brotli-guard.cjs
curl -fsSL https://codeberg.org/PrivacySafe/security-patches/raw/branch/main/runtimes/node/node-oct2026-mitigate.sh | sha256sum
curl -fsSL https://codeberg.org/PrivacySafe/security-patches/raw/branch/main/runtimes/node/brotli-guard.cjs | sha256sum
```

After guarding, let real traffic run and check what the guard blocked. Each blocked call names the code that tried to decode Brotli:

```bash
sudo ./node-oct2026-mitigate.sh status
```

Once Node is upgraded, take the guard out again:

```bash
sudo ./node-oct2026-mitigate.sh unguard --unit myapp
```

### Node.js commands

| Command | What it does |
|---|---|
| `check` (default) | Reports every Node runtime on disk, every running Node process and every container image that declares `NODE_VERSION`, with whether each is fixed. Flags processes still running a binary that's been replaced on disk, processes that are guarded, and processes using startup snapshots. Changes nothing, root optional. Exits `0` if nothing running is exposed, `1` if unfixed Node is running without the guard, `2` if some version couldn't be read |
| `scan` | Read-only. Finds application code and dependencies that call Node's Brotli decoder, grouped by application, plus single executable applications and startup snapshots that must be rebuilt (CVE-2026-106074). Exits `0` if it found nothing, `1` if it found something |
| `guard --unit U` | Installs the guard to `/usr/local/lib/privacysafe/brotli-guard.cjs`, self-tests it on `U`'s runtime as `U`'s user, and adds it to `NODE_OPTIONS` through a systemd drop-in. Then restarts `U`, checks it stays up and the guard is live, and rolls back if not. Skips a runtime that's already fixed (`--force` guards anyway), and doesn't start a service you'd stopped. Repeat `--unit` to guard several services |
| `unguard --unit U` | Removes the drop-in, restarts `U` and checks it comes back without the guard. Refuses to touch a drop-in this script didn't write |
| `status` | Lists guarded services, their Node version and whether it's fixed, and the call sites the guard blocked in the last 7 days. Tells you when a service is fixed and can be unguarded |
| `hunt` | Read-only log triage. Scans the journal, syslog, kernel log and pm2 logs for Node segfaults, V8 fatal errors, Brotli decoder frames in crashes, services killed by a crash signal, and guard events. Exits `0` if nothing matched, `1` if it found something to look at |
| `version` | Prints the script version. Every other command prints it on its first line too |

### What `check` looks at

1. Runtimes on disk. Everything on `PATH`, the usual system locations (`/usr/bin`, `/usr/local/bin`, `/opt`, snap), and every user's version manager: nvm, n, fnm, volta, asdf, and mise.
2. Running processes. Every Node process, including renamed copies of the binary, with its user and systemd unit. It flags a process whose binary was replaced on disk since it started, because it still runs the old code until you restart it.
3. Container images. Images in Docker or Podman whose metadata declares `NODE_VERSION`, which covers the official `node` images and most images built on them. It reads image metadata only. Nothing is started. Images that install Node another way aren't detected.
4. Places it can't see. Electron apps bundle their own Node and need an update from their vendor. The fixed Node releases also update Node's built-in CA store for the eMudhra compromise; see [below](../../system/pki/README.md#emudhra-intermediate-ca-compromise-mitigation).

The script reads each Node version from the binary's contents instead of running it, so root never executes a binary planted in a user's `~/.nvm` or inside a container. It only runs a binary when it can't read the version, and only if root owns it and nobody else can write to it.

### Node.js patch detection

For each runtime, three checks run in order, and the first that applies decides:

1. `FIXED_BUILDS`. Distro builds you list as fixed, for a backport the script doesn't know about. A build only counts for the same upstream version.
2. Changelog. For a runtime installed from a Debian or Ubuntu package, the package changelog names CVE-2026-111497. The changelog only counts if its newest entry is the installed version. This catches a distro that backports the fix to an end-of-life line without changing the upstream version, for example to the Node 20 a stable release ships.
3. Upstream version. The runtime is at or above the first fixed release for its line: 22.23.4, 24.22.1 or 26.12.1. Lines 25 and older read as not fixed unless a backport is present.

The result is *fixed*, *not fixed*, or *unknown*. *Unknown* means the version couldn't be read, usually because the script wasn't run as root.

### The guard on its own

`guard` needs systemd. Anywhere else, load the guard yourself. It has to load before your application code, so use `--require` or `NODE_OPTIONS`:

```bash
# directly
node --require /usr/local/lib/privacysafe/brotli-guard.cjs app.js

# through the environment, for anything that starts node for you
NODE_OPTIONS="--require=/usr/local/lib/privacysafe/brotli-guard.cjs" npm start

# pm2
pm2 start app.js --node-args="--require=/usr/local/lib/privacysafe/brotli-guard.cjs"
```

In a container, copy the file into the image and set `ENV NODE_OPTIONS=--require=/path/to/brotli-guard.cjs`. When the guard loads, it prints one line to stderr, `[brotli-guard] active ...`, so you can confirm it from the service's log.

Its behavior is set through the environment:

| Variable | Default | Purpose |
|---|---|---|
| `BROTLI_GUARD` | `block` | `block` refuses to decode. `log` decodes normally but reports each caller, so you can see what uses Brotli before you block it. `off` does nothing |
| `BROTLI_GUARD_FORCE` | *(unset)* | `1` keeps the guard active on a runtime that already has the fix |
| `BROTLI_GUARD_QUIET` | *(unset)* | `1` drops the startup line. Blocked calls are still reported |

### Node.js hunting for exploitation

A crash in Node's Brotli decoder doesn't show in application logs. It shows as a dead process. `hunt` reads the journal and system logs, never changes anything, and reports what it finds:

```bash
sudo ./node-oct2026-mitigate.sh hunt
```

It looks for Node segfaults and protection faults in the kernel log, V8 fatal errors, Brotli decoder frames in crash backtraces, services killed by `SIGSEGV`, `SIGABRT` or `SIGBUS`, and every decode the guard blocked. `HUNT_SINCE` sets how far back it reads.

A match tells you exactly where to look. Buggy native addons crash Node too, and a segfaulting service may not be running Node at all. A crash in the Brotli decoder on an unfixed runtime is worth treating as an incident: check what the process could reach (secrets in its environment, database credentials, API tokens) and rotate them. A blocked decode on a route attackers can reach tells you which request to look at.

### Node.js configuration

| Variable | Default | Purpose |
|---|---|---|
| `NODE_FIXED_22`, `NODE_FIXED_24`, `NODE_FIXED_26` | `22.23.4`, `24.22.1`, `26.12.1` | First fixed release for each line |
| `FIXED_BUILDS` | *(empty)* | Extra fixed distro builds, space-separated full versions, for example a Debian backport to Node 20 |
| `SCAN_PATHS` | `/srv /opt /var/www /home /usr/local/lib /usr/lib/node_modules` | Where `scan` looks for code, SEAs and snapshots |
| `SCAN_DEPTH` | `8` | How deep `scan` goes |
| `GUARD_DST` | `/usr/local/lib/privacysafe/brotli-guard.cjs` | Where `guard` installs the guard |
| `HUNT_SINCE` | `2026-10-14` | How far back `hunt` reads the journal |

<a name="node-dec2026-check"></a>

## Node.js JSON.parse memory corruption (CVE-2026-143945)

**Script:** [`runtimes/node/node-dec2026-check.sh`](node-dec2026-check.sh), with [`json-guard.cjs`](json-guard.cjs)

When `JSON.parse()` rejects certain deeply nested, malformed documents, the parser in V8 14.6, which Node.js 26 bundles, leaves memory corrupted. The call throws its `SyntaxError` as it should, and catching it does not help: the process goes on with corrupted memory. Anyone who can send JSON to a Node.js 26 application can crash it, and the Node.js security team reproduced code execution against an official 26.15.0 binary running a minimal HTTP application that echoed the parsed JSON back. That exploit needed the exact binary and a direct connection; with nginx in front it did not work, though the process could still be crashed. A crash demonstration is public. No attacks were reported, and it was not on CISA's KEV list as of Dec. 18, 2026.

| | |
|---|---|
| Affected | Node.js 26.0.0 to 26.15.0, and 27 alpha builds up to 27.0.0-alpha.0.3.0 |
| Not affected | Node.js 22 and 24, which ship an older V8 |
| Fixed | 26.15.1 (Dec. 17, 2026) and 27.0.0-alpha.0.4.0. Upgrading is the only fix; restart every Node.js process and rebuild container images |
| Red Hat | `nodejs26` 26.15.1 (RHSA-2026:118747) |

`check` finds every Node runtime on the host (PATH, nvm, n, fnm, Volta, asdf, mise, `/opt`), every running Node process, and container images that declare `NODE_VERSION`, and judges each, accepting a distribution package whose changelog names the CVE. `scan` finds applications that parse JSON request bodies (Express, body-parser, Fastify, Koa, Hapi, NestJS, Next.js, Hono, tRPC), which is how the flaw is reached from the network, and `.nvmrc`, `.node-version`, `.tool-versions`, and Dockerfiles that name an affected Node 26. `hunt` reads the journal and logs since Dec. 1 for Node crashes, V8 fatal errors, and JSON parser frames.

`guard --unit NAME` loads `json-guard.cjs` into a systemd unit through a drop-in that adds `--require` to `NODE_OPTIONS`, after a self-test on the unit's own runtime, and rolls back if the unit does not come up. The guard replaces `JSON.parse` with a function that walks the text once and refuses any document nested deeper than 256 arrays and objects (`JSON_GUARD_MAX_DEPTH`) before V8 sees it; everything else goes to the real parser unchanged. Express, body-parser, Fastify, and Koa call the global `JSON.parse`, so they are covered. It is a reduction, not a fix: the exact trigger was not published, and Node's own internals that saved `JSON.parse` at startup are not covered. Until you can upgrade, also put a reverse proxy in front of every Node.js 26 service and cap request body sizes there; some CDN firewalls added a managed rule for this CVE.

### Quick start

1. Download the script. The repository is mirrored on GitHub and Codeberg; pick a base URL.

   ```bash
   # BASE from GitHub:   https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main
   # BASE from Codeberg: https://codeberg.org/PrivacySafe/security-patches/raw/branch/main
   # curl -fLO "$BASE/runtimes/node/node-dec2026-check.sh"
   curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/runtimes/node/node-dec2026-check.sh
   ```

2. Read it before running it, then make it executable.

   ```bash
   less node-dec2026-check.sh
   chmod +x node-dec2026-check.sh
   ```

3. Check this host (as root, so it can read everything it needs).

   ```bash
   sudo ./node-dec2026-check.sh check
   ```

### Commands

| Command | What it does |
|---|---|
| `check` (default) | Read-only: every Node runtime, running process, and container image, and whether each is affected. Exit `0` nothing exposed, `1` an affected runtime in use, `2` something could not be read |
| `scan` | Read-only: applications that parse JSON request bodies, and version files and Dockerfiles that pin an affected Node 26. Exit `0` none, `1` findings |
| `guard --unit NAME` | **Changes the host (root, systemd).** Loads `json-guard.cjs` into the unit through a `NODE_OPTIONS` drop-in, restarts it, and rolls back if it does not come up. `--force` guards a runtime that is not affected, or one where the self-test failed |
| `unguard --unit NAME` | **Changes the host (root, systemd).** Removes the drop-in and restarts the unit |
| `status` | Guarded units, their runtime, and the documents the guard refused in the last 7 days |
| `hunt` | Read-only: Node crashes, V8 fatal errors, and JSON parser frames in the journal and logs since `HUNT_SINCE` (default 2026-12-01) |
| `version` | Prints the script version |

### How to read the result

Every command also takes `--output jsonl` for a machine-readable record of each finding and a final verdict, and `PSF_READ_ONLY=1` refuses every command that changes the host.

Sources: [Node.js: 26.15.1 fixes a critical vulnerability in JSON.parse](https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability) (Dec. 17, 2026); [tldrcve: Node.js JSON](https://tldrcve.com/node-json-parse/); [CubePath CDN WAF rule](https://cubepath.com/changelog/cdn-waf-nodejs-cve-2026-143945) (Dec. 21); [RHSA-2026:118747](https://access.redhat.com/errata/RHSA-2026:118747).

## Before you run it

- This is not a patch. Upgrade to Node.js 22.23.4, 24.22.1 or 26.12.1, restart, then run `unguard`. Node 25 and older will never be fixed; move to a supported line.
- The guard only covers CVE-2026-111497. The other nine CVEs, CVE-2026-105481, CVE-2026-105482, CVE-2026-105483, CVE-2026-106069, CVE-2026-106070, CVE-2026-106071, CVE-2026-106072, CVE-2026-106073, and CVE-2026-106074 (TLS hostname checks, DNS, keep-alive sockets, the permission model, ZipFile, random value caching), have no workaround here.
- The guard covers Node's decoder as reached from JavaScript. A native addon that calls the bundled Brotli library directly isn't covered, and neither is code that saved a reference to the zlib functions before the guard loaded. That's why it must load first.
- Anything that really needs Brotli will fail. A service that fetches from a server sending Brotli whatever it's asked for, or accepts Brotli-encoded request bodies, gets a decode error until you upgrade. Run with `BROTLI_GUARD=log` first if you're not sure.
- `guard` refuses when an `EnvironmentFile` sets `NODE_OPTIONS` , because that would silently override the drop-in. Add `--require=/usr/local/lib/privacysafe/brotli-guard.cjs` there yourself.
- Processes that reset `NODE_OPTIONS` won't carry the guard. Some wrapper scripts, pm2 ecosystem files, and containers do this. `guard` warns when it can't confirm the guard is live.
- Single executable applications and startup snapshots must be rebuilt with a fixed Node (CVE-2026-106074). Treat `crypto.randomUUID()` and `randomInt()` values they produced as guessable, and rotate any that need to be secret.
- Containers get their own fix. Each image carries its own Node. Rebuild on a fixed base image. `check` lists the images it can see.
- GNU/Linux only. `check`, `scan`, and `hunt` run on any GNU/Linux; `guard` and `unguard` need systemd.
- Drop-ins go to `/etc/systemd/system/<unit>.d/50-privacysafe-brotli-guard.conf`, and each records the script version that wrote it.
- A pre-release is not the release. `v24.22.1-pre`, `-rc.0`, and `-nightly…` are builds made before 24.22.1, so at a fix version they are reported as unknown and the check exits `2`. One past the fix version is fixed. A runtime that cannot be read (including one the script declines to execute because of who owns it) is reported as unknown and no longer ends the run.
- Runtimes are found anywhere on `PATH` , as well as in the usual install locations and the common version-manager directories.

<!-- rhsa:begin (generated by packaging/rhsa/rhsa.py from Red Hat's advisory list: edit placement.json or the data, not this block) -->
## Red Hat advisories

Red Hat's advisory list (security advisories released 2025-12-01 to 2026-12-24) names the CVEs below. A Red Hat build is judged by its RPM release, not by the upstream version number, because Red Hat backports fixes: the advisory names the release that fixes it. A CVE with no advisory in the list has none for that period, which is not the same as not affected. The current state is on [Red Hat's CVE database](https://access.redhat.com/security/security-updates/#/cve).

| Advisory | Released | Severity | Package and stream | CVEs on this page |
|---|---|---|---|---|
| [RHSA-2026:87702](https://access.redhat.com/errata/RHSA-2026:87702) | 2026-10-22 | Important | `nodejs22-22.23.4-2.3.2.3.hum1` (Hummingbird) | CVE-2026-105482, CVE-2026-105483 |
| [RHSA-2026:87703](https://access.redhat.com/errata/RHSA-2026:87703) | 2026-10-22 | Important | `nodejs26-26.12.1-0.1.hum1` (Hummingbird) | CVE-2026-105482, CVE-2026-105483 |
| [RHSA-2026:89206](https://access.redhat.com/errata/RHSA-2026:89206) | 2026-10-25 | Important | `nodejs24-24.22.1-3.hum1` (Hummingbird) | CVE-2026-105483 |
| [RHSA-2026:92376](https://access.redhat.com/errata/RHSA-2026:92376) | 2026-10-29 | Important | `nodejs-24.22.1-1.module+el8.10.0+25218+d9e131cb` (RHEL 8.10); `nodejs-nodemon-3.1.14-2.module+el8.10.0+24711+b610b202` (RHEL 8.10); `nodejs-packaging-2021.06-6.module+el8.10.0+24711+b610b202` (RHEL 8.10) | CVE-2026-105481, CVE-2026-105482, CVE-2026-105483, CVE-2026-106069, CVE-2026-106071, CVE-2026-106072, CVE-2026-106073, CVE-2026-106074 |
| [RHSA-2026:92378](https://access.redhat.com/errata/RHSA-2026:92378) | 2026-10-29 | Important | `nodejs-24.22.1-3.module+el9.8.0+25216+afa2a4a4` (RHEL 9.8); `nodejs-nodemon-3.1.14-3.module+el9.8.0+24708+e71d2e1d` (RHEL 9.8); `nodejs-packaging-2021.06-6.module+el9.8.0+24708+e71d2e1d` (RHEL 9.8) | CVE-2026-105481, CVE-2026-105482, CVE-2026-105483, CVE-2026-106069, CVE-2026-106071, CVE-2026-106072, CVE-2026-106073, CVE-2026-106074 |
| [RHSA-2026:96088](https://access.redhat.com/errata/RHSA-2026:96088) | 2026-11-09 | Important | `nodejs24-24.22.1-3.el10_2` (RHEL 10.2) | CVE-2026-105482, CVE-2026-105483, CVE-2026-106069 |
| [RHSA-2026:96094](https://access.redhat.com/errata/RHSA-2026:96094) | 2026-11-09 | Important | `nodejs22-22.23.4-1.el10_2` (RHEL 10.2) | CVE-2026-105482, CVE-2026-106069 |
| [RHSA-2026:96234](https://access.redhat.com/errata/RHSA-2026:96234) | 2026-11-09 | Important | `nodejs-22.23.4-2.module+el9.8.0+25286+62e50b69` (RHEL 9.8); `nodejs-nodemon-3.1.14-3.module+el9.8.0+25286+62e50b69` (RHEL 9.8); `nodejs-packaging-2021.06-6.module+el9.8.0+24709+804d6b5b` (RHEL 9.8) | CVE-2026-105482, CVE-2026-106069 |
| [RHSA-2026:98113](https://access.redhat.com/errata/RHSA-2026:98113) | 2026-11-11 | Important | `nodejs-22.23.4-2.module+el8.10.0+25285+c731a801` (RHEL 8.10); `nodejs-nodemon-3.1.14-3.module+el8.10.0+25285+c731a801` (RHEL 8.10); `nodejs-packaging-2021.06-6.module+el8.10.0+24710+c2e9b41f` (RHEL 8.10) | CVE-2026-105482, CVE-2026-106069 |
| [RHSA-2026:98522](https://access.redhat.com/errata/RHSA-2026:98522) | 2026-11-11 | Important | `nodejs-26.12.1-2.module+el9.9.0+25297+fc0af076` (RHEL 9.9); `nodejs-nodemon-3.1.14-2.module+el9.9.0+25283+460aabd3` (RHEL 9.9); `nodejs-packaging-2021.06-6.module+el9.9.0+24923+ac50c00f` (RHEL 9.9) | CVE-2026-105482, CVE-2026-105483, CVE-2026-106069 |
| [RHSA-2026:98619](https://access.redhat.com/errata/RHSA-2026:98619) | 2026-11-11 | Important | `nodejs26-26.12.1-3.el10_3` (RHEL 10.3) | CVE-2026-105482, CVE-2026-105483, CVE-2026-106069 |
| [RHSA-2026:101197](https://access.redhat.com/errata/RHSA-2026:101197) | 2026-11-21 | Important | `nodejs22-22.23.5-2.4.hum1` (Hummingbird) | CVE-2026-106069 |
| [RHSA-2026:102180](https://access.redhat.com/errata/RHSA-2026:102180) | 2026-11-23 | Important | `nodejs22-22.23.4-2.el10_0` (RHEL 10.0) | CVE-2026-105482, CVE-2026-106069 |
| [RHSA-2026:106937](https://access.redhat.com/errata/RHSA-2026:106937) | 2026-12-02 | Important | `nodejs26-26.14.0-0.1.hum1` (Hummingbird) | CVE-2026-106069 |
| [RHSA-2026:107175](https://access.redhat.com/errata/RHSA-2026:107175) | 2026-12-02 | Important | `nodejs24-24.23.0-0.2.hum1` (Hummingbird) | CVE-2026-105482, CVE-2026-106069 |
| [RHSA-2026:115437](https://access.redhat.com/errata/RHSA-2026:115437) | 2026-12-15 | Important | `nodejs-22.23.5-1.module+el9.6.0+25530+47f8f20a` (RHEL 9.6); `nodejs-nodemon-3.1.14-3.module+el9.6.0+25530+47f8f20a` (RHEL 9.6); `nodejs-packaging-2021.06-4.module+el9.6.0+23473+45664c2d` (RHEL 9.6) | CVE-2026-105482, CVE-2026-106069 |
| [RHSA-2026:118747](https://access.redhat.com/errata/RHSA-2026:118747) | 2026-12-18 | Important | `nodejs26-26.15.1-0.1.hum1` (Hummingbird) | CVE-2026-143945 |
| [RHSA-2026:120563](https://access.redhat.com/errata/RHSA-2026:120563) | 2026-12-21 | Important | `nodejs26-26.15.1-1.el10_3` (RHEL 10.3) | CVE-2026-143945 |
| [RHSA-2026:121964](https://access.redhat.com/errata/RHSA-2026:121964) | 2026-12-22 | Important | `nodejs-26.15.1-2.module+el8.10.0+25664+febabb00` (RHEL 8.10); `nodejs-nodemon-3.1.14-1.module+el8.10.0+25284+1af1431f` (RHEL 8.10); `nodejs-packaging-2021.06-6.module+el8.10.0+24938+e5420dc3` (RHEL 8.10) | CVE-2026-143945 |
| [RHSA-2026:121963](https://access.redhat.com/errata/RHSA-2026:121963) | 2026-12-23 | Important | `nodejs-26.15.1-2.module+el9.9.0+25661+8685f9e9` (RHEL 9.9); `nodejs-nodemon-3.1.14-2.module+el9.9.0+25283+460aabd3` (RHEL 9.9); `nodejs-packaging-2021.06-6.module+el9.9.0+24923+ac50c00f` (RHEL 9.9) | CVE-2026-143945 |

[CVE-2026-111497](https://access.redhat.com/security/cve/CVE-2026-111497): 109 advisories, listed in the [Red Hat advisories section of the Brotli README](../../system/brotli/README.md#red-hat-advisories).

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
