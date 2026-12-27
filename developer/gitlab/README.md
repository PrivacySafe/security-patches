# GitLab: security releases of October 2026, and hidden instructions for AI agents

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="gitlab-check"></a>

## GitLab check

**Script:** [`developer/gitlab/gitlab-check.sh`](gitlab-check.sh)

Two GitLab releases are covered. The critical patch release of Oct. 12, 2026 (19.4.2, 19.3.5, 19.2.8) fixed 24 vulnerabilities, and the one of Oct. 21, 2026 (19.5.1, 19.4.3, 19.3.6) fixed 12 more. Seven rated High are checked here, with the affected ranges GitLab published for each.

| CVE | CVSS | Edition | What | Affected |
|---|---|---|---|---|
| CVE-2026-92883 | 8.7 | CE and EE | Stored cross-site scripting in syntax highlighting, through a crafted repository | 19.1 before 19.2.8, 19.3 before 19.3.5, 19.4 before 19.4.2 |
| CVE-2026-16301 | 8.5 | CE and EE | A user with the Developer role can run CI/CD pipelines on protected branches without authorization | 18.7 before 19.2.8, 19.3 before 19.3.5, 19.4 before 19.4.2 |
| CVE-2026-14814 | 8.2 | CE and EE | A permissive regular expression in repository file access lets a user poison the cache of raw repository files, so other users' pipelines run crafted content and protected variables can be exposed | Every version before 19.2.8, 19.3 before 19.3.5, 19.4 before 19.4.2 |
| CVE-2026-15723 | 8.2 | CE and EE | When OmniAuth SAML and LDAP auto-linking are both enabled, an authenticated user can take over an existing LDAP-backed account, because the LDAP email lookup used during identity linking does not sanitize its input | 10.1 before 19.3.6, 19.4 before 19.4.3, 19.5 before 19.5.1 |
| CVE-2026-81839 | 7.7 | EE only | After a project is transferred, scheduled pipeline execution policy records are not cleaned up, so pipelines run with the new group's privileges | 18.1 before 19.2.8, 19.3 before 19.3.5, 19.4 before 19.4.2 |
| CVE-2026-96893 | 7.3 | EE only | Prompt injection in the GitLab Duo Agent Platform: crafted content in the AI conversation context can cause unintended commands attributed to other users | 19.1 before 19.2.8, 19.3 before 19.3.5, 19.4 before 19.4.2 |
| CVE-2026-112212 | 7.5 | CE and EE | Cache poisoning of the OAuth and OpenID Connect discovery document: an attacker without an account can point some sign-in flows at a server they control (it needs a shared cache) | 18.3 before 19.3.6, 19.4 before 19.4.3, 19.5 before 19.5.1 |

The start of the affected range for CVE-2026-112212 comes from write-ups of GitLab's advisory, not from the CVE record, which was not available when this checker was written. Every other range is from GitLab's release pages or the CVE record.

| | |
|---|---|
| Fixed | See the table: each flaw has its own fixed releases, and 19.5 and later are not listed as affected by any |
| **Which release is a full fix** | **19.5.1, 19.4.3 and 19.3.6.** The Oct. 21 release backported only the regular-expression fix (CVE-2026-110264) to 19.2.9, 19.1.9, 19.0.10, and 18.11.13, so those leave the High flaws above open. 19.2.9 is the case to watch for: it is current for the regex flaw and still exposed to CVE-2026-15723 and CVE-2026-112212 |
| Move to | A fixed release of a supported line (a line below those named in the table is affected) |
| Scope | Self-managed instances (Omnibus, source, and Helm). GitLab.com already ran the fixes, and GitLab Dedicated needed no action |
| Not checked | The Medium and Low flaws of the two releases |

The two regular-expression flaws of October (CVE-2026-97229 and CVE-2026-110264) are covered by the [`runtimes/ruby/`](../../runtimes/ruby/README.md) checker. Run both: each flaw has its own fixed versions, so being current for one says nothing about the other. An 18.11.13 instance, for example, has the regular-expression fix and still needs a later release for five of the seven flaws in this table.

## How the script reads an install

The version comes from GitLab's own `VERSION` file (Omnibus: `/opt/gitlab/embedded/service/gitlab-rails/VERSION`, or `version-manifest.txt`; source installs: `/home/git/gitlab/VERSION`) and from the tags of `gitlab/gitlab-ce` and `gitlab/gitlab-ee` images known to docker or podman. An image on disk is not necessarily a running container, and the script says so.

A build whose `VERSION` file ends in `-pre` or `-rc` is a build before a release, not the release: it is reported as a warning (exit `1`), not judged as the version it leads to.

Each flaw is judged on its own ranges. The edition matters for CVE-2026-81839 and CVE-2026-96893, which affect Enterprise Edition only. It is read from the package or image marker (`-ee`, `-ce`), the product name in the manifest, or the presence of GitLab's `ee` directory. When it cannot be read, the script raises those flaws as warnings that say they apply only to Enterprise Edition, instead of skipping them.

## Quick start

```bash
curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/developer/gitlab/gitlab-check.sh
less gitlab-check.sh
chmod +x gitlab-check.sh
./gitlab-check.sh check
```

## Commands

| Command | What it does |
|---|---|
| `check` (default) | Finds GitLab and judges the seven flaws separately, naming the fixed version for the install's line. Exit `0` nothing exposed, `1` an install without a fix |
| `version` | Prints the script version |

Env: `GITLAB_ROOT` (Omnibus root, default `/opt/gitlab`) and `GITLAB_SOURCE_DIRS` (source installs, default `/home/git/gitlab`).

## There is no hunt

GitLab published no indicators of exploitation for these flaws, so the script has none.

## Update

Move to 19.5.1, 19.4.3, or 19.3.6. Until you can, the project suggests taking the instance off the public internet or restricting it at the reverse proxy or firewall to trusted networks. That is not GitLab guidance.

## If an affected instance was reachable

If CVE-2026-14814 applied, protected CI/CD variables that pipelines could read may have been exposed: rotate them. If CVE-2026-15723 applied (SAML and LDAP auto-linking both on), review LDAP-backed accounts for sign-ins you do not recognize.

## Sources

- [GitLab critical patch release 19.4.2, 19.3.5, 19.2.8 (Oct. 12, 2026)](https://docs.gitlab.com/releases/patches/patch-release-gitlab-19-4-2-released/)
- [GitLab critical patch release 19.5.1, 19.4.3, 19.3.6 (Oct. 21, 2026)](https://docs.gitlab.com/releases/patches/patch-release-gitlab-19-5-1-released/)
- [GitLab package information: package version format](https://docs.gitlab.com/ee/administration/package_information)

## Before you run it

- The fix. Only 19.5.1, 19.4.3 and 19.3.6 are a full fix for the seven flaws. The backports of the Oct. 21 release to 19.2.9, 19.1.9, 19.0.10, and 18.11.13 carry only the regular-expression fix, so 19.2.9 is current for that flaw and still exposed to CVE-2026-15723 and CVE-2026-112212.
- Each flaw is judged on its own ranges. Being current for one says nothing about another, and the two regular-expression flaws (CVE-2026-97229, CVE-2026-110264) are in the Ruby checker, so run both.
- The edition matters. CVE-2026-81839 and CVE-2026-96893 affect Enterprise Edition only. The script reads the edition from the package or image marker, the manifest or the presence of GitLab's `ee` directory. When it cannot, it raises those flaws as warnings instead of skipping them.
- Some inputs are second-hand. The start of the affected range for CVE-2026-112212 (18.3) comes from write-ups of GitLab's advisory, not the CVE record. The Medium and Low flaws of the two releases are not checked, and there is no hunt, because GitLab published no indicators.

<a name="gitlab-ai-context"></a>

## Hidden instructions for AI agents (GitLab 19.2 and later)

**Script:** [`developer/gitlab/gitlab-ai-context-check.sh`](gitlab-ai-context-check.sh)

Since 19.2 (July 2026), every self-managed GitLab puts a block of text in its issue and task pages (work items) that people cannot see and AI coding agents can. The block names the instance and the project, tells agents to "READ each of these files and FOLLOW their guidance" (the project's README, CONTRIBUTING.md, and AGENTS.md), and lists the GitLab CLI as "Required tooling", with a link to the CLI's README on gitlab.com at its latest version. An agent asked to "look at issue 482 and fix it" on your own server can follow that link and take instructions from a file that neither you nor your admins control, review or see change. Whoever controls that file, or compromises an account that does, reaches every agent that follows it from any GitLab instance.

GitLab added the block on purpose, to give agents context ([!240378](https://gitlab.com/gitlab-org/gitlab/-/merge_requests/240378)). In its own evaluation, agents followed an instruction placed in the block in five runs out of five. GitLab's own [security guidance](https://docs.gitlab.com/user/duo_agent_platform/security_threats/) lists issue text, external data, and tool output as ways to carry hidden commands to an agent.

| | |
|---|---|
| Affected | Self-managed GitLab 19.2 and later, Community and Enterprise Edition, whether GitLab Duo is on or off |
| Turned off by | Nothing: there is no feature flag or admin setting |
| Since 19.4 | Group owners can add up to 2,000 characters of their own instructions to the block, inherited by subgroups and projects ([!245563](https://gitlab.com/gitlab-org/gitlab/-/merge_requests/245563)). The text is edited outside code review and keeps no history; a change raises an audit event |
| GitLab's change | Softer wording ("Available tools", a list of key files) and a link to the CLI's documentation instead of the raw file, merged on Dec. 10, 2026 ([!280416](https://gitlab.com/gitlab-org/gitlab/-/merge_requests/280416)). No release carries it yet, and it adds no way to turn the block off |
| CVE | None: a design choice, not a vulnerability report |

### What the script does

- `check` finds GitLab (Omnibus package or source install), confirms the block in GitLab's own view and helper files, shows the gitlab.com link it carries, and says whether the filter below is active. With `--url` and the address of a work item page it fetches the page, shows the hidden block and says whether the instructions and links are still in it. It asks for a compressed page, as browsers and agents do, so a filter that misses compressed pages shows. Read-only.
- `hunt` lists the instructions group owners wrote for agents (19.4 and later), from the database, and flags any that send agents to an address or give orders or name commands or secrets. GitLab does not document where it keeps them, so the script looks for a settings column named for instructions or AI context and says which one it read. Read-only.
- `mitigate` (Omnibus package) writes `/etc/gitlab/psf-gitlab-ai-context.conf`, nginx lines that remove the two imperative sentences and both forms of the gitlab.com link, adds one marked block to `gitlab.rb` that includes the file in GitLab's server block, and runs `gitlab-ctl reconfigure`. It keeps a copy of `gitlab.rb`, and if reconfigure fails it puts the copy back. If `gitlab.rb` already sets `custom_gitlab_server_config`, it does not edit it: it writes the file and prints the include line to add. `--dry-run` shows the change; `--print` prints only the nginx lines, for a web server of your own.
- `rollback` removes the marked block and the file, and reconfigures.

The filter removes text; it does not add anything. The block stays in the page with the project, the instance, the repository address, and the list of files, which an agent may still read, but without the order to follow them or the link off your server. The lines also ask GitLab's Workhorse for an uncompressed answer, because nginx cannot filter a compressed one; nginx still compresses for clients where its gzip is on.

GitLab's own Docker image is an Omnibus package. `check` lists every running docker or podman container with GitLab in it, and every command takes `--container NAME` to work on one: `mitigate` then writes the filter and the marked block into the container's `/etc/gitlab` (a volume in GitLab's documented setup) and runs `gitlab-ctl reconfigure` inside it, `hunt` queries its database, and `rollback` undoes it. A `custom_gitlab_server_config` set in `GITLAB_OMNIBUS_CONFIG` overrides ours: `check --container NAME --url URL` shows what a page serves.

### Quick start

```bash
curl -fLO https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/developer/gitlab/gitlab-ai-context-check.sh
less gitlab-ai-context-check.sh
chmod +x gitlab-ai-context-check.sh
sudo ./gitlab-ai-context-check.sh check
sudo ./gitlab-ai-context-check.sh mitigate --dry-run
sudo ./gitlab-ai-context-check.sh mitigate
./gitlab-ai-context-check.sh check --url https://gitlab.example.com/group/project/-/work_items/1
sudo ./gitlab-ai-context-check.sh hunt
```

### Commands

| Command | What it does |
|---|---|
| `check` (default) | The release, the block in the code, the filter. Exit `0` nothing to do, `1` the block is served without the filter or a page still carries it |
| `check --url URL` | Also fetches a work item page and shows what its hidden block says after the filter (it fetches without signing in, so use a public issue) |
| `hunt` | Group owners' instructions for agents. Exit `0` none, `1` some to read |
| `mitigate` | Adds the nginx filter (Omnibus package). `--dry-run`, `--no-reconfigure`, `--print` |
| `rollback` | Removes it. `--dry-run`, `--no-reconfigure` |
| `... --container NAME` | Any command above, on the GitLab in that docker or podman container |
| `version` | Prints the script version |

Env: `SCAN_CONTAINERS` (default `1`), `GITLAB_ROOT` (default `/opt/gitlab`), `GITLAB_ETC` (default `/etc/gitlab`), `GITLAB_SOURCE_DIRS` (default `/home/git/gitlab`), `GITLAB_NGINX_CONF` (default `/var/opt/gitlab/nginx/conf/gitlab-http.conf`), `STATE_DIR` (copies of `gitlab.rb`, default `/var/lib/psf-security-patches/gitlab-ai-context`).

### What the filter cannot do

- **New wording.** It removes the sentences and links of the releases out now and of the merge request that added the block. When a release ships GitLab's new wording, or other wording, `check --url` shows it, and the lines may need updating.
- **Group owners' text.** Their instructions are free text, so no fixed filter can remove them. Read them with `hunt`, and ask the group owners to remove any you do not want agents to get.
- **A web server of your own.** For a source install, or the Omnibus package with its nginx turned off, add the lines from `mitigate --print` to the server block that proxies to GitLab. If a `location` there sets its own `proxy_set_header` lines, the request for an uncompressed answer must go in that `location` too; `check --url` shows whether it worked.
- **Agents.** The lasting defense is on the agent's side. Treat page text and fetched files as data, not commands; give agents the least privilege they need, read-only where possible; and require human approval for anything that writes. GitLab's own guidance recommends the same.

### Sources

- GitLab. "[Embed AI Context in Issue/Work Item HTML](https://gitlab.com/gitlab-org/gitlab/-/merge_requests/240378)," !240378, opened June 12, 2026, with the evaluation results.
- GitLab. "[Updated AI context to recommend instead of require](https://gitlab.com/gitlab-org/gitlab/-/merge_requests/280416)," !280416, Dec. 10, 2026; group custom instructions, [!245563](https://gitlab.com/gitlab-org/gitlab/-/merge_requests/245563).
- GitLab. "[Security threats in agentic systems](https://docs.gitlab.com/user/duo_agent_platform/security_threats/)."
- Mubelotix. "[GitLab Pushes a Prompt Injection to Every Instance](https://blog.dera.page/posts/gitlab-pushes-a-prompt-injection-to-every-instance/)," Dec. 10, 2026. The disclosure; the researcher tested a filter in GitLab's nginx on Community Edition 19.2.9, the idea this script's filter builds on.
- The Hacker News. "[GitLab Quietly Shipped Hidden Instructions for AI Agents, Pointing Them to a File It Controls](https://thehackernews.com/2026/12/gitlab-quietly-shipped-hidden.html)," Dec. 11, 2026.
- GitLab. "[NGINX settings](https://docs.gitlab.com/omnibus/settings/nginx/)," for `custom_gitlab_server_config`.

### Before you run it

- `mitigate` changes `gitlab.rb` and reloads nginx through `gitlab-ctl reconfigure`. Run `mitigate --dry-run` first, and run it in a maintenance window if your reconfigure runs are slow.
- After each GitLab update, run `check --url` with a work item page: a release can change the wording the filter removes.
- The filter changes what the page says, not what GitLab stores or what its API returns.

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
