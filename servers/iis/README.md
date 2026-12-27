# NemesIIS, iis2bleed and CVE-2026-105519: checks, hunts and interim mitigations for IIS

Part of the [PrivacySafe Security Patches](../../README.md) collection.

<a name="iis-path-bypass"></a>

## IIS path equivalence (out-of-band update of Dec. 10, 2026)

**Script:** [`servers/iis/iis-path-bypass-check.ps1`](iis-path-bypass-check.ps1) (PowerShell)

A request whose path IIS treats as the same as another (CWE-41, path equivalence) bypasses an application's access restrictions without authentication. Microsoft says that, depending on the application, it exposes information, reaches protected functions, stops the service or runs code. It was disclosed publicly and is exploited, so Microsoft shipped the update on Dec. 10, 2026, two days after its monthly updates. Microsoft's post points to NemesIIS and says attackers use stolen ASP.NET machine keys to keep access after updating.

| | |
|---|---|
| CVE | CVE-2026-105519 (IIS security feature bypass), CVSS 8.1 |
| Affected | Every supported Windows and Windows Server with IIS, Windows Server 2016 included |
| Fixed | The out-of-band update of Dec. 10, 2026. Fixed builds: Windows Server 2016 and Windows 10 1607 14393.9784; Server 2019 17763.9625; Server 2022 20348.6019; Server 2025 26100.34034; Windows 10 21H2 and 22H2 19044.7943 and 19045.7943; Windows 11 24H2, 25H2 and 26H2 26100.10251, 26200.10251 and 26300.10251; 26H1 28000.3782 |
| Exploited | Yes; on CISA's KEV list |
| Workaround | None for IIS itself. Microsoft has a custom WAF rule only for sites behind Azure Front Door. Microsoft Defender detects the exploit as `Exploit:Win32/IISMemLeak.BT` |

### Quick start

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/servers/iis/iis-path-bypass-check.ps1 -OutFile iis-path-bypass-check.ps1
notepad iis-path-bypass-check.ps1
powershell -ExecutionPolicy Bypass -File .\iis-path-bypass-check.ps1 check
powershell -ExecutionPolicy Bypass -File .\iis-path-bypass-check.ps1 hunt -Days 30
```

### Commands

| Command | What it does |
|---|---|
| `check` (default) | Whether IIS is installed; the Windows build and update revision, compared with the fixed build for that build, server and client distinguished (build 26100 is both Windows Server 2025 and Windows 11 24H2, serviced separately); and, because Microsoft asks for both, whether the December 2026 .NET Framework update is in (`System.Web.dll` at NemesIIS's fixed builds). Changes nothing. Exits `0` if updated or no IIS, `1` if exposed or something needs a look, `2` if something could not be read |
| `hunt` | Reads the last `-Days` days (default 30): Microsoft Defender's detections of the exploit and of web shells; script, configuration, and program files written into the sites' folders; shells and tools started by `w3wp.exe`, and command lines that search for machine keys (`machineKey`, `AutoGenKeys`), from Security 4688 or Sysmon. Changes nothing. The flaw's request pattern is not public, so `hunt` has no log signature for it; `nemesiis-check.ps1 hunt` reads the IIS logs for NemesIIS |
| `version` | Prints the script version |

There is no `mitigate`: there is nothing to apply on the server short of the update.

### If `hunt` finds signs of a break-in

Keep the evidence, take the server off the network, and treat it as compromised. After rebuilding, give every ASP.NET application on it a new machine key: Microsoft says rotating keys does not remove an attacker or replace the update, but a stolen key keeps working until it is changed.

### Sources

- Microsoft MSRC: [CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519), and its post on the out-of-band update of Dec. 10, 2026; the [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-105519) with the fixed builds
- CISA: [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

Status current on Dec. 10, 2026.

<a name="nemesiis"></a>

## NemesIIS (.NET Framework, ASP.NET runtime compilation on IIS)

**Script:** [`servers/iis/nemesiis-check.ps1`](nemesiis-check.ps1) (PowerShell)

One request with crafted characters in its URL path runs code as the IIS worker process (`w3wp.exe`) on IIS with classic ASP.NET (.NET Framework), without authentication. Microsoft says the characters, "such as encoded quotation marks or line separators", break out of compiler directives in the source code ASP.NET generates and compiles. Searchlight Cyber confirmed it on a fresh Windows installation with IIS and ASP.NET turned on and the default website unchanged, so no custom site is needed. Adam Kues of Searchlight Cyber found it with help from OpenAI's models; they reported it on Dec. 2, 2026, and Microsoft released the fix six days later.

| | |
|---|---|
| CVE | CVE-2026-142748 (.NET Framework remote code execution) |
| Severity | 9.8, Critical |
| Affected | ASP.NET (Web Forms, MVC, Web Pages) on .NET Framework 3.5 and 4.6.2 to 4.8.1, on IIS; Searchlight Cyber says Windows Server 2012 to 2025. ASP.NET Core and .NET 5 and later are not affected. Microsoft says any third-party application using the same compilation pipeline can be affected |
| Fixed | Microsoft's .NET Framework security updates of Dec. 8, 2026. Fixed builds: 4.8.1 at 4.8.9366.0 (4.8.10011.0 on Windows 11 26H2); 4.8 at 4.8.4813.0; 4.6.2 to 4.7.2 at 4.7.4152.0; 3.5 at 2.0.50727.9192 (.8990 or .9077 in some bundles). No update is listed for Windows Server 2012 or 2012 R2 |
| Exploited | Yes. Public exploit code came out on Dec. 9, 2026 (VulnCheck published some). Rapid7 and Palo Alto Networks' Unit 42 saw attacks: attackers searched servers for ASP.NET machine keys and in some cases installed remote-access tools, Cobalt Strike (Rapid7) and TDGate (Unit 42). CISA added it to its Known Exploited Vulnerabilities list on Dec. 9, with a deadline of Dec. 12. Microsoft's advisory still said "Exploited: No" on Dec. 10 |

Exchange and SharePoint servers run the same ASP.NET code, so the update applies to them too.

## Quick start

1. Download the script and read it.

   ```powershell
   Invoke-WebRequest https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/servers/iis/nemesiis-check.ps1 -OutFile nemesiis-check.ps1
   notepad nemesiis-check.ps1
   ```

2. Check, from PowerShell opened with **Run as Administrator**. This changes nothing.

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\nemesiis-check.ps1 check
   ```

3. Install the December 2026 .NET Framework security update for your Windows version (the KB Microsoft lists in the advisory), and restart. Do it on internet-facing servers first.

4. If you cannot install it today, add the interim rules, and put the sites behind a WAF rule for this flaw:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\nemesiis-check.ps1 mitigate -DryRun
   powershell -ExecutionPolicy Bypass -File .\nemesiis-check.ps1 mitigate
   ```

5. Look for attempts:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\nemesiis-check.ps1 hunt -Days 30
   ```

## Commands

| Command | What it does |
|---|---|
| `check` (default) | The .NET Framework 4.x release (from the registry) and the file version of `System.Web.dll`, compared with the fixed build for that release; the 2.0 `System.Web.dll` where an application pool runs .NET 2.0/3.5; Windows Server 2012 and 2012 R2, which have no listed update. Reads `applicationHost.config` for whether IIS loads ASP.NET (the `ManagedEngine` modules or an `aspnet_isapi` handler) and lists each application with its pool and .NET version. For .NET 4 applications it reads `targetFramework` in `web.config` and any `UseLegacyPathHandling` switch, and says whether legacy path handling is on, and lists the applications that write their own machine key in `web.config`. Says when Exchange or SharePoint runs on the server, and how many of the interim rules are in place. Changes nothing. Exits `0` if the fix is in or IIS runs no ASP.NET, `1` if exposed or something needs a look, `2` if something could not be read |
| `hunt` | Looks back `-Days` days (default 30) for attempts and for signs of a break-in. In the IIS W3C logs: the breakout characters (curly and fullwidth quotation marks, U+2028 and U+2029, raw, UTF-8 percent-encoded or `%u` encoded, and the shape Microsoft's WAF rules block), the built-in `aspnet_webadmin` pages under `C:\Windows\WinSxS` the exploit compiles, path segments of three dots or more, and the cookieless token `(X(...))` with `..?` or `\..\`; every match is reported whatever answer was logged, since Unit 42 saw attacks succeed with a logged 500. In `Temporary ASP.NET Files`: generated source with a breakout character or the WinSxS target in an `#ExternalSource` line, a page the exploit compiled. Files named `o_` and six characters `.txt` in `C:\Windows\Temp`, which Rapid7 lists. ASP.NET's error "Cannot use a leading .. to exit above the top directory" in the Application log. From process creation events (Security 4688, or Sysmon): `vbc.exe` and shells started by `w3wp.exe`, and command lines with `NEMESIIS`, a search for `machineKey`, a query of `AutoGenKeys`, or a `certutil` download. Connections to the Cobalt Strike server Rapid7 lists (`38.33.137[.]165`), now and in the Windows Firewall log. Changes nothing. Exits `0` if nothing is found, `1` for leads, `2` if no log could be read |
| `mitigate` | Adds request filtering rules (`denyUrlSequences`) to `applicationHost.config` that refuse URL paths holding a quotation mark or a line break of the kinds the WAF rules look for, raw and encoded, a path segment of three dots or more, or `aspnet_webadmin`. `-BlockPercentU` also sets HTTP.sys `PercentUAllowed` to `0`, so `%uNNNN` encoding is refused once the HTTP service restarts. The file is copied to a dated folder under `%ProgramData%\PrivacySafe\nemesiis` first, read back after the change, and restored if a rule is missing. `-DryRun` shows the plan. Needs Administrator |
| `rollback` | Takes out exactly the rules the last `mitigate` added, and puts `PercentUAllowed` back, leaving every other change to the file alone. `-DryRun` shows what it would do |
| `version` | Prints the script version |

## What `mitigate` does, and what it does not

The rules are an interim measure written for this collection. Microsoft published WAF rules for Azure Front Door and Application Gateway; it has published nothing for IIS itself. Microsoft's rules look for an opening quotation mark (ASCII, Windows-1252, the curly quotes U+201C and U+201D, the fullwidth U+FF02, or `%u` encoded), a comma, digits, an optional suffix, a closing parenthesis and a line terminator (NUL, CR, LF, NEL, U+2028, U+2029). Every one of their patterns starts with the quotation mark, so the rules here refuse the quotation marks and the line terminators in the URL path, raw and percent-encoded. `%93` and `%94` are not refused, because they are also the last byte of ordinary UTF-8 characters such as the en dash. Searchlight Cyber's description adds two more markers that no site serves: the exploit compiles a built-in page under `C:\Windows\WinSxS` (`aspnet_webadmin`), reached with path segments of three dots or more, which legacy path handling turns into `..`. The rules refuse both.

- They do not replace the update, and they do not fix third-party applications that ship their own compilation pipeline.
- A legitimate URL path rarely holds a quotation mark or a line break, but test the rules on a staging server first. After adding them, look in the IIS logs for `404` with substatus `5` (denied by sequence) to see what they refuse.
- `targetFramework` is not changed. watchTowr says legacy path handling is "currently believed to be a requirement for exploitation", and Akamai's interim advice is to make applications target .NET Framework 4.6.2 or later where they are compatible, which turns it off. Changing `targetFramework` changes other runtime behavior, so test it first; `check` shows which applications still have legacy path handling on.
- A WAF only covers traffic that goes through it: Akamai's rule 3000993, Cloudflare's rule, or Microsoft's Azure WAF custom rules.

## The CLR loaders

Later reports describe the tools attackers loaded into `w3wp.exe` after a successful request, and `hunt` looks for all of them (since version 1.2.0):

| Indicator | What it is |
|---|---|
| `domaincheck.dll` (9,728 bytes, SHA-256 starting `c93e219ae1dc2fa4`) | Sent in a request body and loaded with `Reflection.Assembly.Load(Request.BinaryRead(9728))`; it answers `ADCOMPUTE\|domain=...` with the server's domain |
| `E_property.dll` | Prints `NEMESIIS-CLR-OK` to show the loader works |
| `E_stager.dll` | Reads the `X-U` request header and the `NEM_URL` environment variable, and marks its AppDomain with `nem.started` |
| `IIS.Framework.exe` (about 2.02 MB) | A program dropped on the server |
| 85[.]155[.]15[.]77 and 54[.]205[.]245[.]175 | Attacker addresses, with Rapid7's 38[.]33[.]137[.]165 |

`hunt` searches the sites' folders, `Windows\Temp`, `ProgramData`, the .NET folder, and `Users\Public` for the files by name and by hash, and for pages that load an assembly from the request body; checks whether a `w3wp.exe` has one of the DLLs loaded or `IIS.Framework.exe` runs; checks for `NEM_URL`; and looks for the addresses in the IIS logs, the Windows Firewall log, and live connections. An assembly loaded from a request body never touches the disk, so a clean file search does not clear a server that matched in the logs or the process events.

## If `hunt` finds signs of a break-in

- Keep the evidence first: the IIS logs, `Temporary ASP.NET Files`, the Application, Security, and Sysmon logs. Then take the server off the network and treat it as compromised. Installing the update does not remove an attacker who is already in.
- Give every application on the server a new machine key, and change the secrets in its `web.config` files. Rapid7 says attackers went after machine keys "to establish persistence after a patch"; with a machine key, an attacker can forge ViewState and run code again. Where ASP.NET made the key itself (it keeps it under the `AutoGenKeys` registry key), set a new key in `web.config`, which takes its place.
- Look for what an attacker leaves next: new scheduled tasks, services, accounts, IIS modules and handlers, and web shells in the sites' folders.

## Sources

- Microsoft MSRC: [CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748); the [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-142748) with the affected and fixed builds
- Microsoft Azure Network Security blog: [Addressing CVE-2026-142748: upgrade guidance and Azure WAF mitigations](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359)
- Searchlight Cyber: [NemesIIS](https://www.slcyber.io/research/nemesiis)
- watchTowr: [NemesIIS FAQ](https://watchtowr.com/intelligence/nemesiis-microsoft-iis-cve-2026-142748-faq/)
- Akamai: [Defending against NemesIIS](https://www.akamai.com/blog/security-research/cve-2026-142748-unauthenticated-rce-nemesiis)
- Rapid7: [NemesIIS: critical unauthenticated remote code execution in Microsoft .NET Framework](https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework/); its indicators (the `o_` files, `NEMESIIS` in command lines, the `machineKey`, and `AutoGenKeys` searches, the Cobalt Strike server) as tl;drCVE reports them
- Palo Alto Networks Unit 42: [NemesIIS (CVE-2026-142748)](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/)
- CISA: [Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- tl;drCVE: [NemesIIS (CVE-2026-142748) in plain English](https://tldrcve.com/nemesiis/), updated Dec. 10, 2026

Status current on Dec. 10, 2026.

<a name="iis2bleed"></a>

## iis2bleed (HTTP.sys memory leak over HTTP/2 and HTTP/3)

**Script:** [`servers/iis/iis2bleed-check.ps1`](iis2bleed-check.ps1) (PowerShell)

A crafted HTTP/2 or HTTP/3 request with byte ranges makes HTTP.sys, the Windows kernel driver IIS answers through, send memory past the end of a file: other files IIS has cached, such as a site's `web.config`. No login is needed. The researchers read `web.config` through its 8.3 short name (`WEB~1.CON`), took the machine key from it, forged an ASP.NET ViewState and ran a command on a DNN site in about a second. A request with a small range crashes the server instead (bug check 0x3B). HTTP/1.1 is not affected. Pietro Foroni of HWG Sababa found it and reported it on Nov. 21, 2026, and built the exploit with Daniele Farronato (HWG Sababa) and Alessio Dalla Piazza (Equixly). It is a different bug from NemesIIS, fixed the same day.

| | |
|---|---|
| CVE | CVE-2026-145705 (HTTP.sys information disclosure) |
| Severity | 7.5, Important (Microsoft, "Exploitation Less Likely"); the researchers' route to code execution needs a machine key written in `web.config` |
| Affected | Windows Server 2019, 2022 and 2025; Windows 10 1809, 21H2, and 22H2; Windows 11 24H2, 25H2, 26H1, and 26H2. Windows Server 2016 is not listed. Only when HTTP.sys answers over HTTP/2 or HTTP/3: HTTP/2 is the default for HTTPS sites on IIS 10; HTTP/3 is off on Windows Server 2022 unless it was turned on, and the researchers say to assume it is on in newer versions |
| Fixed | Microsoft's Windows security updates of Dec. 8, 2026. Fixed builds include Windows Server 2019 10.0.17763.9623, Windows Server 2022 10.0.20348.6016, and Windows Server 2025 10.0.26100.34029 |
| Exploited | Yes. Not known on Dec. 9, 2026, when the exploit was shown but not published; CISA added it to its Known Exploited Vulnerabilities list on Dec. 16, 2026, with a deadline of Dec. 19 |

To read `web.config`, the file needs an 8.3 short name and ASP.NET must not handle every request (`runAllManagedModulesForAllRequests` not true). To run code, `web.config` must also hold an explicit `<machineKey>`.

### Quick start

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/PrivacySafe/security-patches/refs/heads/main/servers/iis/iis2bleed-check.ps1 -OutFile iis2bleed-check.ps1
notepad iis2bleed-check.ps1
powershell -ExecutionPolicy Bypass -File .\iis2bleed-check.ps1 check
# if you cannot install the update today: HTTP/2 and HTTP/3 off, then restart
powershell -ExecutionPolicy Bypass -File .\iis2bleed-check.ps1 mitigate -DryRun
powershell -ExecutionPolicy Bypass -File .\iis2bleed-check.ps1 mitigate
powershell -ExecutionPolicy Bypass -File .\iis2bleed-check.ps1 hunt -Days 30
```

From another machine, `curl -so /dev/null -w '%{http_version}\n' --http2 https://your-site/` prints `2` when HTTP/2 is on and `1.1` when it is off. Behind a CDN it tests the CDN, not your server, and it does not test HTTP/3.

### Commands

| Command | What it does |
|---|---|
| `check` (default) | The Windows build and update revision, compared with the fixed builds Microsoft lists (versions whose fixed build is not in the list are marked for a look by hand). `EnableHttp2Tls`, `EnableHttp2Cleartext` and `EnableHttp3` under `HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters`, and the IIS sites with HTTPS. For each site's `web.config`: whether it has an 8.3 short name, whether `runAllManagedModulesForAllRequests` is true, and whether it writes its own machine key; and `NtfsDisable8dot3NameCreation`. Changes nothing. Exits `0` if updated or not reachable, `1` if exposed or something needs a look, `2` if something could not be read |
| `hunt` | Reads the IIS W3C logs of the last `-Days` days (default 30) for requests for 8.3 short names, those for a configuration file's (`WEB~1.CON`) in particular, and for the sign the researchers give: a 404 for a short name followed by a 206 (a range reply) to the same address. Short-name scanners alone cause the 404s; the 206 after them is the sign. Reads the System log for crashes with bug check 0x3B, which a failed attempt leaves. Changes nothing |
| `mitigate` | Sets `EnableHttp2Tls`, `EnableHttp2Cleartext`, and `EnableHttp3` to `0`, the one workaround the researchers say stops both the leak and the crash. It applies to every site and service on the machine, gRPC included, and takes effect at the next restart. `-DenyTilde` also refuses `~` in URLs with IIS request filtering, which closes only the short-name route to `web.config`: the leak of other cached files and the crash remain. The values found are saved under `%ProgramData%\PrivacySafe\iis2bleed` first. `-DryRun` shows the plan. Needs Administrator |
| `rollback` | Puts back the values and takes out the `~` rule the last `mitigate` added. Restart afterwards. `-DryRun` shows what it would do |
| `version` | Prints the script version |

### If a server was exposed

If a server answered over HTTP/2 or HTTP/3 before it was updated, and a `web.config` there has a short name, change the secrets in that file (connection-string passwords, an explicit machine key) once the leak is closed: the update does not make a leaked key useless. Removing short names (`fsutil 8dot3name strip`, after a test run with `/t`) closes that route for the future; it changes no secret.

### Sources

- Microsoft MSRC: [CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705); the [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-145705) with the affected and fixed builds
- The researchers: [iis2bleed.com](https://iis2bleed.com/), with the conditions, the workarounds, and the signs in the logs
- tl;drCVE: [iis2bleed (CVE-2026-145705) in plain English](https://tldrcve.com/iis2bleed/), Dec. 9, 2026

Status current on Dec. 10, 2026.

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
