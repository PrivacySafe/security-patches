<p align="center">
  <a href="https://privacysafe.app"><img src="privacysafe_horizontal_logo_lock_reg_padded.svg" width="600" /></a>
</p>
<h1 align="center">Security Patches</h1>

<h3 align="center">
Security mitigations and auditing tools for the public good.
</h3>

<p align="center">
  <a href="https://privacysafe.foundation"><strong>❤️ Support PrivacySafe Foundation</strong></a>
  &nbsp;|&nbsp;
  <a href="https://privacysafe.app/docs/security-patches/"><strong>📚 Read the Documentation</strong></a>
</p>

This repository contains security mitigations, system-hardening scripts, and auditing tools developed for PrivacySafe and Ivy Cyber infrastructure. PrivacySafe publishes these tools so that others can study, adapt, and use them to protect their own systems, including when upstream security fixes are not yet available.

**129 scripts addressing 303 CVEs, plus 16 checks for threats and readiness work that have no CVE, including indicators for 11 agentic AI attack frameworks.**

[`COVERAGE.json`](COVERAGE.json) lists every script with its commands, the commands that change the system, its CVEs, and its README section, for use in other tools.

**Help and documentation:** [privacysafe.app/docs/security-patches](https://privacysafe.app/docs/security-patches/). Every script names its own page there in its header and in `--help`; read it online: every tool, a CVE index, a glossary and the manual pages in HTML, built from the READMEs in this repository. The packages also install a manual page for every tool (`man psf-<tool>`) and an info manual.

> 💚 If this work is helpful, please consider [supporting PrivacySafe Foundation](https://privacysafe.foundation), a 501(c)(3) nonprofit public charity supporting Free/Libre and Open Source Software (FLOSS), cybersecurity education, and public-interest privacy and security research.

---

## 📦 Available tools

The tools are grouped in six folders. Each tool has its own folder inside one of them, with a README that explains the flaw, the commands and how to undo any change.

### Servers, proxies and network services

In [`servers/`](servers/).

| Patch | Targets | CVEs | Type |
|---|---|---|---|
| [Samba password hash leak](servers/samba/README.md#samba-svcctl-check) | Samba servers and Active Directory domain controllers, every version since 3.4.0 without the December 2026 fix, on GNU/Linux and in containers: anyone who can connect reads server memory, password hashes included; public exploit | CVE-2026-125632, CVE-2026-135113, CVE-2026-151236 | Check (package fix, processes still running old code, anonymous access), log hunt, `restrict anonymous = 2` and optional firewall rules (`mitigate`, `--allow`) and rollback |
| [PaperCut NG/MF targeted attacks](servers/papercut/README.md#papercut-ngmf-check) | PaperCut NG and MF Application Servers, every version until 26.0.8 and 25.0.15 (Dec. 28, 2026), on GNU/Linux and Windows: targeted attacks on internet-facing servers chain flaws PaperCut has not yet named | No CVE yet (Dec. 24, 2026) | Check, hunt for PaperCut's indicators, firewall rules refusing the server's ports from the internet (`mitigate`, nftables, iptables, or Windows Firewall) and rollback |
| [External Secrets Operator token leak](servers/external-secrets/README.md#eso-token-leak-check) | External Secrets Operator on Kubernetes and OpenShift (Red Hat RHSB-2026-022): a user with namespace edit makes the operator send its own token, which is cluster administrator, to their server | CVE-2026-130877 | Cluster check with kubectl or oc, audit log hunt, ValidatingAdmissionPolicies (`mitigate`, `--enforce`) and rollback |
| [Grafana open redirect and XSS](servers/grafana/README.md#grafana-check) | Grafana 8.0 to 12.0 below the +security-01 builds, on GNU/Linux and in containers: a crafted link runs a foreign plugin as the signed-in user; on CISA KEV since Dec. 16, 2026 | CVE-2025-4123 | Check (version, content security policy, anonymous access, Image Renderer), log hunt, content security policy on (`mitigate`) and rollback |
| [PAN-OS SAML signature flaw](servers/paloalto/README.md#panos-saml-check) | PA-Series and VM-Series firewalls and Panorama below the fixed hotfix, with SAML sign-in in use (GlobalProtect, management, Captive Portal, or authentication policy), checked remotely through the XML API: no login needed to knock the firewall offline; exploit attempts reported, on CISA KEV; seven hotfixes expected Dec. 16, 2026 | CVE-2026-0342, CVE-2026-0343 | Remote check of the build, content, and every service that uses a SAML profile; a step-by-step plan; content update and hotfix install (`fix`), no reboot |
| [IIS path equivalence](servers/iis/README.md#iis-path-bypass) | IIS on every supported Windows and Windows Server, 2016 included: a request with an equivalent path bypasses an application's access restrictions, without authentication; exploited, on CISA KEV; out-of-band update Dec. 10, 2026, no workaround | CVE-2026-105519 | Update check (Windows build, server and client distinguished, and the .NET Framework update), hunt for Defender detections, files written into the sites, shells under w3wp and machine-key searches, in PowerShell |
| [iis2bleed](servers/iis/README.md#iis2bleed) | Windows HTTP.sys over HTTP/2 and HTTP/3 (IIS on HTTPS), Windows Server 2019 to 2025, Windows 10 and 11: one request leaks cached files such as web.config, or crashes the server; fixed Dec. 8, 2026; exploited, on CISA KEV since Dec. 16 | CVE-2026-145705 | Update and exposure check (HTTP/2 and HTTP/3, short names, machine keys), log and crash hunt, HTTP/2 and HTTP/3 off (`mitigate`) and rollback, in PowerShell |
| [NemesIIS](servers/iis/README.md#nemesiis) | IIS with classic ASP.NET on .NET Framework 3.5 and 4.6.2 to 4.8.1, Windows Server 2012 to 2025: one request runs code, without authentication, default setups; exploited, on CISA KEV; fixed Dec. 8, 2026, no update listed for 2012 and 2012 R2 | CVE-2026-142748 | Update check; hunt for attempts and break-ins (the CLR loaders and their addresses among them) in the logs, the compile cache, process events, and Rapid7's indicators; interim request filtering rules (`mitigate`) and rollback, in PowerShell |
| [Exchange OWA cross-site scripting](servers/exchange/README.md#exchange-owa-xss) | On-premises Exchange Server SE, 2019 and 2016: a crafted email runs script in Outlook on the web, exploited, no update yet | CVE-2026-145693 | Check that mitigation M2 is applied on every server, EM Service and EOMT (`mitigate`) and rollback, in PowerShell |
| [VMware vCenter directory service](servers/vmware/README.md#vcenter-dirsvc) | vCenter 7.0, 8.0 before U3m, 9.0 before 9.0.2.0200 and 9.1 before 9.1.1.0200, checked remotely from GNU/Linux or on the appliance: administrator session without a password, exploited, CISA KEV | CVE-2026-123890 | Remote version check, hunt, port 2012 allowlist on the appliance (`mitigate`) and rollback |
| [N-central Legacy API and Apache Axis](servers/n-central/README.md#ncentral-legacyapi) | On-premises N-able N-central before 2026.4 HF3 with the Legacy API on, and Apache Axis 1.x anywhere: unauthenticated chain to root, exploited, CISA KEV | CVE-2026-90436 | Remote Legacy API check, Axis inventory, hunt |
| [nginx2root](servers/nginx/README.md#nginx2root) | nginx on GNU/Linux (HTTP/2, HTTP/3, resolver, mail proxy) | CVE-2026-123007, CVE-2026-123633, CVE-2026-123634, CVE-2026-121810, CVE-2026-113425 | Check, config audit, hunt, four workarounds (`mitigate`) and rollback |
| [nginx October 2026](servers/nginx/README.md#nginx-october-2026-check) | nginx and njs on GNU/Linux | CVE-2026-15176, CVE-2026-93479, CVE-2026-97205, CVE-2026-95101, CVE-2026-97629; njs: CVE-2026-101019, CVE-2026-101025 | Check, config audit, hunt, three workarounds (`mitigate`) and rollback |
| [vsftpd FTPS data channel hijack](servers/vsftpd/README.md#vsftpd-ftps-data-channel-hijack) | vsftpd 3.0.5 and older with FTPS enabled on a standalone listener, GNU/Linux | CVE-2026-119568, CVE-2025-14242 (Red Hat family packages) | Check, mitigation, optional hardening, and rollback |
| [Apache Tomcat October 2026](servers/tomcat/README.md#apache-tomcat-october-2026-check) | Apache Tomcat 9.0, 10.1, and 11.0 on GNU/Linux, and every install still open to the trailer smuggling flaw on CISA KEV since Dec. 16, 2026 | CVE-2026-103119, CVE-2026-101356, CVE-2023-45648 | Check, mitigation (`mitigate --ajp\|--http2`) and rollback |
| [HAProxy HTTP/2 PING](servers/haproxy/README.md#haproxy-http2-ping-check) | HAProxy 3.1 to 3.4 on GNU/Linux | CVE-2026-110353 | Check, config audit, vendor workaround (`mitigate`) and rollback |
| [Apache CouchDB](servers/couchdb/README.md#couchdb-check) | Apache CouchDB 3.5.2 and earlier on GNU/Linux | CVE-2026-86471 | Read-only check |
| [ISC BIND 9](servers/bind/README.md#bind-check) | BIND 9 name servers on GNU/Linux (9.18 and older get no upstream fix) | CVE-2026-94300 | Read-only check |
| [rsyslog dynaFile](servers/rsyslog/README.md#rsyslog-dynafile-audit) | rsyslog configurations on GNU/Linux | CVE-2026-92709 | Configuration audit, secure-path fix (`mitigate`) and rollback |
| [Apache Traffic Server](servers/trafficserver/README.md#trafficserver-check) | Traffic Server 8.x to 10.2.0 that loads the experimental magick or tsmemcache plugin (CVSS 10) | CVE-2026-111813, CVE-2026-111811 | Read-only check |
| [Apache Pulsar and Pulsar Manager](servers/pulsar/README.md#pulsar-check) | Pulsar brokers with the MultiRoles authorization provider and an anonymous role, or a proxy role; and any Pulsar Manager (retired) | CVE-2026-105869, CVE-2026-105942, CVE-2026-105944 | Read-only check |
| [Incus](servers/incus/README.md#incus-check) | Incus 6.0 before 6.0.7, 7.0 before 7.0.2 and 7.1 to 7.4: a confined client can write to the host as root | CVE-2026-115375, CVE-2026-115377, CVE-2026-115372 | Read-only check |
| [nginx-ui restricted-directive bypass](servers/nginx-ui/README.md#nginx-ui-check) | nginx-ui below 2.4.1: a logged-in user can bypass the restricted-directive check, which leads to code execution where nginx loads njs, Perl or Lua | CVE-2026-84316, CVE-2026-84317, CVE-2026-84318, CVE-2026-84319 | Read-only check and hunt |
| [Apache mod_rewrite encoded question mark](servers/apache/README.md#apache-rewrite-check) | Apache HTTP Server 2.4.59 and earlier with mod_rewrite and a rule that substitutes captured text, on the host and in containers (distribution backports read from the changelog); on CISA KEV since Dec. 16, 2026 | CVE-2024-38474 | Check, log hunt, Apache rule that refuses `%3F` in the path (`mitigate`) and rollback |
| [Apache mod_http2](servers/apache/README.md#mod-http2) | Apache HTTP Server 2.4.17 to 2.4.71 with mod_http2 loaded and HTTP/2 enabled (h2oodwink also needs reverse lookups of client host names); standalone mod_h2 (archived, no fix) | CVE-2026-137827, CVE-2026-130807, CVE-2026-119618 | Check, hunt, HTTP/2 disable (`mitigate`) and rollback |
| [MySQL client programs](servers/mysql/README.md#client-programs) | MySQL client packages (mysql, mysqldump, mysqlbinlog, and others) through the November 2026 CSPU batch; no fix exists for the 8.0 line | CVE-2026-114952 | Check, and speculative cleartext-plugin hardening (`harden`) with rollback |
| [Puppet Server and OpenVox Server](servers/puppet/README.md#puppet-server-check) | Puppet Server, OpenVox Server, and Puppet Enterprise before the November fixes: any signed agent can run code on the server that signs every certificate; exploited, in KEV | CVE-2026-115731, CVE-2026-115732 | Check and hunt |

### Operating system and libraries

In [`system/`](system/).

| Patch | Targets | CVEs | Type |
|---|---|---|---|
| [Brotli checker](system/brotli/README.md#brotli-checker-quick-start) | libbrotli and the processes using it, plus Node/Bun/Python/Ruby/PHP/Envoy/Istio/cdxgen and containers on GNU/Linux | CVE-2026-111497 (Broccoli2Shell) | Read-only check and audit |
| [libheif HEIF/AVIF Decoder](system/heif/README.md#libheif-heifavif-decoder-check) | libheif, ImageMagick, and Discourse on GNU/Linux | [writeup](https://www.hacktron.ai/blog/hacking-openai); DSA-6417-1 | Check, audit, and ImageMagick coder mitigation |
| [eMudhra CA Compromise](system/pki/README.md#emudhra-intermediate-ca-compromise-mitigation) | System CA store on Debian/Ubuntu/Trisquel and derivatives | [disclosure](https://emudhra.we-have-a-problem.com/); Go: CVE-2026-111943 | Mitigation |
| [eMudhra CA Compromise on macOS](system/pki/README.md#emudhra-on-macos) | macOS system CA bundle `/etc/ssl/cert.pem` and Homebrew `ca-certificates` | [disclosure](https://emudhra.we-have-a-problem.com/#macos-curl); [Apple](https://support.apple.com/en-us/149555) | Check and mitigation |
| [anacron backdoor](system/anacron/README.md#anacron-backdoor-check) | anacron 2.3-46 through 2.3-53 (Debian testing and unstable, Ubuntu 26.10, Kali), on the host and in containers: a hidden job runs a 4,096-byte file from `/tmp` as root | CVE-2026-159651 | Check (version and the backdoor code in the binary), hunt, anacron made non-executable with cron.daily kept running (`mitigate`) and rollback |
| [ExifTool image metadata code execution](system/exiftool/README.md#exiftool-check) | ExifTool 13.20 to 13.67 (packages, bundled copies, containers), GitLab self-managed 18.7.0 to 19.6.3, and `exiftool-vendored` 29.2.0 to 39.5.x, which `npm audit` misses: an uploaded image runs code | CVE-2026-151084 | Check, log and process hunt, GitLab open sign-up off (`mitigate --gitlab-signup`) and rollback |
| [curl HTTP/2 upload and wolfSSL builds](system/curl/README.md#curl-http2-upload-use-after-free-check) | curl and libcurl on GNU/Linux and in containers, including builds against wolfSSL that accept a server with no certificate (fixed in 8.24.0) | CVE-2026-92392, CVE-2026-115528 | Read-only check and audit |
| [pam-mysql](system/pam-mysql/README.md#pam-mysql) | pam-mysql in a login service's PAM stack (sshd by default): accounts with no stored password let in with any password | CVE-2026-124749 | Check (with an optional count of rows with no password) and hunt |
| [Pillow 13.0.0](system/pillow/README.md#pillow-13-security-release-check) | Pillow in Python environments and lock files on GNU/Linux | CVE-2026-96639, CVE-2026-112900 | Read-only check |
| [libexpat billion laughs](system/expat/README.md#libexpat-billion-laughs-check) | libexpat, Python's pyexpat, and programs that embed expat on GNU/Linux | CVE-2026-115506 | Read-only check and embedded-copy scan |
| [Ghostscript Upload2Shell](system/ghostscript/README.md#upload2shell) | Ghostscript before 10.08.0: -dSAFER sandbox escape via a crafted font, reached through ImageMagick, Pillow, WordPress, Roundcube, CUPS and more, by content not file name | CVE-2026-125396 | Check (with a release-candidate trap caveat), hunt, ImageMagick `policy.xml` `mitigate` and rollback |
| [Linux kernel ebtables SNAT](system/linux-kernel/README.md#linux-kernel-check) | The Linux kernel on every distribution: out-of-bounds write in the ebtables SNAT ARP rewrite, exploited in the wild | CVE-2026-53266 | Read-only check |
| [Linux kernel local root quartet](system/linux-kernel/README.md#linux-kernel-lpe-check) | The Linux kernel on every distribution: four local privilege escalations with public exploits (IPsec AH6, TUN/TAP, PPPoE, SCTP), each fixed at a different release per branch | CVE-2026-80844, CVE-2026-81000, CVE-2026-68121, CVE-2026-74469 | Check, opt-in protective measures (`mitigate`) and rollback |
| [Linux kernel IPv4 TCP use-after-free](system/linux-kernel/README.md#linux-kernel-ireq-opt-check) | The Linux kernel from 4.4 on every distribution: a race in the IPv4 TCP handshake that an unauthenticated peer can trigger with IP options, remote code execution shown with an MPTCP listener | CVE-2026-98432 | Check, hunt, and reversible reductions |
| [NoisyTCP](system/linux-kernel/README.md#linux-kernel-noisytcp-check) | The Linux kernel from 4.4 on every distribution: a race in the lockless TCP lookup that lets anyone who can reach a TCP port crash the host, no login needed, when packets are spread across CPUs; the sibling flaw keeps it open on weakly ordered processors | CVE-2026-99288, CVE-2026-99676 | Check, hunt, stopgaps (`mitigate`) and rollback |
| [NFS2ROOT](system/linux-kernel/README.md#linux-kernel-nfs2root-check) | The Linux kernel from 3.16 serving NFSv4.1 or 4.2: one unauthenticated connection to port 2049 overflows the kernel heap; OpenSec turned it into a root shell | CVE-2026-99362 | Check and hunt |
| [Post-quantum readiness](system/post-quantum/README.md#pq-readiness) | Any GNU/Linux host: OpenSSL, the crypto policy, TLS services, certificates, DNS (the DNSSEC root key, zone algorithms and encrypted DNS), SSH, WireGuard, Tailscale, NetBird, OpenVPN, IPsec, Tor and GnuPG, checked against the NSA, NIST and CISA guidance of December 2026, plus old TLS versions and weak ciphers, with the commands to run | No CVE (readiness) | Check, plan, and apply (SSH) |
| [SSH post-quantum key exchange](system/openssh/README.md#ssh-pq-kex-check) | OpenSSH clients on macOS and GNU/Linux, and sshd: what this user's ssh offers first and the file that decides it (on a Mac, Apple's `/etc/ssh/crypto.conf` puts classical ECDH first), hosts in `~/.ssh/config`, pre-standard OQS names, what sshd accepts, and the key exchange a server actually agrees to | No CVE (configuration) | Check, test, apply, and rollback (the client part needs no root) |
| [Netfilter IPv6 fragment bypass](system/linux-kernel/README.md#linux-kernel-conntrack-ipv6-check) | The Linux kernel from 2.6.15 filtering IPv6 with connection tracking: crafted IPv6 fragments get remote traffic past stateful firewall rules | CVE-2026-139281 | Check |
| [Dirty Wrap](system/linux-kernel/README.md#linux-kernel-dirtywrap-check) | The Linux kernel from 4.20 (and RHEL 8's 4.18) with the `tls` module loaded or loadable: any local user rewrites the cached copy of `su` and becomes root; nothing touches disk | CVE-2026-145930 | Check, hunt (memory against disk), stopgap (`mitigate`) and rollback |
| [Linux kernel TCP port hijack](system/linux-kernel/README.md#linux-kernel-tcp-hijack-check) | The Linux kernel from 4.11: any local user takes over a TCP service listening on `0.0.0.0` and receives its connections | CVE-2026-143532 | Check and hunt |
| [Linux kernel module blocker](system/linux-kernel/README.md#linux-kernel-module-block) | The Linux kernel on every distribution: stop any module from loading, with a list of 44 (recent exploits, older, well-known flaws, rarely needed attack surface), a status command and a rollback | CVE-2026-80844, CVE-2026-81000, CVE-2026-68121, CVE-2026-74469, CVE-2026-53266, CVE-2026-98432, CVE-2026-145930 | List, check, and reversible blocks |
| [APT package downloads](system/apt/README.md#apt-nov2026-check) | Debian, Ubuntu, and their derivatives: APT before the fixed release of its line (3.0.4, 2.6.2, 2.8.4, and others), when it follows redirects and retries downloads | CVE-2026-109518 | Check, hunt, stopgap (`mitigate`) and rollback |
| [OpenSSH musl password bypass](system/openssh-musl/README.md#openssh-musl-password-bypass) | sshd linked against musl (Alpine, OpenWrt, buildroot, Yocto) without PAM in effect: a password over 256 bytes matches any account with no password set | CVE-2026-123158 | Check, hunt, stopgap (`mitigate`) and rollback |
| [OpenSSL DTLS heap disclosure](system/openssl/README.md#openssl-check) | OpenSSL 4.0, 3.6, 3.5, 3.4, 3.0, 1.1.1, and 1.0.2 before their fixed releases: a High flaw reachable through DTLS | CVE-2026-84782 | Read-only check |
| [Dropbear ECDSA timing leak](system/dropbear/README.md#dropbear-ecdsa-check) | Dropbear SSH from 2013.62, before 2026.95, signing with an ECDSA key, and builds that use a system LibTomCrypt without its fix, on GNU/Linux and OpenWrt: the host key can leak before login | CVE-2026-146431 | Check (local, or a remote server with `--host`), ECDSA host keys off (`mitigate`) and rollback, package update, host key rotation |
| [MediaTek mt_wifi](system/mediatek-wifi/README.md#mt-wifi-check) | Routers whose stock firmware uses MediaTek's proprietary mt_wifi driver (GL.iNet, ASUS, Xiaomi, TP-Link, Cudy, and others): joining WPA2 and WPA3 networks without the password, passive WPA3 key recovery, and crashes, from within Wi-Fi range; public proof-of-concept code, no fixed firmware | No CVE (Dec. 12, 2026); related: CVE-2025-20674 | Check over SSH (driver, networks, bridge), radios off or names hidden (`mitigate`) and rollback |

### Language runtimes

In [`runtimes/`](runtimes/).

| Patch | Targets | CVEs | Type |
|---|---|---|---|
| [PHP December release](runtimes/php/README.md#php-dec2026-check) | Every PHP before 8.2.37, 8.3.38, 8.4.29, 8.5.14, and 8.6.1, on GNU/Linux and in containers: command execution shown on Apache with mod_php, escaping bypasses under legacy multibyte encodings, OPcache JIT crashes; and the frozen ppa:ondrej/php | CVE-2026-151113, CVE-2026-150630, CVE-2026-128988, CVE-2026-151070, CVE-2026-150691, and 10 more | Check, hunt, stopgap (`mitigate`), rollback, PPA migration, and update |
| [PHP2Shell](runtimes/php/README.md#php2shell-mitigation) | PHP-FPM 7.0 through 8.5 on Debian/Ubuntu/Trisquel and derivatives | CVE-2026-109618, CVE-2026-109619, CVE-2026-115560, CVE-2026-126714 | Mitigation |
| [PHP2Shell live watch](runtimes/php/README.md#watching-live) | PHP-FPM, Apache, and nginx logs on any GNU/Linux; optional systemd unit | CVE-2026-109618, CVE-2026-109619 | Read-only live monitor |
| [PHP2Shell on cPanel](runtimes/php/README.md#php2shell-on-cpanel-easyapache-4) | cPanel/WHM servers running EasyApache 4 PHP (ea-php74 to ea-php85), any handler | CVE-2026-109618, CVE-2026-109619, CVE-2026-115560, CVE-2026-126714 | Mitigation, check, and audit |
| [PHP session audit](runtimes/php/README.md#php-session-audit-cve-2026-115560) | Any PHP host | CVE-2026-115560, CVE-2026-126714 | Read-only audit |
| [PHP2Shell edge guards](runtimes/php/edge/README.md) | Apache httpd (server configuration or `.htaccess`) and nginx in front of PHP, with request body and header limits, and a curl tester | CVE-2026-109618, CVE-2026-109619 | Compensating controls (log-only first) |
| [PHP2Shell detection rules](runtimes/php/detect/README.md) | auditd, Tetragon, and nftables on GNU/Linux | CVE-2026-109618, CVE-2026-109619 | Detection content |
| [Node.js JSON.parse](runtimes/node/README.md#node-dec2026-check) | Node.js 26 before 26.15.1 and 27 alpha builds on GNU/Linux, running processes and container images (22 and 24 are not affected): a malformed JSON body corrupts memory; crash demo public, code execution shown | CVE-2026-143945 | Check, scan, in-process guard, hunt |
| [Node.js October 2026](runtimes/node/README.md#nodejs-october-2026-mitigation) | Node.js on GNU/Linux; systemd for the guard | CVE-2026-111497 (Brotli) and 9 Node CVEs | Mitigation (Node only) |
| [Ruby and GitLab Regexp/case conversion](runtimes/ruby/README.md#ruby-and-gitlab-regexp-and-case-conversion-check) | Ruby runtimes, Ruby apps, and GitLab on GNU/Linux | CVE-2026-89078, CVE-2026-93577, CVE-2026-97229, CVE-2026-110264; GHSA-34m4-m9fh-gqp5 and 6 more (CVE pending) | Read-only check and audit |
| [Java4Shell](runtimes/java/README.md#java4shell) | Java 17.0.6+, 21, 25, and 27 (including runtimes bundled with Jira, Confluence, Jenkins, and others) on CPUs with AVX-512 VBMI | CVE-2026-114938 | Check of CPU, runtimes and running JVMs; `-XX:-UseBASE64Intrinsics` drop-ins for systemd services (`mitigate`) and rollback |
| [orjson](runtimes/python/README.md#orjson-check) | Python apps and environments with orjson (every release, no upstream fix), Home Assistant before 2026.12.2, Music Assistant before 2.10.16, and ESPHome Device Builder before 2026.11.3: fields read under the wrong key, and memory corruption when writing JSON; public code for the field mix-up | CVE-2026-111182, CVE-2026-111186, CVE-2026-111189, CVE-2026-120505, CVE-2026-120506 | Check of environments, Home Assistant, Music Assistant, and ESPHome; switch to meteorjson (`mitigate --venv`) and rollback; Home Assistant update (`update-ha`) |

### Content management and web applications

In [`web-apps/`](web-apps/).

| Patch | Targets | CVEs | Type |
|---|---|---|---|
| [facileManager SSH key leak](web-apps/facilemanager/README.md#facilemanager-check) | facileManager 6.0.10 and earlier (and fmDNS, fmDHCP, fmFirewall, fmWifi before 7.4.8, 0.12.4, 3.4.2, 0.9.5), on the host and in containers, and its managed servers: anyone who reaches the console reads the SSH key that logs in to every managed server; public exploit | CVE-2026-159152 | Check (console and managed servers), log hunt, Apache or nginx rule (`mitigate`) and rollback |
| [WooCommerce Multiple Email Recipients account takeover](web-apps/wordpress/README.md#wordpress-woo-email-recipients-check) | Barn2's WooCommerce Multiple Email Recipients below 1.3.0, on the host and in containers: a stranger gets a copy of any account's password reset link | CVE-2026-144413 | Check, log and database hunt, plugin deactivation with WP-CLI (`mitigate`, `--block-resets` for a web server rule) and rollback |
| [Apereo CAS theme-resolution RCE](web-apps/apereo-cas/README.md#apereo-cas-check) | Apereo CAS 7.3 before 7.3.8.3: anyone who reaches the login page runs code, without authentication; exploited in October 2026 to steal MFA seeds and signing keys; 7.3.9 and 8.0.5 fix SAML2, OAuth and OIDC providers; 7.3 support ends Dec. 31, 2026 | None assigned | Version check of overlays, deployments and WAR files; hunt for CrowdStrike's indicators and CAS's child processes |
| [Idunno.AntiCsrf on IIS and Mono](web-apps/aspnet/README.md#idunno-anticsrf) | ASP.NET WebForms sites that register the defunct Idunno.AntiCsrf module, on Mono (mod_mono, XSP, fastcgi-mono-server) on GNU/Linux and on Windows and IIS: one anonymous POST runs code, exploited, no fix | CVE-2026-131914 | Check, log hunt, `web.config` mitigation (`mitigate`) and rollback, in bash for GNU/Linux and PowerShell for Windows |
| [Nextcloud Collabora Built-in CODE](web-apps/nextcloud/README.md#nextcloud-collabora-built-in-code-command-injection) | Nextcloud with the richdocumentscode app on GNU/Linux | CVE-2026-110447 | Mitigation, check, and hunt |
| [Plex Media Server Plex2Shell](web-apps/plex/README.md#plex-media-server-plex2shell-rce-chain) | Plex Media Server on GNU/Linux | CVE-2026-96651, CVE-2026-96652, CVE-2026-96654, CVE-2026-96655, CVE-2026-96656 | Read-only check and hunt |
| [WordPress XSS2Shell](web-apps/wordpress/README.md#wordpress-xss2shell-check) | WordPress Core sites and their web server logs on GNU/Linux | CVE-2026-64638 | Read-only check, audit, and hunt |
| [BTCPay Server hot wallet thefts](web-apps/btcpayserver/README.md#btcpay-server-check) | BTCPay Server 2.4.1 and earlier, on a Docker host or any server you can reach by address; GNU/Linux | No CVE (Nov. 1, 2026) | Check, recovery plan, evidence archive, hunt, hardening review and a Tor option; `--strict` and `--json` |
| [ONLYOFFICE Workspace ViewState RCE](web-apps/onlyoffice/README.md#onlyoffice-workspace-check) | ONLYOFFICE Workspace 12.8.0 and earlier on Mono (packages and the Docker image): anyone runs commands through the sign-in page; a shared token key and a broad sudo rule in Docker; exploited, on CISA KEV since Dec. 15, 2026 | CVE-2026-142119, CVE-2026-142118, CVE-2026-142121 | Check (version, ViewState MAC, machineKey, sudo), log, process and file hunt, ViewState MAC with a key of this server (`mitigate`) and rollback |
| [WordPress Meta Box privilege escalation](web-apps/wordpress/README.md#wordpress-metabox-check) | Meta Box AIO 3.11.0 and earlier, MB Frontend Submission 4.6.0 and earlier, and MB User Profile 2.5.16 and earlier, on the host and in containers: a visitor with no account becomes an administrator; exploited | CVE-2026-13355 | Check, log and database hunt, Apache or nginx rule (`mitigate`, `--deactivate` with WP-CLI) and rollback |
| [WordPress plugins October 2026](web-apps/wordpress/README.md#wordpress-plugins-october-2026-check) | LiteSpeed Cache, Rank Math PRO, OttoKit, SureCart, LatePoint, Amelia, Profile Builder, and Bricksforge (exploited upload to code execution) in WordPress installs on GNU/Linux | CVE-2026-113500, CVE-2026-111862, CVE-2026-110372, CVE-2026-112241, CVE-2026-110653, CVE-2026-112327, CVE-2026-112242, CVE-2026-85097 | Check, hunt, plugin deactivation (`mitigate`) and rollback |
| [Drupal Webform](web-apps/drupal/README.md#drupal-webform-check) | Drupal sites with the Webform module on GNU/Linux | CVE-2026-96355 | Read-only check |
| [Roundcube Webmail October and November 2026](web-apps/roundcube/README.md#roundcube-webmail-october-2026-check) | Roundcube on GNU/Linux, including copies bundled by hosting panels; a second, unnumbered round of 17 fixes followed the first within a month | CVE-2026-114716 | Read-only check and hunt |
| [Craft CMS](web-apps/craft/README.md#craft-cms-check) | Craft CMS 4.x and 5.x projects on GNU/Linux | CVE-2026-112777 | Read-only check |
| [Drupal core Field UI and Entity List](web-apps/drupal/README.md#drupal-core-check) | Drupal 8.9 to 12 sites on GNU/Linux (end-of-life branches move to a supported branch) and the contributed Entity List module | CVE-2026-108097, CVE-2026-108099 | Check, Drupal's Field UI workaround (`mitigate`) and rollback |
| [Drupal core JSON:API](web-apps/drupal/README.md#drupal-jsonapi-check) | Drupal sites before 12.0.1, 11.5.1, 11.4.15, and 10.6.24 with JSON:API enabled: anyone can read data they are not allowed to see; exploited, on CISA's KEV list; and six web services add-ons | CVE-2026-154269, CVE-2026-154271, CVE-2026-154272, CVE-2026-154273, CVE-2026-154274, CVE-2026-154275, CVE-2026-154276 | Check, hunt, workaround (`mitigate`) and rollback |
| [Drupal core installer](web-apps/drupal/README.md#drupal-installer-check) | Drupal 10 and 11 sites, and end-of-life branches, on GNU/Linux: anyone can use `core/install.php` to reinstall a site under conditions Drupal does not publish; exploited, and still open after the first fix for sites in an incomplete install state | CVE-2026-132165, CVE-2026-136716 | Check (`--url` tests the live installer), hunt, mitigation that blocks the installer in Apache and nginx (403, checked with the server's own configuration test before the reload; `--remove` also moves it into a verified backup), rollback |
| [GeoServer chain](web-apps/geoserver/README.md#geoserver-chain-check) | GeoServer before 3.0.2, 2.28.6 and 2.27.7, and 2.26 and older: six bugs chained let anyone with no login run code in the default setup; public exploit, two in KEV | CVE-2026-129245, CVE-2026-120705, CVE-2026-129243, CVE-2026-129242, CVE-2026-129244, CVE-2026-120704 | Check and hunt |
| [Acronis cPanel plugin](web-apps/acronis/README.md#acronis-cpanel-plugin-check) | Acronis Backup plugin for cPanel & WHM before 1.9.3.1039 and every 1.9.4 build, and the Plesk extension before 1.8.12-659: two exploited local privilege escalations (in CISA KEV since Dec. 18, 2026) and a no-login information disclosure (in CISA KEV since Dec. 3) | CVE-2026-152070, CVE-2026-152079, CVE-2026-87887, CVE-2026-87886 | Check, hunt, permission stopgap (`mitigate`) and rollback |
| [vBulletin2Shell](web-apps/vbulletin/README.md#vbulletin2shell-check) | Self-hosted vBulletin before 6.2.2, 6.2.3 and 6.2.4 Patch Level 1: one guest request runs commands on the forum; public exploit | CVE-2026-137330, CVE-2026-137328, CVE-2026-137329 | Check and hunt |
| [TYPO3 form upload](web-apps/typo3/README.md#typo3-form-upload-check) | TYPO3 10 to 14 before 14.3.12 and 13.4.40 with a public upload form: the upload folder leaks, and fields that accept HTML lead to stored XSS; exploited, in KEV | CVE-2026-125160, CVE-2026-125163 | Check and hunt |
| [YOOtheme Pro](web-apps/yootheme/README.md#yootheme-check) | YOOtheme Pro 5 on WordPress and Joomla (CVSS 10.0) | CVE-2026-102785 | Check, hunt, web server rule (`mitigate`) and rollback |
| [Grav Login plugin](web-apps/grav/README.md#grav-login-check) | Grav CMS sites with Login 3.6.0 to 3.9.12 | CVE-2026-114658 | Read-only check and hunt |
| [Grav core allowlist bypass](web-apps/grav/README.md#grav-core-check) | Grav 2.0.15 to 2.2.12: a page editor can run arbitrary public static methods | CVE-2026-116019 | Read-only check and hunt |
| [WordPress page-template path traversal](web-apps/wordpress-pt/README.md#wordpress-pt-check) | WordPress core 4.7.0 to 7.1.1: unauthenticated path traversal, local PHP file inclusion, exploited in the wild | CVE-2026-87902 | Read-only check and hunt |
| [Etherpad static path traversal](web-apps/etherpad/README.md#static-traversal) | etherpad-lite 1.8.14 to 3.3.2: unauthenticated path traversal, reachable before auth middleware, chains to RCE via the admin plugin installer | CVE-2026-114516 | Check, hunt, nginx block (`mitigate`) and rollback |
| [Apache Roller XML-RPC deserialization](web-apps/apache-roller/README.md#xmlrpc) | Roller 4.0.0 to 6.1.5: unauthenticated deserialization RCE, exploited in the wild, CISA KEV; the admin-UI XML-RPC toggle does not gate it | CVE-2026-129448, CVE-2026-82384 | Check, hunt, `mitigate` (either named workaround) and rollback |
| [WordPress upgrade-window RCE](web-apps/wordpress-upgrade/README.md#wordpress-upgrade-check) | WordPress core 4.7.0 to 7.1.3: unauthenticated code execution while a core update runs, exploited in the wild | CVE-2026-119977 | Read-only check, hunt, and the web server rule to add before updating |
| [Magento, Adobe Commerce, and Mage-OS: PolyShell, StyleSmuggler, BlockStrap](web-apps/magento/README.md#magento-check) | Magento and Adobe Commerce 2.4.4 to 2.4.9 and Mage-OS: unauthenticated upload to code execution (PolyShell), customer account takeover, and two CVSS 10.0 template-engine RCEs, three of them exploited and in CISA KEV; the StyleSmuggler hotfix is in no release, the October one included | CVE-2026-48356, CVE-2026-71362, CVE-2026-75650, CVE-2026-103849 | Check per flaw with hotfix evidence and upload-folder rules, hunt (store files, host implants, logs), `mitigate` (upload-folder `.htaccess` written as the owner, nginx guard snippet) and rollback |
| [Zammad session hijack and privilege escalation](web-apps/zammad/README.md#zammad-check) | Zammad 6.3.0 to 6.5.4: session hijack to code execution as the zammad user, chained to root, exploited in the wild | CVE-2026-102489, CVE-2026-102490 | Read-only check and hunt |
| [Joomla 3 Regular Labs Library](web-apps/joomla/README.md#joomla-regularlabs-check) | Joomla 3 sites with System - Regular Labs Library through 23.9.3039, on GNU/Linux and in containers: no login needed to load a file and run code; web shells planted since Dec. 5, 2026; no fix for Joomla 3 | CVE-2026-149344 | Check, hunt, stopgap (`mitigate`) and rollback |
| [Joomla core, September 2026 release](web-apps/joomla/README.md#joomla-check) | Joomla 4.0.0 to 5.4.8 and 6.0.0 to 6.1.3: 16 core fixes, two rated High (directory deletion, SSRF) | CVE-2026-90915, CVE-2026-92222, CVE-2026-92227, and others | Check, administrator path restriction (`mitigate --allow`) and rollback |
| [baserCMS 5](web-apps/basercms/README.md#basercms-check) | baserCMS 5.0.0 to 5.4.1 (before 5.3.2 and 5.4.2): admin SQL injection, path traversal, and deserialization leading to command execution | CVE-2026-114621, CVE-2026-114622, CVE-2026-114624 | Read-only check |
| [wp2shell, WordPress core RCE](web-apps/wordpress/README.md#wp2shell-check) | WordPress core 6.8.0 to 6.8.5, 6.9.0 to 6.9.4, and 7.0.0 to 7.0.1: unauthenticated remote code execution, exploited in the wild | CVE-2026-63030, CVE-2026-60137 | Check, hunt, batch-route block (`mitigate`) and rollback |

### Developer platforms, tools and supply chain

In [`developer/`](developer/).

| Patch | Targets | CVEs | Type |
|---|---|---|---|
| [Forgejo Actions exploit warning](developer/forgejo/README.md#forgejo-actions-check) | Forgejo with Actions on (the default from 1.21), on the host and in containers: Codeberg reports an exploit used against the Forgejo organization and advises public hosts to turn Actions off | No CVE (Dec. 22, 2026) | Check, workflow change and runner hunt, Actions turned off in app.ini (`mitigate`) and byte-for-byte rollback |
| [openapi-typescript-codegen](developer/openapi/README.md#openapi-typescript-codegen-code-injection-check) | Projects, CI jobs and generated TypeScript clients on GNU/Linux | CVE-2026-108551 | Read-only check and generated-code scan |
| [binary-parser](developer/binary-parser/README.md#binary-parser-code-injection-check) | Node.js projects, installed and bundled copies, and Debian/Ubuntu `node-binary-parser` on GNU/Linux: code injection through a parser definition, every release before 2.3.1 | CVE-2026-134814, CVE-2026-1245 | Read-only check and source audit |
| [iTerm2 on macOS](developer/iterm2/README.md#iterm2-kitty) | iTerm2 3.6.1 to 3.7.8 on the Macs administrators use: a file shown with cat types commands into the shell | No CVE at time of writing | Check, and a scan for files that carry the escape sequence (macOS and GNU/Linux) |
| [LiteLLM supply-chain compromise](developer/litellm/README.md#litellm-11070-supply-chain-compromise) | litellm in Python environments and containers on GNU/Linux | [incident](https://github.com/BerriAI/litellm/issues/47826) (litellm 1.107.0, no CVE) | Detect, hunt, and contain |
| [GhostAction developer-machine stealer](developer/ghostaction/README.md#ghostaction-developer-machine-stealer) | Git repositories and developer machines on GNU/Linux | [incident](https://opensourcemalware.com/blog/ghostaction-attack-escalates) (campaign, no CVE) | Scan, hunt, and contain |
| [Claude Code extension SSH backdoor](developer/claude-code-vsx/README.md#claude-code-extension-ssh-backdoor) | Claude Code extension 2.1.312 and 2.1.313 served by the Cursor marketplace (Oct. 29, 2026); developer machines on GNU/Linux, macOS, and Windows (Cursor's notice publishes scripts for macOS and Windows only; the Windows script here is a read-only check) | [incident](https://cursor.com/blog/claude-code-extension-security-notice) (no CVE) | Check, hunt, clean, and block (Windows: check) |
| [Optimizely OPTIMJACK supply-chain compromise](developer/optimizely/README.md#optimizely-optimjack) | Optimizely Web Experimentation snippets (Nov. 16, 2026), on any site; sites that already use Optimizely, checked from GNU/Linux | [incident](https://blog.report-uri.com/) (no CVE) | Read-only check, hunt, and CSP evaluation |
| [Laravel TokenGuard](developer/laravel/README.md#laravel-tokenguard-check) | Laravel apps on GNU/Linux | CVE-2026-114509 | Read-only check and protective middleware |
| [Vite dev server code execution](developer/vite/README.md#vite-dev-server-check) | `vite` 4.0.0 to 8.3.6 and `vite-plus` 1.5.0 and earlier, with the dev server exposed by `--host` or `server.host`, in projects and containers (and the Rolldown the Vite 8 fix needs): one request runs code and steals AI tool logins; exploited, on CISA KEV since Dec. 11, 2026 | CVE-2026-140097 | Check, backdoor and persistence hunt (with a self-test), dev server ports closed to other machines (`mitigate`) and rollback |
| [Next.js middleware bypass](developer/nextjs/README.md#nextjs-middleware-check) | Self-hosted Next.js 11.1.4 to 15.2.2 apps with middleware, on the host and in containers: one header skips every check the middleware makes; on CISA KEV since Dec. 16, 2026 | CVE-2025-29927 | Check, header hunt, Apache or nginx rule that refuses the header (`mitigate`) and rollback |
| [Next.js Server Actions, the August to November 2026 releases, and sharp](developer/nextjs/README.md#nextjs-server-actions-check) | Next.js projects on GNU/Linux, including 12.x to 14.x apps that get no fix, and the `sharp` each project pins | CVE-2026-94482, CVE-2026-119790, CVE-2026-119351, CVE-2026-119349, CVE-2026-119350, CVE-2026-119348, CVE-2026-119346, CVE-2026-119347, CVE-2026-96889, CVE-2026-75604, CVE-2026-114111, CVE-2026-114112, CVE-2026-114113 (and GHSA-673q-mjm6-r5xr, which has no CVE) | Read-only check |
| [Django REST framework](developer/django/README.md#drf-check) | DRF installs and pinned dependencies on GNU/Linux | CVE-2026-114138, CVE-2026-114137 | Check, nginx rule (`mitigate`) and rollback |
| [Gitea](developer/gitea/README.md#gitea-check) | Gitea up to 28.1.0 that trusts a user SSH certificate authority | CVE-2026-109553 | Read-only check |
| [Sentry for Next.js](developer/sentry/README.md#sentry-nextjs-check) | Next.js apps using `@sentry/nextjs` with `tunnelRoute` on a webpack build | CVE-2026-114139 | Read-only check |
| [Jupyter Server and nbconvert](developer/jupyter/README.md#jupyter-check) | Jupyter Server 2.0 to 2.5 with a gateway and a custom authorizer, and nbconvert 5.4 to 7.17.1 | CVE-2026-114135, CVE-2026-114140 | Read-only check |
| [Storybook](developer/storybook/README.md#storybook-check) | Storybook 8 to 11-alpha dev servers reachable from the network | CVE-2026-114126 | Read-only check |
| [Amazon SageMaker Python SDK](developer/sagemaker/README.md#sagemaker-check) | SageMaker SDK V2 before 2.257.3 and V3 before 3.10.0 (default bucket takeover) | CVE-2026-112408 | Read-only check |
| [LiteLLM proxy admin escalation](developer/litellm/README.md#litellm-proxy-admin-escalation) | LiteLLM proxy 1.87.0 up to the fixed release on each line | CVE-2026-114612 | Read-only check |
| [LiteLLM guardrail sandbox escape](developer/litellm/README.md#litellm-guardrail-check) | The LiteLLM proxy 1.81.8 up to 1.83.11: the guardrail test endpoint runs any command, as root in the default image, for anyone with an admin key; exploited, in KEV | CVE-2026-40217 | Check and hunt |
| [Jenkins plugins, advisory of Sept. 16, 2026](developer/jenkins/README.md#jenkins-check) | 13 Jenkins plugins including Script Security (eight High sandbox bypasses) | CVE-2026-92122 to CVE-2026-92141 | Read-only check |
| [GitLab security releases, October 2026](developer/gitlab/README.md#gitlab-check) | Self-managed GitLab: seven High flaws from the Oct. 12 and 21 releases (cross-site scripting, pipeline authorization, cache poisoning, an LDAP account takeover, a Duo prompt injection). 19.2.9 is not a full fix | CVE-2026-92883, CVE-2026-16301, CVE-2026-14814, CVE-2026-81839, CVE-2026-96893, CVE-2026-15723, CVE-2026-112212 | Read-only check |
| [GitLab hidden instructions for AI agents](developer/gitlab/README.md#gitlab-ai-context) | Self-managed GitLab 19.2 and later: every issue and task page hides text that tells AI coding agents to read and follow repository files and points them to a file on gitlab.com that GitLab can change; no setting turns it off; since 19.4, group owners can add their own hidden instructions | None (a design choice) | Check (with `--url` for a live page), hunt for group instructions, nginx filter (`mitigate`) and rollback |

### Active threats

In [`threats/`](threats/).

| Patch | Targets | CVEs | Type |
|---|---|---|---|
| [GitHub fake fixes](threats/github-fake-fixes/README.md#fake-fix-check) | Windows (PowerShell), GNU/Linux, and macOS computers whose users paste commands from GitHub issues, and repositories that receive such replies: malware posted as a fix to bug reports, aimed at Codex and Claude Code users (syslog[.]sbs, runtime.exe) | No CVE (incident, Dec. 19, 2026) | Hunt, repository scan and hiding, hosts block, rollback |
| [AI-driven attack frameworks](threats/agentic-attacks/README.md#agentic-attacks) | GNU/Linux hosts that run, were reached by, or are exposed to ARTEX, CAIRN, CyberStrikeAI, HexStrike AI, PentAGI, and six other agentic attack frameworks (consoles, backdoored images, implants, web shells, log traces): exploited since August 2026, FBI FLASH on ARTEX | No CVE (attack tools) | Check (images, consoles, processes, files, hashes, AI clients, weaknesses), hunt (logs, folders, histories, connections), and indicator export for firewalls and SIEMs |

### Red Hat advisories

Where Red Hat has published an advisory for a CVE a tool covers, the tool's README has a **Red Hat advisories** section with the advisory, the fixed package release and the RHEL stream, and [REDHAT-ADVISORIES.md](REDHAT-ADVISORIES.md) lists them all by tool and by CVE. A Red Hat build is judged by its RPM release, not by the upstream version number. The packages install a checker for this, `rhsa.py` (`man psf-rhsa`): `find` lists the advisories for a CVE and `verify --rpm` compares every installed package with Red Hat's fix, within one stream and one version line, and says "check by hand" when it cannot judge. See [`packaging/rhsa/`](packaging/rhsa/README.md).

## 📥 Install from a package

Each release ships three files, all named `psf-security-patches` and versioned by release date, `YY.MM.DD-X.Y.Z` (for example `26.12.26-1.0.45`). Download them from the releases page on [Codeberg](https://codeberg.org/PrivacySafe/security-patches/releases) or [GitHub](https://github.com/PrivacySafe/security-patches/releases).

| File | For |
|---|---|
| `psf-security-patches_26.12.26-1.0.45_all.deb` | Debian, Ubuntu, Trisquel, and derivatives |
| `psf-security-patches-26.12.26-1.0.45.noarch.rpm` | RHEL, Alma, Rocky, Fedora, CloudLinux, and derivatives |
| `psf-security-patches-26.12.26-1.0.45.tar.gz` | Any GNU/Linux: the source tree, plus the scripts to rebuild the packages |

Check the files against the release's `SHA256SUMS-<version>.txt` before installing, then:

```bash
sha256sum -c SHA256SUMS-26.12.26-1.0.45.txt
sudo apt install ./psf-security-patches_26.12.26-1.0.45_all.deb       # Debian family
sudo dnf install ./psf-security-patches-26.12.26-1.0.45.noarch.rpm    # RPM family
/opt/psf-security-patches/runtimes/php/php2shell-mitigate.sh check             # read only
```

Each file also has a detached GPG signature, `FILE.asc`. Import the release key from the release page and confirm its fingerprint reads `4BAD A1D9 A399 352C D651 B1D7 4D36 5028 B8E5 6739` before you trust a signature.

### Where things go

- **`/opt/psf-security-patches/`** holds the whole tree: each tool in its own folder (`runtimes/php/`, `servers/nginx/`, `system/curl/` and so on) with its README, plus the governance documents and a `VERSION` file. Run the scripts from there.
- **`/usr/bin/psf-run`** runs the checks every night from cron and keeps their logs and reports as `/etc/psf-security-patches/psf.conf` says (where they go, how long they stay, which formats; `automation/psf.conf.example` explains each setting), **`/usr/bin/psf-status`** shows what the newest security check logs say, the way `systemctl status` shows a service, **`/usr/bin/psf-report`** turns the logs into plain text, Markdown, HTML or PDF reports, and **`/usr/bin/psf-logs`** lists them, keeps them for as long as you choose and clears them; all four are links into `/opt/psf-security-patches/automation/` ([Output for automation](automation/README.md)).
- **`/opt/psf-security-patches/rhsa/rhsa.py`** is the Red Hat advisory checker, with its data and its README. On a Red Hat family host, `/opt/psf-security-patches/rhsa/rhsa.py verify --rpm` checks every installed package against Red Hat's published fixes, and `man psf-rhsa` documents it. It is a Python 3 program; the index of what it knows is [REDHAT-ADVISORIES.md](REDHAT-ADVISORIES.md).
- **`/usr/lib/systemd/system/php2shell-watch.service`** is the live watcher's unit, pointed at the `/opt` path. It is installed but not enabled; see [Watching live](runtimes/php/README.md#watching-live).
- **Manual pages and an info manual:** `man psf-security-patches` is the overview, and every tool has its own page named after its script, such as `man psf-haproxy-check`. `info psf-security-patches` has the same material as one manual. The pages are built from each script's own `--help` text when a release is built, so they always match the tool.
- **Documentation website:** it is online at [privacysafe.app/docs/security-patches](https://privacysafe.app/docs/security-patches/), built from the READMEs in this repository. It starts with the newest vulnerabilities, groups the tools by kind of software, has a CVE index, a page on how the tools work, a glossary, one page per tool and per manual page, and a search. The READMEs are the documentation; the packages install a manual page for every tool and an info manual.
- **License files:** `LICENSE` and `NOTICE` come with the package (`/usr/share/doc/psf-security-patches/` on Debian, `/usr/share/licenses/` on RPM systems), and the `.deb` carries a `copyright` file. Everything is CC0 1.0 Universal.

Installing runs nothing: there are no install or removal scripts. The only dependencies are bash 4.0 or newer and coreutils. The Red Hat advisory checker also needs Python 3.8 or newer, and `psf-run`, `psf-status`, `psf-report` and `psf-logs` Python 3.7 or newer; the packages recommend Python and do not require it, so every check installs and runs without it.

### Upgrading and removing

Install a newer release the same way and it replaces the old one in place. To remove the tools:

```bash
sudo apt remove psf-security-patches     # Debian family
sudo dnf remove psf-security-patches     # RPM family
```

Removing the package deletes only the files it installed. It does not undo what a tool did to your system when you ran it, such as an ini drop-in, an AppArmor profile, or a distrusted certificate. Use each tool's own `cleanup`, `remove` or `restore` command, described in its README, before you remove the package.

Each tool still targets the systems named in its own README: for example the PHP2Shell AppArmor mitigation is for Debian-family systems, and the cPanel variant is for EasyApache 4. See [`packaging/`](packaging/README.md) for how releases are built and verified.

**Root and sudo.** Commands that change a machine (`mitigate`, `rollback`, and the tool-specific ones) need root. Run them from a named admin account with `sudo`, for example `sudo ./haproxy-check.sh mitigate`, not from a root login: sudo records who made the change. A tool that is started without root says so and prints the exact `sudo` command to run, and a tool started from the root account while sudo is available prints a one-line note and carries on (`PSF_NO_ROOT_NOTE=1` hides it). A hunt run without root sees only what that account can read, and says so instead of calling the result clean. The Claude Code extension tool's `update`, `clean`, and `keys` work per user: run them as the account that uses the editor, not with sudo.

## 🗓️ Updates

See the [changelog](CHANGELOG.md) for new tools and changes, newest first.

## 🔒 One change at a time

A tool that changes the host (`mitigate`, `rollback`, `harden`, `block`, `apply`, and the like) takes a lock first, so two runs started together, from a script or from two terminals, cannot overwrite each other's backups and manifests. The second run waits `PSF_LOCK_WAIT` seconds (default 30) and then stops with exit 2 and says why. The lock file is `STATE_DIR/.lock`, or `/var/lib/psf-security-patches/<tool>/.lock`. A dry run, `--help`, and `version` never wait. The lock is held by a waiting `flock` process, not by the tool, so a service the tool starts does not keep it. Where `flock` is missing (macOS) nothing is locked. A tool whose default command changes the host (`php2shell-mitigate.sh`, `emudhra-mitigate.sh`) locks when it is run with no command, too. The two PHP2Shell tools and `emudhra-mitigate.sh` exit 1 instead of 2, as they do for every fatal error.

## 📊 Output for automation

Every check can write JSON Lines for monitoring, a SIEM or a language model (`--output jsonl`), refuse every change when they run on a schedule (`PSF_READ_ONLY=1`), and feed `automation/psf-report.py`, which turns the records of many runs and hosts into a short summary, a full plain-text report, Markdown, an HTML page, or a PDF carrying PrivacySafe's name and security contact, with Python 3 alone and nothing loaded from the network. The records follow, closely rather than exactly, the joint guide *Best Practices for Event Logging and Threat Detection* (ASD's ACSC, CISA and international partners, 2024), the NIST SP 800-53 Rev. 5 Audit and Accountability (AU) controls and OMB Memorandum M-26-14; [Output for automation](automation/README.md) says how they line up, where they stop short, and what stays your job. The other tools follow.

Every check prints what it found, then a verdict. An example, the Drupal installer check on two sites:

[![sudo ./drupal-installer-check.sh check in a terminal: an affected 11.4.12 site whose installer is open is marked CRIT twice, a patched 11.4.14 site whose installer is gone passes, and the verdict says to update, run update.php and block the installer](automation/examples/screenshots/check-drupal-installer.png)](automation/examples/screenshots/check-drupal-installer.png)

[![psf-status in a terminal: a red dot and the status Signs of compromise, when the checks last ran, one line per tool with colored dots, and the findings most serious first](automation/examples/screenshots/psf-status.png)](automation/examples/screenshots/psf-status.png)

`psf-run` runs the checks every night from one settings file, and `sudo psf-status` shows what the newest checks found, the way `systemctl status` shows a service; [the example reports](automation/examples/README.md) show every format, with screenshots, before you install anything.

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

⚠️ **Do not report unpatched vulnerabilities in a public issue.** Follow our [security policy](SECURITY.md) instead. Never send sensitive information through ordinary direct messages or unencrypted email.

- **Contribution terms:** [`CONTRIBUTING.md`](CONTRIBUTING.md)
- **Code of Conduct:** [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md)
- **AI Contribution Policy:** [`AI_POLICY.md`](AI_POLICY.md)
- **Security and vulnerability reporting:** [`SECURITY.md`](SECURITY.md)

## 🔐 More from PrivacySafe

* **[PrivacySafe](https://privacysafe.app):** Privacy-by-design software for home, teams, and organizations. Sign up free, no phone number required.
* **[Bits On Tape](https://bitsontape.com):** Our newsletter covering cybersecurity, privacy, FLOSS, AI, and digital culture.
* **[Ivy Cyber](https://ivycyber.com):** Hosting, enterprise deployment, training, and technical support, including help hardening your own infrastructure.

## ⚖️ License

<a href="https://creativecommons.org/publicdomain/zero/1.0/" rel="nofollow"><img src="https://licensebuttons.net/p/zero/1.0/88x31.png" alt="CC0" /></a>

Security patches belong to everyone. To the extent possible under law, <a href="https://ivycyber.com" rel="nofollow">Ivy Cyber LLC</a> has waived all copyright and related or neighboring rights to this repository, including its scripts and documentation, under the <a href="https://creativecommons.org/publicdomain/zero/1.0/" rel="nofollow">Creative Commons CC0 1.0 Universal Public Domain Dedication</a> (`CC0-1.0`). Feel free to copy, remix, and share. If you'd like to give back, please [donate to PrivacySafe Foundation](https://privacysafe.foundation) 501c3 nonprofit.

See [`NOTICE`](NOTICE) and [`LICENSE`](LICENSE). Third-party components retain their original copyrights and licenses.

CC0 does not waive trademark or patent rights. PrivacySafe® and 3NWeb® are registered trademarks. PrivacySafe Foundation™ and Ivy Cyber™ are pending trademarks. This dedication does not grant permission to use these marks in a manner that suggests sponsorship, endorsement, affiliation, or origin.
