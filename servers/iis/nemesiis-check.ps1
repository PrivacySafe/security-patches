# SPDX-License-Identifier: CC0-1.0
# =============================================================================
# PrivacySafe Security Patches: NemesIIS, ASP.NET runtime compilation on IIS  (v1)
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/servers/iis/
#
# NemesIIS: .NET Framework remote code execution in ASP.NET runtime compilation (December 2026)
# CVE-2026-142748 (CVSS 9.8), fixed in Microsoft's .NET Framework updates of Dec. 8, 2026
#
# One request with crafted characters in its URL path runs code as the IIS worker process
# (w3wp.exe) on IIS with classic ASP.NET (.NET Framework), with no login. Microsoft: the
# characters, "such as encoded quotation marks or line separators", break out of compiler
# directives in the source ASP.NET generates and compiles. Searchlight Cyber confirmed it on a
# fresh Windows install with IIS and ASP.NET turned on and the default website unchanged, on
# Windows Server 2012 to 2025. ASP.NET Core and .NET 5 and later are not affected. It is
# exploited: public exploit code came out on Dec. 9, 2026, Rapid7 and Unit 42 saw attacks
# that went after ASP.NET machine keys and installed remote-access tools, and CISA added it to
# its Known Exploited Vulnerabilities list on Dec. 9. Exchange and SharePoint servers run
# the same code.
#
# The fix is the update: install the December 2026 .NET Framework security update, then
# restart. Microsoft lists no update for Windows Server 2012 or 2012 R2.
#
# Usage (PowerShell; Windows PowerShell 5.1 or PowerShell 7):
#   powershell -ExecutionPolicy Bypass -File .\nemesiis-check.ps1 [command] [options]
#
#   check (default)  the .NET Framework 4.x release and the file version of System.Web.dll
#                    (and of the 2.0 one, where an application pool runs .NET 2.0/3.5),
#                    compared with the fixed builds Microsoft lists; Windows Server 2012 and
#                    2012 R2, which have none; whether IIS runs ASP.NET, and each site's
#                    application pool and .NET version; each application's targetFramework,
#                    which decides legacy path handling; and the interim request filtering
#                    rules mitigate adds. Read only.
#                    Exit 0 = updated, 1 = exposed or something to look at, 2 = something
#                    could not be read.
#   hunt             signs of attempts and of a break-in: in the IIS logs, the exploit's
#                    markers (breakout quotation marks and line separators, raw or encoded;
#                    the WinSxS aspnet_webadmin pages it compiles; three-dot segments and the
#                    cookieless token with traversal), whatever answer was logged; in
#                    Temporary ASP.NET Files, generated source with the breakout in an
#                    #ExternalSource line; Rapid7's o_??????.txt files in Windows\Temp; ASP.NET's
#                    traversal error; from process creation events (4688, or Sysmon),
#                    vbc.exe and shells started by w3wp.exe, and command lines with NEMESIIS,
#                    machineKey searches, AutoGenKeys queries or certutil downloads; and
#                    connections to Rapid7's Cobalt Strike server; the CLR loaders reported
#                    later (domaincheck.dll, E_property.dll, E_stager.dll, IIS.Framework.exe,
#                    by name, by domaincheck.dll's hash, loaded in w3wp.exe, or running), pages
#                    that load an assembly from the request body, the NEM_URL variable, and
#                    85.155.15.77 and 54.205.245.175 in the logs and connections. Read only.
#                    Exit 0 = nothing found, 1 = something to look at, 2 = no log could be read.
#   mitigate         until the update is installed: add request filtering rules to IIS
#                    (applicationHost.config, server-wide) that refuse URL paths containing a
#                    quotation mark or a line break of the kinds the WAF rules look for, raw
#                    or encoded, a segment of three dots or more, or aspnet_webadmin. With -BlockPercentU, also tell HTTP.sys to refuse %uNNNN
#                    encoding (PercentUAllowed 0; it takes effect when the HTTP service
#                    restarts, so at the next reboot). The file is copied first, read back,
#                    and restored if it no longer parses. -DryRun shows the plan. Needs
#                    Administrator.
#                    Exit 0 = done or nothing to do, 1 = a step failed, 2 = bad arguments or
#                    no rights.
#   rollback         take out exactly the rules and the setting the last mitigate added
#                    (-BackupDir to pick another). -DryRun shows what it would do.
#                    Exit 0 = restored, 1 = a step failed, 2 = no saved state.
#   version          print the script version.
#
# The request filtering rules are an interim measure written for this collection after the
# character classes in Microsoft's Azure WAF rules for this flaw; Microsoft has not published
# them for IIS. They do not replace the update. A legitimate URL path rarely holds a quotation
# mark or a line break, but test them on a staging server first, and check your sites'
# logs for 404.5 answers after adding them.
#
# Options:
#   -ApplicationHostConfig <p>  IIS configuration (default
#                               %windir%\System32\inetsrv\config\applicationHost.config)
#   -LogDirs D:\logs            more folders holding IIS W3C logs, for hunt
#   -Days 30                    how far back hunt reads logs and events
#   -BlockPercentU              mitigate: also set HTTP.sys PercentUAllowed to 0
#   -StateDir <p>               where backups and the lock live
#                               (default %ProgramData%\PrivacySafe\nemesiis)
#   -BackupDir <p>              the backup rollback uses (default: the newest)
#   -LockWait 30                seconds to wait for another run's lock
#   -DryRun                     mitigate and rollback: show, change nothing
#
# Plain ASCII on purpose: the other characters are made from their code points.
#
# Assisted-by: Claude Opus 5.5
# =============================================================================
[CmdletBinding()]
param(
    [Parameter(Position = 0)][string]$Command = 'check',
    [string]$ApplicationHostConfig = '',
    [string[]]$LogDirs = @(),
    [int]$Days = 30,
    [switch]$BlockPercentU,
    [string]$StateDir = '',
    [string]$BackupDir = '',
    [int]$LockWait = 30,
    [switch]$DryRun,
    [switch]$Help
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

$ScriptName = 'nemesiis-check.ps1'
$ScriptVersion = '1.2.0'
$ScriptDate = '2026-12-20'
$Cve = 'CVE-2026-142748'
$Ref = 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748'

# ---------- counters and output ----------------------------------------------
$script:NExposed = 0
$script:NUnread = 0
$script:NReview = 0

function Step([string]$m) { Write-Host ''; Write-Host "===== $m =====" -ForegroundColor Cyan }
function Info([string]$m) { Write-Host "[+] $m" -ForegroundColor Green }
function Warn([string]$m) { Write-Host "[!] $m" -ForegroundColor Yellow }
function Bad([string]$m) { Write-Host "  [BAD] $m" -ForegroundColor Red }
function Caution([string]$m) { Write-Host "  [!]   $m" -ForegroundColor Yellow }
function Good([string]$m) { Write-Host "  [OK]  $m" -ForegroundColor Green }
function Inf([string]$m) { Write-Host "  [.]   $m" }
function Unread([string]$m) { $script:NUnread++; Caution $m }
function Review([string]$m) { $script:NReview++; Caution $m }
function Fatal([string]$m) { Write-Host "[-] FATAL: $m" -ForegroundColor Red; exit 2 }

$OnWindows = [IO.Path]::DirectorySeparatorChar -eq '\'
$WinDir = $env:windir
if ($ApplicationHostConfig -eq '' -and $WinDir) { $ApplicationHostConfig = Join-Path $WinDir 'System32\inetsrv\config\applicationHost.config' }
if ($StateDir -eq '') {
    $pd = $env:ProgramData
    if (-not $pd) { $pd = Join-Path ([IO.Path]::GetTempPath()) 'ProgramData' }
    $StateDir = Join-Path (Join-Path $pd 'PrivacySafe') 'nemesiis'
}

function Test-Elevated {
    if (-not $OnWindows) { return $false }
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

function Expand-PathText([string]$p) {
    if (-not $p) { return '' }
    $p = [Environment]::ExpandEnvironmentVariables($p)
    if ($env:SystemDrive) { $p = $p -ireplace '%SystemDrive%', $env:SystemDrive }
    return $p
}

function Read-XmlFile([string]$path) {
    $doc = New-Object Xml.XmlDocument
    $doc.PreserveWhitespace = $true
    $doc.XmlResolver = $null
    $doc.Load($path)
    return $doc
}

function Get-FileBuild([string]$path) {
    try {
        $v = (Get-Item -LiteralPath $path -ErrorAction Stop).VersionInfo
        return [version]("{0}.{1}.{2}.{3}" -f $v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart)
    } catch { return $null }
}

# ---------- the URL path characters ------------------------------------------
# Microsoft's Azure WAF rules for this flaw look for a quotation mark (ASCII, Windows-1252
# 0x93/0x94, U+201C/U+201D, fullwidth U+FF02, or %u-encoded), a comma, digits, an optional
# suffix, a closing parenthesis and a line terminator (NUL, CR, LF, NEL U+0085, U+2028,
# U+2029). Every pattern starts with the quotation mark, so the rules below refuse the
# quotation marks and the line terminators in the URL path, raw and encoded. %93 and %94 are
# not refused: they are also the last byte of ordinary UTF-8 characters such as the en dash.
# Searchlight Cyber's description adds two more: the exploit compiles a built-in page under
# C:\Windows\WinSxS (aspnet_webadmin), reached with path segments of three dots or more, which
# legacy path handling turns into "..". Both are refused too; no site serves either.
function Get-DenySequences {
    $raw = @(0x22, 0x201C, 0x201D, 0xFF02, 0x85, 0x2028, 0x2029, 0x0A, 0x0D) | ForEach-Object { [string][char]$_ }
    $enc = @('%22', '%u0022', '%u201c', '%u201d', '%uff02', '%u0085', '%u2028', '%u2029', '%u000a', '%u000d', '%u0000',
             '%e2%80%9c', '%e2%80%9d', '%ef%bc%82', '%c2%85', '%e2%80%a8', '%e2%80%a9', '%0a', '%0d', '%00')
    $path = @('/...', '\...', 'aspnet_webadmin', 'ASPNET_WEBADMIN')
    $all = @($raw) + @($enc) + @($enc | ForEach-Object { $_.ToUpperInvariant() }) + $path
    $seen = @{}; $out = @()
    foreach ($s in $all) { if (-not $seen.ContainsKey($s)) { $seen[$s] = $true; $out += $s } }
    return , $out
}
function Show-Seq([string]$s) {
    $o = ''
    foreach ($c in $s.ToCharArray()) { if ([int]$c -lt 32 -or [int]$c -gt 126) { $o += ('U+{0:X4}' -f [int]$c) } else { $o += $c } }
    return $o
}

# ---------- IIS configuration ------------------------------------------------
$script:Sites = @()
$script:Pools = @{}
$script:LogFolders = @()
$script:GlobalModules = @()
$script:Doc = $null
$script:AspNetOn = $false
$script:KeyApps = @()
function Read-IisConfig {
    if (-not $ApplicationHostConfig -or -not (Test-Path -LiteralPath $ApplicationHostConfig -PathType Leaf)) { return $false }
    try { $doc = Read-XmlFile $ApplicationHostConfig } catch { Unread "cannot read ${ApplicationHostConfig}: $($_.Exception.Message)"; return $false }
    $script:Doc = $doc
    foreach ($m in $doc.SelectNodes('//system.webServer/globalModules/add')) { $script:GlobalModules += [pscustomobject]@{ Name = $m.GetAttribute('name'); Image = $m.GetAttribute('image') } }
    $defRt = 'v4.0'
    $pd = $doc.SelectSingleNode('//applicationPools/applicationPoolDefaults')
    if ($pd -and $pd.HasAttribute('managedRuntimeVersion')) { $defRt = $pd.GetAttribute('managedRuntimeVersion') }
    foreach ($ap in $doc.SelectNodes('//applicationPools/add')) {
        $rt = $defRt; if ($ap.HasAttribute('managedRuntimeVersion')) { $rt = $ap.GetAttribute('managedRuntimeVersion') }
        $script:Pools[$ap.GetAttribute('name')] = $rt
    }
    $defLog = '%SystemDrive%\inetpub\logs\LogFiles'
    $d = $doc.SelectSingleNode('//sites/siteDefaults/logFile')
    if ($d -and $d.GetAttribute('directory')) { $defLog = $d.GetAttribute('directory') }
    $script:LogFolders += (Expand-PathText $defLog)
    foreach ($site in $doc.SelectNodes('//sites/site')) {
        $name = $site.GetAttribute('name')
        $lf = $site.SelectSingleNode('logFile')
        if ($lf -and $lf.GetAttribute('directory')) { $script:LogFolders += (Expand-PathText $lf.GetAttribute('directory')) }
        $sitePool = ''
        $ad = $site.SelectSingleNode('applicationDefaults'); if ($ad) { $sitePool = $ad.GetAttribute('applicationPool') }
        foreach ($app in $site.SelectNodes('application')) {
            $pool = $app.GetAttribute('applicationPool'); if (-not $pool) { $pool = $sitePool }; if (-not $pool) { $pool = 'DefaultAppPool' }
            $vd = $app.SelectSingleNode("virtualDirectory[@path='/']")
            if (-not $vd) { continue }
            $rt = $defRt; if ($script:Pools.ContainsKey($pool)) { $rt = $script:Pools[$pool] }
            $script:Sites += [pscustomobject]@{ Name = $name; App = $app.GetAttribute('path'); Path = (Expand-PathText $vd.GetAttribute('physicalPath')); Pool = $pool; Runtime = $rt }
        }
    }
    return $true
}

# targetFramework from an application's web.config, and any switch that sets legacy path handling
function Get-AppFramework([string]$dir) {
    $r = [pscustomobject]@{ Target = ''; Switch = ''; Read = $true; Key = $false }
    $wc = Join-Path $dir 'web.config'
    if (-not (Test-Path -LiteralPath $wc -PathType Leaf)) { return $r }
    try { $doc = Read-XmlFile $wc } catch { $r.Read = $false; return $r }
    $h = $doc.SelectSingleNode("//*[local-name()='system.web']/*[local-name()='httpRuntime']")
    if ($h -and $h.GetAttribute('targetFramework')) { $r.Target = $h.GetAttribute('targetFramework') }
    $mk = $doc.SelectSingleNode("//*[local-name()='system.web']/*[local-name()='machineKey']")
    if ($mk -and $mk.GetAttribute('validationKey') -and $mk.GetAttribute('validationKey') -notmatch '^AutoGenerate') { $r.Key = $true }
    foreach ($a in $doc.SelectNodes("//*[local-name()='appSettings']/*[local-name()='add']")) {
        if ($a.GetAttribute('key') -imatch 'UseLegacyPathHandling') { $r.Switch = "$($a.GetAttribute('key'))=$($a.GetAttribute('value'))" }
    }
    foreach ($o in $doc.SelectNodes("//*[local-name()='AppContextSwitchOverrides']")) {
        $m = [regex]::Match($o.GetAttribute('value'), 'Switch\.System\.IO\.UseLegacyPathHandling=\w+')
        if ($m.Success) { $r.Switch = $m.Value }
    }
    return $r
}

function Test-TargetAtLeast462([string]$t) {
    $m = [regex]::Match($t, '(\d+)\.(\d+)(\.(\d+))?')
    if (-not $m.Success) { return $false }
    $v = [version]("{0}.{1}.{2}" -f $m.Groups[1].Value, $m.Groups[2].Value, $(if ($m.Groups[4].Success) { $m.Groups[4].Value } else { '0' }))
    return ($v -ge [version]'4.6.2')
}

# ---------- check ------------------------------------------------------------
function Invoke-Check {
    Write-Host "$ScriptName $ScriptVersion ($ScriptDate) - check on $([Environment]::MachineName) at $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    Write-Host "NemesIIS: $Cve, .NET Framework remote code execution through ASP.NET runtime compilation"
    if (-not $OnWindows -or -not $WinDir) { Fatal 'this check reads the .NET Framework and IIS of the Windows machine it runs on' }

    Step 'Windows'
    $os = [Environment]::OSVersion.Version
    $caption = ''
    try { $caption = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).Caption } catch { }
    Inf "$caption $os"
    $no2012 = ($os.Major -eq 6 -and ($os.Minor -eq 2 -or $os.Minor -eq 3))
    if ($no2012) {
        $script:NExposed++
        Bad "Windows Server 2012 / 2012 R2: Searchlight Cyber says it is vulnerable, and Microsoft's list of updates has no entry for it. Put the sites behind a WAF rule for $Cve (Akamai 3000993, Microsoft's Azure WAF rules), or take them off the internet; run 'mitigate' meanwhile, and plan the move to a supported version"
    }

    Step '.NET Framework'
    $rel = 0
    try { $rel = [int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop).Release } catch { }
    $branch = ''
    if ($rel -ge 533320) { $branch = '4.8.1' } elseif ($rel -ge 528040) { $branch = '4.8' } elseif ($rel -ge 394802) { $branch = '4.6.2 to 4.7.2' } elseif ($rel -gt 0) { $branch = 'older than 4.6.2' }
    if ($rel -gt 0) { Inf ".NET Framework 4.x release $rel ($branch)" } else { Inf 'no .NET Framework 4.x found in the registry' }
    $sw4 = $null
    foreach ($fw in @('Framework64', 'Framework')) {
        $p = Join-Path $WinDir "Microsoft.NET\$fw\v4.0.30319\System.Web.dll"
        if (Test-Path -LiteralPath $p -PathType Leaf) { $sw4 = Get-FileBuild $p; Inf "$p $sw4"; break }
    }
    if ($sw4) {
        $need = $null
        switch ($branch) {
            # Windows 11 26H2 carries its own 4.8.1 line (4.8.10xxx), fixed at 4.8.10011.0
            '4.8.1' { if ($sw4.Build -ge 10000) { $need = [version]'4.8.10011.0' } else { $need = [version]'4.8.9366.0' } }
            '4.8' { $need = [version]'4.8.4813.0' }
            '4.6.2 to 4.7.2' { $need = [version]'4.7.4152.0' }
        }
        if ($branch -eq 'older than 4.6.2') { $script:NExposed++; Bad ".NET Framework older than 4.6.2 gets no update: install 4.8.1 (or 4.8) and then the December 2026 update" }
        elseif ($need -and $sw4 -lt $need) { $script:NExposed++; Bad "System.Web.dll $sw4 is older than $need, the fixed build for .NET Framework ${branch}: install the December 2026 .NET Framework security update and restart" }
        elseif ($need) { Good "System.Web.dll $sw4 is the fixed build for .NET Framework $branch ($need) or later" }
    }
    $uses2 = @($script:Pools.Values | Where-Object { $_ -eq 'v2.0' }).Count
    $p2 = Join-Path $WinDir 'Microsoft.NET\Framework64\v2.0.50727\System.Web.dll'
    if (-not (Test-Path -LiteralPath $p2 -PathType Leaf)) { $p2 = Join-Path $WinDir 'Microsoft.NET\Framework\v2.0.50727\System.Web.dll' }
    $sw2 = $null; if (Test-Path -LiteralPath $p2 -PathType Leaf) { $sw2 = Get-FileBuild $p2 }

    Step 'IIS and ASP.NET'
    $haveIis = Read-IisConfig
    if (-not $haveIis) { Inf "no IIS configuration at ${ApplicationHostConfig}: IIS is not installed, so this flaw has no way in here" }
    else {
        $managed = @($script:GlobalModules | Where-Object { $_.Name -imatch '^ManagedEngine' -or $_.Image -imatch 'webengine4?\.dll' })
        $isapi = $script:Doc.SelectNodes("//handlers/add[contains(translate(@scriptProcessor,'ABCDEFGHIJKLMNOPQRSTUVWXYZ','abcdefghijklmnopqrstuvwxyz'),'aspnet_isapi.dll')]").Count
        if ($managed.Count -eq 0 -and $isapi -eq 0) { Good 'IIS does not load ASP.NET (no ManagedEngine module, no aspnet_isapi handler)' }
        else {
            $script:AspNetOn = $true
            Inf "IIS loads ASP.NET: $((@($managed | ForEach-Object { $_.Name }) -join ', '))$(if ($isapi) { " and $isapi aspnet_isapi handler(s)" })"
            foreach ($s in $script:Sites) {
                $rt = $s.Runtime; if (-not $rt) { $rt = 'no managed code' }
                $line = "$($s.Name)$($s.App) -> $($s.Path) (pool $($s.Pool), .NET $rt)"
                if ($rt -eq 'v4.0') {
                    $af = Get-AppFramework $s.Path
                    if (-not $af.Read) { Review "${line}: web.config could not be parsed: read targetFramework by hand" ; continue }
                    $legacy = -not ($af.Target -and (Test-TargetAtLeast462 $af.Target))
                    if ($af.Switch -imatch 'UseLegacyPathHandling=false') { $legacy = $false }
                    if ($af.Switch -imatch 'UseLegacyPathHandling=true') { $legacy = $true }
                    $tf = $af.Target; if (-not $tf) { $tf = 'none' }
                    $sw = ''; if ($af.Switch) { $sw = ", $($af.Switch)" }
                    if ($af.Key) { $script:KeyApps += "$($s.Name)$($s.App)" }
                    if ($legacy) { Caution "${line}: targetFramework $tf$sw, so legacy path handling is on. watchTowr believes it is needed to exploit this; Akamai's interim advice is targetFramework 4.6.2 or later where the application allows it. Test before changing it" }
                    else { Inf "${line}: targetFramework $tf$sw, legacy path handling off" }
                } elseif ($rt -eq 'v2.0') {
                    Caution "${line}: runs on .NET 2.0/3.5"
                } else { Inf $line }
            }
            if ($uses2 -gt 0 -and $sw2) {
                $need2 = [version]'2.0.50727.8990'
                if ($sw2 -lt $need2) { $script:NExposed++; Bad "System.Web.dll for .NET 2.0/3.5 is $sw2; the fixed builds are 2.0.50727.8990, .9077, or .9192 depending on Windows: install the December 2026 update" }
                else { Review "System.Web.dll for .NET 2.0/3.5 is ${sw2}: compare it with Microsoft's table (2.0.50727.8990 on Windows Server 2016, .9077 on 2019 and Windows 10 1809, .9192 with 4.8.1)" }
            }
            if ($script:KeyApps.Count -gt 0) { Inf "$($script:KeyApps.Count) application(s) set their own machine key in web.config ($($script:KeyApps -join ', ')). Attackers went after machine keys to keep access after a patch (Rapid7): if hunt finds signs of a break-in, give them new keys" }
            foreach ($svc in @('MSExchangeIS', 'SPTimerV4')) { if (Get-Service -Name $svc -ErrorAction SilentlyContinue) { Caution "$(if ($svc -eq 'MSExchangeIS') { 'Exchange Server' } else { 'SharePoint' }) runs here: it uses the same ASP.NET code, so the same update applies; Exchange is open to it without a login" } }
            $rf = $script:Doc.SelectSingleNode('//system.webServer/security/requestFiltering/denyUrlSequences')
            $have = @{}
            if ($rf) { foreach ($a in $rf.SelectNodes('add')) { $have[$a.GetAttribute('sequence')] = $true } }
            $want = Get-DenySequences
            $missing = @($want | Where-Object { -not $have.ContainsKey($_) })
            if ($missing.Count -eq 0) { Good 'the interim request filtering rules from mitigate are in place' }
            else { Inf "interim request filtering rules: $($want.Count - $missing.Count) of $($want.Count) in place (mitigate adds them)" }
            if ($script:NExposed -gt 0 -or $no2012) { $script:NExposed++; Bad 'IIS runs ASP.NET on a .NET Framework without the fix: one request can run code on this server' }
        }
    }

    Step 'Verdict'
    if ($script:NExposed -gt 0 -and -not $script:AspNetOn) {
        Warn "This .NET Framework lacks the fix for $Cve, but IIS does not run ASP.NET here, so the flaw has no way in. Install the December 2026 update anyway."
        exit 1
    }
    if ($script:NExposed -gt 0) {
        Warn "EXPOSED: install Microsoft's December 2026 .NET Framework security update and restart ($Ref). Until then, run 'mitigate -DryRun', then 'mitigate', and put internet-facing sites behind a WAF rule for $Cve."
        Warn 'It is exploited and on CISA KEV: treat this as an emergency. Update third-party ASP.NET applications that ship their own compilation pipeline, as Microsoft asks. Then run hunt, on patched servers too.'
        exit 1
    }
    if ($script:NReview -gt 0) { Warn "$($script:NReview) item(s) need a look by hand (marked above)."; exit 1 }
    if ($script:NUnread -gt 0) { Warn "No exposure found, but $($script:NUnread) thing(s) could not be read, so this is not a clean result."; exit 2 }
    Info "The .NET Framework here has the fix for $Cve, or IIS does not run ASP.NET. Update third-party ASP.NET applications too, as Microsoft asks."
    exit 0
}

# ---------- hunt -------------------------------------------------------------
# The request markers, from Searchlight Cyber's description and Unit 42's hunting advice:
#   breakout  a quotation mark or line separator of the kinds the exploit and Microsoft's WAF
#             rules use (U+201C, U+201D, U+FF02, U+2028, U+2029), raw, UTF-8 percent-encoded
#             or %u-encoded; then a comma, digits and a closing parenthesis (the WAF shape)
#   target    the built-in pages under C:\Windows\WinSxS (aspnet_webadmin) the exploit compiles
#   traversal a path segment of three dots or more (legacy path handling turns it into ..),
#             and the cookieless token (X(...)) or (S(...)) together with ..? or \..\
# The status a request got does not clear it: the injected code chooses the answer, and Unit
# 42 saw attacks succeed where IIS logged a 500.
function New-Rx([string]$p) { return New-Object Text.RegularExpressions.Regex($p, [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant') }
function Get-HuntMarkers {
    $u = { param($c) [string][char]$c }
    $q = '(?:"|%22|%u0022|%u201[cd]|%uff02|%e2%80%9[cd]|%ef%bc%82|' + (& $u 0x201C) + '|' + (& $u 0x201D) + '|' + (& $u 0xFF02) + ')'
    $ls = '(?:%u2028|%u2029|%e2%80%a[89]|' + (& $u 0x2028) + '|' + (& $u 0x2029) + ')'
    $c = '(?:,|%2c|%u002c|%uff0c|%ef%bc%8c|' + (& $u 0xFF0C) + ')'
    $p = '(?:\)|%29|%u0029|%uff09|%ef%bc%89|' + (& $u 0xFF09) + ')'
    $curly = '(?:%u201[cd]|%e2%80%9[cd]|' + (& $u 0x201C) + '|' + (& $u 0x201D) + ')'
    return @(
        [pscustomobject]@{ Name = 'breakout'; Level = 'high'; Rx = (New-Rx ($q + '[^ ]{0,12}?' + $c + '[^ ]{0,40}?' + $p)) },
        [pscustomobject]@{ Name = 'breakout'; Level = 'high'; Rx = (New-Rx ($curly + '|' + $ls)) },
        [pscustomobject]@{ Name = 'target'; Level = 'high'; Rx = (New-Rx 'aspnet_webadmin|[/\\]winsxs[/\\]|%2fwinsxs%2f|%5cwinsxs%5c') },
        [pscustomobject]@{ Name = 'traversal'; Level = 'medium'; Rx = (New-Rx '(?:^|[/\\]|%2f|%5c)\.{3,}(?:[/\\?]|%2f|%5c|$)') },
        [pscustomobject]@{ Name = 'traversal'; Level = 'medium'; Rx = (New-Rx '\([xs]\([^)]*\)\).*(?:\.\.\?|\\\.\.\\|%5c\.\.%5c)') }
    )
}

# The fields of a W3C log, from its #Fields line
function Get-W3cIndex([string]$line) {
    $f = @($line.Substring(8).Trim() -split ' ')
    $ix = @{}
    for ($i = 0; $i -lt $f.Count; $i++) { $ix[$f[$i]] = $i }
    return $ix
}
function Get-W3cField($parts, $ix, [string]$name) {
    if ($ix.ContainsKey($name) -and $ix[$name] -lt $parts.Count) { return [string]$parts[$ix[$name]] }
    return ''
}

# Rapid7's indicators (Dec. 8 and 9, 2026), as tl;drCVE reports them
$C2Address = '38.33.137.165'
# Later indicators (CLR loaders, Dec. 2026): two more addresses, the loader DLLs and their markers
$C2More = @('85.155.15.77', '54.205.245.175')
$C2All = @($C2Address) + $C2More
$LoaderNames = @('domaincheck.dll', 'E_property.dll', 'E_stager.dll', 'IIS.Framework.exe')
$LoaderSha = 'c93e219ae1dc2fa4'   # first 16 hex digits of domaincheck.dll's SHA-256 (9,728 bytes)
$LoaderText = New-Rx '(?:Reflection\.)?Assembly\.Load\s*\(\s*Request\.BinaryRead|NEMESIIS-CLR-OK|ADCOMPUTE\|domain=|NEM_URL|nem\.started'
$CmdMarkers = @(
    [pscustomobject]@{ What = 'the string NEMESIIS in a command line'; Rx = (New-Rx 'NEMESIIS') },
    [pscustomobject]@{ What = 'a NemesIIS loader by name (domaincheck.dll, E_property.dll, E_stager.dll, IIS.Framework.exe) or its NEM_URL variable'; Rx = (New-Rx 'domaincheck\.dll|E_property\.dll|E_stager\.dll|IIS\.Framework\.exe|NEM_URL') },
    [pscustomobject]@{ What = 'a search of files for machineKey'; Rx = (New-Rx '(?:findstr|select-string|sls|grep)\b.*machinekey') },
    [pscustomobject]@{ What = 'a query of the AutoGenKeys registry key, where ASP.NET keeps the machine key it made itself'; Rx = (New-Rx 'AutoGenKeys') },
    [pscustomobject]@{ What = 'a download with certutil'; Rx = (New-Rx 'certutil(?:\.exe)?\b.*(?:-urlcache|-split|-f\b|https?://)') }
)

function Invoke-Hunt {
    Write-Host "$ScriptName $ScriptVersion ($ScriptDate) - hunt on $([Environment]::MachineName) at $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    Write-Host "NemesIIS ($Cve): signs of attempts and of a break-in, from the last $Days days"
    [void](Read-IisConfig)
    $since = (Get-Date).AddDays(-$Days)
    $script:Found = 0; $script:Strong = 0
    function Hit([string]$level, [string]$m) { $script:Found++; if ($level -eq 'high') { $script:Strong++; Bad $m } else { Caution $m } }

    Step 'IIS logs'
    $markers = Get-HuntMarkers
    $files = @()
    foreach ($d in (@($script:LogFolders) + @($LogDirs))) {
        if (-not $d -or -not (Test-Path -LiteralPath $d -PathType Container)) { continue }
        $files += @(Get-ChildItem -LiteralPath $d -Recurse -File -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since })
    }
    if ($files.Count -eq 0) { Unread 'no IIS log could be read: give the log folder with -LogDirs, or run as Administrator' }
    $shown = 0; $byLevel = @{ high = 0; medium = 0 }; $clients = @{}; $c2 = 0
    foreach ($f in $files) {
        try { $reader = New-Object IO.StreamReader((New-Object IO.FileStream($f.FullName, 'Open', 'Read', 'ReadWrite'))) } catch { Unread "cannot read $($f.FullName)"; continue }
        $ix = @{}
        try {
            while ($null -ne ($line = $reader.ReadLine())) {
                if ($line.StartsWith('#Fields:')) { $ix = Get-W3cIndex $line; continue }
                if ($line.StartsWith('#')) { continue }
                foreach ($a in $C2All) { if ($line.Contains($a)) { $c2++; Hit 'high' "$($f.Name): NemesIIS infrastructure ${a}: $line" } }
                if ($line -match '\bX-U\b|nem\.started|NEMESIIS-CLR-OK') { Hit 'high' "$($f.Name): a NemesIIS loader marker (the X-U header, nem.started, or NEMESIIS-CLR-OK) in a logged field: $line" }
                $parts = $line -split ' '
                $path = (Get-W3cField $parts $ix 'cs-uri-stem') + '?' + (Get-W3cField $parts $ix 'cs-uri-query')
                if ($ix.Count -eq 0) { $path = $line }
                $hit = $null
                foreach ($m in $markers) { if ($m.Rx.IsMatch($path)) { if (-not $hit -or $m.Level -eq 'high') { $hit = $m }; if ($m.Level -eq 'high') { break } } }
                if (-not $hit) { continue }
                $byLevel[$hit.Level]++
                $ip = Get-W3cField $parts $ix 'c-ip'; $st = Get-W3cField $parts $ix 'sc-status'
                if ($ip) { $clients[$ip] = 1 + $(if ($clients.ContainsKey($ip)) { $clients[$ip] } else { 0 }) }
                if ($shown -lt 40) {
                    $shown++
                    $note = ''; if ($st -match '^(2\d\d|500)$') { $note = " (answered ${st}: treat it as a possible break-in)" }
                    Hit $hit.Level "$($f.Name): $($hit.Name) marker$note`: $line"
                } else { $script:Found++; if ($hit.Level -eq 'high') { $script:Strong++ } }
            }
        } finally { $reader.Dispose() }
    }
    if ($files.Count -gt 0) {
        Inf "$($files.Count) log file(s) read: $($byLevel['high']) request(s) with a strong marker, $($byLevel['medium']) with a weaker one, from $($clients.Count) address(es)$(if ($shown -ge 40) { '; the first 40 are shown' })"
        if ($clients.Count -gt 0) { Inf "addresses: $((@($clients.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 10 | ForEach-Object { "$($_.Key) ($($_.Value))" })) -join ', ')" }
        Inf 'The answer IIS logged does not clear a request: the injected code picks it, and attacks have succeeded with a logged 500.'
    }

    Step 'ASP.NET compilation cache'
    # The source ASP.NET generated for a page stays in Temporary ASP.NET Files when debug compilation
    # keeps it: a breakout character or the WinSxS target in an #ExternalSource line is a page the
    # exploit compiled. The cache's assemblies written in the window are listed for a look by hand.
    $roots = @()
    foreach ($fw in @('Framework64', 'Framework')) { foreach ($v in @('v4.0.30319', 'v2.0.50727')) { $roots += (Join-Path $WinDir "Microsoft.NET\$fw\$v\Temporary ASP.NET Files") } }
    $roots = @($roots | Where-Object { Test-Path -LiteralPath $_ -PathType Container })
    if ($roots.Count -eq 0) { Inf 'no Temporary ASP.NET Files folder' }
    $bad = New-Rx ('#ExternalSource\s*\(.*(?:aspnet_webadmin|winsxs|' + [string][char]0x201C + '|' + [string][char]0x201D + '|' + [string][char]0x2028 + '|' + [string][char]0x2029 + '|' + [string][char]0xFF02 + ')')
    $nsrc = 0; $ndll = 0
    foreach ($r in $roots) {
        try {
            foreach ($f in @(Get-ChildItem -LiteralPath $r -Recurse -File -ErrorAction Stop | Where-Object { $_.LastWriteTime -ge $since })) {
                if ($f.Extension -match '^\.(vb|cs)$') {
                    $nsrc++
                    $t = $null; try { $t = [IO.File]::ReadAllText($f.FullName) } catch { }
                    if ($t -and $bad.IsMatch($t)) { Hit 'high' "$($f.FullName): generated source with a breakout character or the WinSxS target in an #ExternalSource line: a page the exploit compiled ($($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')))" }
                } elseif ($f.Extension -eq '.dll' -and $f.Name -like 'App_Web_*') { $ndll++ }
            }
        } catch { Unread "cannot read $r (run as Administrator)" }
    }
    if ($roots.Count -gt 0) { Inf "$nsrc generated source file(s) read; $ndll page assembly(ies) compiled in the window. Generated source is kept only with debug compilation, so none here does not clear the host" }

    Step 'Files Rapid7 lists'
    $tmp = Join-Path $WinDir 'Temp'
    $o = @(Get-ChildItem -LiteralPath $tmp -File -Filter 'o_*.txt' -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^o_[A-Za-z0-9]{6}\.txt$' })
    foreach ($f in $o) { Hit 'high' "$($f.FullName) ($($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')), $($f.Length) bytes): the name Rapid7 saw attackers write command output to" }
    if ($o.Count -eq 0) { Inf "no $tmp\o_??????.txt" }

    Step 'NemesIIS CLR loaders'
    # domaincheck.dll (9,728 bytes) is sent in a request body and loaded with
    # Reflection.Assembly.Load(Request.BinaryRead(9728)); it answers ADCOMPUTE|domain=...
    # E_property.dll prints NEMESIIS-CLR-OK; E_stager.dll reads the X-U header and the NEM_URL
    # variable and marks its AppDomain with nem.started; IIS.Framework.exe is about 2.02 MB.
    $lroots = @($script:Sites | ForEach-Object { $_.Path } | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) } | Sort-Object -Unique)
    $lroots += @((Join-Path $WinDir 'Temp'), $env:ProgramData, (Join-Path $WinDir 'Microsoft.NET'), 'C:\Users\Public') | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) }
    $nl = 0; $np = 0
    foreach ($r in $lroots) {
        foreach ($f in @(Get-ChildItem -LiteralPath $r -Recurse -File -ErrorAction SilentlyContinue)) {
            if ($LoaderNames -contains $f.Name) { $nl++; Hit 'high' "$($f.FullName) ($($f.Length) bytes, $($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))): a NemesIIS loader by name" ; continue }
            if ($f.Length -eq 9728 -and $f.Extension -match '^\.(dll|bin|tmp|dat)$') {
                try { $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant(); if ($h.StartsWith($LoaderSha)) { $nl++; Hit 'high' "$($f.FullName): SHA-256 $h is domaincheck.dll" } } catch { }
            }
            if ($f.Extension -match '^\.(aspx|ashx|asmx|asax|config|cs|vb)$' -and $f.Length -lt 2MB -and $r -notlike '*Microsoft.NET*') {
                $t = $null; try { $t = [IO.File]::ReadAllText($f.FullName) } catch { }
                if ($t -and $LoaderText.IsMatch($t)) { $np++; Hit 'high' "$($f.FullName) ($($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))): code that loads an assembly from the request body, or a NemesIIS loader marker" }
            }
        }
    }
    Inf "$($lroots.Count) folder(s) searched (the sites, Windows\Temp, ProgramData, the .NET folder, Users\Public): $nl loader file(s), $np page(s) with loader code"
    foreach ($scope in @('Machine', 'User', 'Process')) { $v = [Environment]::GetEnvironmentVariable('NEM_URL', $scope); if ($v) { Hit 'high' "the NEM_URL environment variable is set ($scope): $v, the address E_stager.dll fetches from" } }
    $pools = @(Get-Process -Name w3wp -ErrorAction SilentlyContinue)
    foreach ($w in $pools) {
        try { $mods = @($w.Modules | Where-Object { $LoaderNames -contains $_.ModuleName }); foreach ($m in $mods) { Hit 'high' "w3wp.exe (process $($w.Id)) has $($m.ModuleName) loaded from $($m.FileName)" } } catch { }
    }
    $ife = @(Get-Process -Name 'IIS.Framework' -ErrorAction SilentlyContinue)
    foreach ($p in $ife) { Hit 'high' "IIS.Framework.exe is running (process $($p.Id), $($p.Path))" }
    Inf 'An assembly loaded from a request body never touches the disk: a clean result here does not clear a server that matched in the logs or the process events.'

    Step 'Event logs'
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; StartTime = $since; ProviderName = 'ASP.NET 4.0.30319.0', 'ASP.NET 2.0.50727.0' } -ErrorAction Stop | Where-Object { $_.Message -imatch 'Cannot use a leading \.\. to exit above the top directory|HttpCompileException|error BC\d+' })
        foreach ($e in ($ev | Select-Object -First 15)) { Hit 'medium' "$($e.TimeCreated.ToString('yyyy-MM-dd HH:mm')) ASP.NET event $($e.Id): $((($e.Message -split "`n") | Where-Object { $_ -match 'leading \.\.|Exception|error BC|Request URL|Request path' } | Select-Object -First 3 | ForEach-Object { $_.Trim() }) -join ' | ')" }
        Inf "$($ev.Count) ASP.NET event(s) with the traversal error or a compile error: the traversal error is what an attempt leaves, successful or not"
    } catch { if ($_.Exception.Message -imatch 'No events were found') { Inf 'no ASP.NET traversal or compile errors' } else { Unread "cannot read the Application log: $($_.Exception.Message)" } }

    $procs = @()   # (time, parent, child, command line)
    try {
        foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $since } -ErrorAction Stop)) {
            $x = [xml]$e.ToXml(); $d = @{}
            foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = [string]$n.'#text' }
            $procs += [pscustomobject]@{ Time = $e.TimeCreated; Parent = $d['ParentProcessName']; Child = $d['NewProcessName']; Cmd = $d['CommandLine']; Src = 'Security 4688' }
        }
    } catch { if ($_.Exception.Message -imatch 'No events were found') { Inf 'no process creation events in the Security log (turn on Audit Process Creation, with command lines, to have them next time)' } else { Unread "cannot read the Security log (run as Administrator): $($_.Exception.Message)" } }
    try {
        foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $since } -ErrorAction Stop)) {
            $x = [xml]$e.ToXml(); $d = @{}
            foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = [string]$n.'#text' }
            $procs += [pscustomobject]@{ Time = $e.TimeCreated; Parent = $d['ParentImage']; Child = $d['Image']; Cmd = $d['CommandLine']; Src = 'Sysmon 1' }
        }
    } catch { if ($_.Exception.Message -inotmatch 'No events were found|does not exist|not found') { Inf "Sysmon: $($_.Exception.Message)" } }
    $shells = '\\(cmd|powershell|pwsh|cscript|wscript|mshta|rundll32|regsvr32|certutil|bitsadmin|whoami|net1?|nltest|reg|findstr|curl|wget)\.exe$'
    $nv = 0; $ns = 0; $nc = 0
    foreach ($p in $procs) {
        $fromW3wp = $p.Parent -match '\\w3wp\.exe$'
        if ($fromW3wp -and $p.Child -match '\\vbc\.exe$') { $nv++; if ($nv -le 10) { Hit 'medium' "$($p.Time.ToString('yyyy-MM-dd HH:mm')) $($p.Src): w3wp.exe started vbc.exe, the VB.NET compiler the exploit's page compiles with; normal only for sites with VB.NET pages: $($p.Cmd)" } }
        elseif ($fromW3wp -and $p.Child -match $shells) { $ns++; if ($ns -le 15) { Hit 'high' "$($p.Time.ToString('yyyy-MM-dd HH:mm')) $($p.Src): w3wp.exe started $(Split-Path $p.Child -Leaf): $($p.Cmd)" } }
        foreach ($m in $CmdMarkers) { if ($p.Cmd -and $m.Rx.IsMatch($p.Cmd)) { $nc++; if ($nc -le 15) { Hit 'high' "$($p.Time.ToString('yyyy-MM-dd HH:mm')) $($p.Src): $($m.What): $($p.Cmd)" }; break } }
    }
    Inf "$($procs.Count) process start(s) read: $nv vbc.exe and $ns shell(s) or tool(s) under w3wp.exe, $nc command line(s) matching Rapid7's indicators"

    Step 'Connections'
    try {
        $live = @(Get-NetTCPConnection -RemoteAddress $C2All -ErrorAction Stop)
        foreach ($l in $live) { Hit 'high' "a connection to NemesIIS infrastructure $($l.RemoteAddress) now, from process $($l.OwningProcess) ($((Get-Process -Id $l.OwningProcess -ErrorAction SilentlyContinue).ProcessName))" }
    } catch { Inf "no connection to $($C2All -join ', ') now" }
    $fw = Join-Path $WinDir 'System32\LogFiles\Firewall\pfirewall.log'
    if (Test-Path -LiteralPath $fw -PathType Leaf) {
        try { $n = @(Select-String -LiteralPath $fw -SimpleMatch $C2All -ErrorAction Stop).Count; if ($n -gt 0) { Hit 'high' "$fw names NemesIIS infrastructure ($($C2All -join ', ')) $n time(s)" } else { Inf "the Windows Firewall log does not name $($C2All -join ', ')" } } catch { Unread "cannot read $fw" }
    }

    Step 'Verdict'
    if ($script:Strong -gt 0) {
        Warn "SIGNS OF A BREAK-IN: $($script:Strong) strong lead(s) above. Keep the IIS logs, Temporary ASP.NET Files, and the event logs; take the server off the network and treat it as compromised."
        Warn 'Attackers went after machine keys to keep access after a patch (Rapid7): give every application on it a new machine key, and change the secrets its web.config files hold. Patching alone does not remove an attacker.'
        exit 1
    }
    if ($script:Found -gt 0) { Warn "$($script:Found) lead(s) to look at (above). Probes alone mean the server was targeted: on a server without the update, read what happened around each one."; exit 1 }
    if ($script:NUnread -gt 0 -and $files.Count -eq 0) { exit 2 }
    if ($script:NUnread -gt 0) { Warn "Nothing found, but $($script:NUnread) thing(s) could not be read."; exit 2 }
    Info 'Nothing found where this could read. Logs that were rotated or trimmed, or process auditing that was off, leave gaps: this is not proof.'
    exit 0
}

# ---------- lock -------------------------------------------------------------
$script:LockStream = $null
function Get-Lock {
    if (-not (Test-Path -LiteralPath $StateDir)) { New-Item -ItemType Directory -Path $StateDir -Force | Out-Null }
    $p = Join-Path $StateDir '.lock'
    $deadline = (Get-Date).AddSeconds($LockWait)
    while ($true) {
        try { $script:LockStream = [IO.File]::Open($p, 'OpenOrCreate', 'ReadWrite', 'None'); return }
        catch {
            if ((Get-Date) -ge $deadline) { Fatal "another run holds the lock $p (waited $LockWait seconds)" }
            Start-Sleep -Milliseconds 500
        }
    }
}
function Drop-Lock { if ($script:LockStream) { $script:LockStream.Dispose(); $script:LockStream = $null } }

# The <denyUrlSequences> element, created under requestFiltering when it is not there yet.
function Get-DenyNode([Xml.XmlDocument]$doc, [bool]$create) {
    $n = $doc.SelectSingleNode('/configuration/system.webServer/security/requestFiltering/denyUrlSequences')
    if ($n -or -not $create) { return $n }
    $parent = $doc.SelectSingleNode('/configuration/system.webServer')
    if (-not $parent) { throw 'no system.webServer section in applicationHost.config' }
    foreach ($name in @('security', 'requestFiltering', 'denyUrlSequences')) {
        $c = $parent.SelectSingleNode($name)
        if (-not $c) { $c = $doc.CreateElement($name); [void]$parent.AppendChild($c) }
        $parent = $c
    }
    return $parent
}

$HttpParams = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'

# ---------- mitigate ---------------------------------------------------------
function Invoke-Mitigate {
    Write-Host "$ScriptName $ScriptVersion ($ScriptDate) - mitigate on $([Environment]::MachineName) at $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    if ($DryRun) { Write-Host 'DRY RUN: nothing will be written' }
    if (-not $OnWindows) { Fatal 'mitigate changes IIS on the Windows machine it runs on' }
    if (-not $DryRun -and -not (Test-Elevated)) { Fatal 'mitigate changes applicationHost.config: open PowerShell with Run as Administrator, or add -DryRun' }
    if (-not (Read-IisConfig)) { Fatal "no IIS configuration at $ApplicationHostConfig" }
    if (@($script:GlobalModules | Where-Object { $_.Name -eq 'RequestFilteringModule' }).Count -eq 0) { Fatal 'the IIS Request Filtering module is not installed (Web-Filtering): add it, or use a WAF rule for this flaw' }
    $node = Get-DenyNode $script:Doc $false
    $have = @{}
    if ($node) { foreach ($a in $node.SelectNodes('add')) { $have[$a.GetAttribute('sequence')] = $true } }
    $todo = @(Get-DenySequences | Where-Object { -not $have.ContainsKey($_) })
    $pu = $null
    try { $pu = (Get-ItemProperty -LiteralPath $HttpParams -Name PercentUAllowed -ErrorAction Stop).PercentUAllowed } catch { }

    Step 'Plan'
    if ($todo.Count -gt 0) { Inf "add $($todo.Count) denyUrlSequences rule(s) to $ApplicationHostConfig`: $((@($todo | ForEach-Object { Show-Seq $_ })) -join ' ')" }
    else { Inf 'the request filtering rules are already in place' }
    $setPu = $BlockPercentU -and ($pu -ne 0)
    if ($setPu) { Inf "set $HttpParams PercentUAllowed to 0 (now: $(if ($null -eq $pu) { 'not set, so 1' } else { $pu })); takes effect when the HTTP service restarts" }
    elseif (-not $BlockPercentU) { Inf 'HTTP.sys %u encoding left as it is (add -BlockPercentU to refuse it)' }
    if ($todo.Count -eq 0 -and -not $setPu) { Info 'Nothing to change.'; exit 0 }
    if ($DryRun) { Step 'Verdict'; Info "DRY RUN: applicationHost.config would be copied to a new folder under $StateDir first. IIS reads the change at once; no restart."; exit 0 }

    Get-Lock
    $stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
    $bk = Join-Path $StateDir "backup-$stamp"
    New-Item -ItemType Directory -Path $bk -Force | Out-Null
    $failed = 0
    $state = [ordered]@{ Time = $stamp; Config = $ApplicationHostConfig; Added = @(); PercentUBefore = $pu; PercentUSet = $false }
    if ($todo.Count -gt 0) {
        $copy = Join-Path $bk 'applicationHost.config'
        try {
            Copy-Item -LiteralPath $ApplicationHostConfig -Destination $copy -ErrorAction Stop
            $doc = Read-XmlFile $ApplicationHostConfig
            $n = Get-DenyNode $doc $true
            foreach ($s in $todo) { $e = $doc.CreateElement('add'); $e.SetAttribute('sequence', $s); [void]$n.AppendChild($e) }
            $doc.Save($ApplicationHostConfig)
            $after = Read-XmlFile $ApplicationHostConfig
            $chk = @{}; foreach ($a in (Get-DenyNode $after $false).SelectNodes('add')) { $chk[$a.GetAttribute('sequence')] = $true }
            foreach ($s in $todo) { if (-not $chk.ContainsKey($s)) { throw "the rule $(Show-Seq $s) is not there after saving" } }
            $state.Added = @($todo | ForEach-Object { [int[]]$_.ToCharArray() })
            Info "$($todo.Count) request filtering rule(s) added (copy of the file: $copy)"
        } catch {
            Bad "applicationHost.config: $($_.Exception.Message); restoring the copy"
            try { Copy-Item -LiteralPath $copy -Destination $ApplicationHostConfig -Force -ErrorAction Stop } catch { Bad "could not restore it from ${copy}: restore it by hand" }
            $failed++
        }
    }
    if ($setPu) {
        try { New-ItemProperty -LiteralPath $HttpParams -Name PercentUAllowed -PropertyType DWord -Value 0 -Force -ErrorAction Stop | Out-Null; $state.PercentUSet = $true; Info 'PercentUAllowed set to 0: restart the server (or the HTTP service, which stops IIS) for it to apply' }
        catch { Bad "could not set PercentUAllowed: $($_.Exception.Message)"; $failed++ }
    }
    ($state | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath (Join-Path $bk 'state.json') -Encoding ASCII
    Drop-Lock
    Step 'Verdict'
    if ($failed -gt 0) { Warn "$failed step(s) failed (above)."; exit 1 }
    Warn "Interim rules in place. They do not replace the update: install the December 2026 .NET Framework security update and restart. Requests refused by them get 404.5 in the IIS log. To undo: rollback"
    exit 0
}

# ---------- rollback ---------------------------------------------------------
function Invoke-Rollback {
    Write-Host "$ScriptName $ScriptVersion ($ScriptDate) - rollback on $([Environment]::MachineName) at $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    if ($DryRun) { Write-Host 'DRY RUN: nothing will be written' }
    if (-not $DryRun -and -not (Test-Elevated)) { Fatal 'rollback changes applicationHost.config: open PowerShell with Run as Administrator, or add -DryRun' }
    $bk = $BackupDir
    if (-not $bk -and (Test-Path -LiteralPath $StateDir -PathType Container)) {
        $last = Get-ChildItem -LiteralPath $StateDir -Directory -Filter 'backup-*' -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -Last 1
        if ($last) { $bk = $last.FullName }
    }
    if (-not $bk -or -not (Test-Path -LiteralPath (Join-Path $bk 'state.json') -PathType Leaf)) { Fatal "no saved state under $StateDir (or give -BackupDir)" }
    $st = Get-Content -LiteralPath (Join-Path $bk 'state.json') -Raw | ConvertFrom-Json
    $added = @(@($st.Added) | ForEach-Object { -join (@($_) | ForEach-Object { [char][int]$_ }) })
    if (-not $DryRun) { Get-Lock }
    $failed = 0
    Step "Undoing what mitigate added ($bk)"
    if ($added.Count -gt 0) {
        if ($DryRun) { Inf "would take out $($added.Count) request filtering rule(s) from $($st.Config)" }
        else {
            try {
                $copy = Join-Path $bk 'applicationHost.before-rollback.config'
                Copy-Item -LiteralPath $st.Config -Destination $copy -Force -ErrorAction Stop
                $doc = Read-XmlFile $st.Config
                $n = Get-DenyNode $doc $false
                $gone = 0
                if ($n) { foreach ($a in @($n.SelectNodes('add'))) { if ($added -contains $a.GetAttribute('sequence')) { [void]$n.RemoveChild($a); $gone++ } } }
                $doc.Save($st.Config)
                [void](Read-XmlFile $st.Config)
                Info "$gone request filtering rule(s) taken out (copy before: $copy)"
            } catch { Bad "applicationHost.config: $($_.Exception.Message)"; $failed++ }
        }
    }
    if ($st.PercentUSet) {
        if ($DryRun) { Inf 'would put PercentUAllowed back' }
        else {
            try {
                if ($null -eq $st.PercentUBefore) { Remove-ItemProperty -LiteralPath $HttpParams -Name PercentUAllowed -ErrorAction Stop }
                else { Set-ItemProperty -LiteralPath $HttpParams -Name PercentUAllowed -Value ([int]$st.PercentUBefore) -ErrorAction Stop }
                Info 'PercentUAllowed put back (applies when the HTTP service restarts)'
            } catch { Bad "PercentUAllowed: $($_.Exception.Message)"; $failed++ }
        }
    }
    Drop-Lock
    Step 'Verdict'
    if ($failed -gt 0) { Warn "$failed step(s) failed (above)."; exit 1 }
    if ($DryRun) { Info 'DRY RUN: nothing was written.' } else { Rename-Item -LiteralPath $bk -NewName ((Split-Path $bk -Leaf) -replace '^backup-', 'restored-') -ErrorAction SilentlyContinue; Warn 'Restored. Run check.' }
    exit 0
}

# ---------- main -------------------------------------------------------------
if ($Help -or $Command -eq 'help' -or $Command -eq '-h' -or $Command -eq '--help') {
    $on = $false
    foreach ($line in (Get-Content -LiteralPath $MyInvocation.MyCommand.Path)) {
        if ($line.StartsWith('# NemesIIS: .NET Framework', [StringComparison]::Ordinal)) { $on = $true }
        if ($line.StartsWith('# Assisted-by', [StringComparison]::Ordinal)) { break }
        if ($on) { $line -replace '^# ?', '' }
    }
    exit 0
}
switch ($Command) {
    'version' { Write-Host "$ScriptName $ScriptVersion ($ScriptDate)"; exit 0 }
    '--version' { Write-Host "$ScriptName $ScriptVersion ($ScriptDate)"; exit 0 }
    'check' { Invoke-Check }
    'hunt' { Invoke-Hunt }
    'mitigate' { Invoke-Mitigate }
    'rollback' { Invoke-Rollback }
    default { Write-Host "unknown command: $Command (use check, hunt, mitigate, rollback, or version)" -ForegroundColor Red; exit 2 }
}
