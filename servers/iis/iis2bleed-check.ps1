# SPDX-License-Identifier: CC0-1.0
# =============================================================================
# PrivacySafe Security Patches: iis2bleed, an HTTP.sys memory leak over HTTP/2 and HTTP/3  (v1)
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/servers/iis/
#
# iis2bleed: HTTP.sys information disclosure over HTTP/2 and HTTP/3 (December 2026)
# CVE-2026-145705 (CVSS 7.5), fixed in Microsoft's Windows updates of Dec. 8, 2026
#
# A crafted HTTP/2 or HTTP/3 request with byte ranges makes HTTP.sys, the Windows kernel
# driver IIS answers through, send memory past the end of a file: other files IIS has
# cached, such as a site's web.config. No login is needed. The researchers who found it read
# web.config through its 8.3 short name (WEB~1.CON), took the machine key from it, and ran a
# command on the server with a forged ViewState. A request with a small range crashes the
# server instead (bug check 0x3B). HTTP/1.1 is not affected. No attacks were known on
# Dec. 9, 2026; CISA added it to its Known Exploited Vulnerabilities catalog on Dec. 16,
# 2026, with a federal deadline of Dec. 19, so it is now exploited.
#
# Usage (PowerShell; Windows PowerShell 5.1 or PowerShell 7):
#   powershell -ExecutionPolicy Bypass -File .\iis2bleed-check.ps1 [command] [options]
#
#   check (default)  the Windows build, compared with the fixed builds Microsoft lists;
#                    whether HTTP.sys answers over HTTP/2 and HTTP/3 (EnableHttp2Tls,
#                    EnableHttp2Cleartext, EnableHttp3, and the IIS sites with HTTPS);
#                    and, for each site, what the researchers' route to code execution needs:
#                    an 8.3 short name for web.config, runAllManagedModulesForAllRequests not
#                    true, and a machine key written in web.config. Read only.
#                    Exit 0 = updated or not reachable, 1 = exposed or something to look at,
#                    2 = something could not be read.
#   hunt             the IIS logs for requests for 8.3 short names (WEB~1.CON and the like),
#                    and for the researchers' sign of the attack: a 404 for a short name,
#                    then a 206 (a range reply) to the same address; and the System log for
#                    crashes with bug check 0x3B, what a failed attempt leaves. Read only.
#                    Exit 0 = nothing found, 1 = something to look at, 2 = no log could be read.
#   mitigate         until the update is installed: turn HTTP/2 and HTTP/3 off in HTTP.sys
#                    (EnableHttp2Tls, EnableHttp2Cleartext, and EnableHttp3 set to 0), the one
#                    workaround the researchers say stops both the leak and the crash. It
#                    applies to every site and service on the machine and takes effect at the
#                    next restart. With -DenyTilde, also refuse ~ in URLs with IIS request
#                    filtering, which closes only the short-name route to web.config. The
#                    values found are saved first. -DryRun shows the plan. Needs Administrator.
#                    Exit 0 = done or nothing to do, 1 = a step failed, 2 = bad arguments or
#                    no rights.
#   rollback         put back what the last mitigate changed. -DryRun shows what it would do.
#                    Exit 0 = restored, 1 = a step failed, 2 = no saved state.
#   version          print the script version.
#
# Options:
#   -ApplicationHostConfig <p>  IIS configuration (default
#                               %windir%\System32\inetsrv\config\applicationHost.config)
#   -LogDirs D:\logs            more folders holding IIS W3C logs, for hunt
#   -Days 30                    how far back hunt reads logs and events
#   -DenyTilde                  mitigate: also refuse ~ in URLs (request filtering)
#   -StateDir <p>               where saved state and the lock live
#                               (default %ProgramData%\PrivacySafe\iis2bleed)
#   -LockWait 30                seconds to wait for another run's lock
#   -DryRun                     mitigate and rollback: show, change nothing
#
# If a server answered over HTTP/2 or HTTP/3 before it was updated and its web.config could be
# read, change the secrets in web.config (connection strings, a machine key written there)
# after closing the leak: the update does not make a leaked key useless.
#
# Plain ASCII on purpose.
#
# Assisted-by: Claude Opus 5.5
# =============================================================================
[CmdletBinding()]
param(
    [Parameter(Position = 0)][string]$Command = 'check',
    [string]$ApplicationHostConfig = '',
    [string[]]$LogDirs = @(),
    [int]$Days = 30,
    [switch]$DenyTilde,
    [string]$StateDir = '',
    [int]$LockWait = 30,
    [switch]$DryRun,
    [switch]$Help
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

$ScriptName = 'iis2bleed-check.ps1'
$ScriptVersion = '1.0.3'
$ScriptDate = '2026-12-20'
$Cve = 'CVE-2026-145705'
$Ref = 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705'

# Fixed builds Microsoft lists (CVE record), by Windows build: the update revision (UBR) that fixes it.
# Build 26100 is both Windows Server 2025 and Windows 11 24H2, which are serviced apart: only the
# server's fixed revision is in this list. Windows 10 21H2/22H2 and Windows 11 have fixes too; their
# builds are not in this list.
$Fixed = @{ 17763 = 9623; 20348 = 6016; 26100 = 34029 }
# Builds of the versions Microsoft lists as affected: Windows 10 1809, 21H2, 22H2; Server 2019, 2022,
# 2025; Windows 11 24H2 (build 26100, like Server 2025, fixed at the same revision) and 25H2 (26200);
# Windows 11 26H1 and 26H2 are newer. Windows Server 2016 is not listed.
$Listed = @(17763, 19044, 19045, 20348, 26100, 26200)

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
    $StateDir = Join-Path (Join-Path $pd 'PrivacySafe') 'iis2bleed'
}
$HttpParams = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
$H2Names = @('EnableHttp2Tls', 'EnableHttp2Cleartext', 'EnableHttp3')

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
# A registry value, or $null when it is not set
function Get-RegValue([string]$key, [string]$name) {
    try { $p = Get-ItemProperty -LiteralPath $key -ErrorAction Stop; if ($p.PSObject.Properties[$name]) { return $p.$name } } catch { }
    return $null
}

# ---------- IIS configuration ------------------------------------------------
$script:Sites = @()
$script:LogFolders = @()
$script:Doc = $null
function Read-IisConfig {
    if (-not $ApplicationHostConfig -or -not (Test-Path -LiteralPath $ApplicationHostConfig -PathType Leaf)) { return $false }
    try { $doc = Read-XmlFile $ApplicationHostConfig } catch { Unread "cannot read ${ApplicationHostConfig}: $($_.Exception.Message)"; return $false }
    $script:Doc = $doc
    $defLog = '%SystemDrive%\inetpub\logs\LogFiles'
    $d = $doc.SelectSingleNode('//sites/siteDefaults/logFile')
    if ($d -and $d.GetAttribute('directory')) { $defLog = $d.GetAttribute('directory') }
    $script:LogFolders += (Expand-PathText $defLog)
    foreach ($site in $doc.SelectNodes('//sites/site')) {
        $lf = $site.SelectSingleNode('logFile')
        if ($lf -and $lf.GetAttribute('directory')) { $script:LogFolders += (Expand-PathText $lf.GetAttribute('directory')) }
        $https = @($site.SelectNodes("bindings/binding[@protocol='https']")).Count
        foreach ($app in $site.SelectNodes('application')) {
            $vd = $app.SelectSingleNode("virtualDirectory[@path='/']")
            if (-not $vd) { continue }
            $script:Sites += [pscustomobject]@{ Name = $site.GetAttribute('name'); App = $app.GetAttribute('path'); Path = (Expand-PathText $vd.GetAttribute('physicalPath')); Https = $https }
        }
    }
    return $true
}

# The 8.3 short name of a file, or '' when it has none
function Get-ShortName([string]$path) {
    try {
        $fso = New-Object -ComObject Scripting.FileSystemObject
        $sn = [string]$fso.GetFile($path).ShortName
        if ($sn -and $sn -ne (Split-Path $path -Leaf)) { return $sn }
    } catch { }
    return ''
}

# ---------- check ------------------------------------------------------------
function Invoke-Check {
    Write-Host "$ScriptName $ScriptVersion ($ScriptDate) - check on $([Environment]::MachineName) at $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    Write-Host "iis2bleed: $Cve, HTTP.sys memory leak over HTTP/2 and HTTP/3"
    if (-not $OnWindows -or -not $WinDir) { Fatal 'this check reads the Windows machine it runs on' }

    Step 'Windows'
    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = 0; $ubr = 0
    try { $build = [int](Get-RegValue $cv 'CurrentBuildNumber') } catch { }
    try { $ubr = [int](Get-RegValue $cv 'UBR') } catch { }
    $name = [string](Get-RegValue $cv 'ProductName'); $disp = [string](Get-RegValue $cv 'DisplayVersion')
    Inf "$name $disp, build $build.$ubr"
    $updated = $false; $listed = ($Listed -contains $build) -or $build -gt 26200
    $isServer = ([string](Get-RegValue $cv 'InstallationType')) -match 'Server'
    if ($Fixed.ContainsKey($build) -and ($build -ne 26100 -or $isServer)) {
        if ($ubr -ge $Fixed[$build]) { $updated = $true; Good "build $build.$ubr has the fix ($build.$($Fixed[$build]) or later)" }
        else { Bad "build $build.$ubr is older than $build.$($Fixed[$build]), the fixed build: install the Dec. 8, 2026 Windows update and restart" }
    } elseif ($listed) {
        Review "build $build.${ubr}: Microsoft lists this Windows version as affected, and its fixed build is not in this tool. Compare it with the advisory ($Ref), or confirm the December 2026 update is installed"
    } else {
        $updated = $true
        Good "build ${build}: not among the versions Microsoft lists as affected (Windows Server 2016 is not listed)"
    }

    Step 'HTTP/2 and HTTP/3 in HTTP.sys'
    $tls = Get-RegValue $HttpParams 'EnableHttp2Tls'; $clr = Get-RegValue $HttpParams 'EnableHttp2Cleartext'; $h3 = Get-RegValue $HttpParams 'EnableHttp3'
    $h2on = ($null -eq $tls -or [int]$tls -ne 0)
    # The researchers: HTTP/3 is off on Server 2022 unless it was turned on; assume it is on in newer versions.
    $h3on = $(if ($null -ne $h3) { [int]$h3 -ne 0 } else { $build -gt 20348 })
    $h2c = ($null -ne $clr -and [int]$clr -ne 0)
    Inf "EnableHttp2Tls $(if ($null -eq $tls) { 'not set (on: the default)' } else { $tls }), EnableHttp2Cleartext $(if ($null -eq $clr) { 'not set' } else { $clr }), EnableHttp3 $(if ($null -eq $h3) { "not set ($(if ($h3on) { 'assumed on' } else { 'off on this version' }))" } else { $h3 })"
    $haveIis = Read-IisConfig
    $https = @($script:Sites | Where-Object { $_.Https -gt 0 } | ForEach-Object { $_.Name } | Sort-Object -Unique)
    if ($haveIis) { Inf "IIS sites with HTTPS: $(if ($https.Count) { $https -join ', ' } else { 'none' })" } else { Inf 'IIS is not installed; other programs can still answer through HTTP.sys' }
    $reach = ($h2on -and ($https.Count -gt 0 -or -not $haveIis)) -or $h3on -or $h2c
    if (-not $reach) { Good 'HTTP.sys does not answer over HTTP/2 or HTTP/3 here' }
    elseif (-not $updated) {
        $script:NExposed++; $v = @(); if ($h2on -or $h2c) { $v += 'HTTP/2' }; if ($h3on) { $v += 'HTTP/3' }
        Bad "HTTP.sys answers over $($v -join ' and ') without the fix: one request can leak cached files or crash the server"
    } else { Inf 'HTTP/2 or HTTP/3 is on, with the fix in place' }
    Inf "Test from outside: curl -so /dev/null -w '%{http_version}\n' --http2 https://your-site/ prints 2 when HTTP/2 is on (behind a CDN it tests the CDN). It does not test HTTP/3"

    Step "The route to web.config and the machine key"
    $d8 = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' 'NtfsDisable8dot3NameCreation'
    Inf "NtfsDisable8dot3NameCreation $(if ($null -eq $d8) { 'not set' } else { $d8 }) (0 = short names made on every volume, 1 = on none, 2 = per volume, 3 = on all but the system volume). Files made before it was set keep theirs"
    $ramm = $false
    if ($haveIis) { $m = $script:Doc.SelectSingleNode('//system.webServer/modules'); if ($m -and $m.GetAttribute('runAllManagedModulesForAllRequests') -eq 'true') { $ramm = $true } }
    $routes = 0; $keys = 0
    foreach ($s in $script:Sites) {
        $wc = Join-Path $s.Path 'web.config'
        if (-not (Test-Path -LiteralPath $wc -PathType Leaf)) { continue }
        $sn = Get-ShortName $wc
        $key = $false; $r = $ramm
        try {
            $doc = Read-XmlFile $wc
            $mk = $doc.SelectSingleNode("//*[local-name()='system.web']/*[local-name()='machineKey']")
            if ($mk -and $mk.GetAttribute('validationKey') -and $mk.GetAttribute('validationKey') -notmatch '^AutoGenerate') { $key = $true; $keys++ }
            $mo = $doc.SelectSingleNode("//*[local-name()='system.webServer']/*[local-name()='modules']")
            if ($mo -and $mo.HasAttribute('runAllManagedModulesForAllRequests')) { $r = ($mo.GetAttribute('runAllManagedModulesForAllRequests') -eq 'true') }
        } catch { Unread "${wc}: cannot be parsed"; continue }
        $line = "$($s.Name)$($s.App): web.config short name $(if ($sn) { $sn } else { 'none' }), runAllManagedModulesForAllRequests $(if ($r) { 'true' } else { 'not true' }), machine key $(if ($key) { 'written in web.config' } else { 'not written there' })"
        if ($sn -and -not $r) {
            $routes++
            if ($key -and -not $updated -and $reach) { $script:NExposed++; Bad "${line}: every condition of the researchers' route to code execution is met" }
            elseif ($key) { Caution "${line}: the leak can reach the machine key here" }
            else { Caution "${line}: the leak can reach web.config and the secrets in it" }
        } else { Inf $line }
    }
    if ($script:Sites.Count -gt 0 -and $routes -eq 0) { Good 'no web.config the short-name route reaches' }

    Step 'Verdict'
    if ($script:NExposed -gt 0) {
        Warn "EXPOSED: install the Dec. 8, 2026 Windows update and restart ($Ref). It is exploited: CISA added it to its KEV catalog on Dec. 16, 2026 (deadline Dec. 19). Until then: 'mitigate -DryRun', then 'mitigate', and restart."
        Warn 'If web.config could be read before, change its secrets (connection strings, the machine key) once the leak is closed. Then run hunt.'
        exit 1
    }
    if ($script:NReview -gt 0) { Warn "$($script:NReview) item(s) need a look by hand (marked above)."; exit 1 }
    if ($script:NUnread -gt 0) { Warn "Nothing exposed found, but $($script:NUnread) thing(s) could not be read."; exit 2 }
    if ($routes -gt 0 -and $updated) { Info "Updated. $routes web.config file(s) have a short name: if this server answered over HTTP/2 or HTTP/3 before the update, run hunt, and change their secrets if it finds anything." ; exit 0 }
    Info "Not exposed to $Cve here."
    exit 0
}

# ---------- hunt -------------------------------------------------------------
function Get-W3cIndex([string]$line) {
    $f = @($line.Substring(8).Trim() -split ' '); $ix = @{}
    for ($i = 0; $i -lt $f.Count; $i++) { $ix[$f[$i]] = $i }
    return $ix
}
function Get-W3cField($parts, $ix, [string]$name) {
    if ($ix.ContainsKey($name) -and $ix[$name] -lt $parts.Count) { return [string]$parts[$ix[$name]] }
    return ''
}
function Invoke-Hunt {
    Write-Host "$ScriptName $ScriptVersion ($ScriptDate) - hunt on $([Environment]::MachineName) at $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    [void](Read-IisConfig)
    $since = (Get-Date).AddDays(-$Days)
    $found = 0; $strong = 0
    $short = New-Object Text.RegularExpressions.Regex('~\d', 'IgnoreCase')
    $config = New-Object Text.RegularExpressions.Regex('~\d+\.(?:con|conf|config)(?:$|[^a-z])', 'IgnoreCase')

    Step "IIS logs from the last $Days days"
    $files = @()
    foreach ($d in (@($script:LogFolders) + @($LogDirs))) {
        if (-not $d -or -not (Test-Path -LiteralPath $d -PathType Container)) { continue }
        $files += @(Get-ChildItem -LiteralPath $d -Recurse -File -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since } | Sort-Object LastWriteTime)
    }
    if ($files.Count -eq 0) { Unread 'no IIS log could be read: give the log folder with -LogDirs, or run as Administrator' }
    $seen = @{}      # address -> the first 404 for a short name
    $pairs = @{}     # address -> the first 206 after it
    $nshort = 0; $ncfg = 0
    foreach ($f in $files) {
        try { $reader = New-Object IO.StreamReader((New-Object IO.FileStream($f.FullName, 'Open', 'Read', 'ReadWrite'))) } catch { Unread "cannot read $($f.FullName)"; continue }
        $ix = @{}
        try {
            while ($null -ne ($line = $reader.ReadLine())) {
                if ($line.StartsWith('#Fields:')) { $ix = Get-W3cIndex $line; continue }
                if ($line.StartsWith('#') -or $ix.Count -eq 0) { continue }
                $p = $line -split ' '
                $uri = Get-W3cField $p $ix 'cs-uri-stem'; $st = Get-W3cField $p $ix 'sc-status'; $ip = Get-W3cField $p $ix 'c-ip'
                if ($short.IsMatch($uri)) {
                    $nshort++
                    if ($config.IsMatch($uri)) { $ncfg++; if ($ncfg -le 20) { Caution "$($f.Name): a request for the short name of a configuration file: $line" } }
                    if ($st -eq '404' -and $ip -and -not $seen.ContainsKey($ip)) { $seen[$ip] = $line }
                } elseif ($st -eq '206' -and $ip -and $seen.ContainsKey($ip) -and -not $pairs.ContainsKey($ip)) { $pairs[$ip] = $line }
            }
        } finally { $reader.Dispose() }
    }
    $found += $ncfg
    foreach ($k in $pairs.Keys) { $found++; $strong++; Bad "${k}: a 404 for a short name, then a 206 (a range reply), the sign of this attack the researchers give.`n          first: $($seen[$k])`n          then:  $($pairs[$k])" }
    if ($files.Count -gt 0) { Inf "$($files.Count) log file(s) read: $nshort request(s) for short names, $ncfg for a configuration file's, $($pairs.Count) address(es) with a 404 for a short name followed by a 206. Short-name scanners alone cause 404s; the 206 after them is the sign. HTTP/2 and HTTP/3 requests are logged like the others" }

    Step 'Crashes (bug check 0x3B)'
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 1001; StartTime = $since } -ErrorAction Stop | Where-Object { $_.Message -imatch '0x0000003b|0x3b\b' })
        foreach ($e in ($ev | Select-Object -First 10)) { $found++; Caution "$($e.TimeCreated.ToString('yyyy-MM-dd HH:mm')): the server crashed with bug check 0x3B: $(($e.Message -split "`n")[0].Trim())" }
        Inf "$($ev.Count) crash(es) with bug check 0x3B: what a failed attempt leaves; read the dump (http.sys in the stack) to tell"
    } catch { if ($_.Exception.Message -imatch 'No events were found') { Inf 'no crash reports' } else { Unread "cannot read the System log: $($_.Exception.Message)" } }

    Step 'Verdict'
    if ($strong -gt 0) { Warn "$strong address(es) show the sign of this attack. Close the leak (update, or mitigate), then change the secrets in the web.config files of the sites they reached, the machine key among them, and look for a ViewState attack (unexpected programs under w3wp.exe)."; exit 1 }
    if ($found -gt 0) { Warn "$found lead(s) to look at (above)."; exit 1 }
    if ($script:NUnread -gt 0 -and $files.Count -eq 0) { exit 2 }
    if ($script:NUnread -gt 0) { Warn "Nothing found, but $($script:NUnread) thing(s) could not be read."; exit 2 }
    Info 'Nothing found where this could read. Logs that were rotated or trimmed leave gaps: this is not proof.'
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

# ---------- mitigate ---------------------------------------------------------
function Invoke-Mitigate {
    Write-Host "$ScriptName $ScriptVersion ($ScriptDate) - mitigate on $([Environment]::MachineName) at $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    if ($DryRun) { Write-Host 'DRY RUN: nothing will be written' }
    if (-not $OnWindows) { Fatal 'mitigate changes the Windows machine it runs on' }
    if (-not $DryRun -and -not (Test-Elevated)) { Fatal 'mitigate changes HTTP.sys settings: open PowerShell with Run as Administrator, or add -DryRun' }
    $before = [ordered]@{}
    foreach ($n in $H2Names) { $before[$n] = Get-RegValue $HttpParams $n }
    $todo = @($H2Names | Where-Object { $null -eq $before[$_] -or [int]$before[$_] -ne 0 })
    $tilde = $false
    if ($DenyTilde) {
        if (-not (Read-IisConfig)) { Fatal "no IIS configuration at $ApplicationHostConfig for -DenyTilde" }
        $n = Get-DenyNode $script:Doc $false
        $tilde = -not ($n -and @($n.SelectNodes("add[@sequence='~']")).Count -gt 0)
    }

    Step 'Plan'
    foreach ($n in $todo) { Inf "set $n to 0 (now: $(if ($null -eq $before[$n]) { 'not set' } else { $before[$n] }))" }
    if ($todo.Count -eq 0) { Inf 'HTTP/2 and HTTP/3 are already off in HTTP.sys' }
    if ($tilde) { Inf "add the request filtering rule <add sequence=`"~`" /> to $ApplicationHostConfig" }
    elseif (-not $DenyTilde) { Inf 'URLs with ~ left alone (add -DenyTilde to refuse them; that closes only the short-name route)' }
    if ($todo.Count -eq 0 -and -not $tilde) { Info 'Nothing to change.'; exit 0 }
    Caution 'HTTP/2 and HTTP/3 go off for every site and service on this machine, gRPC included, at the next restart'
    if ($DryRun) { Step 'Verdict'; Info "DRY RUN: the values found now would be saved under $StateDir for rollback."; exit 0 }

    Get-Lock
    $stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
    $bk = Join-Path $StateDir "backup-$stamp"
    New-Item -ItemType Directory -Path $bk -Force | Out-Null
    $state = [ordered]@{ Time = $stamp; Before = $before; Set = @(); Config = $ApplicationHostConfig; Tilde = $false }
    ($state | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath (Join-Path $bk 'state.json') -Encoding ASCII
    $failed = 0
    foreach ($n in $todo) {
        try { New-ItemProperty -LiteralPath $HttpParams -Name $n -PropertyType DWord -Value 0 -Force -ErrorAction Stop | Out-Null; $state.Set += $n; Info "$n = 0" }
        catch { Bad "${n}: $($_.Exception.Message)"; $failed++ }
    }
    if ($tilde) {
        $copy = Join-Path $bk 'applicationHost.config'
        try {
            Copy-Item -LiteralPath $ApplicationHostConfig -Destination $copy -ErrorAction Stop
            $doc = Read-XmlFile $ApplicationHostConfig
            $e = $doc.CreateElement('add'); $e.SetAttribute('sequence', '~'); [void](Get-DenyNode $doc $true).AppendChild($e)
            $doc.Save($ApplicationHostConfig)
            if (@((Get-DenyNode (Read-XmlFile $ApplicationHostConfig) $false).SelectNodes("add[@sequence='~']")).Count -eq 0) { throw 'the rule is not there after saving' }
            $state.Tilde = $true; Info "~ refused in URLs (copy of the file: $copy)"
        } catch {
            Bad "applicationHost.config: $($_.Exception.Message); restoring the copy"
            try { Copy-Item -LiteralPath $copy -Destination $ApplicationHostConfig -Force -ErrorAction Stop } catch { Bad "could not restore it from ${copy}: restore it by hand" }
            $failed++
        }
    }
    ($state | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath (Join-Path $bk 'state.json') -Encoding ASCII
    Drop-Lock
    Step 'Verdict'
    if ($failed -gt 0) { Warn "$failed step(s) failed (above)."; exit 1 }
    Warn 'Restart the server for HTTP.sys to read the new values, then check from outside that HTTPS answers with HTTP/1.1. This does not replace the update. To undo: rollback'
    exit 0
}

# ---------- rollback ---------------------------------------------------------
function Invoke-Rollback {
    Write-Host "$ScriptName $ScriptVersion ($ScriptDate) - rollback on $([Environment]::MachineName) at $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    if ($DryRun) { Write-Host 'DRY RUN: nothing will be written' }
    if (-not $DryRun -and -not (Test-Elevated)) { Fatal 'rollback changes HTTP.sys settings: open PowerShell with Run as Administrator, or add -DryRun' }
    $last = $null
    if (Test-Path -LiteralPath $StateDir -PathType Container) { $last = Get-ChildItem -LiteralPath $StateDir -Directory -Filter 'backup-*' -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -Last 1 }
    if (-not $last -or -not (Test-Path -LiteralPath (Join-Path $last.FullName 'state.json'))) { Fatal "no saved state under $StateDir" }
    $st = Get-Content -LiteralPath (Join-Path $last.FullName 'state.json') -Raw | ConvertFrom-Json
    if (-not $DryRun) { Get-Lock }
    $failed = 0
    Step "Putting back what mitigate changed ($($last.Name))"
    foreach ($n in @($st.Set)) {
        $old = $st.Before.$n
        if ($DryRun) { Inf "would put $n back to $(if ($null -eq $old) { 'not set' } else { $old })"; continue }
        try {
            if ($null -eq $old) { Remove-ItemProperty -LiteralPath $HttpParams -Name $n -ErrorAction Stop } else { Set-ItemProperty -LiteralPath $HttpParams -Name $n -Value ([int]$old) -ErrorAction Stop }
            Info "$n put back"
        } catch { Bad "${n}: $($_.Exception.Message)"; $failed++ }
    }
    if ($st.Tilde) {
        if ($DryRun) { Inf "would take the ~ rule out of $($st.Config)" }
        else {
            try {
                Copy-Item -LiteralPath $st.Config -Destination (Join-Path $last.FullName 'applicationHost.before-rollback.config') -Force -ErrorAction Stop
                $doc = Read-XmlFile $st.Config
                $n = Get-DenyNode $doc $false
                if ($n) { foreach ($a in @($n.SelectNodes("add[@sequence='~']"))) { [void]$n.RemoveChild($a) } }
                $doc.Save($st.Config); [void](Read-XmlFile $st.Config)
                Info 'the ~ rule taken out'
            } catch { Bad "applicationHost.config: $($_.Exception.Message)"; $failed++ }
        }
    }
    Drop-Lock
    Step 'Verdict'
    if ($failed -gt 0) { Warn "$failed step(s) failed (above)."; exit 1 }
    if ($DryRun) { Info 'DRY RUN: nothing was written.' } else { Rename-Item -LiteralPath $last.FullName -NewName ($last.Name -replace '^backup-', 'restored-') -ErrorAction SilentlyContinue; Warn 'Restored. Restart the server for HTTP.sys to read the values. Run check.' }
    exit 0
}

# ---------- main -------------------------------------------------------------
if ($Help -or $Command -eq 'help' -or $Command -eq '-h' -or $Command -eq '--help') {
    $on = $false
    foreach ($line in (Get-Content -LiteralPath $MyInvocation.MyCommand.Path)) {
        if ($line.StartsWith('# iis2bleed: HTTP.sys', [StringComparison]::Ordinal)) { $on = $true }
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
