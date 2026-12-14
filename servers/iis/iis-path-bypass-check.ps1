# SPDX-License-Identifier: CC0-1.0
# =============================================================================
# PrivacySafe Security Patches: IIS path equivalence, out-of-band update  (v1)
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/servers/iis/
#
# IIS path equivalence: Microsoft's out-of-band IIS update of Dec. 10, 2026
# CVE-2026-105519 (CVSS 8.1), exploited, on CISA's Known Exploited Vulnerabilities list
#
# A request with a path that IIS resolves as equivalent to another (CWE-41) gets past an
# application's access restrictions, with no login. Microsoft: depending on the application,
# that exposes information, reaches protected functions, stops the service, or runs code. It
# was disclosed publicly and is exploited, so Microsoft released the update outside its
# monthly schedule. Every supported Windows and Windows Server with IIS is affected, Windows
# Server 2016 included. Microsoft's post about it points to NemesIIS (CVE-2026-142748) and says
# attackers use stolen ASP.NET machine keys to keep access after the update.
#
# Usage (PowerShell; Windows PowerShell 5.1 or PowerShell 7):
#   powershell -ExecutionPolicy Bypass -File .\iis-path-bypass-check.ps1 [command] [options]
#
#   check (default)  the Windows build and update revision, compared with the fixed builds
#                    in the CVE record; whether IIS is installed, and its sites; and, as
#                    Microsoft asks, whether the December 2026 .NET Framework update is in
#                    (System.Web.dll at or above NemesIIS's fixed builds). Read only.
#                    Exit 0 = updated or no IIS, 1 = exposed or something to look at,
#                    2 = something could not be read.
#   hunt             signs of a break-in from the last -Days days: Microsoft Defender's
#                    detection of the exploit (Exploit:Win32/IISMemLeak.BT) and of web shells;
#                    script and assembly files written into the sites' folders; shells and
#                    tools started by w3wp.exe (Security 4688 or Sysmon); and searches for
#                    ASP.NET machine keys (machineKey, AutoGenKeys) in command lines. Read only.
#                    Exit 0 = nothing found, 1 = something to look at, 2 = nothing could be read.
#   version          print the script version.
#
# There is no mitigate: Microsoft has published no workaround for IIS itself, only a custom WAF
# rule for sites already behind Azure Front Door, and the flaw's details are not public. The
# fix is the update: install it, starting with internet-facing servers, and restart.
#
# Options:
#   -ApplicationHostConfig <p>  IIS configuration (default
#                               %windir%\System32\inetsrv\config\applicationHost.config)
#   -Days 30                    how far back hunt looks
#
# If hunt finds signs of a break-in: keep the evidence, take the server off the network, treat
# it as compromised, and give every ASP.NET application on it a new machine key once it is
# rebuilt. Microsoft: rotating keys alone does not remove an attacker or replace the update.
#
# Plain ASCII on purpose.
#
# Assisted-by: Claude Opus 5.5
# =============================================================================
[CmdletBinding()]
param(
    [Parameter(Position = 0)][string]$Command = 'check',
    [string]$ApplicationHostConfig = '',
    [int]$Days = 30,
    [switch]$Help
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

$ScriptName = 'iis-path-bypass-check.ps1'
$ScriptVersion = '1.0.1'
$ScriptDate = '2026-12-12'
$Cve = 'CVE-2026-105519'
$Ref = 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519'

# The first fixed update revision (UBR) for each Windows build, from the CVE record of
# Dec. 10, 2026. Build 26100 is both Windows Server 2025 and Windows 11 24H2, serviced apart.
$FixedServer = @{ 14393 = 9784; 17763 = 9625; 20348 = 6019; 26100 = 34034 }
$FixedClient = @{ 14393 = 9784; 17763 = 9625; 19044 = 7943; 19045 = 7943; 26100 = 10251; 26200 = 10251; 26300 = 10251; 28000 = 3782 }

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

function Get-RegValue([string]$key, [string]$name) {
    try { $p = Get-ItemProperty -LiteralPath $key -ErrorAction Stop; if ($p.PSObject.Properties[$name]) { return $p.$name } } catch { }
    return $null
}
function Expand-PathText([string]$p) {
    if (-not $p) { return '' }
    $p = [Environment]::ExpandEnvironmentVariables($p)
    if ($env:SystemDrive) { $p = $p -ireplace '%SystemDrive%', $env:SystemDrive }
    return $p
}
function Get-FileBuild([string]$path) {
    try {
        $v = (Get-Item -LiteralPath $path -ErrorAction Stop).VersionInfo
        return [version]("{0}.{1}.{2}.{3}" -f $v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart)
    } catch { return $null }
}

# The sites' folders, from applicationHost.config
$script:SiteDirs = @()
function Read-IisConfig {
    if (-not $ApplicationHostConfig -or -not (Test-Path -LiteralPath $ApplicationHostConfig -PathType Leaf)) { return $false }
    try {
        $doc = New-Object Xml.XmlDocument; $doc.XmlResolver = $null; $doc.Load($ApplicationHostConfig)
    } catch { Unread "cannot read ${ApplicationHostConfig}: $($_.Exception.Message)"; return $false }
    foreach ($vd in $doc.SelectNodes('//sites/site/application/virtualDirectory')) {
        $p = Expand-PathText $vd.GetAttribute('physicalPath')
        if ($p -and $script:SiteDirs -notcontains $p) { $script:SiteDirs += $p }
    }
    return $true
}

# ---------- check ------------------------------------------------------------
function Invoke-Check {
    Write-Host "$ScriptName $ScriptVersion ($ScriptDate) - check on $([Environment]::MachineName) at $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    Write-Host "IIS path equivalence: $Cve (exploited, out-of-band update of Dec. 10, 2026)"
    if (-not $OnWindows -or -not $WinDir) { Fatal 'this check reads the Windows machine it runs on' }

    Step 'IIS'
    $haveIis = Read-IisConfig
    $svc = Get-Service -Name 'W3SVC' -ErrorAction SilentlyContinue
    if (-not $haveIis -and -not $svc) { Info 'IIS is not installed here: this flaw has no way in. Nothing to do.'; exit 0 }
    Inf "IIS installed$(if ($svc) { ", W3SVC $($svc.Status)" }); $($script:SiteDirs.Count) site folder(s)"

    Step 'Windows update'
    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = 0; $ubr = 0
    try { $build = [int](Get-RegValue $cv 'CurrentBuildNumber') } catch { }
    try { $ubr = [int](Get-RegValue $cv 'UBR') } catch { }
    $isServer = ([string](Get-RegValue $cv 'InstallationType')) -match 'Server'
    Inf "$([string](Get-RegValue $cv 'ProductName')) $([string](Get-RegValue $cv 'DisplayVersion')), build $build.$ubr ($(if ($isServer) { 'server' } else { 'client' }))"
    $table = $(if ($isServer) { $FixedServer } else { $FixedClient })
    if ($table.ContainsKey($build)) {
        $need = $table[$build]
        if ($ubr -ge $need) { Good "build $build.$ubr has the out-of-band update ($build.$need or later)" }
        else { $script:NExposed++; Bad "build $build.$ubr is older than $build.$need, the fixed build: install Microsoft's out-of-band update of Dec. 10, 2026 and restart" }
    } elseif ($build -lt 14393) {
        $script:NExposed++
        Bad "build ${build}: Windows older than Windows Server 2016 gets no update for this. Take the sites off the internet, or put them behind a WAF rule for $Cve, and move to a supported version"
    } else {
        Review "build ${build}: not in this tool's list of fixed builds. Check the advisory ($Ref)"
    }

    Step '.NET Framework (Microsoft asks for both updates)'
    $sw = $null
    foreach ($fw in @('Framework64', 'Framework')) {
        $p = Join-Path $WinDir "Microsoft.NET\$fw\v4.0.30319\System.Web.dll"
        if (Test-Path -LiteralPath $p -PathType Leaf) { $sw = Get-FileBuild $p; break }
    }
    if (-not $sw) { Inf 'no .NET Framework 4 System.Web.dll: no classic ASP.NET here' }
    else {
        # NemesIIS's fixed builds (CVE-2026-142748): the December 2026 .NET Framework update
        $need = $null
        if ($sw.Minor -eq 8 -and $sw.Build -ge 10000) { $need = [version]'4.8.10011.0' }
        elseif ($sw.Minor -eq 8 -and $sw.Build -ge 9000) { $need = [version]'4.8.9366.0' }
        elseif ($sw.Minor -eq 8) { $need = [version]'4.8.4813.0' }
        elseif ($sw.Minor -ge 6) { $need = [version]'4.7.4152.0' }
        if ($need -and $sw -lt $need) { $script:NExposed++; Bad "System.Web.dll $sw is older than ${need}: the December 2026 .NET Framework update is not installed (NemesIIS, CVE-2026-142748, exploited). nemesiis-check.ps1 checks it in full" }
        elseif ($need) { Good "System.Web.dll ${sw}: the December 2026 .NET Framework update is in" }
        else { Review "System.Web.dll ${sw}: compare it with the advisory" }
    }

    Step 'Verdict'
    if ($script:NExposed -gt 0) {
        Warn "EXPOSED: install the updates above and restart, internet-facing servers first ($Ref). It is exploited and on CISA KEV."
        Warn "Then run hunt. If the sites are behind Azure Front Door, Microsoft's custom WAF rule covers them until the update is in; nothing else is published."
        exit 1
    }
    if ($script:NReview -gt 0) { Warn "$($script:NReview) item(s) need a look by hand (marked above)."; exit 1 }
    if ($script:NUnread -gt 0) { Warn "No exposure found, but $($script:NUnread) thing(s) could not be read."; exit 2 }
    Info "The out-of-band update for $Cve is installed. Run hunt: attacks started before the update."
    exit 0
}

# ---------- hunt -------------------------------------------------------------
function Invoke-Hunt {
    Write-Host "$ScriptName $ScriptVersion ($ScriptDate) - hunt on $([Environment]::MachineName) at $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    Write-Host "IIS path equivalence ($Cve): signs of a break-in from the last $Days days"
    [void](Read-IisConfig)
    $since = (Get-Date).AddDays(-$Days)
    $found = 0; $strong = 0; $read = 0

    Step 'Microsoft Defender'
    try {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = 1006, 1015, 1116, 1117; StartTime = $since } -ErrorAction Stop)
        $read++
        $hits = @($ev | Where-Object { $_.Message -imatch 'IISMemLeak|WebShell|Webshell|Backdoor:(ASP|MSIL)|Exploit:Win32/IIS' })
        foreach ($e in ($hits | Select-Object -First 15)) { $found++; $strong++; Bad "$($e.TimeCreated.ToString('yyyy-MM-dd HH:mm')) Defender event $($e.Id): $((($e.Message -split "`n") | Where-Object { $_ -match 'Name:|Path:|Process Name:' } | ForEach-Object { $_.Trim() }) -join ' | ')" }
        Inf "$($ev.Count) Defender detection event(s), $($hits.Count) of them for the exploit (Exploit:Win32/IISMemLeak.BT) or a web shell"
    } catch { if ($_.Exception.Message -imatch 'No events were found') { $read++; Inf 'no Defender detections' } else { Inf "Defender's log could not be read (another antivirus, or not Administrator): $($_.Exception.Message)" } }

    Step 'Files written into the sites'
    $ext = '^\.(aspx|ashx|asmx|asax|ascx|asp|cshtml|vbhtml|config|dll|exe|ps1|bat|cmd)$'
    $n = 0
    foreach ($d in $script:SiteDirs) {
        if (-not (Test-Path -LiteralPath $d -PathType Container)) { continue }
        $read++
        try {
            foreach ($f in @(Get-ChildItem -LiteralPath $d -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since -and $_.Extension -match $ext })) {
                $n++; $found++
                if ($n -le 25) { Caution "$($f.FullName) ($($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')), $($f.Length) bytes): written in the window; a web shell looks like this, and so does a deployment" }
            }
        } catch { Unread "cannot read $d" }
    }
    Inf "$n script, configuration, or program file(s) written in the sites' folders in the window$(if ($n -gt 25) { '; the first 25 are shown' }). Compare them with your deployments"

    Step 'Programs started by w3wp.exe, and machine-key searches'
    $procs = @()
    foreach ($src in @(@{ Log = 'Security'; Id = 4688; P = 'ParentProcessName'; C = 'NewProcessName'; L = 'CommandLine' }, @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; P = 'ParentImage'; C = 'Image'; L = 'CommandLine' })) {
        try {
            foreach ($e in @(Get-WinEvent -FilterHashtable @{ LogName = $src.Log; Id = $src.Id; StartTime = $since } -ErrorAction Stop)) {
                $x = [xml]$e.ToXml(); $d = @{}
                foreach ($dd in $x.Event.EventData.Data) { $d[$dd.Name] = [string]$dd.'#text' }
                $procs += [pscustomobject]@{ Time = $e.TimeCreated; Parent = $d[$src.P]; Child = $d[$src.C]; Cmd = $d[$src.L] }
            }
            $read++
        } catch { if ($_.Exception.Message -imatch 'No events were found') { $read++ } }
    }
    $shells = '\\(cmd|powershell|pwsh|cscript|wscript|mshta|rundll32|regsvr32|certutil|bitsadmin|whoami|net1?|nltest|reg|findstr|curl)\.exe$'
    $ns = 0; $nk = 0
    foreach ($p in $procs) {
        if ($p.Parent -match '\\w3wp\.exe$' -and $p.Child -match $shells) { $ns++; $found++; $strong++; if ($ns -le 15) { Bad "$($p.Time.ToString('yyyy-MM-dd HH:mm')): w3wp.exe started $(Split-Path $p.Child -Leaf): $($p.Cmd)" } }
        elseif ($p.Cmd -and $p.Cmd -imatch 'machinekey|AutoGenKeys') { $nk++; $found++; $strong++; if ($nk -le 15) { Bad "$($p.Time.ToString('yyyy-MM-dd HH:mm')): a search for ASP.NET machine keys: $($p.Cmd)" } }
    }
    if ($procs.Count -eq 0) { Inf 'no process creation events (turn on Audit Process Creation with command lines, or Sysmon, to have them next time)' }
    else { Inf "$($procs.Count) process start(s) read: $ns shell(s) or tool(s) under w3wp.exe, $nk machine-key search(es)" }

    Step 'Verdict'
    if ($strong -gt 0) {
        Warn "SIGNS OF A BREAK-IN: $strong strong lead(s) above. Keep the evidence, take the server off the network, and treat it as compromised."
        Warn 'Attackers use stolen machine keys to keep access after the update (Microsoft): once the server is rebuilt, give every ASP.NET application on it a new machine key. Rotating keys alone does not remove an attacker.'
        exit 1
    }
    if ($found -gt 0) { Warn "$found item(s) to look at (above)."; exit 1 }
    if ($read -eq 0) { Warn 'Nothing could be read: run as Administrator.'; exit 2 }
    Info 'Nothing found where this could read. The flaw has no published request pattern to look for in the logs, so this is not proof. nemesiis-check.ps1 hunt reads the IIS logs for NemesIIS.'
    exit 0
}

# ---------- main -------------------------------------------------------------
if ($Help -or $Command -eq 'help' -or $Command -eq '-h' -or $Command -eq '--help') {
    $on = $false
    foreach ($line in (Get-Content -LiteralPath $MyInvocation.MyCommand.Path)) {
        if ($line.StartsWith('# IIS path equivalence: Microsoft', [StringComparison]::Ordinal)) { $on = $true }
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
    default { Write-Host "unknown command: $Command (use check, hunt, or version)" -ForegroundColor Red; exit 2 }
}
