# SPDX-License-Identifier: CC0-1.0
# =============================================================================
# PrivacySafe Security Patches: PaperCut NG/MF under targeted attack, Windows  (v1)
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/servers/papercut/
#
# PaperCut reports targeted attacks on internet-facing PaperCut NG and MF Application
# Servers (advance notice of Dec. 24, 2026), chaining flaws it has not yet named. It will
# release NG/MF 26.0.8 and 25.0.15 at 23:00 UTC on Dec. 28, 2026; 26.0.7 and 25.0.14 do not
# include everything, and version 24 and earlier get no fix (move to 26 first). Hive,
# Pocket, Mobility Print, and Print Deploy are not affected. Until the fix: block inbound
# internet access at the firewall, including through a reverse proxy; use a VPN for remote
# access. Changing the port or hiding the address does not protect the server.
#
# Usage (PowerShell; Windows PowerShell 5.1 or PowerShell 7):
#   powershell -ExecutionPolicy Bypass -File .\papercut-ngmf-check.ps1 [command] [options]
#
#   check (default)  the install, the PaperCut Application Server service, the ports its
#                    process listens on, and whether this tool's firewall rule is in place.
#                    Read only. Exit 1 while no fixed version exists, 2 = could not check.
#   hunt             PaperCut's indicators on disk and in the logs: plugins in
#                    [install]\server\lib-ext\, server.log missing or cut short, service
#                    restarts (System log, events 7036 and 7034), outbound connections from
#                    the Application Server, configuration changed in 30 days. Read only.
#                    Exit 0 = nothing found, 1 = something to look at, 2 = could not read.
#   mitigate         add Windows Firewall rules (group "psf-papercut") that block the
#                    Application Server's ports from RemoteAddress Internet, so only the
#                    local subnet, intranet, and VPN ranges reach them. A block rule wins
#                    over any allow rule. -Ports 9191,9192 overrides the detected ports.
#                    -DryRun shows the plan. Needs Administrator.
#   rollback         remove the rules in group "psf-papercut".
#   version          print the script version.
#
# Options: -InstallDir <p>, -Ports <list>, -Days 30, -DryRun.
#
# PaperCut gives no file or command that prints the Application Server version: read it
# in the admin interface, About > Version info. The firewall rule does not see through a
# reverse proxy or port forward on another machine: block those there.
#
# Plain ASCII on purpose.
#
# Assisted-by: Claude Opus 5.5
# =============================================================================
[CmdletBinding()]
param(
    [Parameter(Position = 0)][string]$Command = 'check',
    [string]$InstallDir = '',
    [int[]]$Ports = @(),
    [int]$Days = 30,
    [switch]$DryRun,
    [switch]$Help
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

$ScriptName = 'papercut-ngmf-check.ps1'
$ScriptVersion = '1.0.0'
$ScriptDate = '2026-12-25'
$RuleGroup = 'psf-papercut'
$script:NFound = 0
$script:NUnread = 0

function Step([string]$m) { Write-Host ''; Write-Host "===== $m =====" -ForegroundColor Cyan }
function Info([string]$m) { Write-Host "[+] $m" -ForegroundColor Green }
function Warn([string]$m) { Write-Host "[!] $m" -ForegroundColor Yellow }
function Bad([string]$m) { $script:NFound++; Write-Host "  [BAD] $m" -ForegroundColor Red }
function Caution([string]$m) { $script:NFound++; Write-Host "  [!]   $m" -ForegroundColor Yellow }
function Good([string]$m) { Write-Host "  [OK]  $m" -ForegroundColor Green }
function Inf([string]$m) { Write-Host "  [.]   $m" }
function Unread([string]$m) { $script:NUnread++; Write-Host "  [?]   $m" -ForegroundColor Yellow }
function Fatal([string]$m) { Write-Host "[-] FATAL: $m" -ForegroundColor Red; exit 2 }
$OnWindows = [IO.Path]::DirectorySeparatorChar -eq '\'
function Test-Elevated {
    if (-not $OnWindows) { return $false }
    try { $id = [Security.Principal.WindowsIdentity]::GetCurrent(); return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { return $false }
}
function Banner([string]$c) {
    Write-Host "$ScriptName $ScriptVersion ($ScriptDate) - $c on $([Environment]::MachineName) at $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    Write-Host 'PaperCut NG/MF under targeted attack (PaperCut notice of Dec. 24, 2026; fixes due 23:00 UTC Dec. 28)'
}
function Find-Install {
    if ($InstallDir -ne '') { if (Test-Path -LiteralPath (Join-Path $InstallDir 'server')) { return $InstallDir } else { return $null } }
    $roots = @($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }
    foreach ($r in $roots) { foreach ($n in @('PaperCut MF', 'PaperCut NG')) { $p = Join-Path $r $n; if (Test-Path -LiteralPath (Join-Path $p 'server')) { return $p } } }
    try {
        $svc = Get-CimInstance Win32_Service -Filter "Name LIKE 'PCAppServer%'" -ErrorAction Stop | Select-Object -First 1
        if ($svc -and $svc.PathName -match '^"?(.+?)\\server\\') { return $Matches[1] }
    } catch { }
    return $null
}
function Get-AppPids {
    $ids = @()
    try { $ids = @(Get-CimInstance Win32_Service -Filter "Name LIKE 'PCAppServer%'" -ErrorAction Stop | Where-Object { $_.ProcessId -gt 0 } | ForEach-Object { [int]$_.ProcessId }) } catch { }
    return $ids
}
function Get-AppPorts {
    if ($Ports.Count -gt 0) { return $Ports }
    $found = @()
    foreach ($procId in (Get-AppPids)) { try { $found += @(Get-NetTCPConnection -State Listen -OwningProcess $procId -ErrorAction Stop | ForEach-Object { [int]$_.LocalPort }) } catch { } }
    $found = @($found | Sort-Object -Unique)
    if ($found.Count -eq 0) { $found = @(9191, 9192) }
    return $found
}
function Test-Private([string]$a) { return ($a -match '^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|::1$|f[cd]|fe80:)') }

function Invoke-CheckCmd {
    Banner 'check'
    $home_ = Find-Install
    if (-not $home_) { Write-Host '[i] Not applicable: no PaperCut NG or MF Application Server found (use -InstallDir).'; exit 0 }
    Step 'PaperCut NG or MF Application Server'
    Inf "install: $home_"
    Bad 'PaperCut reports targeted attacks on NG and MF Application Servers and no version is fixed yet: 26.0.8 and 25.0.15 come at 23:00 UTC on Dec. 28, 2026. Read your version under About > Version info'
    Inf 'version 24 or earlier gets no fix: plan the move to 26 now (licensing, system requirements, a tested backup; Site Servers in the same window)'
    Step 'Where it listens'
    $any = $false
    foreach ($procId in (Get-AppPids)) {
        try {
            foreach ($l in @(Get-NetTCPConnection -State Listen -OwningProcess $procId -ErrorAction Stop)) {
                $any = $true
                if ($l.LocalAddress -in @('127.0.0.1', '::1')) { Good "$($l.LocalAddress):$($l.LocalPort) loopback only" }
                else { Caution "$($l.LocalAddress):$($l.LocalPort) listens on a network address: if a firewall, port forward, or reverse proxy reaches it from the internet, it is exposed" }
            }
        } catch { Unread "cannot list the listening ports of process $procId" }
    }
    if (-not $any) { Inf 'no listening port found for the PaperCut Application Server service (is it running?)' }
    Step 'Firewall'
    try {
        $r = @(Get-NetFirewallRule -Group $RuleGroup -ErrorAction Stop)
        if ($r.Count -gt 0) { Good "$($r.Count) rule(s) in group $RuleGroup block the Application Server's ports from the internet" } else { Caution "no rule of this tool: $ScriptName mitigate" }
    } catch { Caution "no rule of this tool: $ScriptName mitigate" }
    Write-Host ''; Write-Host '===== Verdict ====='
    Write-Host '[BAD] Block inbound internet access to the Application Server now, including through reverse proxies and port forwards (a VPN for remote access); limit internal access; run hunt; install 26.0.8 or 25.0.15 as soon as they are out (About > Check for updates)' -ForegroundColor Red
    exit 1
}

function Invoke-Hunt {
    Banner 'hunt'
    $home_ = Find-Install
    if (-not $home_) { Write-Host '[i] Not applicable: no PaperCut NG or MF Application Server found (use -InstallDir).'; exit 0 }
    if ($OnWindows -and -not (Test-Elevated)) { Warn 'not running as Administrator: some logs and connections may be unreadable' }
    Step "Plugins in $home_\server\lib-ext\ (files you did not install are an indicator)"
    $lx = Join-Path $home_ 'server\lib-ext'
    if (Test-Path -LiteralPath $lx) {
        $files = @(Get-ChildItem -LiteralPath $lx -File -Recurse -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch '^readme' })
        if ($files.Count -eq 0) { Good 'nothing but a readme in lib-ext' }
        foreach ($f in $files) { Caution "$($f.FullName) ($($f.Length) bytes, $($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))): confirm your team installed it" }
    } else { Inf 'no lib-ext folder' }
    Step 'server.log (missing, cut short, or edited is an indicator)'
    $sl = Join-Path $home_ 'server\logs\server.log'
    if (-not (Test-Path -LiteralPath $sl)) { Bad "$sl is missing" }
    else {
        $i = Get-Item -LiteralPath $sl
        Inf "$sl : $($i.Length) bytes, changed $($i.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))"
        if ($i.Length -lt 2048) { Caution "$sl is under 2 KB: cut short?" }
    }
    Step 'Configuration changed in the last 30 days'
    foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $home_ 'server') -Filter '*.properties' -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-30) })) { Inf "$($f.FullName) changed $($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')): confirm the change was yours" }
    Step "Service restarts in $Days days (System log)"
    if ($OnWindows) {
        try {
            $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7036, 7034; StartTime = (Get-Date).AddDays(-$Days) } -ErrorAction Stop | Where-Object { $_.Message -match 'PaperCut' })
            $stops = @($ev | Where-Object { $_.Id -eq 7034 -or $_.Message -match 'stopped' })
            Inf "$($ev.Count) PaperCut service state change(s), $($stops.Count) stop(s) or crash(es): PaperCut lists unexplained restarts as an indicator"
            foreach ($e in ($stops | Select-Object -First 5)) { Inf "  $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm')): $(($e.Message -split "`r?`n")[0])" }
        } catch { Unread 'cannot read the System log' }
    }
    Step 'Outbound connections from the Application Server'
    foreach ($procId in (Get-AppPids)) {
        try {
            foreach ($c in @(Get-NetTCPConnection -State Established -OwningProcess $procId -ErrorAction Stop)) {
                if (Test-Private $c.RemoteAddress) { continue }
                if ($c.LocalPort -in (Get-AppPorts)) { continue }
                Caution "the Application Server (process $procId) has a connection to $($c.RemoteAddress):$($c.RemotePort): confirm it is a known service (license, updates, a cloud print service)"
            }
        } catch { Unread "cannot list the connections of process $procId" }
    }
    Step 'Checks in the admin interface (the application log lives in the database)'
    Inf 'Logs > Application Log: accounts created and later deleted, unexpected changes to administrator rights'
    Inf 'Options > Admin Rights and Accounts: administrators and users you do not recognize'
    Inf 'Scan actions, Sites > Site Server List, and settings: changes your team did not make'
    Write-Host ''; Write-Host '===== Verdict ====='
    if ($script:NFound -gt 0) { Warn 'Something to look at (above). If a break-in is suspected: start incident response, secure current backups, wipe and rebuild the Application Server, restore a clean backup from before the activity, and keep public access blocked.'; exit 1 }
    if ($script:NUnread -gt 0) { Warn "Nothing found, but $($script:NUnread) thing(s) could not be read (run as Administrator)."; exit 2 }
    Info 'Nothing found in the files, logs, and connections here. Do the admin interface checks too; a clean result does not prove the server is safe.'
    exit 0
}

function Invoke-Mitigate {
    Banner 'mitigate'
    if ($env:PSF_READ_ONLY -eq '1') { Write-Host 'read-only mode (PSF_READ_ONLY=1): mitigate refused; nothing was changed'; exit 2 }
    if (-not $OnWindows) { Fatal 'mitigate needs Windows; on GNU/Linux use papercut-ngmf-check.sh' }
    if (-not (Find-Install) -and $Ports.Count -eq 0) { Write-Host '[i] Not applicable: no PaperCut NG or MF Application Server found (use -InstallDir or -Ports).'; exit 0 }
    if (-not $DryRun -and -not (Test-Elevated)) { Fatal 'mitigate needs Administrator' }
    $p = @(Get-AppPorts)
    Step "Block ports $($p -join ', ') from RemoteAddress Internet"
    try { if (@(Get-NetFirewallRule -Group $RuleGroup -ErrorAction Stop).Count -gt 0) { Good "group $RuleGroup is already in place"; exit 0 } } catch { }
    if ($DryRun) { Inf "would run: New-NetFirewallRule -DisplayName 'PaperCut NG/MF: block internet (psf)' -Group $RuleGroup -Direction Inbound -Protocol TCP -LocalPort $($p -join ',') -RemoteAddress Internet -Action Block"; Info 'DRY RUN: nothing was changed.'; exit 0 }
    try {
        New-NetFirewallRule -DisplayName 'PaperCut NG/MF: block internet (psf)' -Group $RuleGroup -Direction Inbound -Protocol TCP -LocalPort $p -RemoteAddress Internet -Action Block -Profile Any -ErrorAction Stop | Out-Null
        Good "inbound TCP $($p -join ', ') from the internet is blocked (group $RuleGroup); the local subnet and intranet still reach it"
    } catch { Fatal "the firewall refused the rule: $($_.Exception.Message)" }
    Warn 'Windows decides what "Internet" is from its network settings: test from outside, and block reverse proxies and port forwards on other machines too. Undo with: rollback'
    exit 0
}
function Invoke-Rollback {
    Banner 'rollback'
    if ($env:PSF_READ_ONLY -eq '1') { Write-Host 'read-only mode (PSF_READ_ONLY=1): rollback refused; nothing was changed'; exit 2 }
    if (-not $OnWindows) { Fatal 'rollback needs Windows' }
    $r = @(); try { $r = @(Get-NetFirewallRule -Group $RuleGroup -ErrorAction Stop) } catch { }
    if ($r.Count -eq 0) { Info 'Nothing from this tool to remove.'; exit 0 }
    if ($DryRun) { Inf "would remove $($r.Count) rule(s) in group $RuleGroup"; Info 'DRY RUN: nothing was changed.'; exit 0 }
    if (-not (Test-Elevated)) { Fatal 'rollback needs Administrator' }
    try { Remove-NetFirewallRule -Group $RuleGroup -ErrorAction Stop; Good "removed $($r.Count) rule(s) in group $RuleGroup" } catch { Fatal "could not remove the rules: $($_.Exception.Message)" }
    Warn "The Application Server's ports are open to the internet again, as far as this machine's firewall goes"
    exit 0
}

if ($Help) { Get-Content -LiteralPath $PSCommandPath -TotalCount 44 | ForEach-Object { $_ -replace '^# ?', '' }; exit 0 }
switch ($Command) {
    'version' { Write-Host "$ScriptName $ScriptVersion ($ScriptDate)"; exit 0 }
    '--version' { Write-Host "$ScriptName $ScriptVersion ($ScriptDate)"; exit 0 }
    'check' { Invoke-CheckCmd }
    'hunt' { Invoke-Hunt }
    'mitigate' { Invoke-Mitigate }
    'rollback' { Invoke-Rollback }
    default { Write-Host "unknown command: $Command (use check, hunt, mitigate, rollback, or version)" -ForegroundColor Red; exit 2 }
}
