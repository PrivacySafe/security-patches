# SPDX-License-Identifier: CC0-1.0
# =============================================================================
# PrivacySafe Security Patches: GitHub fake fixes, malware in replies to bug reports  (v1)
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/threats/github-fake-fixes/
#
# Attackers reply to GitHub bug reports, within minutes and quoting the exact error and
# version, with a PowerShell command that "fixes" the bug: it downloads and runs malware.
# They targeted users of Codex and Claude Code among others. BleepingComputer (Dec. 19, 2026)
# counted 50 such comments from 36 accounts across 45 repositories, among them Audacity
# (issue 13144), Bambu Studio, and v2rayN, and tied the command to the domain syslog[.]sbs
# and a download that starts runtime.exe. What the malware installs, and how the attackers
# got the accounts, were not known. Reading an issue runs nothing: pasting the command does.
#
# Usage (PowerShell; Windows PowerShell 5.1 or PowerShell 7):
#   powershell -ExecutionPolicy Bypass -File .\fake-fix-check.ps1 [command] [options]
#
#   hunt (default)   look for signs that a fake fix ran on this computer: the PowerShell
#                    history of every user (PSReadLine) for syslog.sbs and for commands that
#                    download and run code (iwr, irm, DownloadString, Invoke-Expression, iex,
#                    -EncodedCommand); runtime.exe in folders users can write (AppData,
#                    Temp, Downloads, Public), in Prefetch, in Run keys, and in scheduled tasks;
#                    syslog.sbs in the DNS cache, the hosts file, and the PowerShell and DNS
#                    client event logs; and Microsoft Defender's detection history. Read only.
#                    Exit 0 = nothing found, 1 = something to look at, 2 = something could not
#                    be read (run it as Administrator to read every user).
#   check            whether syslog.sbs is blocked in the hosts file, and whether PowerShell
#                    script block logging is on (it records what a pasted command ran). Read
#                    only. Exit 0 = blocked and logged, 1 = not, 2 = could not read.
#   mitigate         add 0.0.0.0 entries for syslog.sbs and www.syslog.sbs to the hosts file,
#                    marked, and flush the DNS cache; with -Logging, also turn on PowerShell
#                    script block logging. The values found are saved first. -DryRun shows
#                    the plan. Needs Administrator. Exit 0 = done, 1 = a step failed, 2 = no rights.
#   rollback         remove the marked hosts entries, and put script block logging back as
#                    mitigate found it. Exit 0 = done, 1 = a step failed, 2 = nothing saved.
#   version          print the script version.
#
# Options:
#   -Users alice,bob   hunt only these profiles (default: every profile under C:\Users)
#   -Days 30           how far back hunt reads event logs
#   -Logging           mitigate: also turn on PowerShell script block logging
#   -StateDir <p>      saved state and the lock (default %ProgramData%\PrivacySafe\github-fake-fixes)
#   -DryRun            mitigate and rollback: show, change nothing
#
# A hit means: if the command ran, disconnect the computer from the network; on a work
# computer, call the security team from another device with the issue link and the time.
# Keep the evidence. From a clean device, change the GitHub password, replace every token
# and SSH key the computer could use (Claude Code, Codex, and other AI tools keep tokens in
# the profile too), and review GitHub's security log, authorized apps, and recent commits.
# The domain alone is a published indicator, not proof of infection, and other campaigns
# use other names: the pattern to remember is a stranger's command in a bug report.
#
# Plain ASCII on purpose.
#
# Assisted-by: Claude Opus 5.5
# =============================================================================
[CmdletBinding()]
param(
    [Parameter(Position = 0)][string]$Command = 'hunt',
    [string[]]$Users = @(),
    [int]$Days = 30,
    [switch]$Logging,
    [string]$StateDir = '',
    [switch]$DryRun,
    [switch]$Help
)
Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

$ScriptName = 'fake-fix-check.ps1'
$ScriptVersion = '1.0.0'
$ScriptDate = '2026-12-20'
$Domains = @('syslog.sbs', 'www.syslog.sbs')
$DomainRe = 'syslog\.sbs|syslog\[\.\]sbs'
$FileName = 'runtime.exe'
# a command that fetches code and runs it: the shape of every fake fix
$RunRe = '(iwr|irm|curl|wget|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile|Net\.WebClient|Start-BitsTransfer)[^\r\n]*(\|\s*(iex|Invoke-Expression)|;\s*(iex|Invoke-Expression|Start-Process|&\s))|(iex|Invoke-Expression)\s*\(?\s*\(?\s*(iwr|irm|New-Object)|-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{40,}|mshta\s+https?:'
$Mark = '# psf-security-patches: fake-fix-check.ps1 mitigate (GitHub fake fixes). Remove with: rollback'
$SbLogKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'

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
if ($StateDir -eq '') {
    $pd = $env:ProgramData
    if (-not $pd) { $pd = Join-Path ([IO.Path]::GetTempPath()) 'ProgramData' }
    $StateDir = Join-Path (Join-Path $pd 'PrivacySafe') 'github-fake-fixes'
}
$HostsFile = if ($env:PSF_HOSTS_FILE) { $env:PSF_HOSTS_FILE } elseif ($env:windir) { Join-Path $env:windir 'System32\drivers\etc\hosts' } else { '/etc/hosts' }
$UsersRoot = if ($env:PSF_USERS_ROOT) { $env:PSF_USERS_ROOT } elseif ($env:SystemDrive) { Join-Path $env:SystemDrive 'Users' } else { '/home' }

function Test-Elevated {
    if (-not $OnWindows) { return $false }
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}
function Get-RegValue([string]$key, [string]$name) {
    try { $p = Get-ItemProperty -LiteralPath $key -ErrorAction Stop; if ($p.PSObject.Properties[$name]) { return $p.$name } } catch { }
    return $null
}
function Get-Profiles {
    $all = @()
    try { $all = @(Get-ChildItem -LiteralPath $UsersRoot -Directory -ErrorAction Stop | Where-Object { $_.Name -notin @('Public', 'Default', 'Default User', 'All Users') }) } catch { Unread "cannot list ${UsersRoot}: $($_.Exception.Message)" }
    if ($Users.Count -gt 0) { $all = @($all | Where-Object { $Users -contains $_.Name }) }
    return $all
}
function Short([string]$s, [int]$n = 160) { $s = ($s -replace '\s+', ' ').Trim(); if ($s.Length -gt $n) { return $s.Substring(0, $n) + '...' } return $s }

# ---------- hunt -------------------------------------------------------------
function Invoke-Hunt {
    Write-Host "$ScriptName $ScriptVersion ($ScriptDate) - hunt on $([Environment]::MachineName) at $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    Write-Host 'GitHub fake fixes: PowerShell commands in replies to bug reports (syslog.sbs, runtime.exe)'
    if ($OnWindows -and -not (Test-Elevated)) { Warn 'not running as Administrator: other users'' profiles, Prefetch, and some event logs may be unreadable' }
    $profiles = @(Get-Profiles)

    Step 'PowerShell history (PSReadLine), every profile'
    $seen = 0
    foreach ($p in $profiles) {
        $hist = Join-Path $p.FullName 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
        $alt = Join-Path $p.FullName '.local/share/powershell/PSReadLine/ConsoleHost_history.txt'
        foreach ($h in @($hist, $alt)) {
            if (-not (Test-Path -LiteralPath $h -PathType Leaf)) { continue }
            $seen++
            $lines = @()
            try { $lines = @(Get-Content -LiteralPath $h -ErrorAction Stop) } catch { Unread "cannot read ${h}"; continue }
            $n = 0
            foreach ($l in $lines) {
                if ($l -match $DomainRe) { Bad "$($p.Name): the history holds a command naming syslog.sbs: $(Short $l)"; $n++ }
                elseif ($l -match $RunRe) { Caution "$($p.Name): a command that downloads and runs code: $(Short $l). Was it pasted from a GitHub reply?"; $n++ }
                if ($n -ge 10) { Inf "$($p.Name): more lines like these in $h"; break }
            }
            if ($n -eq 0) { Good "$($p.Name): nothing of the kind in $h ($($lines.Count) lines)" }
        }
    }
    if ($seen -eq 0) { Inf 'no PSReadLine history found (a profile that never used PowerShell interactively has none)' }

    Step "$FileName where users can write, and in Prefetch"
    $hits = 0
    $done = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($p in $profiles) {
        foreach ($sub in @('AppData\Local', 'AppData\Roaming', 'AppData\Local\Temp', 'Downloads', 'Desktop', 'Documents')) {
            $d = Join-Path $p.FullName $sub
            if (-not (Test-Path -LiteralPath $d)) { continue }
            try {
                foreach ($f in @(Get-ChildItem -LiteralPath $d -Filter $FileName -File -Recurse -Depth 4 -ErrorAction SilentlyContinue)) {
                    if (-not $done.Add($f.FullName)) { continue }
                    $hits++; $sig = ''
                    try { $s = Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction Stop; $sig = "signature $($s.Status)$(if ($s.SignerCertificate) { ', ' + $s.SignerCertificate.Subject })" } catch { }
                    $hash = ''; try { $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash } catch { }
                    Caution "$($f.FullName) ($($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')), $($f.Length) bytes, $sig, SHA-256 $hash): many programs ship a runtime.exe; one in a user folder written since early December deserves a look"
                }
            } catch { }
        }
    }
    $more = @(); if ($env:PUBLIC) { $more += $env:PUBLIC }; if ($env:windir) { $more += (Join-Path $env:windir 'Temp') }
    foreach ($d in $more) {
        if (-not $d -or -not (Test-Path -LiteralPath $d)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $d -Filter $FileName -File -Recurse -Depth 3 -ErrorAction SilentlyContinue)) { $hits++; Caution "$($f.FullName) ($($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')))" }
    }
    $pf = if ($env:windir) { Join-Path $env:windir 'Prefetch' } else { '' }
    if ($pf -and (Test-Path -LiteralPath $pf)) {
        try { foreach ($f in @(Get-ChildItem -LiteralPath $pf -Filter 'RUNTIME.EXE-*.pf' -ErrorAction Stop)) { $hits++; Caution "Prefetch shows runtime.exe ran, last at $($f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) ($($f.Name)): find which runtime.exe" } } catch { Unread 'cannot read Prefetch (run as Administrator)' }
    }
    if ($hits -eq 0) { Good "no $FileName in user folders, and none in Prefetch" }

    Step 'Run keys and scheduled tasks'
    $auto = 0
    $runKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce')
    if ($OnWindows) {
        try { foreach ($sid in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction Stop | Where-Object { $_.PSChildName -match '^S-1-5-21-[0-9-]+$' })) { $runKeys += "Registry::HKEY_USERS\$($sid.PSChildName)\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" } } catch { }
        foreach ($k in $runKeys) {
            try {
                $props = Get-ItemProperty -LiteralPath $k -ErrorAction Stop
                foreach ($pp in $props.PSObject.Properties) {
                    if ($pp.Name -like 'PS*') { continue }
                    $v = [string]$pp.Value
                    if ($v -match "$DomainRe|\\$([regex]::Escape($FileName))") { $auto++; Bad "${k}: $($pp.Name) = $(Short $v)" }
                    elseif ($v -match $RunRe) { $auto++; Caution "${k}: $($pp.Name) starts a download-and-run command: $(Short $v)" }
                }
            } catch { }
        }
        try {
            foreach ($t in @(Get-ScheduledTask -ErrorAction Stop)) {
                foreach ($a in @($t.Actions)) {
                    $txt = "$($a.Execute) $($a.Arguments)"
                    if ($txt -match "$DomainRe|\\$([regex]::Escape($FileName))") { $auto++; Bad "scheduled task $($t.TaskPath)$($t.TaskName): $(Short $txt)" }
                    elseif ($txt -match $RunRe) { $auto++; Caution "scheduled task $($t.TaskPath)$($t.TaskName) runs a download-and-run command: $(Short $txt)" }
                }
            }
        } catch { Unread 'cannot list scheduled tasks' }
    }
    if ($auto -eq 0) { Good 'no Run key or scheduled task names syslog.sbs, runtime.exe, or a download-and-run command' }

    Step 'syslog.sbs in the DNS cache, the hosts file, and the event logs'
    if ($OnWindows) {
        try { $c = @(Get-DnsClientCache -ErrorAction Stop | Where-Object { $_.Entry -match $DomainRe }); if ($c.Count -gt 0) { Bad "the DNS cache holds $($c[0].Entry): this computer looked the domain up recently" } else { Good 'not in the DNS cache' } } catch { Unread 'cannot read the DNS cache' }
    }
    try {
        $hl = @(Get-Content -LiteralPath $HostsFile -ErrorAction Stop | Where-Object { $_ -match $DomainRe -and $_ -notmatch '^\s*#' })
        $bad = @($hl | Where-Object { $_ -notmatch '^\s*(0\.0\.0\.0|127\.0\.0\.1|::1?)\s' })
        if ($bad.Count -gt 0) { Bad "the hosts file points syslog.sbs at an address: $(Short ($bad -join '; ')). Something on this computer wrote it" }
        elseif ($hl.Count -gt 0) { Good 'the hosts file blocks syslog.sbs' }
        else { Inf "the hosts file does not name syslog.sbs ($ScriptName mitigate blocks it)" }
    } catch { Unread "cannot read $HostsFile" }
    $since = (Get-Date).AddDays(-$Days)
    foreach ($q in @(@{ Log = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; What = 'PowerShell script block log' }, @{ Log = 'Microsoft-Windows-DNS-Client/Operational'; Id = 3008; What = 'DNS client log' }, @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 22; What = 'Sysmon DNS events' })) {
        if (-not $OnWindows) { break }
        try {
            $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $q.Log; Id = $q.Id; StartTime = $since } -ErrorAction Stop | Where-Object { $_.Message -match $DomainRe } | Select-Object -First 5)
            if ($ev.Count -gt 0) { foreach ($e in $ev) { Bad "$($q.What), $($e.TimeCreated.ToString('yyyy-MM-dd HH:mm')): $(Short $e.Message)" } }
            else { Good "$($q.What): nothing naming syslog.sbs in $Days days" }
        } catch { Inf "$($q.What): not available or empty ($($q.Log))" }
    }

    Step 'Microsoft Defender detections'
    if ($OnWindows) {
        try {
            $det = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $since })
            if ($det.Count -gt 0) { foreach ($d in ($det | Select-Object -First 10)) { Caution "$($d.InitialDetectionTime.ToString('yyyy-MM-dd HH:mm')): $(Short ([string]($d.Resources -join ', ')))" } }
            else { Good "no detections in $Days days" }
        } catch { Inf 'Defender detection history is not available (another antivirus, or no rights)' }
    }

    Step 'AI coding tools on this computer'
    foreach ($p in $profiles) {
        $tools = @()
        foreach ($t in @('.claude', '.codex', '.cursor', '.gemini', 'AppData\Roaming\Claude', 'AppData\Roaming\Cursor')) { if (Test-Path -LiteralPath (Join-Path $p.FullName $t)) { $tools += $t } }
        if ($tools.Count -gt 0) { Inf "$($p.Name): $($tools -join ', '). These were the targets; if a fake fix ran in this profile, replace the tokens these tools keep" }
    }

    Step 'Verdict'
    if ($script:NFound -gt 0) {
        Warn "$($script:NFound) thing(s) to look at (above). If a fake fix ran: disconnect the computer, keep the evidence, and from a clean device change the GitHub password and replace every token and SSH key it could use. Then review GitHub's security log, authorized apps, and recent commits."
        exit 1
    }
    if ($script:NUnread -gt 0) { Warn "Nothing found, but $($script:NUnread) thing(s) could not be read (run as Administrator)."; exit 2 }
    Info 'Nothing found. The indicators come from one report; other campaigns use other names. Never run a command a stranger posts in a bug report.'
    exit 0
}

# ---------- check, mitigate, rollback ----------------------------------------
function Get-HostsBlocked {
    try { $t = @(Get-Content -LiteralPath $HostsFile -ErrorAction Stop) } catch { return $null }
    foreach ($d in $Domains) { if (-not ($t | Where-Object { $_ -match "^\s*(0\.0\.0\.0|127\.0\.0\.1)\s+$([regex]::Escape($d))(\s|$)" })) { return $false } }
    return $true
}
function Invoke-CheckCmd {
    Write-Host "$ScriptName $ScriptVersion ($ScriptDate) - check on $([Environment]::MachineName) at $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    Step 'Hosts file'
    $b = Get-HostsBlocked
    $rc = 0
    if ($null -eq $b) { Unread "cannot read $HostsFile"; $rc = 2 }
    elseif ($b) { Good "syslog.sbs is blocked in $HostsFile" }
    else { Caution "syslog.sbs is not blocked: $ScriptName mitigate"; $rc = 1 }
    if ($OnWindows) {
        Step 'PowerShell script block logging'
        $v = Get-RegValue $SbLogKey 'EnableScriptBlockLogging'
        if ($v -eq 1) { Good 'on: what a pasted command runs is recorded in Microsoft-Windows-PowerShell/Operational (event 4104)' }
        else { Caution "off: a pasted command leaves only the PSReadLine history. $ScriptName mitigate -Logging turns it on"; if ($rc -eq 0) { $rc = 1 } }
    }
    Step 'Verdict'
    if ($rc -eq 0) { Info 'Blocked and logged. Run hunt for signs of an earlier run.' } else { Warn 'See above. Run hunt for signs of an earlier run.' }
    exit $rc
}
function Invoke-Mitigate {
    Write-Host "$ScriptName $ScriptVersion ($ScriptDate) - mitigate on $([Environment]::MachineName)"
    if ($env:PSF_READ_ONLY -eq '1') { Write-Host 'read-only mode (PSF_READ_ONLY=1): mitigate refused; nothing was changed'; exit 2 }
    if ($OnWindows -and -not (Test-Elevated) -and -not $DryRun -and -not $env:PSF_HOSTS_FILE) { Fatal 'mitigate needs Administrator (or add -DryRun)' }
    $failed = 0
    Step 'Block syslog.sbs in the hosts file'
    $b = Get-HostsBlocked
    if ($b) { Good 'already blocked' }
    elseif ($DryRun) { foreach ($d in $Domains) { Inf "would add: 0.0.0.0 $d" } }
    else {
        try {
            if (-not (Test-Path -LiteralPath $StateDir)) { New-Item -ItemType Directory -Path $StateDir -Force | Out-Null }
            Copy-Item -LiteralPath $HostsFile -Destination (Join-Path $StateDir 'hosts.before') -Force
            $add = @('', $Mark) + @($Domains | ForEach-Object { "0.0.0.0 $_  $Mark" })
            Add-Content -LiteralPath $HostsFile -Value $add -Encoding ASCII -ErrorAction Stop
            Good "added 0.0.0.0 entries for $($Domains -join ' and ') to $HostsFile (copy in $StateDir)"
            if ($OnWindows) { try { Clear-DnsClientCache -ErrorAction Stop; Good 'flushed the DNS cache' } catch { Caution 'could not flush the DNS cache: ipconfig /flushdns' } }
        } catch { $failed++; Write-Host "  [BAD] cannot write ${HostsFile}: $($_.Exception.Message)" -ForegroundColor Red }
    }
    if ($Logging -and $OnWindows) {
        Step 'PowerShell script block logging'
        $v = Get-RegValue $SbLogKey 'EnableScriptBlockLogging'
        if ($v -eq 1) { Good 'already on' }
        elseif ($DryRun) { Inf "would set $SbLogKey EnableScriptBlockLogging = 1" }
        else {
            try {
                if (-not (Test-Path -LiteralPath $StateDir)) { New-Item -ItemType Directory -Path $StateDir -Force | Out-Null }
                Set-Content -LiteralPath (Join-Path $StateDir 'sblog.before') -Value ([string]$v) -Encoding ASCII
                if (-not (Test-Path -LiteralPath $SbLogKey)) { New-Item -Path $SbLogKey -Force | Out-Null }
                New-ItemProperty -LiteralPath $SbLogKey -Name 'EnableScriptBlockLogging' -Value 1 -PropertyType DWord -Force | Out-Null
                Good 'turned on (new PowerShell sessions log their script blocks to event 4104)'
            } catch { $failed++; Write-Host "  [BAD] cannot set ${SbLogKey}: $($_.Exception.Message)" -ForegroundColor Red }
        }
    }
    Step 'Verdict'
    if ($DryRun) { Info 'DRY RUN: nothing was changed.'; exit 0 }
    if ($failed -gt 0) { Warn "$failed step(s) failed (above)."; exit 1 }
    Info "Done. Undo with: $ScriptName rollback. A hosts entry stops this one domain only: the lasting defense is never to run a command a stranger posts in a bug report."
    exit 0
}
function Invoke-Rollback {
    Write-Host "$ScriptName $ScriptVersion ($ScriptDate) - rollback on $([Environment]::MachineName)"
    if ($env:PSF_READ_ONLY -eq '1') { Write-Host 'read-only mode (PSF_READ_ONLY=1): rollback refused; nothing was changed'; exit 2 }
    $failed = 0; $did = 0
    Step 'Hosts file'
    try {
        $t = @(Get-Content -LiteralPath $HostsFile -ErrorAction Stop)
        $keep = @($t | Where-Object { -not $_.Contains($Mark) })
        if ($keep.Count -lt $t.Count) {
            while ($keep.Count -gt 0 -and $keep[-1] -eq '') { $keep = @($keep[0..($keep.Count - 2)]) }
            if ($DryRun) { Inf "would remove $($t.Count - $keep.Count) marked line(s)" }
            else { Set-Content -LiteralPath $HostsFile -Value $keep -Encoding ASCII -ErrorAction Stop; Good "removed $($t.Count - $keep.Count) marked line(s)"; $did++ }
        } else { Inf 'no marked lines' }
    } catch { $failed++; Write-Host "  [BAD] cannot rewrite ${HostsFile}: $($_.Exception.Message)" -ForegroundColor Red }
    $sb = Join-Path $StateDir 'sblog.before'
    if ($OnWindows -and (Test-Path -LiteralPath $sb)) {
        Step 'PowerShell script block logging'
        $old = (Get-Content -LiteralPath $sb -Raw).Trim()
        if ($DryRun) { Inf "would put EnableScriptBlockLogging back to '$old'" }
        else {
            try {
                if ($old -eq '') { Remove-ItemProperty -LiteralPath $SbLogKey -Name 'EnableScriptBlockLogging' -ErrorAction Stop } else { New-ItemProperty -LiteralPath $SbLogKey -Name 'EnableScriptBlockLogging' -Value ([int]$old) -PropertyType DWord -Force | Out-Null }
                Remove-Item -LiteralPath $sb -Force; Good 'put back as mitigate found it'; $did++
            } catch { $failed++; Write-Host "  [BAD] cannot restore ${SbLogKey}: $($_.Exception.Message)" -ForegroundColor Red }
        }
    }
    Step 'Verdict'
    if ($DryRun) { Info 'DRY RUN: nothing was changed.'; exit 0 }
    if ($failed -gt 0) { exit 1 }
    if ($did -eq 0) { Info 'Nothing from this tool to remove.'; exit 0 }
    Info 'Rolled back.'; exit 0
}

if ($Help -or $Command -in @('help', '-h', '--help')) {
    $in = $false
    foreach ($l in (Get-Content -LiteralPath $PSCommandPath)) { if ($l -match '^# =+$') { if ($in) { break } else { $in = $true; continue } }; if ($in) { Write-Host ($l -replace '^# ?', '') } }
    exit 0
}
switch ($Command) {
    'version' { Write-Host "$ScriptName $ScriptVersion ($ScriptDate)"; exit 0 }
    '--version' { Write-Host "$ScriptName $ScriptVersion ($ScriptDate)"; exit 0 }
    'hunt' { Invoke-Hunt }
    'check' { Invoke-CheckCmd }
    'mitigate' { Invoke-Mitigate }
    'rollback' { Invoke-Rollback }
    default { Write-Host "unknown command: $Command (use hunt, check, mitigate, rollback, or version)" -ForegroundColor Red; exit 2 }
}
