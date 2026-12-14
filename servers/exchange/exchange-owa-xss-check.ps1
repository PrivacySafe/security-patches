# SPDX-License-Identifier: CC0-1.0
# =============================================================================
# PrivacySafe Security Patches: Exchange Server OWA cross-site scripting  (v1)
#
# If this software is helpful, consider a donation to our 501c3 nonprofit:
# https://privacysafe.foundation
# Help and documentation: https://privacysafe.app/docs/security-patches/servers/exchange/
#
# Exchange Server OWA cross-site scripting (exploited, no update yet, December 2026)
# CVE-2026-145693 (CVSS 9.3), mitigated by M2, the mitigation for CVE-2026-42897
#
# A crafted email runs the sender's script when it is read in Outlook on the web (OWA) on
# an on-premises Exchange Server, so the sender can read and send mail as the reader.
# Microsoft sees attacks and has no update yet; Exchange Online is not affected. Its
# mitigation, M2, is the one it shipped in May 2026 for CVE-2026-42897. It relies on Content
# Security Policy, so it does not protect OWA opened in Internet Explorer or Edge's IE mode.
#
# Microsoft's own sources disagree on which servers M2 reaches. Its blog says the Emergency
# Mitigation (EM) Service applies it on Exchange SE servers updated to June 2026 or later;
# its EM Service documentation lists M2 only for builds up to the June 2026 SU
# (15.02.2562.043). Administrators report that on the November 2026 SU (15.02.2562.057)
# EOMT 26.07.21.1515 skips the server and M2 stays blocked. So this tool does not trust the
# build number: it reads which mitigations each server reports as applied and as blocked.
#
# Usage (Exchange Management Shell, or PowerShell on an Exchange server):
#   powershell -ExecutionPolicy Bypass -File .\exchange-owa-xss-check.ps1 [command] [options]
#
#   check (default)  for every Exchange server: version and build (SE, 2019 or 2016), whether
#                    M2 is applied or blocked, the EM Service setting for the organization and
#                    the server, and on this server the MSExchangeMitigation service, the IIS
#                    URL Rewrite module M2 needs, and Edge's IE mode policy (the site list is
#                    read for OWA's host names when it is a file this can open). Read only.
#                    Exit 0 = M2 applied everywhere, 1 = a server is exposed or needs a look,
#                    2 = Exchange could not be read.
#   mitigate         on this server: start the MSExchangeMitigation service and set it to
#                    start automatically, and turn the EM Service on for this server, so it
#                    can apply M2 by itself. With -EomtPath, also run Microsoft's Exchange
#                    On-premises Mitigation Tool for CVE-2026-42897, but only after checking
#                    that the file carries a valid Microsoft signature. The organization-wide
#                    setting is changed only with -Organization. -DryRun shows the plan and
#                    changes nothing. Needs an elevated Exchange Management Shell.
#                    Exit 0 = done or nothing to do, 1 = a step failed, 2 = bad arguments or
#                    no rights.
#   rollback         put the service and the EM settings back as the last mitigate found them.
#                    EOMT's changes are undone with EOMT itself (see the README). -DryRun shows
#                    what it would do.
#                    Exit 0 = restored, 1 = a step failed, 2 = no saved state.
#   version          print the script version.
#
# Options:
#   -Server EX01,EX02    servers to check (default: every server but Edge Transport)
#   -EomtPath <p>        EOMT.ps1, downloaded by you from https://aka.ms/UnifiedEOMT, for mitigate
#   -Organization        mitigate: also turn on the EM Service for the whole organization
#   -StateDir <p>        where the saved state and the lock live
#                        (default %ProgramData%\PrivacySafe\exchange-owa-xss)
#   -LockWait 30         seconds to wait for another run's lock
#   -DryRun              mitigate and rollback: show, change nothing
#
# This tool never downloads anything, and never runs a file that is not signed by Microsoft.
# M2 is a mitigation, not an update: install Microsoft's security update for Exchange SE when
# it ships. Exchange 2016 and 2019 are out of support, and Microsoft says to consider them
# permanently vulnerable.
#
# Plain ASCII on purpose.
#
# Assisted-by: Claude Opus 5.5
# =============================================================================
[CmdletBinding()]
param(
    [Parameter(Position = 0)][string]$Command = 'check',
    [string[]]$Server = @(),
    [string]$EomtPath = '',
    [switch]$Organization,
    [string]$StateDir = '',
    [int]$LockWait = 30,
    [switch]$DryRun,
    [switch]$Help
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'

$ScriptName = 'exchange-owa-xss-check.ps1'
$ScriptVersion = '1.0.1'
$ScriptDate = '2026-12-12'
$Cve = 'CVE-2026-145693'
$MitigationCve = 'CVE-2026-42897'
$Ref = 'https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145693'

# Exchange SE builds (Microsoft Learn, Exchange Server build numbers)
$SeJune2026 = [version]'15.2.2562.43'     # June 2026 SU, KB5094139: the last build the EM Service documentation lists M2 for

# ---------- counters and output ----------------------------------------------
$script:NExposed = 0    # a server without M2 applied
$script:NUnread = 0     # something could not be read
$script:NReview = 0     # needs a look by hand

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

if ($StateDir -eq '') {
    $pd = $env:ProgramData
    if (-not $pd) { $pd = Join-Path ([IO.Path]::GetTempPath()) 'ProgramData' }
    $StateDir = Join-Path (Join-Path $pd 'PrivacySafe') 'exchange-owa-xss'
}

function Test-Elevated {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

# The Exchange cmdlets: already there in the Exchange Management Shell; otherwise the local
# snap-in is added, as the Exchange Management Shell itself does.
function Connect-Exchange {
    if (Get-Command Get-ExchangeServer -ErrorAction SilentlyContinue) { return $true }
    try { Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn -ErrorAction Stop } catch { }
    if (Get-Command Get-ExchangeServer -ErrorAction SilentlyContinue) { return $true }
    return $false
}

# "Version 15.2 (Build 2562.57)" -> 15.2.2562.57
function Get-BuildOf($s) {
    $t = [string]$s.AdminDisplayVersion
    $m = [regex]::Match($t, 'Version\s+(\d+)\.(\d+)\s+\(Build\s+(\d+)\.(\d+)\)')
    if ($m.Success) { return [version]("{0}.{1}.{2}.{3}" -f $m.Groups[1].Value, $m.Groups[2].Value, $m.Groups[3].Value, $m.Groups[4].Value) }
    return $null
}

# The build of this server, security update included: ExSetup.exe's file version.
function Get-LocalBuild {
    $dir = $env:ExchangeInstallPath
    if (-not $dir) { return $null }
    $exe = Join-Path (Join-Path $dir 'Bin') 'ExSetup.exe'
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { return $null }
    try {
        $v = (Get-Item -LiteralPath $exe).VersionInfo
        return [version]("{0}.{1}.{2}.{3}" -f $v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart)
    } catch { return $null }
}

function Get-ProductName([version]$b) {
    if (-not $b) { return 'Exchange (version unknown)' }
    if ($b.Major -eq 15 -and $b.Minor -eq 2 -and $b.Build -ge 2562) { return 'Exchange Server SE' }
    if ($b.Major -eq 15 -and $b.Minor -eq 2) { return 'Exchange Server 2019' }
    if ($b.Major -eq 15 -and $b.Minor -eq 1) { return 'Exchange Server 2016' }
    return "Exchange $b"
}

function Test-HasM2($list) {
    foreach ($x in @($list)) { if ([string]$x -match '^\s*M2(\.|\s|$)') { return $true } }
    return $false
}
function Get-M2Names($list) {
    return (@(@($list) | Where-Object { [string]$_ -match '^\s*M2(\.|\s|$)' } | ForEach-Object { [string]$_ }) -join ', ')
}

function Test-IsLocal([string]$name) {
    $n = $name.Split('.')[0]
    return ($n -ieq $env:COMPUTERNAME)
}

# ---------- check ------------------------------------------------------------
function Invoke-Check {
    Write-Host "$ScriptName $ScriptVersion ($ScriptDate) - check on $([Environment]::MachineName) at $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    Write-Host "Exchange OWA cross-site scripting: $Cve (exploited, no update yet); mitigation M2 ($MitigationCve)"
    if (-not (Connect-Exchange)) { Fatal 'the Exchange cmdlets are not available: run this in the Exchange Management Shell on an Exchange server' }

    Step 'Organization'
    $orgOn = $null
    try {
        $org = Get-OrganizationConfig -ErrorAction Stop
        $orgOn = [bool]$org.MitigationsEnabled
        if ($orgOn) { Good 'the EM Service is on for the organization (MitigationsEnabled)' }
        else { $script:NExposed++; Bad "the EM Service is off for the organization, so no server applies M2 by itself. Turn it on (mitigate -Organization), or run EOMT on every server" }
    } catch { Unread "cannot read the organization's EM setting: $($_.Exception.Message)" }

    Step 'Servers'
    try {
        $all = @(Get-ExchangeServer -ErrorAction Stop | Where-Object { [string]$_.ServerRole -notmatch 'Edge' })
    } catch { Fatal "cannot list the Exchange servers: $($_.Exception.Message)" }
    if ($Server.Count -gt 0) { $all = @($all | Where-Object { $Server -contains $_.Name }) }
    if ($all.Count -eq 0) { Fatal 'no Exchange server to check (Edge Transport servers do not run OWA)' }
    $old = 0
    foreach ($s in $all) {
        $b = Get-BuildOf $s
        $local = Test-IsLocal ([string]$s.Name)
        if ($local) { $lb = Get-LocalBuild; if ($lb) { $b = $lb } }
        $prod = Get-ProductName $b
        $applied = @(); $blocked = @()
        try { $applied = @($s.MitigationsApplied) } catch { }
        try { $blocked = @($s.MitigationsBlocked) } catch { }
        $srvOn = $true
        try { if ($null -ne $s.MitigationsEnabled) { $srvOn = [bool]$s.MitigationsEnabled } } catch { }
        $where = "$($s.Name): $prod $b"
        if (-not $local) { $where += ' (build without the security update; run this on the server for the exact one)' }
        Write-Host ''
        Write-Host "  $where"
        if ($prod -ne 'Exchange Server SE') {
            $old++
            Bad "$($s.Name): out of support. Microsoft says to consider it permanently vulnerable; its coming update is for SE only. Plan the move to SE or Exchange Online, and until then treat OWA on it as exposed"
        }
        if (Test-HasM2 $blocked) {
            $script:NExposed++
            Bad "$($s.Name): M2 is blocked ($(Get-M2Names $blocked)): OWA is not protected. Remove it from MitigationsBlocked (Set-ExchangeServer $($s.Name) -MitigationsBlocked @{Remove='...'}) only once you know why it was blocked; on servers with a later update than June 2026 administrators report M2 stays blocked, so treat this server as unmitigated"
        } elseif (Test-HasM2 $applied) {
            Good "$($s.Name): M2 applied ($(Get-M2Names $applied))"
        } else {
            $script:NExposed++
            Bad "$($s.Name): M2 is not applied: OWA is not protected against $Cve"
        }
        if (-not $srvOn) { $script:NExposed++; Bad "$($s.Name): the EM Service is off for this server (MitigationsEnabled False)" }
        if ($b -and $prod -eq 'Exchange Server SE' -and $b -gt $SeJune2026) {
            Review "$($s.Name): newer than the June 2026 SU (15.2.2562.43), the last build Microsoft's EM Service documentation lists M2 for. Administrators report EOMT skips such servers (November 2026 SU is 15.2.2562.57). Confirm M2 is applied above, and with the Exchange Health Checker (https://aka.ms/ExchangeHealthChecker)"
        }
        if ($b -and $prod -eq 'Exchange Server SE' -and $b -lt $SeJune2026) {
            Review "$($s.Name): older than the June 2026 SU: the EM Service cannot fetch mitigations released from July 2026, so run EOMT for $MitigationCve (mitigate -EomtPath) and install the latest SU"
        }
    }

    Step 'This server'
    $svc = Get-Service -Name 'MSExchangeMitigation' -ErrorAction SilentlyContinue
    if (-not $svc) { Inf 'no MSExchangeMitigation service here (not an Exchange mailbox server, or Exchange older than 2016 CU22 / 2019 CU11)' }
    else {
        $start = ''
        try { $start = (Get-CimInstance Win32_Service -Filter "Name='MSExchangeMitigation'" -ErrorAction Stop).StartMode } catch { }
        if ($svc.Status -eq 'Running') { Good "MSExchangeMitigation is running (start mode $start)" }
        else { $script:NExposed++; Bad "MSExchangeMitigation is $($svc.Status) (start mode $start): the EM Service cannot apply or refresh M2 here. Start it (mitigate)" }
    }
    $rw = $false
    foreach ($k in @('HKLM:\SOFTWARE\Microsoft\IIS Extensions\URL Rewrite', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\IIS Extensions\URL Rewrite')) { if (Test-Path -LiteralPath $k) { $rw = $true } }
    if ($env:windir -and (Test-Path -LiteralPath (Join-Path $env:windir 'System32\inetsrv\rewrite.dll') -PathType Leaf)) { $rw = $true }
    if ($rw) { Good 'IIS URL Rewrite is installed (the EM Service and EOMT apply mitigations as URL Rewrite rules)' }
    elseif ($svc) { Review 'IIS URL Rewrite was not found: the EM Service and EOMT need it to apply mitigations. EOMT installs it when it can reach the internet' }

    Step 'OWA in Internet Explorer and Edge IE mode'
    Inf 'M2 relies on Content Security Policy, which Internet Explorer and Edge in IE mode do not apply: OWA opened that way is not protected'
    $hosts = @()
    try {
        foreach ($v in @(Get-OwaVirtualDirectory -ADPropertiesOnly -ErrorAction Stop)) {
            foreach ($u in @($v.InternalUrl, $v.ExternalUrl)) { if ($u) { $hosts += ([uri][string]$u).Host.ToLowerInvariant() } }
        }
    } catch { }
    $hosts = @($hosts | Sort-Object -Unique)
    if ($hosts.Count -gt 0) { Inf "OWA host names: $($hosts -join ', ')" }
    $pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
    $level = $null; $list = $null
    try { $p = Get-ItemProperty -LiteralPath $pol -ErrorAction Stop; if ($p.PSObject.Properties['InternetExplorerIntegrationLevel']) { $level = $p.InternetExplorerIntegrationLevel }; if ($p.PSObject.Properties['InternetExplorerIntegrationSiteList']) { $list = [string]$p.InternetExplorerIntegrationSiteList } } catch { }
    if ($level -eq 1) { Inf "Edge's IE mode is on by policy on this machine (InternetExplorerIntegrationLevel 1). The policy that matters is the one your users' computers get" }
    if ($list) {
        Inf "Enterprise Mode site list: $list"
        $text = $null
        if ($list -notmatch '^https?://') { try { $text = [IO.File]::ReadAllText(($list -replace '^file:///?', '')) } catch { } }
        if ($null -eq $text) { Review "the site list could not be read here: check by hand that no OWA host name is in it" }
        else {
            $hit = @($hosts | Where-Object { $text -imatch [regex]::Escape($_) })
            if ($hit.Count -gt 0) { $script:NExposed++; Bad "the site list names $($hit -join ', '): OWA opens in IE mode for your users, where M2 does not protect it. Take it out of the list" }
            elseif ($hosts.Count -gt 0) { Good 'the site list names none of the OWA host names' }
        }
    } else { Inf 'no Enterprise Mode site list set by policy on this machine; make sure the one your users get does not open OWA in IE mode' }

    Step 'Verdict'
    if ($script:NExposed -gt 0) {
        Warn "EXPOSED: $($script:NExposed) problem(s) above. Exploited email reaches OWA users on those servers ($Cve)."
        Warn "Run 'mitigate -DryRun', then 'mitigate' (with -EomtPath where the EM Service cannot apply M2). Where M2 still does not apply, keep OWA off the internet, or ask users to read mail in Outlook, until Microsoft ships the update."
        if ($old -gt 0) { Warn "$old server(s) run Exchange 2016 or 2019, out of support: plan the move." }
        exit 1
    }
    if ($old -gt 0) { Warn "$old server(s) run Exchange 2016 or 2019: out of support and, Microsoft says, permanently vulnerable."; exit 1 }
    if ($script:NReview -gt 0) { Warn "$($script:NReview) item(s) need a look by hand (marked above)."; exit 1 }
    if ($script:NUnread -gt 0) { Warn "M2 is applied where this could read, but $($script:NUnread) thing(s) could not be read, so this is not a clean result."; exit 2 }
    Info "M2 is applied on every server checked. It is a mitigation, not an update: install Microsoft's security update for Exchange SE when it ships ($Ref)."
    exit 0
}

# ---------- lock and state -----------------------------------------------------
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

# EOMT is run only when it carries a valid Authenticode signature from Microsoft.
function Test-MicrosoftSigned([string]$path) {
    try { $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop } catch { return "cannot read its signature: $($_.Exception.Message)" }
    if ($sig.Status -ne 'Valid') { return "its signature is $($sig.Status)" }
    $subj = [string]$sig.SignerCertificate.Subject
    if ($subj -notmatch 'O=Microsoft Corporation') { return "it is signed by $subj, not Microsoft" }
    return ''
}

# ---------- mitigate ---------------------------------------------------------
function Invoke-Mitigate {
    Write-Host "$ScriptName $ScriptVersion ($ScriptDate) - mitigate on $([Environment]::MachineName) at $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    if ($DryRun) { Write-Host 'DRY RUN: nothing will be changed' }
    if (-not $DryRun -and -not (Test-Elevated)) { Fatal 'mitigate changes a service and Exchange settings: open the Exchange Management Shell with Run as Administrator, or add -DryRun' }
    if (-not (Connect-Exchange)) { Fatal 'the Exchange cmdlets are not available: run this in the Exchange Management Shell on an Exchange server' }
    if ($EomtPath) {
        if (-not (Test-Path -LiteralPath $EomtPath -PathType Leaf)) { Fatal "no file at $EomtPath" }
        $why = Test-MicrosoftSigned $EomtPath
        if ($why) { Fatal "$EomtPath will not be run: $why. Download EOMT again from https://aka.ms/UnifiedEOMT" }
    }
    $me = $null
    try { $me = Get-ExchangeServer -Identity $env:COMPUTERNAME -ErrorAction Stop } catch { Fatal "this machine is not an Exchange server, or it cannot be read: $($_.Exception.Message)" }
    $svc = Get-Service -Name 'MSExchangeMitigation' -ErrorAction SilentlyContinue
    $start = ''
    if ($svc) { try { $start = (Get-CimInstance Win32_Service -Filter "Name='MSExchangeMitigation'" -ErrorAction Stop).StartMode } catch { } }
    $orgOn = $null
    try { $orgOn = [bool](Get-OrganizationConfig -ErrorAction Stop).MitigationsEnabled } catch { }
    $srvOn = $true
    try { if ($null -ne $me.MitigationsEnabled) { $srvOn = [bool]$me.MitigationsEnabled } } catch { }

    Step 'Plan'
    $plan = 0
    if ($svc -and ($start -ne 'Auto')) { $plan++; Inf "set MSExchangeMitigation to start automatically (now: $start)" }
    if ($svc -and $svc.Status -ne 'Running') { $plan++; Inf "start MSExchangeMitigation (now: $($svc.Status))" }
    if (-not $svc) { Caution 'no MSExchangeMitigation service on this server: only EOMT can apply M2 here' }
    if (-not $srvOn) { $plan++; Inf "turn the EM Service on for $($me.Name) (Set-ExchangeServer -MitigationsEnabled `$true)" }
    if ($orgOn -eq $false) {
        if ($Organization) { $plan++; Inf 'turn the EM Service on for the organization (Set-OrganizationConfig -MitigationsEnabled $true)' }
        else { Caution 'the EM Service is off for the organization: add -Organization to turn it on, or every server needs EOMT' }
    }
    if (Test-HasM2 @($me.MitigationsBlocked)) { Caution "M2 is in MitigationsBlocked on $($me.Name): left alone, because someone blocked it on purpose or Microsoft's earlier guidance did. Read the README before removing it" }
    if ($EomtPath) { $plan++; Inf "run $EomtPath -CVE `"$MitigationCve`" (signed by Microsoft)" }
    if ($plan -eq 0) { Info 'Nothing to change here.'; if (-not (Test-HasM2 @($me.MitigationsApplied))) { Warn "M2 is still not applied on $($me.Name): run mitigate with -EomtPath" ; exit 1 }; exit 0 }
    if ($DryRun) { Step 'Verdict'; Info "DRY RUN: $plan change(s) would be made. The state found now would be saved under $StateDir for rollback."; exit 0 }

    Get-Lock
    $stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ')
    $state = [pscustomobject]@{ Time = $stamp; Server = [string]$me.Name; ServiceStart = $start; ServiceStatus = $(if ($svc) { [string]$svc.Status } else { '' }); ServerMitigations = $srvOn; OrgMitigations = $orgOn; OrgChanged = $false; EomtRun = $false }
    $failed = 0
    if ($svc) {
        try { if ($start -ne 'Auto') { Set-Service -Name 'MSExchangeMitigation' -StartupType Automatic -ErrorAction Stop; Info 'MSExchangeMitigation starts automatically' } } catch { Bad "could not set the start mode: $($_.Exception.Message)"; $failed++ }
        try { if ((Get-Service -Name 'MSExchangeMitigation').Status -ne 'Running') { Start-Service -Name 'MSExchangeMitigation' -ErrorAction Stop; Info 'MSExchangeMitigation started' } } catch { Bad "could not start MSExchangeMitigation: $($_.Exception.Message)"; $failed++ }
    }
    if (-not $srvOn) { try { Set-ExchangeServer -Identity $me.Name -MitigationsEnabled $true -ErrorAction Stop; Info "EM Service on for $($me.Name)" } catch { Bad "could not turn the EM Service on for $($me.Name): $($_.Exception.Message)"; $failed++ } }
    if ($orgOn -eq $false -and $Organization) { try { Set-OrganizationConfig -MitigationsEnabled $true -ErrorAction Stop; $state.OrgChanged = $true; Info 'EM Service on for the organization' } catch { Bad "could not turn the EM Service on for the organization: $($_.Exception.Message)"; $failed++ } }
    $state | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $StateDir "state-$stamp.json") -Encoding ASCII
    if ($EomtPath) {
        Step 'EOMT'
        try {
            & $EomtPath -CVE $MitigationCve
            $state.EomtRun = $true
            $state | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $StateDir "state-$stamp.json") -Encoding ASCII
        } catch { Bad "EOMT failed: $($_.Exception.Message)"; $failed++ }
    }
    Drop-Lock

    Step 'Verdict'
    $me = $null
    try { $me = Get-ExchangeServer -Identity $env:COMPUTERNAME -ErrorAction Stop } catch { }
    if ($failed -gt 0) { Warn "$failed step(s) failed (above)." ; exit 1 }
    if ($me -and (Test-HasM2 @($me.MitigationsApplied))) { Info "M2 is applied on $($me.Name). Run 'check' on every server. To undo the service and EM changes: rollback" ; exit 0 }
    Warn "M2 is not listed as applied on $($me.Name) yet. The EM Service checks for mitigations about once an hour: run 'check' later. If EOMT reported that it skipped this server (a build newer than the June 2026 SU), treat the server as unmitigated (see the README)."
    exit 1
}

# ---------- rollback ---------------------------------------------------------
function Invoke-Rollback {
    Write-Host "$ScriptName $ScriptVersion ($ScriptDate) - rollback on $([Environment]::MachineName) at $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    if ($DryRun) { Write-Host 'DRY RUN: nothing will be changed' }
    if (-not $DryRun -and -not (Test-Elevated)) { Fatal 'rollback changes a service and Exchange settings: open the Exchange Management Shell with Run as Administrator, or add -DryRun' }
    $f = $null
    if (Test-Path -LiteralPath $StateDir -PathType Container) { $f = Get-ChildItem -LiteralPath $StateDir -File -Filter 'state-*.json' -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -Last 1 }
    if (-not $f) { Fatal "no saved state under ${StateDir}: mitigate has not changed anything here" }
    try { $st = Get-Content -LiteralPath $f.FullName -Raw | ConvertFrom-Json } catch { Fatal "cannot read $($f.FullName): $($_.Exception.Message)" }
    if (-not (Connect-Exchange)) { Fatal 'the Exchange cmdlets are not available: run this in the Exchange Management Shell' }
    Step "Restoring the state saved in $($f.Name)"
    $failed = 0
    $map = @{ 'Auto' = 'Automatic'; 'Manual' = 'Manual'; 'Disabled' = 'Disabled' }
    if ($st.ServiceStart -and $map.ContainsKey([string]$st.ServiceStart)) {
        if ($DryRun) { Inf "would set MSExchangeMitigation to $($map[[string]$st.ServiceStart])" }
        else { try { Set-Service -Name 'MSExchangeMitigation' -StartupType $map[[string]$st.ServiceStart] -ErrorAction Stop; Info "MSExchangeMitigation start mode: $($map[[string]$st.ServiceStart])" } catch { Bad $_.Exception.Message; $failed++ } }
    }
    if ($st.ServiceStatus -and $st.ServiceStatus -ne 'Running') {
        if ($DryRun) { Inf 'would stop MSExchangeMitigation' }
        else { try { Stop-Service -Name 'MSExchangeMitigation' -ErrorAction Stop; Info 'MSExchangeMitigation stopped' } catch { Bad $_.Exception.Message; $failed++ } }
    }
    if ($st.ServerMitigations -eq $false) {
        if ($DryRun) { Inf "would turn the EM Service off for $($st.Server)" }
        else { try { Set-ExchangeServer -Identity $st.Server -MitigationsEnabled $false -ErrorAction Stop; Info "EM Service off for $($st.Server)" } catch { Bad $_.Exception.Message; $failed++ } }
    }
    if ($st.OrgChanged) {
        if ($DryRun) { Inf 'would turn the EM Service off for the organization' }
        else { try { Set-OrganizationConfig -MitigationsEnabled $false -ErrorAction Stop; Info 'EM Service off for the organization' } catch { Bad $_.Exception.Message; $failed++ } }
    }
    if ($st.EomtRun) { Caution "mitigate ran EOMT: its URL Rewrite rule stays. Remove it with EOMT's own rollback, as Microsoft documents for EOMT" }
    Step 'Verdict'
    if ($failed -gt 0) { Warn "$failed step(s) failed (above)."; exit 1 }
    if ($DryRun) { Info 'DRY RUN: nothing was changed.' }
    else {
        Rename-Item -LiteralPath $f.FullName -NewName ($f.Name -replace '^state-', 'restored-') -ErrorAction SilentlyContinue
        Warn 'Restored. Where M2 came from the EM Service it stays until the service removes it. Run check.'
    }
    exit 0
}

# ---------- main -------------------------------------------------------------
if ($Help -or $Command -eq 'help' -or $Command -eq '-h' -or $Command -eq '--help') {
    $on = $false
    foreach ($line in (Get-Content -LiteralPath $MyInvocation.MyCommand.Path)) {
        if ($line.StartsWith('# Exchange Server OWA cross-site scripting (exploited', [StringComparison]::Ordinal)) { $on = $true }
        if ($line.StartsWith('# Assisted-by', [StringComparison]::Ordinal)) { break }
        if ($on) { $line -replace '^# ?', '' }
    }
    exit 0
}
switch ($Command) {
    'version' { Write-Host "$ScriptName $ScriptVersion ($ScriptDate)"; exit 0 }
    '--version' { Write-Host "$ScriptName $ScriptVersion ($ScriptDate)"; exit 0 }
    'check' { Invoke-Check }
    'mitigate' { Invoke-Mitigate }
    'rollback' { Invoke-Rollback }
    default { Write-Host "unknown command: $Command (use check, mitigate, rollback, or version)" -ForegroundColor Red; exit 2 }
}
