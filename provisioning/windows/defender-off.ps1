# Turns Microsoft Defender Antivirus off for good on a lab host, then proves it: throws while any
# real-time protection is still on, so the caller stops before anything is run or planted.
# Lab hosts only (the range's Windows box, a planted posture target). Idempotent: run before every
# attack and every plant. Used three ways, so it never calls `exit`: run as a file by the range
# bootstrap and by `range.sh attack-windows`, and inline as a script block by `range.sh posture-plant`.
#
# Why: Defender real-time protection quarantines the attack tooling on download/run (PurpleSharp ->
# VirTool:MSIL/Lilac, Mimikatz / BITS payloads; confirmed in Get-MpThreatDetection) and removes lab
# fixtures, so a run executes only partially and the telemetry or the plants are incomplete.
#
# Set-MpPreference ALONE is transient: Defender re-enables real-time protection on its own (timer /
# signature update / reboot). The GPO POLICY registry keys are what make it stick: with Tamper
# Protection off (the EC2 Server images), Windows honours them and will NOT re-enable it. Verified on
# a live box: after these keys, `Set-MpPreference -DisableRealtimeMonitoring $false` could NOT turn it
# back on. Belt-and-braces: Defender's scheduled tasks off, its services set to disabled (WinDefend /
# WdNisSvc are PPL-protected, so that may be denied; the policy keys cover it), then Set-MpPreference
# for immediate effect.
$ErrorActionPreference = 'Stop'
$defPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
New-Item -Path "$defPol\Real-Time Protection" -Force | Out-Null
New-Item -Path "$defPol\Spynet" -Force | Out-Null
New-ItemProperty -Path $defPol -Name 'DisableAntiSpyware' -Value 1 -PropertyType DWord -Force | Out-Null
foreach ($k in 'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableOnAccessProtection', 'DisableScanOnRealtimeEnable', 'DisableIOAVProtection') {
    New-ItemProperty -Path "$defPol\Real-Time Protection" -Name $k -Value 1 -PropertyType DWord -Force | Out-Null
}
New-ItemProperty -Path "$defPol\Spynet" -Name 'SpynetReporting' -Value 0 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path "$defPol\Spynet" -Name 'SubmitSamplesConsent' -Value 2 -PropertyType DWord -Force | Out-Null
Get-ScheduledTask -TaskPath '\Microsoft\Windows\Windows Defender\' -ErrorAction SilentlyContinue | Disable-ScheduledTask -ErrorAction SilentlyContinue | Out-Null
foreach ($svc in 'WinDefend', 'WdNisSvc', 'Sense') { try { Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$svc" -Name 'Start' -Value 4 -ErrorAction Stop } catch { $null = $_ } }
try {
    Set-MpPreference -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $true `
        -DisableScriptScanning $true -DisableIOAVProtection $true -DisableArchiveScanning $true `
        -MAPSReporting Disabled -SubmitSamplesConsent NeverSend -ErrorAction SilentlyContinue
} catch { Write-Output "Defender: Set-MpPreference failed ($($_.Exception.Message)); the policy keys still apply" }

# Prove it. A stopped or absent Defender service scans nothing. A running one must report every
# real-time protection off; a status it cannot read is not proof, so that stops the caller too.
# Defender applies the changes above a little later: on a fresh EC2 Server 2022 domain controller
# (2026-12-03) it still reported all four on straight after them, and all off minutes later. So the
# status is read again every $everySeconds s until all are off, for at most $waitSeconds s (a count of
# reads, not a clock). Still on by then, or Tamper Protection on (waiting cannot help): stop the caller.
$service = Get-Service -Name 'WinDefend' -ErrorAction SilentlyContinue
if (-not $service -or $service.Status -ne 'Running') {
    Write-Output "Defender: off (service $(if ($service) { $service.Status } else { 'not installed' }))"
    return
}
$waitSeconds = 120
$everySeconds = 5
for ($waited = 0; ; $waited += $everySeconds) {
    try { $status = Get-MpComputerStatus } catch { throw "Microsoft Defender is running and its status cannot be read: $($_.Exception.Message)" }
    if ($null -eq $status) { throw 'Microsoft Defender is running and reported no status' }
    $on = @('RealTimeProtectionEnabled', 'BehaviorMonitorEnabled', 'IoavProtectionEnabled', 'OnAccessProtectionEnabled') | Where-Object { $status.$_ }
    if (-not $on -or $status.IsTamperProtected -or $waited -ge $waitSeconds) { break }
    Start-Sleep -Seconds $everySeconds
}
if ($on) {
    $why = if ($status.IsTamperProtected) { '; Tamper Protection is on, so Windows ignores the policy keys: turn it off in Windows Security first' } else { " (checked for $waited s)" }
    throw "Microsoft Defender is still on: $($on -join ', ')$why"
}
Write-Output 'Defender: off (real-time, behaviour, download and on-access protection all disabled)'
