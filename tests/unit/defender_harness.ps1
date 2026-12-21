# Runs a PowerShell script against stand-ins for the Windows-only cmdlets provisioning/windows/defender-off.ps1
# calls (tests/unit/test_windows_defender.py), so what it writes and when it lets its caller go on are
# checked on any pwsh, without Windows or AWS. -Script is defender-off.ps1 itself, or a whole command
# built by range.sh around it. The scenario arrives as JSON in $env:DEFENDER_HARNESS; the stand-ins
# record their calls; the answer is one JSON line (or the script's own exit code, for a command).
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '',
    Justification = 'Stand-ins must be global for the script under test to call them; they record into globals.')]
param(
    [Parameter(Mandatory = $true)][string]$Script,
    [switch]$Inline
)
$ErrorActionPreference = 'Stop'
$global:H = $env:DEFENDER_HARNESS | ConvertFrom-Json
$global:Calls = [System.Collections.Generic.List[string]]::new()
function global:New-Item { param([string]$Path, [switch]$Force) $global:Calls.Add("New-Item $Path") }
function global:New-ItemProperty { param([string]$Path, [string]$Name, $Value, [string]$PropertyType, [switch]$Force)
    $global:Calls.Add("New-ItemProperty $Path $Name=$Value") }
function global:Set-ItemProperty { param([string]$Path, [string]$Name, $Value)
    if ($global:H.denied_services -contains (Split-Path -Leaf $Path)) { throw "Requested registry access is not allowed: $Path" }
    $global:Calls.Add("Set-ItemProperty $Path $Name=$Value") }
function global:Get-ScheduledTask { $global:Calls.Add('Get-ScheduledTask') }
function global:Disable-ScheduledTask { process { } }
function global:Read-S3Object { $global:Calls.Add('Read-S3Object') }
function global:Set-MpPreference {
    if ($global:H.set_mp_error) { throw $global:H.set_mp_error }
    $global:Calls.Add('Set-MpPreference') }
function global:Get-Service { param([string]$Name)
    if ($null -eq $global:H.service) { return $null }
    [pscustomobject]@{ Name = $Name; Status = $global:H.service } }
function global:Get-MpComputerStatus {
    $global:Calls.Add('Get-MpComputerStatus')
    if ($global:H.status_error) { throw $global:H.status_error }
    if ($null -ne $global:H.statuses) {  # one status a read, the last one repeated: Defender changing over time
        $seen = @($global:Calls | Where-Object { $_ -eq 'Get-MpComputerStatus' }).Count
        return @($global:H.statuses)[[Math]::Min($seen, @($global:H.statuses).Count) - 1]
    }
    $global:H.status }
function global:Start-Sleep { param([int]$Seconds) $global:Calls.Add("Start-Sleep $Seconds") }  # never waits

if (-not $Inline) {
    # a whole command: its own output and exit code are the answer (its `exit 1` only leaves the script)
    $global:LASTEXITCODE = 0
    & $Script
    exit $LASTEXITCODE
}
$result = [ordered]@{ error = $null; output = @(); calls = @() }
try { $result.output = @(& ([scriptblock]::Create((Get-Content -Raw -Path $Script)))) }
catch { $result.error = $_.Exception.Message }
$result.calls = @($global:Calls)
$result | ConvertTo-Json -Compress -Depth 4
