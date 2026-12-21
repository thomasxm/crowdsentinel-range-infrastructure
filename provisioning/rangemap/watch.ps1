# Range map heartbeat for a Windows box. It runs for as long as the map holds an SSM Session Manager
# session to the box open, and reports in the way a C2 implant does: a line every $RmBeat seconds,
# so the map sees a box stop the moment the lines stop.
#
# range_tools/rangemap_watch.py fills in the __RANGEMAP_*__ placeholders and passes the result to
# powershell.exe -Command. Output, one tab-separated line each:
#   RMHB <epoch> <ready|setup|failed> [why]  setup state: the box's ready or error.txt file in
#                                       $RmDir, and error.txt's first line when it failed
#   RMPROBE <epoch> / ... / RMPROBE_END the plant check's answers (probe.ps1), when they changed
#   RMSAME <epoch>                      the plant check ran and its answers did not change
#   RMNOTE <text>                       why the plants are not checked from here
#
# This file holds no double quote and no backslash: the map wraps it in double quotes, which every
# SSM agent passes through unchanged (agents split the command differently: shlex on some versions,
# Windows rules on others). The plant check comes in with those two characters swapped for tokens.
#
# Cmdlets only: the heartbeat starts no process (Sysmon on the range box records every one). It
# changes nothing on the box and ends after $RmMax seconds; the map then opens a new session.
# The plant check runs every $RmProbeSeconds, on its own thread, which it sets to the lowest
# priority (rangemap_probe.py); the heartbeat's own thread keeps its priority.
$ErrorActionPreference = 'Continue'
$RmBeat = 2
$RmProbeSeconds = __RANGEMAP_PROBE_SECONDS__
$RmMax = 3300
$RmDir = Join-Path $env:ProgramData '__RANGEMAP_READY_DIR__'
$RmProbe = $null
# __RANGEMAP_PROBE_BLOCK__
$Tab = [char]9
$RmControl = '[' + [char]9 + [char]10 + [char]13 + ']'  # tab, LF, CR: no backslash (see below)

function Write-RmLine([string]$Text) {
    [Console]::Out.WriteLine($Text)
    [Console]::Out.Flush()
}

$RmCanProbe = $false
if ($null -ne $RmProbe) {
    try {
        $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
        $RmCanProbe = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        $RmCanProbe = $false
    }
    if (-not $RmCanProbe) { Write-RmLine ('RMNOTE' + $Tab + 'not elevated here: plants are checked by Run Command') }
}

# The plant check runs in a second runspace of this same process (no new process), so a slow check
# (the domain controller's directory queries) never holds up a heartbeat.
function Start-RmProbe {
    $shell = [powershell]::Create().AddScript($RmProbe.ToString())
    return @{ Shell = $shell; Handle = $shell.BeginInvoke() }
}

function Receive-RmProbe($Job) {
    try {
        return ($Job.Shell.EndInvoke($Job.Handle) | Out-String).TrimEnd()
    } catch {
        Write-RmLine ('RMNOTE' + $Tab + 'plant check failed: ' + ($_.Exception.Message -replace $RmControl, ' '))
        return $null
    } finally {
        $Job.Shell.Dispose()
    }
}

$RmStart = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$RmLast = $null
$RmJob = $null
$RmJobAt = $null  # when the last check started
while ($true) {
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $why = ''
    $errorFile = Join-Path $RmDir 'error.txt'
    if (Test-Path -LiteralPath $errorFile) {
        $state = 'failed'
        $why = [string](Get-Content -LiteralPath $errorFile -TotalCount 1 -ErrorAction SilentlyContinue)
    }
    elseif (Test-Path -LiteralPath (Join-Path $RmDir 'ready')) { $state = 'ready' }
    else { $state = 'setup' }
    Write-RmLine ('RMHB' + $Tab + $now + $Tab + $state + $Tab + ($why -replace $RmControl, ' '))
    if ($null -ne $RmJob -and $RmJob.Handle.IsCompleted) {
        $out = Receive-RmProbe $RmJob
        $RmJob = $null
        if ($null -eq $out) {
            $RmLast = $null
        } elseif ($out -ceq $RmLast) {
            Write-RmLine ('RMSAME' + $Tab + $RmJobAt)
        } else {
            $RmLast = $out
            Write-RmLine ('RMPROBE' + $Tab + $RmJobAt)
            Write-RmLine $out
            Write-RmLine 'RMPROBE_END'
        }
    }
    if ($RmCanProbe -and $null -eq $RmJob -and ($null -eq $RmJobAt -or ($now - $RmJobAt) -ge $RmProbeSeconds)) {
        $RmJob = Start-RmProbe
        $RmJobAt = $now
    }
    if (($now - $RmStart) -ge $RmMax) { break }
    Start-Sleep -Seconds $RmBeat
}
