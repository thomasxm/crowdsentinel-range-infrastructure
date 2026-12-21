<#
.SYNOPSIS
  Range Windows victim-host bootstrap (run via SSM RunPowerShellScript, Win Server 2022).

.DESCRIPTION
  Installs Sysmon (+config), enables PowerShell Script-Block / Module / Transcription
  logging and the advanced audit policy (process creation with command line), then
  installs Winlogbeat with the powershell/sysmon/security MODULES enabled, runs
  `winlogbeat setup` (index templates + ingest pipelines — review C2), and starts it.

  ES credentials + CA are read from SSM Parameter Store (the SIEM host published the
  CA to /crowdsentinel-range/es_ca; review H4). Idempotent.
#>
[CmdletBinding()]
param(
  [string]$EsHost        = $env:ES_HOST,
  [string]$EsUser        = $(if ($env:ES_USER) { $env:ES_USER } else { 'elastic' }),
  [string]$CaPath        = 'C:\range\ca.crt',
  [string]$BeatVersion   = '8.15.3',
  [string]$EsPasswordParam = '/crowdsentinel-range/es_password',
  [string]$EsCaParam       = '/crowdsentinel-range/es_ca',
  [string]$VrClientConfigParam = '/crowdsentinel-range/vr_client_config',
  [string]$VrVersion       = '0.76.6',
  [string]$EnableVelociraptor = $(if ($env:ENABLE_VELOCIRAPTOR) { $env:ENABLE_VELOCIRAPTOR } else { 'true' }),
  [string]$Region          = $(if ($env:AWS_REGION) { $env:AWS_REGION } elseif ($env:AWS_DEFAULT_REGION) { $env:AWS_DEFAULT_REGION } else { 'eu-west-2' })
)

$ErrorActionPreference = 'Stop'
$ProgressPreference     = 'SilentlyContinue'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

function Write-Log { param([string]$Message) Write-Output "[bootstrap] $Message" }

# The range map reads this box's setup state here (range_tools/rangemap_watch.py): `ready` once this
# script has finished, `error.txt` when it failed. A run starts with neither. Only SYSTEM and
# Administrators write here (ProgramData lets Users create files); Users may read.
$readyDir = Join-Path $env:ProgramData 'crowdsentinel-range'
New-Item -ItemType Directory -Path $readyDir -Force | Out-Null
& icacls.exe $readyDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "could not restrict $readyDir (icacls exit $LASTEXITCODE)" }
Remove-Item -LiteralPath (Join-Path $readyDir 'ready'), (Join-Path $readyDir 'error.txt') -Force -ErrorAction SilentlyContinue
trap {
  # Any error nothing else caught: record it for the range map, then fail as before.
  $why = ($_.Exception.Message -replace '[\r\n]+', ' ')
  if ($why.Length -gt 300) { $why = $why.Substring(0, 300) }
  Set-Content -LiteralPath (Join-Path $readyDir 'error.txt') -Value "bootstrap.ps1 failed: $why" -Encoding ascii -ErrorAction SilentlyContinue
  break
}

if (-not $EsHost) { throw 'ES_HOST must be set (e.g. https://10.50.1.10:9200)' }

# --- Credentials + CA from SSM Parameter Store -------------------------------
# Use AWS Tools for PowerShell (Get-SSMParameter), NOT the `aws` CLI: the pinned
# Windows_Server-2022-Full-Base AMI ships AWSPowerShell but NOT the aws CLI, so the
# old `& aws ssm ...` calls silently failed and nothing shipped (winlogbeat empty).
Write-Log 'fetching ES password + CA from SSM Parameter Store (AWS Tools for PowerShell)'
Import-Module AWSPowerShell -ErrorAction SilentlyContinue
$EsPassword = (Get-SSMParameter -Name $EsPasswordParam -WithDecryption $true -Region $Region).Value
$CaContent  = (Get-SSMParameter -Name $EsCaParam -Region $Region).Value
New-Item -ItemType Directory -Path (Split-Path -Parent $CaPath) -Force | Out-Null
$CaContent | Set-Content -Path $CaPath -Encoding ascii

# --- Disable Microsoft Defender (this is an ATTACK RANGE, not a Defender box) -
# Defender real-time protection quarantines the attack tooling on download/run (PurpleSharp ->
# VirTool:MSIL/Lilac, plus Mimikatz / BITS payloads — confirmed in Get-MpThreatDetection), so the
# simulated kill-chain executes only partially and the telemetry is incomplete. On a disposable,
# network-isolated range the goal is for the attacks to RUN and generate telemetry, so neuter
# Defender up front (before any tooling), with defender-off.ps1 (shared with attack-windows and
# posture-plant; the why is there). Tamper Protection is off on the EC2 Server image, so it takes
# effect with no reboot. (For full removal you could 'Uninstall-WindowsFeature Windows-Defender' —
# but that needs a reboot mid-provision, which this single-SSM-command flow avoids.) A Defender that
# stays on does not fail provisioning: `make attack-windows` re-runs the script and refuses to run.
Write-Log 'PERMANENTLY disabling Microsoft Defender (attack range — full attack execution > AV)'
try { & (Join-Path $here 'defender-off.ps1') | ForEach-Object { Write-Log $_ } }
catch { Write-Log "WARN: $($_.Exception.Message) - 'make attack-windows' re-checks and will not run until it is off" }

# --- Sysmon ------------------------------------------------------------------
Write-Log 'installing Sysmon'
$sysZip = Join-Path $env:TEMP 'Sysmon.zip'
$sysDir = Join-Path $env:TEMP 'Sysmon'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest -Uri 'https://download.sysinternals.com/files/Sysmon.zip' -OutFile $sysZip -UseBasicParsing
Expand-Archive -Path $sysZip -DestinationPath $sysDir -Force
& (Join-Path $sysDir 'Sysmon64.exe') -accepteula -i (Join-Path $here 'sysmon\sysmonconfig.xml')

# --- PowerShell logging (Script-Block / Module / Transcription) --------------
# Use New-ItemProperty -PropertyType for the DWORD policy values (unambiguous and
# provider-independent; review P1 flagged Set-ItemProperty -Type).
Write-Log 'enabling PowerShell logging'
$psBase = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
New-Item -Path "$psBase\ScriptBlockLogging" -Force | Out-Null
New-ItemProperty -Path "$psBase\ScriptBlockLogging" -Name 'EnableScriptBlockLogging' -Value 1 -PropertyType DWord -Force | Out-Null
New-Item -Path "$psBase\ModuleLogging" -Force | Out-Null
New-ItemProperty -Path "$psBase\ModuleLogging" -Name 'EnableModuleLogging' -Value 1 -PropertyType DWord -Force | Out-Null
New-Item -Path "$psBase\ModuleLogging\ModuleNames" -Force | Out-Null
New-ItemProperty -Path "$psBase\ModuleLogging\ModuleNames" -Name '*' -Value '*' -PropertyType String -Force | Out-Null
New-Item -Path "$psBase\Transcription" -Force | Out-Null
New-ItemProperty -Path "$psBase\Transcription" -Name 'EnableTranscripting' -Value 1 -PropertyType DWord -Force | Out-Null
New-ItemProperty -Path "$psBase\Transcription" -Name 'OutputDirectory' -Value 'C:\PSTranscripts' -PropertyType String -Force | Out-Null

# --- Advanced audit policy (process creation w/ command line, logon) ---------
Write-Log 'configuring audit policy'
& auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable | Out-Null
& auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null
# Scheduled-task creation -> Security 4698 (T1053.005); lives under "Other Object Access Events".
& auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable | Out-Null
$sysAudit = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item -Path $sysAudit -Force | Out-Null
New-ItemProperty -Path $sysAudit -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -PropertyType DWord -Force | Out-Null

# --- Forensic artifacts: enable Prefetch -------------------------------------
# Windows SERVER disables application Prefetch by default (EnablePrefetcher unset ->
# zero .pf files), so Velociraptor's Windows.Forensics.Prefetch and execution-history
# hunts find nothing for binaries that ran and exited. Turn it on at provision time —
# BEFORE any attack runs — so the attack's binaries (powershell, bitsadmin, schtasks,
# the ART atomics, etc.) leave prefetch execution evidence on disk for live forensics.
# EnablePrefetcher=3 = application + boot prefetch; SysMain (Superfetch) generates the
# .pf files as programs subsequently run.
Write-Log 'enabling Prefetch (SysMain) for execution-history forensics'
$pfKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters'
New-Item -Path $pfKey -Force | Out-Null
New-ItemProperty -Path $pfKey -Name 'EnablePrefetcher' -Value 3 -PropertyType DWord -Force | Out-Null
Set-Service -Name SysMain -StartupType Automatic -ErrorAction SilentlyContinue
Restart-Service -Name SysMain -Force -ErrorAction SilentlyContinue

# --- Winlogbeat (modules enabled) --------------------------------------------
Write-Log "installing Winlogbeat $BeatVersion"
$wbZip = Join-Path $env:TEMP 'winlogbeat.zip'
Invoke-WebRequest -Uri "https://artifacts.elastic.co/downloads/beats/winlogbeat/winlogbeat-$BeatVersion-windows-x86_64.zip" -OutFile $wbZip -UseBasicParsing
Expand-Archive -Path $wbZip -DestinationPath 'C:\Program Files' -Force
$wbDir = "C:\Program Files\winlogbeat-$BeatVersion-windows-x86_64"

Write-Log 'rendering winlogbeat.yml (modules: powershell, sysmon, security)'
# Forward-slash the CA path: a backslash like \c is an invalid escape inside a
# double-quoted YAML scalar and breaks `winlogbeat setup` (review P1). Beats accept
# forward slashes in Windows paths.
$caForYaml = $CaPath.Replace('\', '/')
$cfg = Get-Content -Raw -Path (Join-Path $here 'winlogbeat.yml.j2')
$cfg = $cfg.Replace('{{ es_host }}', $EsHost).Replace('{{ es_username }}', $EsUser).Replace('{{ ca_cert_path }}', $caForYaml).Replace('{{ es_password }}', $EsPassword)
Set-Content -Path (Join-Path $wbDir 'winlogbeat.yml') -Value $cfg -Encoding ascii

# Password handling: rendered directly into winlogbeat.yml above (the {{ es_password }}
# replace). Cleartext-in-config is acceptable HERE — the box is a disposable,
# network-isolated range and the ES password is EPHEMERAL: terraform regenerates it on
# every spin-up (random_password.es -> SSM SecureString), never reused.
#
# The Beats KEYSTORE is the more standard approach and it works — see the commented
# lines below. We're not using it right now only because install-service-winlogbeat.ps1
# pins the service to read <home>\data\winlogbeat.keystore, so the keystore MUST be
# created with the DEFAULT path (run from $wbDir, no --path.data) to land there; the old
# `--path.data C:\ProgramData\winlogbeat` put it elsewhere and the service couldn't
# resolve ${ES_PASSWORD}. To resume the keystore method: set winlogbeat.yml password back
# to "${ES_PASSWORD}" and uncomment the two keystore lines below (note: NO --path.data).
$wbData = 'C:\ProgramData\winlogbeat'
New-Item -ItemType Directory -Path $wbData -Force | Out-Null

Push-Location $wbDir
try {
  & powershell.exe -ExecutionPolicy Bypass -File '.\install-service-winlogbeat.ps1' | Out-Null
  # --- Keystore method (standard; resume later) — creates <home>\data\winlogbeat.keystore
  #     which is exactly the path install-service-winlogbeat.ps1 pins the service to read.
  # & '.\winlogbeat.exe' keystore create --force | Out-Null
  # $EsPassword | & '.\winlogbeat.exe' keystore add ES_PASSWORD --stdin --force
  Write-Log 'winlogbeat setup (index templates + ingest pipelines)'
  & '.\winlogbeat.exe' setup --index-management --pipelines -c '.\winlogbeat.yml' --path.data $wbData
  Start-Service winlogbeat
} finally {
  Pop-Location
}

Write-Log 'done — Sysmon + Winlogbeat (modules) shipping to Elasticsearch'

# --- Velociraptor client -----------------------------------------------------
# Reads the client config the SIEM host published to SSM, installs the agent as a
# Windows service, and points it at the server's intra-VPC frontend (8000).
if ($EnableVelociraptor -eq 'true') {
  try {
    Write-Log "installing Velociraptor client (v$VrVersion)"
    $vrDir = 'C:\Program Files\Velociraptor'
    New-Item -ItemType Directory -Path $vrDir -Force | Out-Null
    $vrCfg = (Get-SSMParameter -Name $VrClientConfigParam -Region $Region).Value
    # UTF8 without BOM — Velociraptor's YAML parser rejects a leading BOM.
    [System.IO.File]::WriteAllText("$vrDir\client.config.yaml", $vrCfg, (New-Object System.Text.UTF8Encoding($false)))
    $vrExe = "$vrDir\velociraptor.exe"
    if (-not (Test-Path $vrExe)) {
      $url = "https://github.com/Velocidex/velociraptor/releases/download/v$VrVersion/velociraptor-v$VrVersion-windows-amd64.exe"
      Invoke-WebRequest -Uri $url -OutFile $vrExe -UseBasicParsing
    }
    & $vrExe --config "$vrDir\client.config.yaml" service install | Out-Null
    # A native exe's non-zero exit does NOT throw under $ErrorActionPreference='Stop',
    # so check $LASTEXITCODE explicitly or a failed install slips past as success.
    if ($LASTEXITCODE -ne 0) { throw "velociraptor service install exited $LASTEXITCODE" }
    # No -ErrorAction SilentlyContinue: let a start failure throw into the catch below.
    Start-Service Velociraptor
    # The service can register yet fail to run — verify status before claiming success,
    # otherwise we'd log a running agent when none exists.
    $vrSvc = Get-Service Velociraptor -ErrorAction Stop
    if ($vrSvc.Status -ne 'Running') { throw "Velociraptor service not running (status: $($vrSvc.Status))" }
    Write-Log 'Velociraptor client installed and started'
  } catch {
    Write-Log "WARN: Velociraptor client setup failed (non-fatal): $_"
  }
} else {
  Write-Log 'Velociraptor disabled (ENABLE_VELOCIRAPTOR != true); skipping client'
}

# --- Attack engine (ART + PurpleSharp) — installed at provision time ---------
# Baked in so the host is attack-ready immediately after spin-up (no separate step).
Write-Log 'installing attack engine (ART + PurpleSharp)'
& powershell.exe -ExecutionPolicy Bypass -File (Join-Path $here 'attack-tools.ps1')
Set-Content -LiteralPath (Join-Path $readyDir 'ready') -Value ((Get-Date).ToUniversalTime().ToString('o')) -Encoding ascii
Write-Log 'bootstrap complete — host fully instrumented and armed'
