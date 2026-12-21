# Runs provisioning/posture/windows/bootstrap.ps1 against stand-ins for the Windows-only cmdlets and
# programs it calls (tests/unit/test_posture_network_domain.py), so its control flow is checked on any pwsh,
# without Windows or AWS: what it calls and in what order, which files it leaves in ProgramData, and
# why it stops. The scenario arrives as JSON in $env:POSTURE_HARNESS; the answer is one JSON line.
# Nothing outside the -ProgramData directory is touched. The run ends at the firewall section
# ("harness: end"): what follows is Windows configuration only a real host can show.
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '',
    Justification = 'Stand-ins must be global for the script under test to call them; they record into globals.')]
param(
    [Parameter(Mandatory = $true)][string]$Bootstrap,
    [Parameter(Mandatory = $true)][string]$ProgramData
)
$ErrorActionPreference = 'Stop'
$H = $env:POSTURE_HARNESS | ConvertFrom-Json
$env:ProgramData = $ProgramData
$env:SystemRoot = Join-Path $ProgramData 'windows'
$global:Calls = [System.Collections.Generic.List[string]]::new()
$global:Created = @{}
$global:Disabled = @{}
$global:EnterpriseAdmin = @{} # account -> in Enterprise Admins (added or removed during the run)
$EnterpriseAdminsDn = 'CN=Enterprise Admins,CN=Users,DC=posture,DC=internal'

function global:Note([string]$Text) { $global:Calls.Add($Text) }
function global:Get-Arg([object[]]$All, [string]$Name) {
    $i = [array]::IndexOf($All, $Name)
    if ($i -ge 0) { $All[$i + 1] }
}
function global:New-Account([string]$Name, $Spec) {
    $groups = @(@($Spec.memberOf) | Where-Object { $_ -and $_ -ne $EnterpriseAdminsDn })
    $inGroup = if ($global:EnterpriseAdmin.ContainsKey($Name)) { $global:EnterpriseAdmin[$Name] } else { @($Spec.memberOf) -contains $EnterpriseAdminsDn }
    if ($inGroup) { $groups += $EnterpriseAdminsDn }
    [pscustomobject]@{
        SID = [pscustomobject]@{ Value = $Spec.sid }; adminCount = $Spec.adminCount
        memberOf = $groups; primaryGroupID = $Spec.primaryGroupID; Enabled = -not $global:Disabled[$Name]
    }
}
function global:Find-Account([string]$Name, [bool]$MustExist) {
    $spec = $H.users.$Name
    if (-not $spec) { $spec = [pscustomobject]@{ sid = "S-1-5-21-1-2-3-$(1100 + $global:Created.Count)"; primaryGroupID = 513 } }
    if ($MustExist -or $spec.exists -or $global:Created[$Name]) { New-Account $Name $spec }
}

# programs
function global:shutdown.exe { Note ("shutdown " + ($args -join ' ')); $global:LASTEXITCODE = 0 }
function global:cmd.exe { Note ("cmd " + ($args -join ' ')); $global:LASTEXITCODE = 0 }
function global:icacls.exe { Note ("icacls " + ($args[1..($args.Count - 1)] -join ' ')); $global:LASTEXITCODE = [int]$H.icacls_exit }
# logging, CIM, features, SSM
function global:Start-Transcript { }
function global:Stop-Transcript { }
function global:Import-Module { }
function global:Get-CimInstance {
    if ($args -contains 'Win32_ComputerSystem') { return [pscustomobject]@{ DomainRole = [int]$H.domain_role } }
    [pscustomobject]@{ LastBootUpTime = [datetime]::new([long]$H.boot_ticks, 'Utc') }
}
function global:Install-WindowsFeature { Note 'Install-WindowsFeature' }
function global:Install-ADDSForest {
    Note 'Install-ADDSForest'
    if ($H.promote_status) { [pscustomobject]@{ Status = $H.promote_status; Message = 'stand-in' } }
}
function global:Get-SSMParameter { [pscustomobject]@{ Value = 'stand-in-secret' } }
# scheduled tasks
function global:New-ScheduledTaskAction { Note ("task action " + (Get-Arg $args '-Argument')); 'action' }
function global:New-ScheduledTaskTrigger { Note ("task trigger " + ($args -join ' ')); 'trigger' }
function global:New-ScheduledTaskPrincipal { Note ("task principal " + (Get-Arg $args '-UserId')); 'principal' }
function global:Register-ScheduledTask { Note ("Register-ScheduledTask " + (Get-Arg $args '-TaskName')) }
function global:Get-ScheduledTask { if ($H.task_exists) { 'task' } }
function global:Unregister-ScheduledTask { Note ("Unregister-ScheduledTask " + (Get-Arg $args '-TaskName')) }
# Active Directory
function global:Get-ADDomain { [pscustomobject]@{ DomainSID = [pscustomobject]@{ Value = 'S-1-5-21-1-2-3' } } }
function global:Get-ADRootDSE { [pscustomobject]@{ configurationNamingContext = 'CN=Configuration,DC=posture,DC=internal' } }
function global:Get-Service { if ($H.certsvc -and ($args -contains 'CertSvc')) { 'CertSvc' } }
function global:Install-AdcsCertificationAuthority {
    Note ("Install-AdcsCertificationAuthority " + (Get-Arg $args '-CAType') + " " + (Get-Arg $args '-CACommonName') +
          " credential=" + [bool](Get-Arg $args '-Credential'))
}
# the run ends at the first template read: what follows (ACLs) uses Windows-only types. With
# stop_at_templates the pipeline is stopped there instead (as when an SSM command is cancelled):
# catch blocks are skipped, finally blocks run, and nothing after them.
function global:Get-ADObject {
    if ($H.stop_at_templates) { throw [System.Management.Automation.PipelineStoppedException]::new() }
    throw 'harness: end'
}
function global:Enable-ADAccount { $name = Get-Arg $args '-Identity'; $global:Disabled[$name] = $false; Note "Enable-ADAccount $name" }
function global:Disable-ADAccount {
    if ($H.fail_disable) { throw 'harness: disabling failed' }
    $name = Get-Arg $args '-Identity'; $global:Disabled[$name] = $true; Note "Disable-ADAccount $name"
}
function global:Remove-ADGroupMember {
    if ($H.fail_remove_group) { throw 'harness: removing from Enterprise Admins failed' }
    $group = Get-Arg $args '-Identity'; $member = Get-Arg $args '-Members'
    if ($group -like '*-519') { $global:EnterpriseAdmin[$member] = $false }
    Note "Remove-ADGroupMember $group $member"
}
function global:Get-ItemProperty { if ($H.ca_configured) { [pscustomobject]@{ Active = 'POSTURE-LAB-CA' } } }
function global:Get-ADGroup {
    if ((Get-Arg $args '-Identity') -like '*-519') { return [pscustomobject]@{ DistinguishedName = $EnterpriseAdminsDn } }
    [pscustomobject]@{ DistinguishedName = 'CN=Remote Management Users,CN=Builtin,DC=posture,DC=internal' }
}
function global:Get-ADUser {
    $filter = Get-Arg $args '-Filter'
    if ($filter) { return Find-Account ($filter -split "'")[1] $false }
    Find-Account (Get-Arg $args '-Identity') $true
}
function global:Set-ADAccountPassword { Note ("Set-ADAccountPassword " + (Get-Arg $args '-Identity')) }
function global:New-ADUser { $name = Get-Arg $args '-SamAccountName'; $global:Created[$name] = $true; Note "New-ADUser $name" }
function global:Add-ADGroupMember {
    $group = Get-Arg $args '-Identity'
    if ($H.fail_add_group -and $group -like '*-519') { throw 'harness: adding to Enterprise Admins failed' }
    if ($group -like '*-519') { $global:EnterpriseAdmin[(Get-Arg $args '-Members')] = $true }
    Note ("Add-ADGroupMember " + $group + " " + (Get-Arg $args '-Members'))
}
# local accounts
function global:Get-LocalUser { Find-Account (Get-Arg $args '-Name') (-not ($args -contains '-ErrorAction')) }
function global:Set-LocalUser { Note ("Set-LocalUser " + (Get-Arg $args '-Name')) }
function global:New-LocalUser { $name = Get-Arg $args '-Name'; $global:Created[$name] = $true; Note "New-LocalUser $name" }
function global:Add-LocalGroupMember { Note ("Add-LocalGroupMember " + (Get-Arg $args '-Group')) }
function global:Get-LocalGroupMember { @($H.local_admins) | ForEach-Object { [pscustomobject]@{ SID = [pscustomobject]@{ Value = $_ } } } }
# the end of what the harness follows
function global:Get-NetFirewallRule { throw 'harness: end' }
function global:Remove-NetFirewallRule { }

$params = @{}
$H.params.PSObject.Properties | ForEach-Object { $params[$_.Name] = $_.Value }
$failure = $null
$finished = $false
try {
    & $Bootstrap @params | Out-Null
    $finished = $true
} catch { $failure = $_.Exception.Message } finally {
    # written from here, straight to the console: after a pipeline stop nothing else runs
    $files = [ordered]@{}
    $root = Join-Path $ProgramData 'posture-target'
    if ([System.IO.Directory]::Exists($root)) {
        foreach ($path in ([System.IO.Directory]::GetFiles($root) | Sort-Object)) {
            $files[[System.IO.Path]::GetFileName($path)] = [System.IO.File]::ReadAllText($path)
        }
    }
    $stopped = -not $finished -and $null -eq $failure
    [Console]::Out.WriteLine(([ordered]@{ error = $failure; stopped = $stopped; calls = @($global:Calls); files = $files } |
        ConvertTo-Json -Depth 4 -Compress))
}
