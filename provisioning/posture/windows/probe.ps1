# Read-only checks for the range map on a Windows posture target: is each planted artefact still on
# this box, and still weak? range_tools/rangemap_probe.py appends the checks (a here-string) and the
# call to Invoke-RangeMapProbe; SSM Run Command runs it as SYSTEM.
#
# A check line:  plant <TAB> index <TAB> kind <TAB> arguments...   (provisioning/posture/plants.yaml)
# A result line: R <TAB> plant <TAB> index <TAB> exists <TAB> weak <TAB> evidence
#                exists and weak are 1 or 0, or ? when this box cannot tell (the plant shows unknown).
#
# Nothing here changes the box: Get-* cmdlets, Test-Path and sc.exe sdshow only.
$ErrorActionPreference = 'Stop'

function Format-RangeMapResult([string]$Plant, [string]$Index, [string[]]$Answer) {
    $evidence = ($Answer[2] -replace "[`t`r`n]", ' ')
    if ($evidence.Length -gt 200) { $evidence = $evidence.Substring(0, 200) }
    "R`t$Plant`t$Index`t$($Answer[0])`t$($Answer[1])`t$evidence"
}

function Test-RangeMapFile([string]$Path) {
    if (Test-Path -LiteralPath $Path) { return , @('1', '1', "$Path present") }
    return , @('0', '0', "$Path gone")
}

function Test-RangeMapRegValue([string]$Key, [string]$Name) {
    $item = Get-ItemProperty -LiteralPath $Key -Name $Name -ErrorAction SilentlyContinue
    if ($null -ne $item -and $null -ne $item.$Name) { return , @('1', '1', "$Name = $($item.$Name)") }
    return , @('0', '0', "$Name gone")
}

function Test-RangeMapService([string]$Name) {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    if (-not (Test-Path -LiteralPath $key)) { return , @('0', '0', "service $Name gone") }
    $start = (Get-ItemProperty -LiteralPath $key -Name Start -ErrorAction SilentlyContinue).Start
    if ($start -eq 4) { return , @('1', '0', "service $Name disabled") }
    return , @('1', '1', "service $Name Start=$start")
}

function Test-RangeMapServiceSddl([string]$Name, [string]$Pattern) {
    if (-not (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$Name")) { return , @('0', '0', "service $Name gone") }
    $sddl = (& sc.exe sdshow $Name) -join ''
    $hit = [regex]::Match($sddl, $Pattern)
    if ($hit.Success) { return , @('1', '1', "$Name $($hit.Value)") }
    return , @('1', '0', "$Name no weak entry")
}

function Test-RangeMapAcl([string]$Path, [string]$Pattern) {
    if (-not (Test-Path -LiteralPath $Path)) { return , @('0', '0', "$Path gone") }
    # -Path, not -LiteralPath: Windows PowerShell 5.1's Get-Acl -LiteralPath cannot find registry
    # keys (HKLM:\...) that exist; the manifest's paths hold no wildcard characters
    $hit = [regex]::Match((Get-Acl -Path $Path).Sddl, $Pattern)
    if ($hit.Success) { return , @('1', '1', "$Path $($hit.Value)") }
    return , @('1', '0', "$Path no weak entry")
}

function Test-RangeMapTask([string]$Name) {
    $task = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
    if (-not $task) { return , @('0', '0', "task $Name gone") }
    if ($task.Settings.Enabled) { return , @('1', '1', "task $Name enabled ($($task.State))") }
    return , @('1', '0', "task $Name disabled")
}

function Test-RangeMapPathEntry([string]$Entry) {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    if ($machine -and (($machine -split ';') -contains $Entry)) { return , @('1', '1', "$Entry in the machine PATH") }
    return , @('0', '0', "$Entry not in the machine PATH")
}

function Test-RangeMapWmi([string]$Class, [string]$Name) {
    $found = Get-CimInstance -Namespace root/subscription -ClassName $Class -Filter "Name='$Name'" -ErrorAction SilentlyContinue
    if ($found) { return , @('1', '1', "$Class $Name present") }
    return , @('0', '0', "$Class $Name gone")
}

function Test-RangeMapAdcsAce([string]$Template, [string]$Right) {
    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) { return , @('?', '?', 'no ActiveDirectory module (not a domain controller)') }
    Import-Module ActiveDirectory -WarningAction SilentlyContinue | Out-Null
    # templates live in the configuration partition: a plain -Filter searches only the domain's
    $templates = "CN=Certificate Templates,CN=Public Key Services,CN=Services,$((Get-ADRootDSE).configurationNamingContext)"
    $found = Get-ADObject -SearchBase $templates -SearchScope OneLevel -Filter "cn -eq '$Template'"
    if (-not $found) { return , @('0', '0', "template $Template gone") }
    $dn = $found.DistinguishedName
    $users = New-Object System.Security.Principal.SecurityIdentifier((Get-ADDomain).DomainSID.Value + '-513')
    $enroll = [Guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55'
    $weak = @((Get-Acl -Path "AD:$dn").Access | Where-Object {
            $sid = try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]) } catch { $null }
            $_.AccessControlType -eq 'Allow' -and $sid -eq $users -and (
                ($Right -eq 'enroll' -and $_.ActiveDirectoryRights -match 'ExtendedRight' -and $_.ObjectType -eq $enroll) -or
                ($Right -eq 'writedacl' -and $_.ActiveDirectoryRights -match 'WriteDacl'))
        })
    if ($weak.Count -gt 0) { return , @('1', '1', "Domain Users hold $Right on $Template") }
    return , @('1', '0', "Domain Users no longer hold $Right on $Template")
}

function Invoke-RangeMapProbe([string]$Checks) {
    foreach ($line in ($Checks -split "`r?`n")) {
        if (-not $line) { continue }
        $f = $line -split "`t"
        try {
            $answer = switch ($f[2]) {
                'file' { Test-RangeMapFile $f[3] }
                'regvalue' { Test-RangeMapRegValue $f[3] $f[4] }
                'service' { Test-RangeMapService $f[3] }
                'service_sddl' { Test-RangeMapServiceSddl $f[3] $f[4] }
                'acl' { Test-RangeMapAcl $f[3] $f[4] }
                'task' { Test-RangeMapTask $f[3] }
                'path_entry' { Test-RangeMapPathEntry $f[3] }
                'wmi' { Test-RangeMapWmi $f[3] $f[4] }
                'adcs_ace' { Test-RangeMapAdcsAce $f[3] $f[4] }
                default { , @('?', '?', "unknown kind $($f[2])") }
            }
        } catch {
            $answer = @('?', '?', "check failed: $($_.Exception.Message)")
        }
        Format-RangeMapResult $f[0] $f[1] $answer
    }
}
