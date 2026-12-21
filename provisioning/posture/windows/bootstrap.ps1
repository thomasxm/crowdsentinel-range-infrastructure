# Posture network domain Windows bootstrap (docs/plans/2026-11-14-posture-network-domain-design.md).
# Run by `scripts/range.sh posture-up` through SSM Run Command, as SYSTEM, idempotently. With
# -Role dc the first run promotes the server to the domain controller of a new lab forest and
# leaves a `reboot` marker (the caller exits 3010: the SSM agent reboots and runs it again); the
# second run makes the scan account a domain user and carries on as below.
# Leaves a standard scan account, WinRM over HTTPS and (where enabled) sshd, all bound to
# 127.0.0.1: the operator reaches them only through SSM port forwarding, and pins the
# certificate / host key this writes to C:\ProgramData\posture-target (fetched over SSM by
# `range.sh posture-pin`). Defender stays on; nothing is planted; nothing is downloaded. (`range.sh
# posture-plant` turns Defender off before it plants: a planted target is no longer stock.)
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingConvertToSecureStringWithPlainText', '',
    Justification = 'The scan password arrives at run time from an SSM SecureString parameter; no secret is in this script.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'PasswordParameter',
    Justification = 'The name (path) of the SSM parameter that holds the password, not a password.')]
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^[a-z][a-z0-9-]{2,19}$')][string]$ScanUser,
    [Parameter(Mandatory = $true)][ValidatePattern('^/crowdsentinel-range/[a-z0-9/_-]+$')][string]$PasswordParameter,
    [Parameter(Mandatory = $true)][ValidatePattern('^[a-z]{2}-[a-z]+-\d$')][string]$Region,
    [ValidatePattern('^(ssh-ed25519 [A-Za-z0-9+/=]{68}( [A-Za-z0-9@._-]{1,64})?)?$')][string]$SshPublicKey = '',
    [switch]$EnableOpenSsh,
    [ValidateRange(1, 24)][int]$SafetyHours = 8,
    [ValidateSet('member', 'dc')][string]$Role = 'member',
    [ValidatePattern('^[a-z][a-z0-9-]{0,13}[a-z0-9]\.internal$')][string]$DomainName = 'posture.internal',
    [ValidatePattern('^(/crowdsentinel-range/[a-z0-9/_-]+)?$')][string]$DsrmParameter = '',
    [ValidatePattern('^([a-z][a-z0-9-]{2,19})?$')][string]$AuditUser = '',
    [ValidatePattern('^(/crowdsentinel-range/[a-z0-9/_-]+)?$')][string]$AuditParameter = '',
    [ValidatePattern('^([a-z][a-z0-9-]{2,19})?$')][string]$PatchUser = '',
    [ValidatePattern('^(/crowdsentinel-range/[a-z0-9/_-]+)?$')][string]$PatchParameter = '',
    [switch]$AdcsLab
)
$ErrorActionPreference = 'Stop'
if ($EnableOpenSsh -and -not $SshPublicKey) { throw 'EnableOpenSsh needs -SshPublicKey (posture''s Windows scan key)' }
if ($Role -eq 'dc' -and -not $DsrmParameter) { throw '-Role dc needs -DsrmParameter (the DSRM password''s SSM parameter)' }
if ($Role -eq 'dc' -and $EnableOpenSsh) { throw 'a domain controller target is reached over PSRP only' }
if (($AuditUser -and -not $AuditParameter) -or ($AuditParameter -and -not $AuditUser)) { throw '-AuditUser and -AuditParameter go together' }
if ($AuditUser -and $Role -ne 'dc') { throw 'the audit account is made on a domain controller only (a domain account: no UAC filtering)' }
if ($AuditUser -and $AuditUser -eq $ScanUser) { throw 'the audit account is never the scan account' }
if (($PatchUser -and -not $PatchParameter) -or ($PatchParameter -and -not $PatchUser)) { throw '-PatchUser and -PatchParameter go together' }
if ($PatchUser -and $Role -ne 'dc') { throw 'the Windows patch account is made on a domain controller only (a domain account: no UAC filtering)' }
if ($PatchUser -and $PatchUser -in @($ScanUser, $AuditUser)) { throw 'the patch account is never the scan or the audit account' }
if ($AdcsLab -and $Role -ne 'dc') { throw 'the lab certificate authority runs on a domain controller only' }
# never a built-in account (its password would be reset and its rights kept)
$builtIn = 'administrator', 'guest', 'krbtgt', 'defaultaccount', 'wdagutilityaccount', 'posture-ca-setup'
if ($ScanUser -in $builtIn -or ($AuditUser -and $AuditUser -in $builtIn) -or ($PatchUser -and $PatchUser -in $builtIn)) {
    throw 'the scan, audit and patch accounts are never built-in accounts'
}
$safetyTask = 'posture-target safety stop'

# A lab certificate authority (-AdcsLab, domain controllers only): an Enterprise Root CA on this DC,
# and two of its default templates made deliberately weak so posture's AD CS checks have something
# real to find: WebServer enrollable by Domain Users with client authentication (ESC1, and ESC15 as
# a schema version 1 template), and Machine whose permissions Domain Users may change (ESC4). Lab
# only. An Enterprise CA and its templates need Enterprise Admins, which SYSTEM on a DC is not: a
# setup account with a random password that is never stored does that work. Clear-LabSetupAccount
# (disable first, then leave Enterprise Admins, each step on its own, then read back: an account
# still enabled or still in the group stops the run) runs on every DC run before anything else (a run
# killed mid-way is cleaned up by the next) and after the lab CA work whatever happened.
$labSetupAccount = 'posture-ca-setup'

function Clear-LabSetupAccount {
    if (-not (Get-ADUser -Filter "SamAccountName -eq '$labSetupAccount'")) { return }
    $enterpriseAdmins = (Get-ADDomain).DomainSID.Value + '-519'
    try { Disable-ADAccount -Identity $labSetupAccount } catch { Write-Warning "lab CA: $labSetupAccount not disabled: $($_.Exception.Message)" }
    try {
        Remove-ADGroupMember -Identity $enterpriseAdmins -Members $labSetupAccount -Confirm:$false
    } catch { Write-Warning "lab CA: $labSetupAccount not removed from Enterprise Admins: $($_.Exception.Message)" }
    $account = Get-ADUser -Identity $labSetupAccount -Properties Enabled, memberOf, primaryGroupID
    $group = (Get-ADGroup -Identity $enterpriseAdmins).DistinguishedName
    if ($account.Enabled -or @($account.memberOf) -contains $group -or $account.primaryGroupID -eq 519) {
        throw "lab CA: $labSetupAccount is still enabled or in Enterprise Admins: disable it and remove it by hand"
    }
}

function Add-TemplateRule([string]$Path, [System.Security.Principal.SecurityIdentifier]$Sid, [string]$Rights, [Guid]$ObjectType) {
    $acl = Get-Acl -Path $Path
    $wanted = [System.DirectoryServices.ActiveDirectoryRights]$Rights
    # explicit rules by SID (no name lookup, which fails for an orphaned SID): an Allow with every wanted right
    $present = @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.IdentityReference.Value -eq $Sid.Value -and "$($_.AccessControlType)" -eq 'Allow' -and
        ($_.ActiveDirectoryRights -band $wanted) -eq $wanted -and $_.ObjectType -eq $ObjectType
    })
    if (-not $present) { # converge: added once, never again on a re-run
        $acl.AddAccessRule((New-Object System.DirectoryServices.ActiveDirectoryAccessRule($Sid, $Rights, 'Allow', $ObjectType)))
        Set-Acl -Path $Path -AclObject $acl
    }
}

function Install-LabCertificateAuthority([string]$Domain) {
    $templates = 'CN=Certificate Templates,CN=Public Key Services,CN=Services,' + (Get-ADRootDSE).configurationNamingContext
    $enterpriseAdmins = (Get-ADDomain).DomainSID.Value + '-519'
    $failure = $null
    try {
        $random = New-Object byte[] 24
        [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($random)
        $secure = ConvertTo-SecureString -String ([Convert]::ToBase64String($random) + 'aA1!') -AsPlainText -Force
        if (Get-ADUser -Filter "SamAccountName -eq '$labSetupAccount'") {
            Set-ADAccountPassword -Identity $labSetupAccount -NewPassword $secure -Reset
            Enable-ADAccount -Identity $labSetupAccount
        } else {
            New-ADUser -Name $labSetupAccount -SamAccountName $labSetupAccount -AccountPassword $secure -Enabled $true `
                -Description 'posture lab: sets up the lab certificate authority, then disabled'
        }
        Add-ADGroupMember -Identity $enterpriseAdmins -Members $labSetupAccount
        $credential = New-Object System.Management.Automation.PSCredential("$($Domain.Split('.')[0])\$labSetupAccount", $secure)
        Install-WindowsFeature -Name ADCS-Cert-Authority -IncludeManagementTools | Out-Null # a no-op once installed
        # configured, not merely installed: a failed configuration is tried again on the next run
        $active = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration' -Name Active -ErrorAction SilentlyContinue).Active
        if (-not $active) {
            Install-AdcsCertificationAuthority -CAType EnterpriseRootCA -CACommonName "$($Domain.Split('.')[0].ToUpperInvariant())-LAB-CA" `
                -Credential $credential -Force -WarningAction SilentlyContinue | Out-Null
        }
        foreach ($attempt in 1..60) { # the CA writes its default templates into the directory
            if (Get-ADObject -SearchBase $templates -Filter "cn -eq 'WebServer'") { break }
            Start-Sleep -Seconds 10
        }
        $domainUsers = New-Object System.Security.Principal.SecurityIdentifier((Get-ADDomain).DomainSID.Value + '-513')
        Set-ADObject -Identity "CN=WebServer,$templates" -Credential $credential `
            -Replace @{ pKIExtendedKeyUsage = @('1.3.6.1.5.5.7.3.1', '1.3.6.1.5.5.7.3.2') }
        New-PSDrive -Name PostureLabAD -PSProvider ActiveDirectory -Root '//RootDSE/' -Credential $credential | Out-Null
        try {
            Add-TemplateRule "PostureLabAD:CN=WebServer,$templates" $domainUsers 'ExtendedRight' ([Guid]'0e10c968-78fb-11d2-90d4-00c04f79dc55')
            Add-TemplateRule "PostureLabAD:CN=Machine,$templates" $domainUsers 'WriteDacl' ([Guid]::Empty)
        } finally {
            Remove-PSDrive -Name PostureLabAD
        }
    } catch { $failure = $_ } finally {
        # in a finally: it runs even when the pipeline is stopped (a catch does not)
        $cleanupFailure = $null
        try { Clear-LabSetupAccount } catch { $cleanupFailure = $_ }
    }
    # when the lab CA work and the clean-up both failed, both reasons are kept
    if ($failure -and $cleanupFailure) { throw "$($failure.Exception.Message); and $($cleanupFailure.Exception.Message)" }
    if ($cleanupFailure) { throw $cleanupFailure }
    if ($failure) { throw $failure }
}

function Read-SecureParameter([string]$Name, [string]$AwsRegion) {
    foreach ($attempt in 1..60) {
        try {
            $value = (Get-SSMParameter -Name $Name -WithDecryption $true -Region $AwsRegion).Value
            if ($value) { return (ConvertTo-SecureString -String $value -AsPlainText -Force) }
        } catch {
            Write-Warning "parameter read attempt $attempt failed: $($_.Exception.Message)" # not output: the return value
            Start-Sleep -Seconds 10
        }
    }
    throw "the parameter $Name could not be read"
}
$ProgressPreference = 'SilentlyContinue'
$root = Join-Path $env:ProgramData 'posture-target'
New-Item -ItemType Directory -Path $root -Force | Out-Null
# Only SYSTEM and Administrators write here: posture-pin trusts what is here (`ready`, `error.txt`,
# certificates) and the caller reboots on `reboot`. ProgramData lets Users create files.
& icacls.exe $root /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "could not restrict $root (icacls exit $LASTEXITCODE)" }
Start-Transcript -Path (Join-Path $root 'bootstrap.log') -Append | Out-Null
# A previous run's verdict is never read as this run's (posture-pin trusts `ready` / `error.txt`).
Remove-Item -Path (Join-Path $root 'ready'), (Join-Path $root 'error.txt'), (Join-Path $root 'reboot') -Force -ErrorAction SilentlyContinue
try {
    # Safety net: the instance stops itself even if nobody destroys the stack. Armed afresh on every
    # run (a pending one is cancelled first: arming twice fails).
    & cmd.exe /c 'shutdown /a >nul 2>&1' | Out-Null
    & shutdown.exe /s /t ($SafetyHours * 3600) /d p:4:1 /c 'posture-target safety stop'
    if ($LASTEXITCODE -ne 0) { throw "the safety stop could not be armed (shutdown exit $LASTEXITCODE)" }
    if (Get-ScheduledTask -TaskName $safetyTask -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $safetyTask -Confirm:$false
    }

    # 0. A domain controller: promote first (a new forest, AD DS and DNS), then reboot. Local accounts
    # do not survive promotion, so the scan account is made after it, as a domain user. `promoted`
    # holds the boot the promotion ran in: in that boot only the reboot is missing (a run that failed
    # after promoting); in a later boot the promotion did not take, and it is never tried again.
    if ($Role -eq 'dc' -and (Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole -lt 4) {
        $promoted = Join-Path $root 'promoted'
        $boot = (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
        if (Test-Path -Path $promoted) {
            if ((Get-Content -Path $promoted -Raw).Trim() -ne $boot) { throw 'the promotion did not take after a reboot: not promoting again' }
        } else {
            Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools | Out-Null
            Import-Module ADDSDeployment
            $result = @(Install-ADDSForest -DomainName $DomainName -DomainNetbiosName $DomainName.Split('.')[0].ToUpperInvariant() `
                -SafeModeAdministratorPassword (Read-SecureParameter $DsrmParameter $Region) -InstallDns `
                -NoRebootOnCompletion -Force -WarningAction SilentlyContinue)
            $failed = @($result | Where-Object { "$($_.Status)" -ne 'Success' })
            if (-not $result -or $failed) { throw "the promotion failed: $(@($failed | ForEach-Object { "$($_.Status) $($_.Message)" }) -join '; ')" }
            Set-Content -Path $promoted -Value $boot -Encoding ascii
        }
        # The safety stop does not survive the reboot: a startup task arms it again at boot even if
        # the second run never comes (the second run removes the task).
        $stop = New-ScheduledTaskAction -Execute (Join-Path $env:SystemRoot 'System32\shutdown.exe') `
            -Argument "/s /t $($SafetyHours * 3600) /d p:4:1 /c `"posture-target safety stop`""
        Register-ScheduledTask -TaskName $safetyTask -Action $stop -Trigger (New-ScheduledTaskTrigger -AtStartup) `
            -Principal (New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest) -Force | Out-Null
        & cmd.exe /c 'shutdown /a >nul 2>&1' | Out-Null # the agent reboots now
        Set-Content -Path (Join-Path $root 'reboot') -Value 'promoted' -Encoding ascii
        return
    }

    if ($Role -eq 'dc') {
        Import-Module ActiveDirectory
        foreach ($attempt in 1..60) { # AD Web Services comes up a while after the reboot
            try { Get-ADDomain | Out-Null; break } catch { Start-Sleep -Seconds 10 }
        }
        Clear-LabSetupAccount # first, on every DC run: nothing below may leave it behind
    }
    # 1. The scan account: a standard user (local, or a domain user on a domain controller), member
    # of Remote Management Users only.
    $secure = Read-SecureParameter $PasswordParameter $Region
    if ($Role -eq 'dc') {
        $existing = Get-ADUser -Filter "SamAccountName -eq '$ScanUser'" -Properties adminCount
        if ($existing -and ($existing.SID.Value -match '-50[012]$' -or $existing.adminCount -eq 1)) {
            throw "$ScanUser is a built-in or protected account: never the scan account (nothing changed)"
        }
        if ($existing) {
            Set-ADAccountPassword -Identity $ScanUser -NewPassword $secure -Reset
        } else {
            New-ADUser -Name $ScanUser -SamAccountName $ScanUser -AccountPassword $secure -Enabled $true `
                -PasswordNeverExpires $true -CannotChangePassword $true `
                -Description 'CrowdSentinel posture scan account (read-only)'
        }
        Add-ADGroupMember -Identity 'Remote Management Users' -Members $ScanUser
        # A standard domain user in Remote Management Users, nothing more: an account given other
        # groups (by anyone, at any time) is refused here rather than used.
        $scan = Get-ADUser -Identity $ScanUser -Properties memberOf, primaryGroupID, adminCount
        $rmu = (Get-ADGroup -Identity 'S-1-5-32-580').DistinguishedName
        if ($scan.primaryGroupID -ne 513 -or $scan.adminCount -eq 1 -or @(@($scan.memberOf) | Where-Object { $_ -and $_ -ne $rmu }).Count) {
            throw "the scan account $ScanUser is in more than Domain Users and Remote Management Users: not used"
        }
        # 1b. The audit account (optional): a domain administrator CrowdSentinel reads only
        # administrator-only settings with (auditpol, secedit, ...). A domain account, so WinRM gives
        # it an elevated token (UAC remote restrictions filter local accounts only).
        if ($AuditUser) {
            $auditSecure = Read-SecureParameter $AuditParameter $Region
            $existingAudit = Get-ADUser -Filter "SamAccountName -eq '$AuditUser'"
            if ($existingAudit -and $existingAudit.SID.Value -match '-50[012]$') {
                throw "$AuditUser is a built-in account: never the audit account (nothing changed)"
            }
            if ($existingAudit) {
                Set-ADAccountPassword -Identity $AuditUser -NewPassword $auditSecure -Reset
            } else {
                New-ADUser -Name $AuditUser -SamAccountName $AuditUser -AccountPassword $auditSecure -Enabled $true `
                    -PasswordNeverExpires $true -CannotChangePassword $true `
                    -Description 'CrowdSentinel posture audit account (read-only administrator checks)'
            }
            Add-ADGroupMember -Identity 'Administrators' -Members $AuditUser
        }
        # 1c. The Windows patch account (optional): CrowdSentinel installs approved updates with it
        # (remediate_windows_*). A domain account in the built-in Administrators group, so WinRM gives
        # it an elevated token. On a domain controller that group administers the whole domain (it
        # holds the replication and group-management rights): this is effectively a domain
        # administrator, acceptable in this lab only. Never also a Domain, Enterprise or Schema
        # Admin, checked before its password is touched.
        if ($PatchUser) {
            $patchSecure = Read-SecureParameter $PatchParameter $Region
            $existingPatch = Get-ADUser -Filter "SamAccountName -eq '$PatchUser'"
            if ($existingPatch -and $existingPatch.SID.Value -match '-50[012]$') {
                throw "$PatchUser is a built-in account: never the patch account (nothing changed)"
            }
            if ($existingPatch) {
                $before = Get-ADUser -Identity $PatchUser -Properties memberOf, primaryGroupID
                $forestGroups = @(@($before.memberOf) | Where-Object { $_ -match '^CN=(Domain|Enterprise|Schema) Admins,' })
                if ($before.primaryGroupID -in 512, 518, 519 -or $forestGroups.Count) {
                    throw "the patch account $PatchUser is a Domain, Enterprise or Schema Admin: not used (nothing changed)"
                }
                Set-ADAccountPassword -Identity $PatchUser -NewPassword $patchSecure -Reset
            } else {
                New-ADUser -Name $PatchUser -SamAccountName $PatchUser -AccountPassword $patchSecure -Enabled $true `
                    -PasswordNeverExpires $true -CannotChangePassword $true `
                    -Description 'CrowdSentinel posture Windows patch account (approved updates only)'
            }
            $patch = Get-ADUser -Identity $PatchUser -Properties memberOf, primaryGroupID
            $forest = @(@($patch.memberOf) | Where-Object { $_ -match '^CN=(Domain|Enterprise|Schema) Admins,' })
            if ($patch.primaryGroupID -in 512, 518, 519 -or $forest.Count) {
                throw "the patch account $PatchUser is a Domain, Enterprise or Schema Admin: not used"
            }
            Add-ADGroupMember -Identity 'Administrators' -Members $PatchUser
        }
        if ($AdcsLab) { Install-LabCertificateAuthority $DomainName }
    } else {
        $existing = Get-LocalUser -Name $ScanUser -ErrorAction SilentlyContinue
        if ($existing -and $existing.SID.Value -match '-50[0134]$') {
            throw "$ScanUser is a built-in account: never the scan account (nothing changed)"
        }
        if ($existing) {
            Set-LocalUser -Name $ScanUser -Password $secure
        } else {
            New-LocalUser -Name $ScanUser -Password $secure -PasswordNeverExpires -AccountNeverExpires `
                -Description 'CrowdSentinel posture scan account (read-only)' | Out-Null
        }
    }
    if ($Role -ne 'dc') { Add-LocalGroupMember -Group 'Remote Management Users' -Member $ScanUser -ErrorAction SilentlyContinue }
    # The scan account may not reach instance metadata: with the instance role's credentials it could
    # read Run Command traffic and forge what posture-pin fetches. SYSTEM (the SSM agent) still can.
    $sid = if ($Role -eq 'dc') { (Get-ADUser -Identity $ScanUser).SID.Value } else { (Get-LocalUser -Name $ScanUser).SID.Value }
    if ($Role -ne 'dc' -and @(Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.SID.Value -eq $sid }).Count) {
        throw "the scan account $ScanUser is a local administrator: not used"
    }
    $imdsRule = 'posture: no instance metadata for the scan account'
    Get-NetFirewallRule -DisplayName $imdsRule -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    New-NetFirewallRule -DisplayName $imdsRule -Direction Outbound -Action Block -RemoteAddress 169.254.169.254 `
        -LocalUser "D:(A;;CC;;;$sid)" -Profile Any | Out-Null
    Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True

    # 2. WinRM: HTTPS only, 127.0.0.1 only, no Basic, no unencrypted, strict channel binding.
    # HTTP.sys otherwise accepts on every address ([::]:5986); "localhost" resolves to ::1 first, and
    # a connection there has no certificate binding and is reset. Listening on 127.0.0.1 alone makes
    # ::1 refuse, so the SSM agent falls back to 127.0.0.1, and WinRM does not listen on the VPC address.
    & netsh.exe http add iplisten ipaddress=127.0.0.1 | Out-Null
    Enable-PSRemoting -SkipNetworkProfileCheck -Force | Out-Null
    $certName = 'posture-target WinRM'
    Get-ChildItem -Path 'Cert:\LocalMachine\My' | Where-Object FriendlyName -eq $certName | Remove-Item -Force
    $cert = New-SelfSignedCertificate -CertStoreLocation 'Cert:\LocalMachine\My' -Subject 'CN=localhost' -FriendlyName $certName `
        -TextExtension @('2.5.29.17={text}DNS=localhost&IPAddress=127.0.0.1') -KeyAlgorithm RSA -KeyLength 3072 `
        -HashAlgorithm SHA256 -KeyExportPolicy NonExportable -NotAfter (Get-Date).AddDays(30)
    Get-ChildItem -Path WSMan:\localhost\Listener | Remove-Item -Recurse -Force
    New-Item -Path WSMan:\localhost\Listener -Transport HTTPS -Address 'IP:127.0.0.1' `
        -CertificateThumbPrint $cert.Thumbprint -Force | Out-Null
    Set-Item -Path WSMan:\localhost\Service\Auth\Basic -Value $false
    Set-Item -Path WSMan:\localhost\Service\AllowUnencrypted -Value $false
    Set-Item -Path WSMan:\localhost\Service\Auth\CbtHardeningLevel -Value 'Strict'
    Disable-NetFirewallRule -DisplayGroup 'Windows Remote Management' -ErrorAction SilentlyContinue
    # A promotion opens the directory's inbound rules (LDAP, Kerberos, DNS, SMB, RPC). The security
    # group admits nothing; these stay closed as well. The DC serves only itself, and traffic to a
    # host's own addresses is loopback, which the firewall does not filter.
    if ($Role -eq 'dc') {
        $directoryGroups = 'Active Directory Domain Services', 'Active Directory Web Services', 'DNS Service',
            'Kerberos Key Distribution Center', 'DFS Replication', 'File Replication', 'Netlogon Service',
            'File and Printer Sharing', 'Remote Event Log Management', 'Remote Service Management',
            'Windows Management Instrumentation (WMI)'
        $open = @(Get-NetFirewallRule -Direction Inbound -Enabled True | Where-Object { $_.DisplayGroup -in $directoryGroups })
        if ($open) { $open | Disable-NetFirewallRule }
        Write-Output "inbound rules closed on the domain controller: $($open.Count)"
    }
    # the listen list is read when HTTP.sys starts: restart it, then every service that was running on it
    $dependents = @(Get-Service -Name HTTP -DependentServices -ErrorAction SilentlyContinue |
        Where-Object Status -eq 'Running' | Select-Object -ExpandProperty Name)
    Stop-Service -Name WinRM -Force
    & net.exe stop http /y | Out-Null
    Start-Service -Name WinRM
    foreach ($service in $dependents) { Start-Service -Name $service -ErrorAction SilentlyContinue }
    $pem = "-----BEGIN CERTIFICATE-----`n" + [Convert]::ToBase64String($cert.RawData, 'InsertLineBreaks') + "`n-----END CERTIFICATE-----`n"
    Set-Content -Path (Join-Path $root 'winrm.pem') -Value $pem -Encoding ascii -NoNewline

    # 3. OpenSSH (shipped with Server 2025): key only, the scan account only, 127.0.0.1 only.
    if ($EnableOpenSsh) {
        if (-not (Get-Service -Name sshd -ErrorAction SilentlyContinue)) { throw 'OpenSSH Server is not on this image' }
        $sshDir = Join-Path $env:ProgramData 'ssh'
        Start-Service -Name sshd # the first start writes the host keys and a default sshd_config
        Stop-Service -Name sshd
        $keysDir = Join-Path $sshDir 'posture_keys'
        New-Item -ItemType Directory -Path $keysDir -Force | Out-Null
        $keyFile = Join-Path $keysDir $ScanUser
        Set-Content -Path $keyFile -Value $SshPublicKey -Encoding ascii
        & icacls.exe $keysDir /inheritance:r /grant 'SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' "$($ScanUser):(OI)(CI)RX" | Out-Null
        & icacls.exe $keyFile /setowner 'BUILTIN\Administrators' | Out-Null
        & icacls.exe $keyFile /inheritance:r /grant 'SYSTEM:F' 'BUILTIN\Administrators:F' "$($ScanUser):R" | Out-Null
        $config = @(
            'ListenAddress 127.0.0.1',
            'PubkeyAuthentication yes',
            'PasswordAuthentication no',
            'PermitEmptyPasswords no',
            'AllowTcpForwarding no',
            'AllowAgentForwarding no',
            'X11Forwarding no',
            "AllowUsers $ScanUser",
            'AuthorizedKeysFile __PROGRAMDATA__/ssh/posture_keys/%u',
            'Subsystem sftp sftp-server.exe'
        )
        Set-Content -Path (Join-Path $sshDir 'sshd_config') -Value $config -Encoding ascii
        & (Join-Path $env:SystemRoot 'System32\OpenSSH\sshd.exe') -t
        if ($LASTEXITCODE -ne 0) { throw "sshd_config rejected (sshd -t exit $LASTEXITCODE)" }
        New-Item -Path 'HKLM:\SOFTWARE\OpenSSH' -Force | Out-Null
        New-ItemProperty -Path 'HKLM:\SOFTWARE\OpenSSH' -Name DefaultShell -PropertyType String -Force `
            -Value (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe') | Out-Null
        Disable-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
        Set-Service -Name sshd -StartupType Automatic
        Start-Service -Name sshd
        Copy-Item -Path (Join-Path $sshDir 'ssh_host_ed25519_key.pub') -Destination (Join-Path $root 'ssh_host_ed25519_key.pub') -Force
    }
    Set-Content -Path (Join-Path $root 'ready') -Value 'ok' -Encoding ascii
} catch {
    Set-Content -Path (Join-Path $root 'error.txt') -Value ($_ | Out-String) -Encoding ascii
    throw
} finally {
    Stop-Transcript | Out-Null
}
