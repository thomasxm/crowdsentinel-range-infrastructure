# Lab-only fixtures for the posture demo on a Windows posture target (range.sh posture-plant, over
# SSM Run Command as SYSTEM): what CrowdSentinel posture should find, and fix, on a Windows host.
# Never run it on a host you care about: it makes the host weaker on purpose. Re-runnable.
#
#   - an unsigned program started at logon (machine Run key), by a startup shortcut and by a task as SYSTEM
#   - a service whose unquoted path with a space runs from a folder ordinary users may change
#   - a service any signed-in account may reconfigure, and one whose registry key users may change
#   - a signed service program users may overwrite
#   - a task running an encoded PowerShell command
#   - an unsigned program dropped in System32
#   - a missing folder in the machine PATH
#   - a WMI event subscription starting an unsigned program
#   - Run keys starting a program through cmd, and a script users may change through PowerShell
$ErrorActionPreference = 'Stop'
$log = New-Object System.Collections.Generic.List[string]
function Step([string]$Name, [scriptblock]$Do) {
    try { & $Do; $log.Add("ok   $Name") } catch { $log.Add("FAIL $Name : $($_.Exception.Message)") }
}
$run = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
$unsigned = 'C:\Users\Public\labupd.exe'
Step 'unsigned program' {
    if (-not (Test-Path $unsigned)) {
        Add-Type -TypeDefinition 'public static class P { public static void Main() { } }' -OutputAssembly $unsigned -OutputType ConsoleApplication
    }
}
Step 'Run key -> unsigned program' { New-ItemProperty -Path $run -Name 'LabUpd' -Value $unsigned -Force | Out-Null }
Step 'unquoted service path in a folder users may change' {
    New-Item -ItemType Directory -Path 'C:\LabApps\My App' -Force | Out-Null
    Copy-Item $unsigned 'C:\LabApps\My App\svc.exe' -Force
    & icacls.exe 'C:\LabApps' /grant 'BUILTIN\Users:(OI)(CI)M' | Out-Null
    if (-not (Get-Service -Name 'LabSvc' -ErrorAction SilentlyContinue)) {
        New-Service -Name 'LabSvc' -BinaryPathName 'C:\LabApps\My App\svc.exe' -StartupType Manual | Out-Null
    }
}
Step 'service any signed-in account may reconfigure' {
    if (-not (Get-Service -Name 'LabSvc3' -ErrorAction SilentlyContinue)) {
        & sc.exe create LabSvc3 binPath= 'C:\Windows\System32\notepad.exe' start= demand | Out-Null
    }
    & sc.exe sdset LabSvc3 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRCDCRP;;;AU)' | Out-Null
}
Step 'service registry key users may change' {
    if (-not (Get-Service -Name 'LabSvc5' -ErrorAction SilentlyContinue)) {
        & sc.exe create LabSvc5 binPath= 'C:\Windows\System32\notepad.exe' start= demand | Out-Null
    }
    $key = 'HKLM:\SYSTEM\CurrentControlSet\Services\LabSvc5'
    $acl = Get-Acl $key
    $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule('BUILTIN\Users', 'FullControl', 'Allow')))
    Set-Acl -Path $key -AclObject $acl
}
Step 'signed service program users may overwrite' {
    New-Item -ItemType Directory -Path 'C:\LabSigned' -Force | Out-Null
    Copy-Item 'C:\Windows\System32\notepad.exe' 'C:\LabSigned\app.exe' -Force
    & icacls.exe 'C:\LabSigned\app.exe' /grant 'BUILTIN\Users:M' | Out-Null
    if (-not (Get-Service -Name 'LabSvc4' -ErrorAction SilentlyContinue)) {
        New-Service -Name 'LabSvc4' -BinaryPathName '"C:\LabSigned\app.exe"' -StartupType Manual | Out-Null
    }
}
Step 'task as SYSTEM -> unsigned program' {
    Register-ScheduledTask -TaskName 'LabTask' -Action (New-ScheduledTaskAction -Execute $unsigned) -Trigger (New-ScheduledTaskTrigger -AtStartup) -User 'SYSTEM' -Force | Out-Null
}
Step 'task with an encoded command' {
    Register-ScheduledTask -TaskName 'LabEncoded' -Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -EncodedCommand ZQBjAGgAbwAgAGgAaQA=') -Trigger (New-ScheduledTaskTrigger -AtLogOn) -User 'SYSTEM' -Force | Out-Null
}
Step 'unsigned program in System32' { Copy-Item $unsigned 'C:\Windows\System32\labtool.exe' -Force }
Step 'missing folder in the machine PATH' {
    $path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    if (($path -split ';') -notcontains 'C:\LabPath') {
        [Environment]::SetEnvironmentVariable('Path', "$path;C:\LabPath", 'Machine')
    }
}
Step 'all-users startup shortcut -> unsigned program' {
    $shell = New-Object -ComObject WScript.Shell
    $link = $shell.CreateShortcut('C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\labupd.lnk')
    $link.TargetPath = $unsigned
    $link.Save()
}
Step 'WMI event subscription -> unsigned program' {
    $filter = Set-WmiInstance -Namespace root\subscription -Class __EventFilter -Arguments @{ Name = 'LabFilter'; EventNamespace = 'root\cimv2'; QueryLanguage = 'WQL'; Query = "SELECT * FROM __InstanceModificationEvent WITHIN 600 WHERE TargetInstance ISA 'Win32_PerfFormattedData_PerfOS_System'" }
    $consumer = Set-WmiInstance -Namespace root\subscription -Class CommandLineEventConsumer -Arguments @{ Name = 'LabConsumer'; CommandLineTemplate = $unsigned }
    Set-WmiInstance -Namespace root\subscription -Class __FilterToConsumerBinding -Arguments @{ Filter = $filter; Consumer = $consumer } | Out-Null
}
Step 'Run key: cmd start -> unsigned program (its own copy)' {
    Copy-Item $unsigned 'C:\Users\Public\labstart.exe' -Force
    New-ItemProperty -Path $run -Name 'LabStart' -Value 'cmd.exe /c start "" /min C:\Users\Public\labstart.exe' -Force | Out-Null
}
Step 'Run key: PowerShell runs a script users may change' {
    New-Item -ItemType Directory -Path 'C:\LabPs' -Force | Out-Null
    Set-Content -Path 'C:\LabPs\lab.ps1' -Value 'Write-Output lab'
    & icacls.exe 'C:\LabPs' /grant 'BUILTIN\Users:(OI)(CI)M' | Out-Null
    $value = 'powershell.exe -NoProfile -WindowStyle Hidden "& ''C:\LabPs\lab.ps1''"'
    New-ItemProperty -Path $run -Name 'LabPs' -Value $value -Force | Out-Null
}
$log
if ($log | Where-Object { $_ -like 'FAIL*' }) { exit 1 }
