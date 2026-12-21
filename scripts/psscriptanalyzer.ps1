# PSScriptAnalyzer over every PowerShell script the range ships (provisioning/ and scenarios/);
# errors fail, warnings are listed. The pre-commit hook (make ci-local) and the CI job both run it.
#
# It loads the newest installed PSScriptAnalyzer that this PowerShell can run, and fails when none
# loads. The old one-line hook carried on when the module failed to load and passed without
# analysing anything: PSScriptAnalyzer 1.25 needs PowerShell 7.4.6, and on 7.2.6 the hook still
# exited 0 on a script with Write-Host and Invoke-Expression in it (2026-12-08).
$ErrorActionPreference = 'Stop'

$loaded = $null
foreach ($module in (Get-Module -ListAvailable PSScriptAnalyzer | Sort-Object Version -Descending)) {
    try {
        Import-Module $module.Path -ErrorAction Stop
        $loaded = Get-Module PSScriptAnalyzer
        break
    } catch {
        Write-Output "PSScriptAnalyzer $($module.Version) does not load on PowerShell $($PSVersionTable.PSVersion); trying an older one"
    }
}
if ($null -eq $loaded) {
    Write-Output "No PSScriptAnalyzer loads on PowerShell $($PSVersionTable.PSVersion). Install one for this user:"
    Write-Output '  Install-Module PSScriptAnalyzer -Scope CurrentUser   (1.21.0 if PowerShell is older than 7.4.6)'
    exit 2
}

$files = @(git ls-files -- 'provisioning/*.ps1' 'scenarios/*.ps1')
if ($LASTEXITCODE -ne 0 -or $files.Count -eq 0) {
    Write-Output 'No PowerShell scripts found under provisioning/ or scenarios/ (run from the repo root).'
    exit 2
}

$results = @($files | ForEach-Object { Invoke-ScriptAnalyzer -Path $_ -Severity Error, Warning })
$errors = @($results | Where-Object Severity -EQ 'Error')
Write-Output ('PSScriptAnalyzer {0} on PowerShell {1}: {2} scripts, {3} errors, {4} warnings' -f
    $loaded.Version, $PSVersionTable.PSVersion, $files.Count, $errors.Count, ($results.Count - $errors.Count))
if ($results.Count -gt 0) {
    $results | Format-Table Severity, RuleName, ScriptName, Line -AutoSize | Out-String -Width 200 | Write-Output
}
if ($errors.Count -gt 0) { exit 1 }
exit 0
