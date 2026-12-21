"""The pre-commit hook and the CI job run the same PSScriptAnalyzer script, which cannot pass vacuously."""

from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = "scripts/psscriptanalyzer.ps1"


def test_the_hook_and_the_ci_job_both_run_the_shared_script():
    hook = (REPO / ".pre-commit-config.yaml").read_text()
    ci = (REPO / ".github/workflows/pr.yml").read_text()
    assert f"entry: pwsh -NoProfile -File {SCRIPT}" in hook
    assert f"./{SCRIPT}" in ci and "exit $LASTEXITCODE" in ci
    assert (
        "Invoke-ScriptAnalyzer" not in hook and "Invoke-ScriptAnalyzer" not in ci
    )  # no second copy


def test_the_script_fails_when_no_analyzer_loads_and_covers_every_shipped_script():
    text = (REPO / SCRIPT).read_text()
    assert "$ErrorActionPreference = 'Stop'" in text
    assert (
        "if ($null -eq $loaded)" in text and "exit 2" in text
    )  # no module: fail, never pass
    assert "git ls-files -- 'provisioning/*.ps1' 'scenarios/*.ps1'" in text
    assert "if ($errors.Count -gt 0) { exit 1 }" in text
