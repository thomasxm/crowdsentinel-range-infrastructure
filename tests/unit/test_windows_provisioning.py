"""Tier-3 unit tests for the Windows provisioning bootstrap (free, no AWS).

Asserts the bootstrap enables the instrumentation the Phase-3 DoD depends on:
PowerShell script-block logging, process-creation command-line auditing, Sysmon,
and Winlogbeat setup with the modules enabled.
"""

from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
BOOTSTRAP = (REPO / "provisioning" / "windows" / "bootstrap.ps1").read_text(
    encoding="utf-8"
)
WINLOGBEAT = (REPO / "provisioning" / "windows" / "winlogbeat.yml.j2").read_text(
    encoding="utf-8"
)


def test_enables_powershell_script_block_logging():
    assert "EnableScriptBlockLogging" in BOOTSTRAP
    assert "ScriptBlockLogging" in BOOTSTRAP


def test_enables_module_and_transcription_logging():
    assert "EnableModuleLogging" in BOOTSTRAP
    assert "EnableTranscripting" in BOOTSTRAP


def test_enables_process_cmdline_auditing():
    assert "ProcessCreationIncludeCmdLine_Enabled" in BOOTSTRAP
    assert 'auditpol /set /subcategory:"Process Creation"' in BOOTSTRAP


def test_installs_sysmon_and_winlogbeat_setup():
    assert "Sysmon64.exe" in BOOTSTRAP
    assert "setup --index-management --pipelines" in BOOTSTRAP


def test_fetches_creds_and_ca_from_ssm():
    assert "/crowdsentinel-range/es_password" in BOOTSTRAP
    assert "/crowdsentinel-range/es_ca" in BOOTSTRAP


def test_winlogbeat_version_pinned_to_es_major():
    # Pinned to 8.15.3 to match the SIEM Elasticsearch 8.15.3; cross-major
    # Beats→ES is unsupported and causes winlogbeat setup to fail.
    assert "8.15.3" in BOOTSTRAP


def test_attack_tools_invoked_at_provision_time():
    # ART + PurpleSharp must be installed during spin-up, not as a separate step.
    assert "attack-tools.ps1" in BOOTSTRAP


def test_winlogbeat_template_enables_powershell_module():
    # The DoD depends on the powershell module populating powershell.file.script_block_text.
    assert "module: powershell" in WINLOGBEAT
    assert "module: sysmon" in WINLOGBEAT
