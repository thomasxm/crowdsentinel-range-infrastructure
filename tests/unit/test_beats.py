"""Tier-3 unit tests for Beats config rendering (free, no AWS).

These guard the single most dangerous assumption in the plan (review C1/C2):
the Winlogbeat config must enable modules, or the detection rules never fire.
"""

from range_tools.beats import render_auditbeat, render_filebeat, render_winlogbeat

ES = dict(
    es_host="https://10.50.1.10:9200",
    es_username="elastic",
    ca_cert_path="/etc/crowdsentinel/ca.crt",
)


def test_winlogbeat_enables_required_modules():
    cfg = render_winlogbeat(
        es_host="https://10.50.1.10:9200",
        es_username="elastic",
        ca_cert_path="/etc/winlogbeat/ca.crt",
    )
    for module in ("module: powershell", "module: sysmon", "module: security"):
        assert module in cfg, f"Winlogbeat config missing {module!r} (review C1/C2)"


def test_winlogbeat_points_at_es_and_ca():
    test_pw = "unit-test-pw"  # pragma: allowlist secret  # gitleaks:allow  (test fixture, not real)
    cfg = render_winlogbeat(
        es_host="https://10.50.1.10:9200",
        es_username="elastic",
        ca_cert_path="/etc/winlogbeat/ca.crt",
        es_password=test_pw,
    )
    assert "https://10.50.1.10:9200" in cfg
    assert "/etc/winlogbeat/ca.crt" in cfg
    assert 'protocol: "https"' in cfg
    # The ephemeral ES password is rendered directly into the config (see bootstrap.ps1).
    assert f'password: "{test_pw}"' in cfg


def test_winlogbeat_collects_sysmon_and_powershell_channels():
    cfg = render_winlogbeat(
        es_host="https://10.50.1.10:9200",
        es_username="elastic",
        ca_cert_path="/etc/winlogbeat/ca.crt",
    )
    assert "Microsoft-Windows-Sysmon/Operational" in cfg
    assert "Microsoft-Windows-PowerShell/Operational" in cfg


def test_auditbeat_enables_auditd_module_and_points_at_es():
    cfg = render_auditbeat(**ES)
    assert "module: auditd" in cfg, (
        "Auditbeat must enable the auditd module (primary Linux ECS source)"
    )
    assert "module: file_integrity" in cfg
    assert "https://10.50.1.10:9200" in cfg
    assert "/etc/crowdsentinel/ca.crt" in cfg


def test_filebeat_enables_system_module_and_points_at_es():
    cfg = render_filebeat(**ES)
    assert "module: system" in cfg
    assert "https://10.50.1.10:9200" in cfg
    assert "/etc/crowdsentinel/ca.crt" in cfg
