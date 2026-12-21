"""Microsoft Defender off on lab Windows hosts, and proven off before anything runs or is planted.

provisioning/windows/defender-off.ps1 is run against stand-ins for the Windows-only cmdlets
(tests/unit/defender_harness.ps1); the range.sh / posture_network_domain.sh callers are run as
sourced bash functions with the SSM calls stubbed. No Windows, no AWS.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
DEFENDER_OFF = REPO / "provisioning" / "windows" / "defender-off.ps1"
HARNESS = Path(__file__).with_name("defender_harness.ps1")
RANGE_SH = REPO / "scripts" / "range.sh"

needs_pwsh = pytest.mark.skipif(
    shutil.which("pwsh") is None, reason="pwsh not installed"
)

OFF = {"RealTimeProtectionEnabled": False, "BehaviorMonitorEnabled": False, "IoavProtectionEnabled": False,
       "OnAccessProtectionEnabled": False, "IsTamperProtected": False}  # fmt: skip
RTP_ON = {**OFF, "RealTimeProtectionEnabled": True}


def _pwsh(script: Path, scenario: dict, inline: bool):
    args = [
        "pwsh",
        "-NoProfile",
        "-NonInteractive",
        "-File",
        str(HARNESS),
        "-Script",
        str(script),
    ]
    r = subprocess.run(args + (["-Inline"] if inline else []), capture_output=True, text=True, timeout=120,
                       env={**os.environ, "DEFENDER_HARNESS": json.dumps(scenario)})  # fmt: skip
    return r


def _defender_off(**scenario):
    """defender-off.ps1 as a script block (as posture-plant sends it): {error, output, calls}."""
    r = _pwsh(
        DEFENDER_OFF, {"service": "Running", "status": OFF, **scenario}, inline=True
    )
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


# ── defender-off.ps1: what it turns off, and when it lets the caller go on ──────────────────────
@needs_pwsh
def test_it_writes_the_policy_keys_that_keep_defender_off():
    calls = _defender_off()["calls"]
    pol = "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender"
    assert f"New-ItemProperty {pol} DisableAntiSpyware=1" in calls
    for key in ("DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableOnAccessProtection",
                "DisableScanOnRealtimeEnable", "DisableIOAVProtection"):  # fmt: skip
        assert f"New-ItemProperty {pol}\\Real-Time Protection {key}=1" in calls, key
    assert f"New-ItemProperty {pol}\\Spynet SubmitSamplesConsent=2" in calls
    assert "Set-MpPreference" in calls


@needs_pwsh
def test_all_protection_off_lets_the_caller_go_on():
    run = _defender_off()
    assert run["error"] is None and run["output"][-1].startswith("Defender: off"), run


@pytest.mark.parametrize("service", ["Stopped", None])
@needs_pwsh
def test_a_stopped_or_absent_defender_service_lets_the_caller_go_on(service):
    run = _defender_off(service=service, status=RTP_ON)
    assert run["error"] is None and "Defender: off (service" in run["output"][-1], run
    assert "Get-MpComputerStatus" not in run["calls"]


@pytest.mark.parametrize("protection", ["RealTimeProtectionEnabled", "BehaviorMonitorEnabled",
                                        "IoavProtectionEnabled", "OnAccessProtectionEnabled"])  # fmt: skip
@needs_pwsh
def test_any_protection_still_on_stops_the_caller(protection):
    run = _defender_off(status={**OFF, protection: True})
    assert (
        run["error"]
        == f"Microsoft Defender is still on: {protection} (checked for 120 s)"
    ), run


@needs_pwsh
def test_defender_turning_off_a_little_later_lets_the_caller_go_on():
    # seen on a fresh EC2 domain controller: all on straight after the changes, off a little later
    run = _defender_off(statuses=[RTP_ON, RTP_ON, OFF])
    assert run["error"] is None and run["output"][-1].startswith("Defender: off"), run
    assert run["calls"].count("Get-MpComputerStatus") == 3
    assert (
        run["calls"].count("Start-Sleep 5") == 2
    )  # read again until off, then no more waiting


@needs_pwsh
def test_defender_still_on_after_two_minutes_stops_the_caller():
    run = _defender_off(statuses=[RTP_ON])
    assert (
        run["error"]
        == "Microsoft Defender is still on: RealTimeProtectionEnabled (checked for 120 s)"
    ), run
    assert (
        run["calls"].count("Get-MpComputerStatus") == 25
    )  # at 0, 5, ... 120 s: never waits for ever
    assert run["calls"].count("Start-Sleep 5") == 24


@needs_pwsh
def test_tamper_protection_is_named_as_the_reason():
    run = _defender_off(status={**RTP_ON, "IsTamperProtected": True})
    assert "Tamper Protection is on" in run["error"], run
    assert not [
        c for c in run["calls"] if c.startswith("Start-Sleep")
    ]  # waiting cannot help: stops at once


@needs_pwsh
def test_an_unreadable_status_on_a_running_service_stops_the_caller():
    run = _defender_off(status_error="The service cannot be started")
    assert run["error"].startswith(
        "Microsoft Defender is running and its status cannot be read"
    ), run


@needs_pwsh
def test_an_empty_status_on_a_running_service_stops_the_caller():
    run = _defender_off(status=None)
    assert run["error"] == "Microsoft Defender is running and reported no status", run


@needs_pwsh
def test_a_denied_service_change_or_a_failed_set_mppreference_does_not_stop_it():
    run = _defender_off(
        denied_services=["WinDefend", "WdNisSvc"], set_mp_error="0x800106ba"
    )
    assert run["error"] is None, run
    assert any("Set-MpPreference failed" in line for line in run["output"]), run
    assert any("Services\\Sense Start=4" in c for c in run["calls"]), run


@needs_pwsh
def test_it_never_exits_so_a_script_block_caller_carries_on():
    text = DEFENDER_OFF.read_text(encoding="utf-8")
    code = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    assert not any("exit" in line.split() for line in code)


def test_the_range_bootstrap_uses_the_shared_script_and_warns_without_failing():
    boot = (REPO / "provisioning" / "windows" / "bootstrap.ps1").read_text(
        encoding="utf-8"
    )
    assert (
        "try { & (Join-Path $here 'defender-off.ps1') | ForEach-Object { Write-Log $_ } }"
        in boot
    )
    assert (
        "catch { Write-Log \"WARN: $($_.Exception.Message) - 'make attack-windows' re-checks"
        in boot
    )
    assert "DisableAntiSpyware" not in boot, (
        "one copy of the policy keys: defender-off.ps1"
    )


# ── range.sh attack-windows: the gate runs first and refuses a run Defender would break ─────────
_STUB_AWS = (
    "#!/bin/sh\ncase \"$*\" in *'sts get-caller-identity'*) echo 000000000000 ;;\n"
    "  *'s3 cp'*defender-off.ps1*) echo UPLOAD >> \"$LOG\" ;;\nesac\n"
)

_ATTACK_STUBS = """
tf() { case "$*" in *windows_instance_id*) echo i-win ;; *artifact_bucket*) echo range-bkt ;; esac; }
wait_ssm_online() { :; }
ssm_run_print() { printf '%s\\n' "$3" > "$GATE_CMD"; echo GATE >> "$LOG"; echo "Defender: stub"; [ "${GATE_OK}" = 1 ]; }
resolve_evtx_dir() { echo INGEST >> "$LOG"; return 1; }
run_and_wait() { echo ATTACK >> "$LOG"; return 0; }
write_run_manifest() { :; }
"""


def _bash(tmp_path, snippet, **env):
    stub = tmp_path / "bin"
    stub.mkdir(exist_ok=True)
    (stub / "aws").write_text(_STUB_AWS)
    (stub / "aws").chmod(0o755)
    full = {**os.environ, "PATH": f"{stub}{os.pathsep}{os.environ['PATH']}", "AWS_REGION": "eu-west-2",
            "LOG": str(tmp_path / "log"), "GATE_CMD": str(tmp_path / "gate"), **env}  # fmt: skip
    (tmp_path / "log").write_text("")
    r = subprocess.run(["bash", "-c", f'source "{RANGE_SH}" >/dev/null 2>&1; {snippet}'], capture_output=True,
                       text=True, cwd=str(REPO), env=full, timeout=120)  # fmt: skip
    return r.returncode, r.stdout + r.stderr, (tmp_path / "log").read_text().split()


def test_attack_windows_refuses_to_ingest_or_run_while_defender_is_on(tmp_path):
    rc, out, steps = _bash(
        tmp_path, _ATTACK_STUBS + "cmd_attack_windows", GATE_OK="0", KEEP_RIG="1"
    )
    assert rc == 1 and steps == ["UPLOAD", "GATE"], (out, steps)
    assert (
        "the Microsoft Defender check failed" in out
        and "refusing to run (nothing ingested)" in out
    )


def test_attack_windows_goes_on_once_defender_is_off(tmp_path):
    rc, out, steps = _bash(
        tmp_path, _ATTACK_STUBS + "cmd_attack_windows", GATE_OK="1", KEEP_RIG="1"
    )
    # this checkout's script is uploaded, then checked, before anything is ingested or run
    assert rc == 0 and steps == ["UPLOAD", "GATE", "INGEST", "ATTACK"], (out, steps)
    gate = json.loads((tmp_path / "gate").read_text())["commands"][0]
    assert (
        "Read-S3Object -BucketName range-bkt -Key provisioning/windows/defender-off.ps1"
        in gate
    )
    assert "& 'C:\\range\\windows\\defender-off.ps1'" in gate


@pytest.mark.parametrize(("status", "rc"), [(OFF, 0), (RTP_ON, 1)])
@needs_pwsh
def test_the_gate_command_fails_exactly_while_defender_is_on(tmp_path, status, rc):
    code, _, _ = _bash(
        tmp_path, 'build_defender_gate_cmd range-bkt eu-west-2 > "$GATE_CMD"'
    )
    gate = (
        (tmp_path / "gate")
        .read_text()
        .replace("C:\\range\\windows\\defender-off.ps1", str(DEFENDER_OFF))
    )
    script = tmp_path / "gate.ps1"
    script.write_text(gate)
    r = _pwsh(script, {"service": "Running", "status": status}, inline=False)
    assert code == 0 and r.returncode == rc, (r.stdout, r.stderr)
    if rc:  # the catch itself reports and exits: not an uncaught error
        assert (
            "ERROR: Microsoft Defender is still on" in r.stdout and not r.stderr.strip()
        ), (r.stdout, r.stderr)


# ── range.sh posture-plant: Defender off, proven, before any fixture ───────────────────────────
_PLANT_STUBS = """
local_linux_running() { return 1; }
network_domain_init() { :; }; network_domain_deployed() { :; }
network_domain_targets() { printf '%s\\n' 'win2022 i-1 windows false member false'; }
ssm_run_print() { printf '%s' "$3" > "$PLANT_CMD"; }
NETWORK_DOMAIN_PLANT_WINDOWS="$FAKE_PLANT"
"""


@pytest.mark.parametrize(
    ("status", "rc", "planted"), [(OFF, 0, True), (RTP_ON, 1, False)]
)
@needs_pwsh
def test_posture_plant_turns_defender_off_before_any_fixture(
    tmp_path, status, rc, planted
):
    fake = tmp_path / "plant.ps1"
    fake.write_text("Write-Output 'PLANTED'\n")
    code, out, _ = _bash(tmp_path, _PLANT_STUBS + "cmd_posture_plant", FAKE_PLANT=str(fake),
                         PLANT_CMD=str(tmp_path / "plant-cmd"))  # fmt: skip
    assert code == 0, out
    command = json.loads((tmp_path / "plant-cmd").read_text())["commands"][0]
    script = tmp_path / "plant-cmd.ps1"
    script.write_text(command)
    r = _pwsh(script, {"service": "Running", "status": status}, inline=False)
    assert r.returncode == rc, (r.stdout, r.stderr)
    assert ("PLANTED" in r.stdout) is planted, r.stdout
    if not planted:  # the catch itself reports and exits: not an uncaught error
        assert (
            "ERROR: Microsoft Defender is still on" in r.stdout and not r.stderr.strip()
        ), (r.stdout, r.stderr)
    if planted:
        assert r.stdout.index("Defender: off") < r.stdout.index("PLANTED")
