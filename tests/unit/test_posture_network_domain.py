"""Tier-1 unit tests for the posture network domain (free, no AWS).

The network domain's value is its boundary and its teardown (docs/plans/2026-11-14-posture-network-domain-
design.md): these assert the Windows and Linux bootstraps bind everything to loopback and change
nothing else, the Terraform never grows a way off the VPC, and the operator commands fail closed
and always tear down. Behavioural where a harness is practical (sourced range.sh functions against a
stub `aws`), structural otherwise.
"""

import atexit
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]


def _live_pins():
    folder = REPO / ".posture-network-domain"
    return (
        sorted(
            (p.name, p.stat().st_mtime_ns, p.stat().st_size) for p in folder.iterdir()
        )
        if folder.is_dir()
        else None
    )


@pytest.fixture(autouse=True, scope="module")
def _the_checkout_s_own_pins_are_never_touched():
    # a live network domain's pins (known_hosts, host keys, passwords) live there: no test may write them
    before = _live_pins()
    yield
    assert _live_pins() == before, (
        "a test wrote into the checkout's .posture-network-domain/"
    )


BOOTSTRAP = (REPO / "provisioning" / "posture" / "windows" / "bootstrap.ps1").read_text(
    encoding="utf-8"
)
NETWORK_TF = (
    REPO / "terraform" / "modules" / "network_domain_vpc" / "main.tf"
).read_text(encoding="utf-8")
IAM_TF = (REPO / "terraform" / "modules" / "network_domain_iam" / "main.tf").read_text(
    encoding="utf-8"
)
ROOT_TF = (REPO / "terraform" / "posture-network-domain" / "main.tf").read_text(
    encoding="utf-8"
)
LINUX = (REPO / "provisioning" / "posture" / "linux" / "bootstrap.sh").read_text(
    encoding="utf-8"
)
RANGE_SH = REPO / "scripts" / "range.sh"
NETWORK_DOMAIN_SH = (REPO / "scripts" / "posture_network_domain.sh").read_text(
    encoding="utf-8"
)

STUB_AWS = """#!/bin/sh
case "$*" in
  *"sts get-caller-identity"*) echo 000000000000 ;;
  *"describe-instances"*) echo "${STUB_INSTANCES:-0}" ;;
  *"describe-vpcs"*) echo "${STUB_VPCS:-0}" ;;
  *"describe-log-groups"*) echo "${STUB_LOGS:-0}" ;;
  *"s3 cp"*)
    [ -z "${STUB_AWS_LOG:-}" ] || echo "$*" >> "$STUB_AWS_LOG"
    case "$*" in *"/${STUB_S3_ERROR_ON:-}"*)  # STUB_S3_ERROR_ON: fail only that state key (unset: every key)
      [ -z "${STUB_S3_ERROR:-}" ] || { echo "download failed: An error occurred (${STUB_S3_ERROR}) when calling the HeadObject operation" >&2; exit 1; } ;;
    esac
    case "$*" in
      *"/range/terraform.tfstate"*) state="${STUB_STATE_RANGE:-}" ;;
      *"/posture-network-domain/terraform.tfstate"*) state="${STUB_STATE_POSTURE:-}" ;;
      *) state="" ;;
    esac
    [ -n "$state" ] || { echo "download failed: An error occurred (404) when calling the HeadObject operation: Not Found" >&2; exit 1; }
    printf '%s' "$state" ;;
  *"ssm get-parameter"*)
    case "$*" in *"/${STUB_PARAM_NAME:-none}"*) exit 0 ;; esac
    [ -n "${STUB_PARAM:-}" ] && exit 0
    echo "An error occurred (${STUB_PARAM_ERROR:-ParameterNotFound}) when calling the GetParameter operation" >&2
    exit 254 ;;
esac
"""
# Docker, stubbed: no test may build an image or start a container on the developer's machine.
# STUB_DOCKER_BOX set: the local Linux box exists and runs. Every call is logged to STUB_DOCKER_LOG.
STUB_DOCKER = """#!/bin/sh
[ -z "${STUB_DOCKER_LOG:-}" ] || echo "docker $*" >> "$STUB_DOCKER_LOG"
[ -z "${STUB_DOCKER_HANG:-}" ] || exec sleep 300   # a stuck daemon
case "$1" in
  inspect) [ -n "${STUB_DOCKER_DOWN:-}" ] && { echo "Cannot connect to the Docker daemon" >&2; exit 1; }
    [ -n "${STUB_DOCKER_BOX:-}" ] || { echo "Error: No such object: $3" >&2; exit 1; }
    case "$*" in *State.Running*) [ -n "${STUB_DOCKER_STOPPED:-}" ] && echo false || echo true ;; esac ;;
  rm) [ -z "${STUB_DOCKER_FAIL:-}" ] || exit 1 ;;
  version) echo "${STUB_DOCKER_VERSION:-27.5.1}" ;;
  info) case "$*" in *SecurityOptions*) echo "${STUB_DOCKER_SECURITY:-name=seccomp}" ;;
          *) [ -n "${STUB_DOCKER_CGROUP-2}" ] || exit 1; echo "${STUB_DOCKER_CGROUP-2}" ;; esac ;;
  network) case "$2" in inspect) [ -n "${STUB_DOCKER_NETWORK:-}" ] || exit 1; echo false ;; esac ;;
  exec) case "$*" in
      *is-system-running*) echo running ;;
      *ssh_host_ed25519_key.pub*) echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDB0Rn6ExVNdPhg80jsebQs6+zO19O+E21IwNx2riy5E root@box" ;;
    esac ;;
esac
exit 0
"""
# (STUB_DOCKER_STOPPED: the box exists but is not running)
# ss, stubbed: STUB_SS_LISTEN is what listens on the port asked about (nothing when unset)
STUB_SS = """#!/bin/sh
[ -z "${STUB_SS_LISTEN:-}" ] || echo "LISTEN 0 4096 ${STUB_SS_LISTEN} 0.0.0.0:*"
"""
_STUB_DIR = Path(
    tempfile.mkdtemp(prefix="posture-network-domain-stub-")
)  # private to this test run, removed with its pin folders when the run ends
atexit.register(shutil.rmtree, _STUB_DIR, ignore_errors=True)


def _stub_bin():
    for name, text in (("aws", STUB_AWS), ("docker", STUB_DOCKER), ("ss", STUB_SS)):
        stub = _STUB_DIR / name
        if not stub.exists():
            stub.write_text(text)
            stub.chmod(0o755)
    return str(_STUB_DIR)


def _bash(snippet, **env_extra):
    env = {**_without_settings(), "PATH": _stub_bin() + os.pathsep + os.environ.get("PATH", ""), "AWS_REGION": "eu-west-2",
           **env_extra}  # fmt: skip
    r = subprocess.run(["bash", "-c", f'source "{RANGE_SH}" >/dev/null 2>&1; {snippet}'], capture_output=True,
                       text=True, cwd=str(REPO), env=env)  # fmt: skip
    return r.returncode, r.stdout + r.stderr


# ── Windows bootstrap: loopback only, nothing weakened, nothing downloaded ─────────────────
def test_winrm_is_https_on_loopback_only():
    assert "-Transport HTTPS -Address 'IP:127.0.0.1'" in BOOTSTRAP
    assert "http add iplisten ipaddress=127.0.0.1" in BOOTSTRAP, (
        "HTTP.sys must not listen on ::1 or the VPC"
    )
    assert (
        "Remove-Item -Recurse -Force" in BOOTSTRAP
        and "Get-ChildItem -Path WSMan:\\localhost\\Listener" in BOOTSTRAP
    )


def test_winrm_refuses_basic_unencrypted_and_unbound_channels():
    assert "Auth\\Basic -Value $false" in BOOTSTRAP
    assert "AllowUnencrypted -Value $false" in BOOTSTRAP
    assert "CbtHardeningLevel -Value 'Strict'" in BOOTSTRAP


def test_sshd_is_key_only_loopback_and_scan_account_only():
    for line in ("'ListenAddress 127.0.0.1'", "'PasswordAuthentication no'", "'AllowTcpForwarding no'",
                 '"AllowUsers $ScanUser"', "'AuthorizedKeysFile __PROGRAMDATA__/ssh/posture_keys/%u'"):  # fmt: skip
        assert line in BOOTSTRAP
    assert "sshd.exe') -t" in BOOTSTRAP, "the config is checked before sshd starts"


def test_scan_account_is_never_an_administrator():
    assert "Add-LocalGroupMember -Group 'Remote Management Users'" in BOOTSTRAP
    assert (
        "Add-ADGroupMember -Identity 'Remote Management Users' -Members $ScanUser"
        in BOOTSTRAP
    )
    admins = [
        line
        for line in BOOTSTRAP.splitlines()
        if "Administrators'" in line and "Member" in line
    ]
    assert all("$ScanUser" not in line for line in admins), (
        "only the separate audit account is an administrator"
    )
    assert "-Group 'Administrators'" not in BOOTSTRAP
    adds = [
        line.strip() for line in BOOTSTRAP.splitlines() if "Add-ADGroupMember" in line
    ]
    assert adds == ["Add-ADGroupMember -Identity $enterpriseAdmins -Members $labSetupAccount",  # lab CA, cleaned up
                    "Add-ADGroupMember -Identity 'Remote Management Users' -Members $ScanUser",
                    "Add-ADGroupMember -Identity 'Administrators' -Members $AuditUser",
                    "Add-ADGroupMember -Identity 'Administrators' -Members $PatchUser"]  # fmt: skip


def test_the_audit_account_is_separate_optional_and_only_on_a_domain_controller():
    assert "throw 'the audit account is never the scan account'" in BOOTSTRAP
    assert "throw 'the audit account is made on a domain controller only" in BOOTSTRAP
    assert "throw '-AuditUser and -AuditParameter go together'" in BOOTSTRAP
    assert "$auditSecure = Read-SecureParameter $AuditParameter $Region" in BOOTSTRAP
    provision = NETWORK_DOMAIN_SH.split("network_domain_provision_windows() {", 1)[
        1
    ].split("\n}\n", 1)[0]
    assert provision.index("-AuditUser") > provision.index(
        'if [ "${role}" = "dc" ]; then'
    )
    assert (
        '"${NETWORK_DOMAIN_DIR}/audit-password"'
        in NETWORK_DOMAIN_SH.split("network_domain_forget_pins() {", 1)[1].split(
            "\n}\n", 1
        )[0]
    )


def test_the_windows_patch_account_is_separate_optional_and_only_on_a_domain_controller():
    assert (
        "throw 'the patch account is never the scan or the audit account'" in BOOTSTRAP
    )
    assert (
        "throw 'the Windows patch account is made on a domain controller only"
        in BOOTSTRAP
    )
    assert "throw '-PatchUser and -PatchParameter go together'" in BOOTSTRAP
    assert "$patchSecure = Read-SecureParameter $PatchParameter $Region" in BOOTSTRAP
    block = BOOTSTRAP.split("if ($PatchUser) {", 1)[1].split("\n        }\n", 1)[0]
    assert block.index("Domain, Enterprise or Schema Admin") < block.index(
        "Add-ADGroupMember"
    ), "checked first"
    provision = NETWORK_DOMAIN_SH.split("network_domain_provision_windows() {", 1)[
        1
    ].split("\n}\n", 1)[0]
    assert provision.index("-PatchUser") > provision.index(
        'if [ "${role}" = "dc" ]; then'
    )
    forget = NETWORK_DOMAIN_SH.split("network_domain_forget_pins() {", 1)[1].split(
        "\n}\n", 1
    )[0]
    assert '"${NETWORK_DOMAIN_DIR}/windows-patch-password"' in forget
    assert (
        "windows_patch_password"
        in NETWORK_DOMAIN_SH.split("NETWORK_DOMAIN_SECRETS=(", 1)[1].split(")", 1)[0]
    )


def test_the_caller_reboots_a_promoted_domain_controller_through_the_agent():
    assert "Restart-Computer" not in BOOTSTRAP, (
        "the SSM agent reboots (exit 3010), never the script"
    )
    provision = NETWORK_DOMAIN_SH.split("network_domain_provision_windows() {", 1)[
        1
    ].split("\n}\n", 1)[0]
    assert 'if [ "${role}" = "dc" ]; then' in provision and "-Role dc" in provision
    assert "exit 3010 }" in provision and provision.index("catch {") < provision.index(
        "exit 3010 }"
    ), "a failed run exits 1, never 3010"
    assert "echo 360 || echo 180" in provision, (
        "promotion and a reboot get a longer wait"
    )
    assert '"dc2022:5986:' in NETWORK_DOMAIN_SH


# ── Windows bootstrap, run: the real script against stand-ins (tests/unit/bootstrap_harness.ps1) ──
HARNESS = REPO / "tests" / "unit" / "bootstrap_harness.ps1"
BOOTSTRAP_PS1 = REPO / "provisioning" / "posture" / "windows" / "bootstrap.ps1"
BOOT, LATER_BOOT = (
    638_000_000_000_000_000,
    638_000_000_900_000_000,
)  # two boots, as .NET ticks
PARAM = "/crowdsentinel-range/posture-network-domain/"
DC = {"ScanUser": "posture-scan", "PasswordParameter": PARAM + "scan_password", "Region": "eu-west-2",
      "Role": "dc", "DsrmParameter": PARAM + "dsrm_password"}  # fmt: skip
MEMBER = {
    k: v for k, v in DC.items() if k in ("ScanUser", "PasswordParameter", "Region")
}
STANDARD = {"exists": False, "sid": "S-1-5-21-1-2-3-1105", "primaryGroupID": 513,
            "memberOf": ["CN=Remote Management Users,CN=Builtin,DC=posture,DC=internal"]}  # fmt: skip
SAFETY_TASK = "posture-target safety stop"
needs_pwsh = pytest.mark.skipif(
    shutil.which("pwsh") is None, reason="pwsh not installed"
)


def _bootstrap(program_data, **scenario):
    """One run of bootstrap.ps1 in the harness: {error, calls, files} (ProgramData persists across runs)."""
    scenario = {"params": DC, "domain_role": 3, "boot_ticks": BOOT, "promote_status": "Success", "icacls_exit": 0,
                "users": {"posture-scan": STANDARD}, **scenario}  # fmt: skip
    r = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File", str(HARNESS), "-Bootstrap",
                        str(BOOTSTRAP_PS1), "-ProgramData", str(program_data)],
                       env={**os.environ, "POSTURE_HARNESS": json.dumps(scenario)}, capture_output=True, text=True,
                       timeout=120)  # fmt: skip
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


@needs_pwsh
def test_a_domain_controller_is_promoted_once_and_stays_stoppable_across_the_reboot(
    tmp_path,
):
    first = _bootstrap(tmp_path)
    calls = first["calls"]
    assert first["error"] is None and calls.count("Install-ADDSForest") == 1
    assert set(first["files"]) == {"promoted", "reboot"}, (
        "the caller reboots on `reboot`"
    )
    arm = calls.index("shutdown /s /t 28800 /d p:4:1 /c posture-target safety stop")
    task = calls.index(f"Register-ScheduledTask {SAFETY_TASK}")
    assert (
        "task trigger -AtStartup" in calls
        and "task principal NT AUTHORITY\\SYSTEM" in calls
    )
    assert 'task action /s /t 28800 /d p:4:1 /c "posture-target safety stop"' in calls
    assert (
        arm
        < calls.index("Install-ADDSForest")
        < task
        < len(calls) - 1 - calls[::-1].index("cmd /c shutdown /a >nul 2>&1")
    ), "armed, promoted, re-armed at boot by a task, then cancelled for the reboot"

    again = _bootstrap(tmp_path)  # a run that failed after promoting, in the same boot
    assert again["error"] is None and "Install-ADDSForest" not in again["calls"], (
        "only the reboot was missing"
    )
    assert "reboot" in again["files"]

    later = _bootstrap(
        tmp_path, boot_ticks=LATER_BOOT
    )  # rebooted, and still not a domain controller
    assert (
        "the promotion did not take" in later["error"]
        and "Install-ADDSForest" not in later["calls"]
    )
    assert "reboot" not in later["files"] and "error.txt" in later["files"], (
        "no reboot loop"
    )


@needs_pwsh
@pytest.mark.parametrize("status", ["Error", None])
def test_a_failed_promotion_stops_without_a_reboot(tmp_path, status):
    run = _bootstrap(tmp_path, promote_status=status)
    assert run["error"].startswith("the promotion failed")
    assert (
        "reboot" not in run["files"]
        and "promoted" not in run["files"]
        and "error.txt" in run["files"]
    )
    assert f"Register-ScheduledTask {SAFETY_TASK}" not in run["calls"], (
        "the armed safety stop stays armed"
    )


@needs_pwsh
def test_the_second_run_takes_the_startup_safety_stop_back(tmp_path):
    run = _bootstrap(tmp_path, domain_role=5, task_exists=True)
    assert run["error"] == "harness: end", "it carried on to the firewall"
    assert "Install-ADDSForest" not in run["calls"]
    calls = run["calls"]
    assert calls.index(
        "shutdown /s /t 28800 /d p:4:1 /c posture-target safety stop"
    ) < calls.index(f"Unregister-ScheduledTask {SAFETY_TASK}"), (
        "armed by the run before the task is removed"
    )


@needs_pwsh
def test_the_status_folder_is_locked_down_before_anything_is_written(tmp_path):
    calls = _bootstrap(tmp_path)["calls"]
    assert (
        calls[0]
        == "icacls /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F *S-1-5-32-545:(OI)(CI)RX"
    )
    refused = _bootstrap(tmp_path / "other", icacls_exit=5)
    assert "could not restrict" in refused["error"] and refused["calls"] == [
        refused["calls"][0]
    ]


@needs_pwsh
@pytest.mark.parametrize("account, reason", [
    ({**STANDARD, "exists": True, "sid": "S-1-5-21-1-2-3-500"}, "built-in or protected"),
    ({**STANDARD, "exists": True, "adminCount": 1}, "built-in or protected"),
])  # fmt: skip
def test_a_built_in_or_protected_domain_account_is_never_taken_over(
    tmp_path, account, reason
):
    run = _bootstrap(tmp_path, domain_role=5, users={"posture-scan": account})
    assert reason in run["error"] and not [
        c for c in run["calls"] if c.startswith(("Set-AD", "Add-AD", "New-AD"))
    ]


@needs_pwsh
@pytest.mark.parametrize("change", [
    {"memberOf": STANDARD["memberOf"] + ["CN=Domain Admins,CN=Users,DC=posture,DC=internal"]},
    {"primaryGroupID": 512},
])  # fmt: skip
def test_a_scan_account_with_more_than_its_groups_is_refused(tmp_path, change):
    run = _bootstrap(
        tmp_path, domain_role=5, users={"posture-scan": {**STANDARD, **change}}
    )
    assert "is in more than Domain Users and Remote Management Users" in run["error"]


@needs_pwsh
def test_a_standard_scan_account_and_the_audit_account_are_made(tmp_path):
    params = {
        **DC,
        "AuditUser": "posture-audit",
        "AuditParameter": PARAM + "audit_password",
    }
    run = _bootstrap(tmp_path, domain_role=5, params=params)
    assert run["error"] == "harness: end"
    assert [c for c in run["calls"] if c.startswith(("New-AD", "Add-AD"))] == [
        "New-ADUser posture-scan", "Add-ADGroupMember Remote Management Users posture-scan",
        "New-ADUser posture-audit", "Add-ADGroupMember Administrators posture-audit"]  # fmt: skip
    builtin = {"exists": True, "sid": "S-1-5-21-1-2-3-500", "primaryGroupID": 513}
    run = _bootstrap(
        tmp_path / "b",
        domain_role=5,
        params=params,
        users={"posture-scan": STANDARD, "posture-audit": builtin},
    )
    assert (
        "never the audit account" in run["error"]
        and "Set-ADAccountPassword posture-audit" not in run["calls"]
    )


@needs_pwsh
def test_the_windows_patch_account_is_made_an_administrator_of_the_domain_controller_only(
    tmp_path,
):
    params = {
        **DC,
        "PatchUser": "posture-patch",
        "PatchParameter": PARAM + "windows_patch_password",
    }
    run = _bootstrap(tmp_path, domain_role=5, params=params)
    assert run["error"] == "harness: end"
    assert [c for c in run["calls"] if c.startswith(("New-AD", "Add-AD"))] == [
        "New-ADUser posture-scan", "Add-ADGroupMember Remote Management Users posture-scan",
        "New-ADUser posture-patch", "Add-ADGroupMember Administrators posture-patch"]  # fmt: skip
    admin = {"exists": True, "sid": "S-1-5-21-1-2-3-1300", "primaryGroupID": 513,
             "memberOf": ["CN=Domain Admins,CN=Users,DC=posture,DC=internal"]}  # fmt: skip
    run = _bootstrap(
        tmp_path / "b",
        domain_role=5,
        params=params,
        users={"posture-scan": STANDARD, "posture-patch": admin},
    )
    assert "is a Domain, Enterprise or Schema Admin" in run["error"]
    assert "Add-ADGroupMember Administrators posture-patch" not in run["calls"]
    assert "Set-ADAccountPassword posture-patch" not in run["calls"], (
        "refused before its password is touched"
    )


@needs_pwsh
@pytest.mark.parametrize("scenario, reason", [
    ({"users": {"posture-scan": {"exists": True, "sid": "S-1-5-21-9-9-9-500"}}}, "built-in account"),
    ({"users": {"posture-scan": {"exists": True, "sid": "S-1-5-21-9-9-9-1001"}}, "local_admins": ["S-1-5-21-9-9-9-1001"]},
     "is a local administrator"),
    ({"users": {}}, "harness: end"),
])  # fmt: skip
def test_a_member_servers_scan_account_is_never_built_in_or_an_administrator(
    tmp_path, scenario, reason
):
    run = _bootstrap(tmp_path, params=MEMBER, domain_role=2, **scenario)
    assert reason in run["error"]
    if reason == "built-in account":
        assert "Set-LocalUser posture-scan" not in run["calls"]


@needs_pwsh
@pytest.mark.parametrize("params", [{**DC, "ScanUser": "administrator"},
                                    {**DC, "AuditUser": "krbtgt", "AuditParameter": PARAM + "audit_password"},
                                    {**DC, "PatchUser": "guest", "PatchParameter": PARAM + "windows_patch_password"},
                                    {**DC, "PatchUser": "posture-ca-setup", "PatchParameter": PARAM + "windows_patch_password"},
                                    {**DC, "PatchUser": "posture-scan", "PatchParameter": PARAM + "windows_patch_password"},
                                    {**MEMBER, "PatchUser": "posture-patch", "PatchParameter": PARAM + "x"},
                                    {**DC, "PatchUser": "posture-patch"},
                                    {**DC, "DomainName": "posture.lab"}])  # fmt: skip
def test_built_in_accounts_and_real_looking_domains_are_refused_before_anything_runs(
    tmp_path, params
):
    run = _bootstrap(tmp_path, params=params)
    assert run["error"] and run["calls"] == []


def test_the_domain_controllers_directory_ports_are_closed():
    section = BOOTSTRAP.split("if ($Role -eq 'dc') {\n        $directoryGroups", 1)[
        1
    ].split("\n    }\n", 1)[0]
    for group in ("Active Directory Domain Services", "Kerberos Key Distribution Center", "DNS Service",
                  "File and Printer Sharing", "Netlogon Service"):  # fmt: skip
        assert f"'{group}'" in section, group
    assert "Disable-NetFirewallRule" in section and "-Direction Inbound" in section


# ── Provisioning a domain controller: every Terraform output is checked before the command ────────
DC_OUTPUTS = {"STUB_OUT_scan_user": "posture-scan", "STUB_OUT_domain_name": "posture.internal",
              "STUB_OUT_dsrm_password_parameter": PARAM + "dsrm_password", "STUB_OUT_audit_user": "posture-audit",
              "STUB_OUT_audit_password_parameter": PARAM + "audit_password", "STUB_OUT_patch_user": "posture-patch",
              "STUB_OUT_windows_patch_password_parameter": PARAM + "windows_patch_password"}  # fmt: skip
PROVISION = ('network_domain_tf() { [ "$1 $2" = "output -raw" ] || return 9; v="STUB_OUT_$3"; [ -n "${!v+x}" ] || return 1; '
             'printf "%s" "${!v}"; }; ssm_params() { printf "%s" "$1"; }; run_and_wait() { printf "%s" "$3" >"$CMD_OUT"; }; '
             'network_domain_provision_windows dc2022 i-0 false "" dc')  # fmt: skip


def test_a_domain_controller_gets_its_checked_outputs(tmp_path):
    out = tmp_path / "cmd"
    rc, log = _bash(PROVISION, CMD_OUT=str(out), **DC_OUTPUTS)
    assert rc == 0, log
    command = out.read_text()
    assert f"-Role dc -DomainName 'posture.internal' -DsrmParameter '{PARAM}dsrm_password' -AuditUser " \
           f"'posture-audit' -AuditParameter '{PARAM}audit_password'" in command  # fmt: skip
    assert (
        f"-PatchUser 'posture-patch' -PatchParameter '{PARAM}windows_patch_password'"
        in command
    )
    assert "exit 3010" in command


@pytest.mark.parametrize("bad", [{"STUB_OUT_domain_name": "x'; Remove-Item C:\\ -Recurse; '.internal"},
                                 {"STUB_OUT_domain_name": "corp.example.com"},
                                 {"STUB_OUT_audit_user": "Administrator"},
                                 {"STUB_OUT_dsrm_password_parameter": "/other/dsrm"},
                                 {"STUB_OUT_audit_password_parameter": None},
                                 {"STUB_OUT_patch_user": "Administrator"},
                                 {"STUB_OUT_windows_patch_password_parameter": None}])  # fmt: skip
def test_a_bad_or_missing_output_stops_provisioning_before_any_command(tmp_path, bad):
    out = tmp_path / "cmd"
    outputs = {k: v for k, v in {**DC_OUTPUTS, **bad}.items() if v is not None}
    rc, _ = _bash(PROVISION, CMD_OUT=str(out), **outputs)
    assert rc != 0 and not out.exists(), "nothing is sent to the instance"


# ── posture-pin: the audit password is written whole or not at all ──────────────────────────────
PIN = (
    'network_domain_tf() { [ "$*" = "output -json" ] || return 9; [ -n "${STUB_JSON+x}" ] || return 1; '
    'printf "%s" "$STUB_JSON"; }; NETWORK_DOMAIN_DIR="$PIN_DIR"; network_domain_pin_dc_password audit_password audit-password'
)
PIN_PATCH = PIN.replace(
    "audit_password audit-password", "windows_patch_password windows-patch-password"
)


def test_the_windows_patch_password_is_pinned_exactly_and_privately(tmp_path):
    rc, log = _bash(PIN_PATCH, PIN_DIR=str(tmp_path),
                    STUB_JSON='{"windows_patch_password": {"value": "p4tch-_.x", "sensitive": true}}')  # fmt: skip
    pinned = tmp_path / "windows-patch-password"
    assert rc == 0, log
    assert pinned.read_text() == "p4tch-_.x" and pinned.stat().st_mode & 0o777 == 0o600
    (tmp_path / "windows-patch-password").write_text("from an earlier network domain")
    rc, _ = _bash(
        PIN_PATCH, PIN_DIR=str(tmp_path), STUB_JSON='{"audit_password": {"value": "x"}}'
    )
    assert rc == 0 and not pinned.exists(), (
        "without a domain controller none is left behind"
    )


def test_the_audit_password_is_pinned_exactly_and_privately(tmp_path):
    rc, log = _bash(
        PIN,
        PIN_DIR=str(tmp_path),
        STUB_JSON='{"audit_password": {"value": "s3cret-_.x", "sensitive": true}}',
    )
    pinned = tmp_path / "audit-password"
    assert rc == 0, log
    assert pinned.read_text() == "s3cret-_.x", "no trailing newline"
    assert pinned.stat().st_mode & 0o777 == 0o600 and not list(
        tmp_path.glob(".audit-password*")
    )


@pytest.mark.parametrize(
    "outputs",
    ['{"audit_password": {"value": null}}', '{"scan_password": {"value": "x"}}'],
)
def test_no_domain_controller_leaves_no_audit_password(tmp_path, outputs):
    (tmp_path / "audit-password").write_text("from an earlier network domain")
    rc, log = _bash(PIN, PIN_DIR=str(tmp_path), STUB_JSON=outputs)
    assert rc == 0, log
    assert not (tmp_path / "audit-password").exists()


def test_unreadable_outputs_fail_the_pin(tmp_path):
    rc, _ = _bash(PIN, PIN_DIR=str(tmp_path))
    assert rc != 0 and not list(tmp_path.iterdir())


def test_a_domain_controller_reads_its_secrets_from_ssm_only():
    assert (
        "-SafeModeAdministratorPassword (Read-SecureParameter $DsrmParameter $Region)"
        in BOOTSTRAP
    )
    assert (
        "[ValidatePattern('^(/crowdsentinel-range/[a-z0-9/_-]+)?$')][string]$DsrmParameter"
        in BOOTSTRAP
    )
    assert "throw '-Role dc needs -DsrmParameter" in BOOTSTRAP
    assert 'Write-Output "parameter read attempt' not in BOOTSTRAP, (
        "output inside the function would be returned"
    )


def test_firewall_stays_closed_and_nothing_is_downloaded():
    assert (
        "Disable-NetFirewallRule -DisplayGroup 'Windows Remote Management'" in BOOTSTRAP
    )
    assert "Disable-NetFirewallRule -Name 'OpenSSH-Server-In-TCP'" in BOOTSTRAP
    for forbidden in (
        "Invoke-WebRequest",
        "Start-BitsTransfer",
        "DownloadFile",
        "Set-MpPreference",
        "Read-S3Object",
    ):
        assert forbidden not in BOOTSTRAP, (
            f"{forbidden}: the network domain has no internet and Defender stays on"
        )


def test_the_scan_account_cannot_reach_instance_metadata():
    assert (
        "-RemoteAddress 169.254.169.254" in BOOTSTRAP
        and '-LocalUser "D:(A;;CC;;;$sid)"' in BOOTSTRAP
    )
    assert "-Direction Outbound -Action Block" in BOOTSTRAP


def test_reprovisioning_never_reuses_a_previous_verdict_or_certificate():
    assert BOOTSTRAP.index(
        "Remove-Item -Path (Join-Path $root 'ready')"
    ) < BOOTSTRAP.index("New-SelfSignedCertificate")
    assert "Where-Object FriendlyName -eq $certName | Remove-Item" in BOOTSTRAP
    assert "foreach ($service in $dependents) { Start-Service" in BOOTSTRAP, (
        "HTTP.sys dependents come back"
    )


def test_bootstrap_fails_loudly_and_stops_itself():
    assert "$ErrorActionPreference = 'Stop'" in BOOTSTRAP
    assert "shutdown.exe /s /t ($SafetyHours * 3600)" in BOOTSTRAP
    assert "throw 'EnableOpenSsh needs -SshPublicKey" in BOOTSTRAP


@pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh not installed")
def test_bootstrap_parses_and_validates_its_parameters():
    script = REPO / "provisioning" / "posture" / "windows" / "bootstrap.ps1"
    parse = ("$e=$null; $t=$null; [void][System.Management.Automation.Language.Parser]::ParseFile("
             f"'{script}',[ref]$t,[ref]$e); if ($e) {{ exit 1 }}")  # fmt: skip
    assert (
        subprocess.run(
            ["pwsh", "-NoProfile", "-NonInteractive", "-Command", parse], timeout=120
        ).returncode
        == 0
    )
    bad = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-Command",
                          f"& '{script}' -ScanUser 'BAD USER' -PasswordParameter '/x' -Region 'eu-west-2'"],
                         capture_output=True, text=True, timeout=120)  # fmt: skip
    assert bad.returncode != 0 and "ScanUser" in bad.stdout + bad.stderr, (
        "validated before anything runs"
    )


# ── Terraform: no way off the VPC may ever appear ─────────────────────────────────────────
@pytest.mark.parametrize("forbidden", ["aws_internet_gateway", "aws_nat_gateway", "aws_eip", "aws_route\"",
                                       "aws_vpc_peering_connection", "aws_ec2_transit_gateway"])  # fmt: skip
def test_the_network_domain_has_no_path_off_the_vpc(forbidden):
    assert f'resource "{forbidden}' not in NETWORK_TF + ROOT_TF


def test_the_host_security_group_has_no_inline_rules_and_one_egress_rule():
    import re

    host = NETWORK_TF.split('resource "aws_security_group" "host" {', 1)[1].split(
        "\n}\n", 1
    )[0]
    assert not re.search(r"^\s*(ingress|egress)\s*[{=]", host, re.M), (
        "inline rules would bypass the named-rule tests"
    )
    egress = [b for b in NETWORK_TF.split('resource "aws_vpc_security_group_egress_rule"')[1:]
              if re.search(r"^\s*security_group_id\s*=\s*aws_security_group\.host\.id", b, re.M)]  # fmt: skip
    assert (
        len(egress) == 1
        and "referenced_security_group_id = aws_security_group.endpoints.id"
        in egress[0]
    )


def test_dns_is_firewalled_and_the_ssm_endpoint_is_account_locked():
    assert (
        'block_response          = "NXDOMAIN"' in NETWORK_TF
        and 'firewall_fail_open = "DISABLED"' in NETWORK_TF
    )
    assert '"aws:PrincipalAccount"' in NETWORK_TF
    assert (
        "default     = true"
        in (REPO / "terraform/posture-network-domain/variables.tf")
        .read_text()
        .split('"enable_dns_firewall"')[1]
    )


def test_host_security_group_has_no_ingress_and_routes_are_owned_empty():
    import re

    ingress_blocks = NETWORK_TF.split('resource "aws_vpc_security_group_ingress_rule"')[
        1:
    ]
    assert ingress_blocks, "the endpoint SG's ingress rule exists"
    for (
        block
    ) in ingress_blocks:  # an ingress rule may only ever attach to the endpoint SG
        assert not re.search(
            r"^\s*security_group_id\s*=\s*aws_security_group\.host\.id", block, re.M
        )
    assert re.search(r"^\s*route\s*=\s*\[\]", NETWORK_TF, re.M)
    assert "associate_public_ip_address" not in ROOT_TF, (
        "hosts come from ec2_host, which forbids public IPs"
    )


def test_iam_is_scoped_not_the_managed_ssm_policy():
    assert "policy/AmazonSSMManagedInstanceCore" not in IAM_TF + ROOT_TF
    assert "aws_iam_role_policy_attachment" not in IAM_TF + ROOT_TF, (
        "inline, scoped policy only"
    )
    assert 'sid       = "NetworkDomainParameterReads"' in IAM_TF


# ── Linux bootstrap: loopback only, keys only, nothing downloaded ──────────────────────────
def test_linux_sshd_is_key_only_loopback_and_posture_accounts_only():
    # loopback on EC2; only --local (the container, which Docker publishes on 127.0.0.1) widens it
    assert 'listen=127.0.0.1\n[ "${is_local}" = 0 ] || listen=0.0.0.0' in LINUX
    assert LINUX.count("listen=") == 2 and "--local) is_local=1; shift ;;" in LINUX
    for line in ("ListenAddress ${listen}", "AddressFamily inet", "AuthenticationMethods publickey",
                 "PasswordAuthentication no", "KbdInteractiveAuthentication no", "PermitRootLogin no",
                 "AllowUsers ${allowed}", "AuthorizedKeysFile ${KEYS}/%u", "DisableForwarding yes"):  # fmt: skip
        assert f"\n{line}\n" in LINUX, line
    assert "sshd -t\n" in LINUX and '= "listenaddress ${listen}:22" ]' in LINUX, (
        "the effective config is checked"
    )
    assert "expected ${listen}:22 only" in LINUX, (
        "the listening sockets are checked after the restart"
    )


def test_linux_keys_are_root_owned_and_restricted():
    assert (
        "KEYS=/etc/ssh/posture_authorized_keys" in LINUX
        and "install -d -m 0755 -o root -g root" in LINUX
    )
    assert 'ensure_account "${scan_user}" "${scan_key}" restrict\n' in LINUX
    assert 'ensure_account "${patch_user}" "${patch_key}" restrict\n' in LINUX
    assert "usermod --password '*'" in LINUX, (
        "'!' (locked) would make sshd refuse even a key"
    )


def test_linux_patch_account_is_optional_and_its_sudoers_rule_checked():
    assert (
        'if [ -n "${patch_user}" ]; then' in LINUX
        and "rm -f /etc/sudoers.d/posture-target\n" in LINUX
    )
    assert LINUX.index("visudo -cqf /etc/sudoers.d/posture-target.tmp") < LINUX.index(
        "mv -f /etc/sudoers.d/posture-target.tmp /etc/sudoers.d/posture-target"
    )
    assert (
        "ALL=(root) NOPASSWD: ALL" in LINUX
        and "scan_user}" not in LINUX.split("NOPASSWD", 1)[0][-80:]
    )


def test_linux_posture_accounts_cannot_reach_instance_metadata():
    assert "meta skuid { ${uids} } ip daddr 169.254.169.254 reject" in LINUX
    assert "meta skuid { ${uids} } ip6 daddr fd00:ec2::254 reject" in LINUX
    assert "posture-imds-block.service" in LINUX and 'nft -c -f "${NFT_RULES}"' in LINUX


@pytest.mark.parametrize(
    "word", ["apt-get install", "apt install", "curl ", "wget ", "snap install", "pip "]
)
def test_linux_bootstrap_downloads_and_installs_nothing(word):
    assert word not in LINUX


def test_linux_bootstrap_fails_loudly_stops_itself_and_turns_off_auto_updates():
    assert "set -Eeuo pipefail" in LINUX and "trap 'fail ${LINENO}' ERR" in LINUX
    assert 'rm -f "${STATE}/ready" "${STATE}/error.txt"' in LINUX, (
        "no verdict survives from an earlier run"
    )
    assert "OnBootSec=${hours}h" in LINUX and "/usr/bin/systemctl poweroff" in LINUX
    assert 'APT::Periodic::Unattended-Upgrade "0";' in LINUX


def test_linux_bootstrap_cannot_end_the_here_document_that_carries_it():
    assert "POSTURE_BOOTSTRAP_EOF" not in LINUX
    provision = NETWORK_DOMAIN_SH.split("network_domain_provision_linux() {", 1)[
        1
    ].split("\n}\n", 1)[0]
    assert (
        "<<'POSTURE_BOOTSTRAP_EOF'" in provision and "AWS-RunShellScript" in provision
    )


def test_linux_bootstrap_parses():
    assert (
        subprocess.run(
            ["bash", "-n", str(REPO / "provisioning/posture/linux/bootstrap.sh")]
        ).returncode
        == 0
    )


def test_ubuntu_images_come_from_canonical():
    # any `terraform fmt` alignment of the attribute (2026-12-06: the file re-aligned to `owners             =`)
    assert 'ubuntu = "099720109477"' in ROOT_TF
    assert re.search(
        r"^\s*owners\s+=\s+\[local\.ami_owners\[each\.value\.os\]\]", ROOT_TF, re.M
    )


def test_the_linux_bootstrap_refuses_system_accounts_and_traps_errors_in_functions():
    assert "is a system account" in LINUX and "-ge 1000" in LINUX
    assert "set -Eeuo pipefail" in LINUX, "-E: the ERR trap must fire inside functions"


# ── Operator commands: fail closed, always tear down ──────────────────────────────────────
def test_a_missing_or_malformed_scan_key_is_refused(tmp_path):
    rc, out = _bash("network_domain_pubkey")
    assert rc != 0 and "POSTURE_SCAN_PUBKEY" in out
    bad = tmp_path / "bad.pub"
    bad.write_text("ssh-rsa AAAA nope\n")
    rc, out = _bash("network_domain_pubkey", POSTURE_SCAN_PUBKEY=str(bad))
    assert rc != 0 and "not a single ssh-ed25519" in out
    good = tmp_path / "good.pub"
    good.write_text(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDB0Rn6ExVNdPhg80jsebQs6+zO19O+E21IwNx2riy5E lab\n"
    )
    assert _bash("network_domain_pubkey", POSTURE_SCAN_PUBKEY=str(good))[0] == 0


def test_a_multi_line_key_file_is_refused(tmp_path):
    key = tmp_path / "two.pub"
    key.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDB0Rn6ExVNdPhg80jsebQs6+zO19O+E21IwNx2riy5E lab\n"
                   "' ; Write-Output INJECTED-AS-SYSTEM; '\n")  # fmt: skip
    rc, out = _bash("network_domain_pubkey", POSTURE_SCAN_PUBKEY=str(key))
    assert rc != 0 and "not a single ssh-ed25519" in out and "INJECTED" not in out


@pytest.mark.parametrize(
    ("backstop", "guest", "expected"),
    [("8", "", (0, "8")), ("0", "", (0, "8")), ("24", "", (0, "24")), ("0", "3", (0, "3")),
     ("25", "", (1, "")), ("abc", "", (1, "")), ("1;rm -rf /", "", (1, "")), ("8", "0", (1, "")), ("8", "1 -X", (1, ""))],
)  # fmt: skip
def test_hours_are_whole_numbers_never_passed_on_unchecked(backstop, guest, expected):
    env = {
        "POSTURE_BACKSTOP_HOURS": backstop,
        **({"POSTURE_GUEST_STOP_HOURS": guest} if guest else {}),
    }
    rc, out = _bash("network_domain_guest_hours", **env)
    assert (rc != 0, out.strip() if rc == 0 else "") == (
        bool(expected[0]),
        expected[1],
    ), out


@pytest.mark.parametrize(("env", "clean"), [({}, True), ({"STUB_INSTANCES": "1"}, False),
                                            ({"STUB_VPCS": "1"}, False), ({"STUB_PARAM": "1"}, False),
                                            ({"STUB_LOGS": "1"}, False),
                                            ({"STUB_PARAM_ERROR": "ThrottlingException"}, False)])  # fmt: skip
def test_the_cost_check_fails_while_anything_is_left(env, clean):
    rc, out = _bash("network_domain_cost_check", **env)
    assert (rc == 0) is clean, out
    assert ("nothing left billing" in out) is clean


def test_range_destroy_tears_the_network_domain_down_first_and_never_stops_on_it():
    text = RANGE_SH.read_text(encoding="utf-8")
    destroy = text.split("cmd_destroy() {", 1)[1].split("\n}\n", 1)[0]
    assert "cmd_posture_down || log" in destroy and destroy.index(
        "cmd_posture_down"
    ) < destroy.index("range_destroy")
    failsafe = text.split("on_up_exit() {", 1)[1].split("\n}\n", 1)[0]
    assert "range_destroy" in failsafe and "cmd_destroy" not in failsafe, (
        "a failed `up` never destroys a network domain"
    )


def test_the_backstop_is_wall_clock_resettable_and_carries_the_aws_profile():
    arm = NETWORK_DOMAIN_SH.split("network_domain_arm_backstop() {", 1)[1].split(
        "\n}\n", 1
    )[0]
    assert (
        '--on-calendar="${at}" --timer-property=Persistent=true' in arm
        and "--on-active" not in arm
    )
    assert "AWS_PROFILE" in arm and arm.index(
        "network_domain_disarm_backstop"
    ) < arm.index("systemd-run --user")
    assert (
        "reset-failed"
        in NETWORK_DOMAIN_SH.split("network_domain_disarm_backstop() {", 1)[1].split(
            "\n}\n", 1
        )[0]
    )


def test_disarm_stops_the_backstop_under_its_new_and_its_old_name(tmp_path):
    """A timer armed by code from before the rename ("enclave") is stopped too: it would otherwise
    fire later and tear down a fresh deployment."""
    log = tmp_path / "systemctl.log"
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "systemctl").write_text(f'#!/bin/sh\necho "$*" >> "{log}"\n')
    (stub / "systemctl").chmod(0o755)
    rc, out = _bash(
        "network_domain_disarm_backstop",
        PATH=f"{stub}{os.pathsep}{_stub_bin()}{os.pathsep}{os.environ['PATH']}",
    )
    calls = log.read_text()
    assert rc == 0, out
    assert "--user stop crowdsentinel-posture-network-domain-backstop.timer" in calls
    assert "--user stop crowdsentinel-posture-enclave-backstop.timer" in calls


@pytest.mark.parametrize("hours", ["0", "4"])
def test_arming_first_stops_any_earlier_timer_even_with_the_backstop_off(
    tmp_path, hours
):
    """POSTURE_BACKSTOP_HOURS=0 (or no systemd user manager) used to return before the disarm, so
    a timer from an earlier deployment, under either name, later tore down the new one."""
    log = tmp_path / "systemctl.log"
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "systemctl").write_text(
        f'#!/bin/sh\necho "$*" >> "{log}"\n[ "$2" = show-environment ] && exit 1\nexit 0\n'
    )
    (stub / "systemctl").chmod(0o755)
    rc, out = _bash(
        "network_domain_arm_backstop",
        PATH=f"{stub}{os.pathsep}{_stub_bin()}{os.pathsep}{os.environ['PATH']}",
        POSTURE_BACKSTOP_HOURS=hours,
    )
    calls = log.read_text()
    assert rc == 0, out
    assert "--user stop crowdsentinel-posture-enclave-backstop.timer" in calls
    assert "--user stop crowdsentinel-posture-network-domain-backstop.timer" in calls


def test_status_counts_a_timer_under_the_old_name_as_armed():
    status = NETWORK_DOMAIN_SH.split("cmd_posture_status() {", 1)[1].split("\n}\n", 1)[
        0
    ]
    assert '"${NETWORK_DOMAIN_OLD_BACKSTOP_UNIT}.timer"' in status


def test_posture_up_is_fail_safe_and_arms_a_backstop():
    up = NETWORK_DOMAIN_SH.split("cmd_posture_up() {", 1)[1].split("\n}\n", 1)[0]
    assert up.index("trap on_posture_up_exit EXIT") < up.index(
        "network_domain_tf apply"
    )
    assert "network_domain_arm_backstop" in up
    assert (
        "cmd_posture_down"
        in NETWORK_DOMAIN_SH.split("on_posture_up_exit() {", 1)[1].split("\n}\n", 1)[0]
    )
    down = NETWORK_DOMAIN_SH.split("cmd_posture_down() {", 1)[1].split("\n}\n", 1)[0]
    assert (
        "network_domain_disarm_backstop" in down and "network_domain_cost_check" in down
    )


def test_tunnels_listen_on_loopback_through_the_plain_forwarding_document():
    assert "AWS-StartPortForwardingSession " in NETWORK_DOMAIN_SH, (
        "...ToRemoteHost refuses loopback targets"
    )
    assert "ToRemoteHost --" not in NETWORK_DOMAIN_SH


def test_every_posture_command_is_dispatched():
    text = RANGE_SH.read_text(encoding="utf-8")
    for command in ("posture-up", "posture-provision", "posture-pin", "posture-connect", "posture-disconnect",
                    "posture-plant", "posture-status", "posture-down"):  # fmt: skip
        assert f"  {command})" in text


_KEY_A = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDB0Rn6ExVNdPhg80jsebQs6+zO19O+E21IwNx2riy5E a"
)
_KEY_B = (
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFA59ayW8dNDEbsl4e0P6WSJ6bY2u9sUKhfP4qfGC4Gc b"
)


@pytest.mark.parametrize(
    ("targets", "expected"),
    [("", (0, "")), (" , ", (0, "")), ("*", (1, "")), ("ubuntu2404", (0, '["ubuntu2404"]')), ("ubuntu2404,win2025", (0, '["ubuntu2404","win2025"]')),
     ("ubuntu2204 win2022", (0, '["ubuntu2204","win2022"]')), ("a;b", (1, "")), ('x"]', (1, "")), ("UPPER", (1, ""))],
)  # fmt: skip
def test_posture_targets_become_a_checked_json_list(targets, expected):
    rc, out = _bash(
        "network_domain_selected", POSTURE_TARGETS=targets, POSTURE_LINUX="aws"
    )
    assert (rc != 0, out.strip() if rc == 0 else "") == (
        bool(expected[0]),
        expected[1],
    ), out


def test_the_patch_key_is_optional_and_must_differ_from_the_scan_key(tmp_path):
    scan, patch = tmp_path / "scan.pub", tmp_path / "patch.pub"
    scan.write_text(_KEY_A + "\n")
    patch.write_text(_KEY_B + "\n")
    assert _bash("network_domain_patch_pubkey", POSTURE_SCAN_PUBKEY=str(scan)) == (
        0,
        "",
    )
    rc, out = _bash(
        "network_domain_patch_pubkey",
        POSTURE_SCAN_PUBKEY=str(scan),
        POSTURE_PATCH_PUBKEY=str(patch),
    )
    assert rc == 0 and out == _KEY_B
    rc, out = _bash(
        "network_domain_patch_pubkey",
        POSTURE_SCAN_PUBKEY=str(scan),
        POSTURE_PATCH_PUBKEY=str(scan),
    )
    assert rc != 0 and "different key" in out


def test_only_an_ed25519_host_key_after_the_marker_is_pinned():
    out = f"ssh-ed25519 AAAAbefore\n---SSH---\nssh-rsa AAAArsa x\nssh-ed25519 AAAA;rm x\n{_KEY_A}\n"
    rc, pinned = _bash(f"network_domain_hostkey {shlex.quote(out)}")
    assert rc == 0 and pinned.strip() == " ".join(_KEY_A.split()[:2])
    assert _bash(f"network_domain_hostkey {shlex.quote('NOT_READY')}") == (0, "")


def test_known_hosts_lists_each_pinned_ssh_forward_and_old_pins_are_forgotten(tmp_path):
    (tmp_path / "ubuntu2404-ssh-hostkey").write_text(
        " ".join(_KEY_A.split()[:2]) + "\n"
    )
    (tmp_path / "win2025-ssh-hostkey").write_text(" ".join(_KEY_B.split()[:2]) + "\n")
    rc, out = _bash(
        "network_domain_known_hosts", POSTURE_NETWORK_DOMAIN_DIR=str(tmp_path)
    )
    lines = (tmp_path / "known_hosts").read_text().splitlines()
    assert rc == 0 and sorted(lines) == sorted([
        "[127.0.0.1]:2322 " + " ".join(_KEY_B.split()[:2]), "[127.0.0.1]:2324 " + " ".join(_KEY_A.split()[:2])
    ]), (out, lines)  # fmt: skip
    (tmp_path / "win2022-winrm.pem").write_text("pem")
    (tmp_path / "scan-password").write_text("pw")
    assert (
        _bash("network_domain_forget_pins", POSTURE_NETWORK_DOMAIN_DIR=str(tmp_path))[0]
        == 0
    )
    assert sorted(p.name for p in tmp_path.iterdir()) == []
    pin = NETWORK_DOMAIN_SH.split("cmd_posture_pin() {", 1)[1].split("\n}\n", 1)[0]
    assert pin.index("network_domain_forget_pins") < pin.index("network_domain_targets")
    assert (
        "network_domain_forget_pins"
        in NETWORK_DOMAIN_SH.split("cmd_posture_down() {", 1)[1].split("\n}\n", 1)[0]
    )


def test_every_posix_target_has_an_ssh_forward():
    tf = (REPO / "terraform" / "posture-network-domain" / "variables.tf").read_text(
        encoding="utf-8"
    )
    for name in ("ubuntu2204", "ubuntu2404"):
        assert f"    {name} = {{" in tf and f'"{name}:22:' in NETWORK_DOMAIN_SH, name


def test_target_selection_and_teardown_work_with_posture_targets_unset():
    # range.sh runs with `set -u`: an unset POSTURE_TARGETS once aborted posture-down (2026-11-15)
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("POSTURE_TARGETS", "POSTURE_LINUX")
    }
    run = 'source "{}" >/dev/null 2>&1; set -u; network_domain_selected; network_domain_local_selected && echo " local"'
    r = subprocess.run(["bash", "-c", run.format(RANGE_SH)], capture_output=True, text=True, cwd=str(REPO),
                       env={**env, "PATH": _stub_bin() + os.pathsep + env.get("PATH", "")})  # fmt: skip
    # nothing selected: every target, the Linux box locally (the default)
    assert (r.returncode, r.stdout) == (
        0,
        '["win2025","win2022","dc2022","ubuntu2204"] local\n',
    ), r.stderr
    r = subprocess.run(["bash", "-c", run.format(RANGE_SH)], capture_output=True, text=True, cwd=str(REPO),
                       env={**env, "POSTURE_LINUX": "aws", "PATH": _stub_bin() + os.pathsep + env.get("PATH", "")})  # fmt: skip
    assert (r.returncode, r.stdout) == (1, ""), (
        r.stderr
    )  # POSTURE_LINUX=aws: every target on AWS, no local box


def test_posture_down_never_depends_on_selection_or_on_images_still_existing():
    # a typo in POSTURE_TARGETS, the backstop (which does not carry it) or an AMI deregistered since
    # deploy must not stop a destroy: it runs with no target selected, so no AMI is looked up
    down = NETWORK_DOMAIN_SH.split("cmd_posture_down() {", 1)[1].split("\n}\n", 1)[0]
    assert (
        "export TF_VAR_enabled_targets='[]'" in down
        and "network_domain_selected" not in down
    )
    assert "network_domain_deploy_vars" not in down
    assert down.index("export TF_VAR_enabled_targets") < down.index(
        "network_domain_tf destroy"
    )
    up = NETWORK_DOMAIN_SH.split("cmd_posture_up() {", 1)[1].split("\n}\n", 1)[0]
    assert "network_domain_deploy_vars" in up


# ── address ranges (README "Address ranges"): checked before anything deploys, never needed to tear down
def _tf_default(path, variable):
    text = (REPO / path).read_text(encoding="utf-8")
    block = text.split(f'variable "{variable}" {{', 1)[1]
    return block.split('default     = "', 1)[1].split('"', 1)[0]


def _state(cidr, outputs=True, module="module.network"):
    """A Terraform state with one VPC at `cidr` (outputs=False: as a failed destroy leaves it)."""
    vpc = {"mode": "managed", "type": "aws_vpc", "module": module, "name": "this",
           "instances": [{"attributes": {"cidr_block": cidr}}]}  # fmt: skip
    return json.dumps(
        {
            "version": 4,
            "resources": [vpc],
            "outputs": {"vpc_cidr": {"value": cidr}} if outputs else {},
        }
    )


def _without_settings():
    """The environment without any address-range setting a developer may have exported."""
    drop = ("RANGE_VPC_CIDR", "POSTURE_VPC_CIDR", "STUB_STATE_RANGE", "STUB_STATE_POSTURE", "STUB_S3_ERROR",
            "STUB_S3_ERROR_ON", "STUB_AWS_LOG", "TF_WORKSPACE", "POSTURE_LINUX", "POSTURE_TARGETS",
            "POSTURE_NETWORK_DOMAIN_DIR", "STUB_DOCKER_BOX", "STUB_DOCKER_LOG", "STUB_DOCKER_FAIL",
            "STUB_DOCKER_HANG", "STUB_DOCKER_VERSION", "STUB_DOCKER_CGROUP", "STUB_DOCKER_NETWORK",
            "STUB_SS_LISTEN", "LOCAL_LINUX_DOCKER_TIMEOUT", "STUB_DOCKER_SECURITY", "STUB_DOCKER_DOWN",
            "STUB_DOCKER_STOPPED", "POSTURE_SCAN_PUBKEY", "POSTURE_PATCH_PUBKEY",
            "POSTURE_BACKSTOP_HOURS")  # fmt: skip
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in drop and not k.startswith("TF_VAR_")
    }
    # never the checkout's own .posture-network-domain (a live network domain's pins): a fresh folder each time
    return {
        **env,
        "POSTURE_NETWORK_DOMAIN_DIR": tempfile.mkdtemp(prefix="pnd-", dir=_STUB_DIR),
    }


def test_the_address_range_defaults_are_terraforms_defaults():
    env = _without_settings()
    r = subprocess.run(["bash", "-c", f'source "{RANGE_SH}" >/dev/null 2>&1; set -u; echo "[$RANGE_VPC_CIDR][$POSTURE_VPC_CIDR] $RANGE_VPC_CIDR_DEFAULT $POSTURE_VPC_CIDR_DEFAULT"'],
                       capture_output=True, text=True, cwd=str(REPO), env={**env, "PATH": _stub_bin() + os.pathsep + env.get("PATH", "")})  # fmt: skip
    assert r.stdout.split() == ["[][]", "10.50.0.0/16", "10.60.0.0/16"], r.stderr
    assert _tf_default("terraform/variables.tf", "vpc_cidr") == "10.50.0.0/16"
    assert _tf_default("terraform/variables.tf", "posture_vpc_cidr") == "10.60.0.0/16"
    assert (
        _tf_default("terraform/posture-network-domain/variables.tf", "vpc_cidr")
        == "10.60.0.0/16"
    )
    assert (
        _tf_default("terraform/posture-network-domain/variables.tf", "range_vpc_cidr")
        == "10.50.0.0/16"
    )


@pytest.mark.parametrize(
    ("deployed", "wanted", "expected"),
    [("", "", (0, "10.50.0.0/16")), ("", "10.70.0.0/16", (0, "10.70.0.0/16")), ("10.70.0.0/16", "", (0, "10.70.0.0/16")),
     ("10.70.0.0/16", "10.70.0.0/16", (0, "10.70.0.0/16")), ("10.70.0.0/16", "10.80.0.0/16", (1, ""))],
)  # fmt: skip
def test_a_vpc_that_is_up_keeps_its_range(deployed, wanted, expected):
    # a different setting would plan a new VPC on a running range: refused, never silently applied
    rc, out = _bash(
        f"vpc_cidr_choose {shlex.quote(deployed)} {shlex.quote(wanted)} 10.50.0.0/16 RANGE_VPC_CIDR"
    )
    assert (int(rc != 0), out.strip() if rc == 0 else "") == expected, out
    if rc:
        assert "is up with 10.70.0.0/16" in out


@pytest.mark.parametrize(
    ("range_cidr", "posture_cidr", "refusal"),
    [("10.50.0.0/16", "10.60.0.0/16", ""), ("10.70.0.0/20", "10.70.16.0/20", ""), ("172.20.0.0/16", "192.168.0.0/16", ""),
     ("10.50.1.0/16", "10.60.0.0/16", "no host bits"), ("010.50.0.0/16", "10.60.0.0/16", "no host bits"),
     ("10.50.0.0", "10.60.0.0/16", "no host bits"), ("", "10.60.0.0/16", "no host bits"), ("fd00::/16", "10.60.0.0/16", "no host bits"),
     ("10.50.0.0/24", "10.60.0.0/16", "/16 to /20"), ("172.16.0.0/12", "10.60.0.0/16", "/16 to /20"),
     ("8.8.0.0/16", "10.60.0.0/16", "private"), ("172.32.0.0/16", "10.60.0.0/16", "private"), ("100.64.0.0/16", "10.60.0.0/16", "private"),
     ("169.254.0.0/16", "10.60.0.0/16", "private"), ("198.18.0.0/16", "10.60.0.0/16", "private"), ("127.0.0.0/16", "10.60.0.0/16", "private"),
     ("10.60.0.0/16", "10.60.0.0/16", "must not overlap"), ("10.70.0.0/16", "10.70.128.0/20", "must not overlap")],
)  # fmt: skip
def test_both_ranges_are_checked_like_terraform_does(range_cidr, posture_cidr, refusal):
    rc, out = _bash(
        f"vpc_cidrs_check {shlex.quote(range_cidr)} {shlex.quote(posture_cidr)}"
    )
    assert (rc == 0) == (refusal == ""), out
    assert refusal in out


@pytest.mark.parametrize(
    ("env", "expected"),
    [({}, (0, "")),  # no state object (404): nothing deployed
     ({"STUB_STATE_RANGE": json.dumps({"version": 4, "resources": [], "outputs": {}})}, (0, "")),  # destroyed
     ({"STUB_STATE_RANGE": _state("10.70.0.0/16")}, (0, "10.70.0.0/16")),
     ({"STUB_STATE_RANGE": _state("10.70.0.0/16", outputs=False)}, (0, "10.70.0.0/16")),  # a failed destroy, or a pre-output state
     ({"STUB_STATE_POSTURE": _state("10.80.0.0/16")}, (0, "")),  # the other root's state is not this one
     ({"STUB_STATE_RANGE": "not json"}, (1, "not Terraform state")),
     ({"STUB_STATE_RANGE": "{}"}, (1, "not Terraform state")),  # JSON, but not a state: never "nothing deployed"
     ({"STUB_STATE_RANGE": "null"}, (1, "not Terraform state")),
     ({"STUB_STATE_RANGE": '{"version": 4, "resources": [{"mode": "managed", "type": "aws_vpc", "module": "module.network", "name": "this", "instances": [{"attributes": {"cidr_block": null}}]}]}'}, (1, "not Terraform state")),  # a VPC with no readable range
     ({"STUB_STATE_RANGE": json.dumps({"resources": []})}, (1, "not Terraform state")),  # no version: not a state
     ({"STUB_STATE_RANGE": json.dumps({"version": 4, "resources": "abc"})}, (1, "not Terraform state")),
     ({"STUB_STATE_RANGE": json.dumps({"version": 4, "resources": [json.loads(_state("10.70.0.0/16"))["resources"][0],
                                                                  json.loads(_state("10.71.0.0/16"))["resources"][0]]})},
      (1, "at most one VPC")),  # two VPCs: which one would the apply keep?
     ({"STUB_STATE_RANGE": _state("10.70.0.0/16", module="module.network[0]")}, (0, "10.70.0.0/16")),  # any address
     ({"STUB_S3_ERROR": "403"}, (1, "cannot read")),  # access denied is not "nothing deployed"
     ({"STUB_S3_ERROR": "500"}, (1, "cannot read"))],
)  # fmt: skip
def test_a_deployed_range_is_read_from_its_state_and_doubt_stops_the_deploy(
    env, expected
):
    rc, out = _bash("deployed_vpc_cidr range/terraform.tfstate", **env)
    if expected[0] == 0:
        assert (rc, out.strip()) == expected, out
    else:
        assert rc != 0 and expected[1] in out, out


def test_a_controller_without_jq_cannot_read_a_deployed_range(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("dirname", "mktemp", "grep", "rm", "tail", "cat", "python3"):
        (bin_dir / tool).symlink_to(shutil.which(tool))
    env = {**_without_settings(), "PATH": _stub_bin() + os.pathsep + str(bin_dir), "AWS_REGION": "eu-west-2",
           "STUB_STATE_RANGE": _state("10.70.0.0/16")}  # fmt: skip
    r = subprocess.run([shutil.which("bash"), "-c", f'source "{RANGE_SH}" >/dev/null 2>&1; deployed_vpc_cidr range/terraform.tfstate'],
                       capture_output=True, text=True, cwd=str(REPO), env=env)  # fmt: skip
    assert r.returncode != 0 and "jq is required" in r.stderr, (r.stdout, r.stderr)


_DEPLOY_STUBS = """
local_linux_on_cloud_vm() { return 1; }
detect_ip() { echo 203.0.113.5/32; }
tf_init() { :; }
tf() { echo "tf $*" >> "$LOG"; }
range_destroy() { echo DESTROYED >> "$LOG"; }
cmd_provision() { :; }; cmd_provision_windows() { :; }; auto_seed() { :; }; auto_ingest_evtx() { :; }
network_domain_pubkey() { :; }; network_domain_patch_pubkey() { :; }; network_domain_guest_hours() { :; }
network_domain_init() { :; }
network_domain_tf() { echo "network_domain_tf $*" >> "$LOG"; }
cmd_posture_down() { echo DESTROYED >> "$LOG"; }
cmd_posture_provision() { :; }; cmd_posture_pin() { :; }; network_domain_arm_backstop() { :; }
"""


@pytest.mark.parametrize("command", ["cmd_up", "cmd_posture_up"])
@pytest.mark.parametrize(
    ("env", "refusal"),
    [({"RANGE_VPC_CIDR": "10.50.0.0/15"}, "/16 to /20"),
     ({"STUB_STATE_RANGE": _state("10.70.0.0/16"), "RANGE_VPC_CIDR": "10.80.0.0/16"}, "is up with 10.70.0.0/16"),
     ({"STUB_STATE_POSTURE": _state("10.70.0.0/16"), "RANGE_VPC_CIDR": "10.70.0.0/16"}, "must not overlap"),
     ({"STUB_S3_ERROR": "403"}, "cannot read"),
     ({"STUB_S3_ERROR": "403", "STUB_S3_ERROR_ON": "range/"}, "cannot read"),  # each read stops the deploy on its own
     ({"STUB_S3_ERROR": "403", "STUB_S3_ERROR_ON": "posture-network-domain/"}, "cannot read")],
)  # fmt: skip
def test_a_refused_range_stops_before_anything_is_deployed_or_torn_down(
    tmp_path, command, env, refusal
):
    log = tmp_path / "log"
    log.write_text("")
    rc, out = _bash(_DEPLOY_STUBS + command, LOG=str(log), **env)
    assert rc != 0 and refusal in out, out
    assert log.read_text() == "", (
        log.read_text()
    )  # no apply, and no fail-safe destroy of a running range


def _applies(log, prefix):
    return [line for line in log.read_text().splitlines() if line.startswith(prefix)]


@pytest.mark.parametrize(
    ("env", "expected"),
    [({"RANGE_VPC_CIDR": "10.70.0.0/16", "POSTURE_VPC_CIDR": "10.80.0.0/16"}, "-var=vpc_cidr=10.70.0.0/16 -var=posture_vpc_cidr=10.80.0.0/16"),
     # deployed, no setting: the deployed ranges reach the apply, never the defaults
     ({"STUB_STATE_RANGE": _state("10.70.0.0/16"), "STUB_STATE_POSTURE": _state("10.80.0.0/16", outputs=False)},
      "-var=vpc_cidr=10.70.0.0/16 -var=posture_vpc_cidr=10.80.0.0/16"),
     ({}, "-var=vpc_cidr=10.50.0.0/16 -var=posture_vpc_cidr=10.60.0.0/16")],
)  # fmt: skip
def test_the_range_deploys_with_the_right_ranges(tmp_path, env, expected):
    log = tmp_path / "log"
    for hide_ip in ("0", "1"):
        log.write_text("")
        rc, out = _bash(_DEPLOY_STUBS + "cmd_up", LOG=str(log), HIDE_IP=hide_ip, **env)
        applies = _applies(log, "tf apply")
        assert rc == 0 and len(applies) == 1 and expected in applies[0], (
            out,
            log.read_text(),
        )


@pytest.mark.parametrize(
    ("env", "expected"),
    [({"POSTURE_VPC_CIDR": "10.80.0.0/16", "RANGE_VPC_CIDR": "10.70.0.0/16"}, "-var=vpc_cidr=10.80.0.0/16 -var=range_vpc_cidr=10.70.0.0/16"),
     ({"STUB_STATE_RANGE": _state("10.70.0.0/16"), "STUB_STATE_POSTURE": _state("10.80.0.0/16")},
      "-var=vpc_cidr=10.80.0.0/16 -var=range_vpc_cidr=10.70.0.0/16"),
     ({"STUB_STATE_RANGE": _state("10.70.0.0/16")}, "-var=vpc_cidr=10.60.0.0/16 -var=range_vpc_cidr=10.70.0.0/16")],
)  # fmt: skip
def test_the_posture_network_domain_deploys_with_the_right_ranges(
    tmp_path, env, expected
):
    log = tmp_path / "log"
    log.write_text("")
    rc, out = _bash(_DEPLOY_STUBS + "cmd_posture_up", LOG=str(log), **env)
    applies = _applies(log, "network_domain_tf apply")
    assert rc == 0 and len(applies) == 1 and expected in applies[0], (
        out,
        log.read_text(),
    )


def test_the_attack_download_cradle_can_never_reach_a_real_host():
    # IEX runs whatever the URL returns: a range address could be a real host on a network the range
    # is linked to (the reason to move it), so the target is documentation space that is never routed
    import ipaddress

    script = (REPO / "provisioning" / "windows" / "attack-tools.ps1").read_text(
        encoding="utf-8"
    )
    inner = next(
        line for line in script.splitlines() if line.strip().startswith("$inner")
    )
    assert (
        inner.count("$Sentinel") == 2 and "DownloadString(" in inner
    )  # the 4104 the E2E test finds
    hosts = re.findall(r"https?://([^/:'\"\s]+)", script)
    for host in hosts:
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            assert host == "github.com", (
                host
            )  # the pinned PurpleSharp release, a name, not a range address
            continue
        assert address in ipaddress.ip_network("192.0.2.0/24"), host
    assert any(h.startswith("192.0.2.") for h in hosts), hosts


def test_the_guard_reads_the_state_keys_the_backends_use(tmp_path):
    # a backend key renamed without the guard would read a missing state, take the default and replace a VPC
    log, aws_log = tmp_path / "log", tmp_path / "aws"
    snippet = """
tf() { echo "tf $*" >> "$LOG"; }
network_domain_tf() { echo "network_domain_tf $*" >> "$LOG"; }
tf_init; network_domain_init; vpc_cidrs_resolve
"""
    rc, out = _bash(snippet, LOG=str(log), STUB_AWS_LOG=str(aws_log))
    keys = re.findall(r"-backend-config=key=(\S+)", log.read_text())
    read = re.findall(r"s3://[^/]+/(\S+)", aws_log.read_text())
    assert rc == 0 and len(keys) == 2 and sorted(keys) == sorted(read), (
        out,
        keys,
        read,
    )


@pytest.mark.parametrize("where", ["env", "range", "posture"])
def test_a_non_default_workspace_is_refused(tmp_path, where):
    dirs = {"range": tmp_path / "range", "posture": tmp_path / "posture"}
    for name, d in dirs.items():
        (d / ".terraform").mkdir(parents=True)
        (d / ".terraform" / "environment").write_text(
            "blue" if name == where else "default"
        )
    point = f"TFDIR={shlex.quote(str(dirs['range']))}; NETWORK_DOMAIN_TFDIR={shlex.quote(str(dirs['posture']))}; "
    # errexit off, as under the callers' `vpc_cidrs_resolve || return 1`: the refusal itself must stop it
    rc, out = _bash(
        point + "set +e; vpc_cidrs_resolve; echo rc=$?",
        **({"TF_WORKSPACE": "blue"} if where == "env" else {}),
    )
    assert "rc=1" in out and "default workspace" in out, out
    if where == "env":  # an explicit default workspace is fine
        assert (
            _bash(point + "vpc_default_workspace_only", TF_WORKSPACE="default")[0] == 0
        )


@pytest.mark.parametrize("command", ["cmd_up", "cmd_posture_up"])
def test_a_refused_range_stops_the_deploy_even_without_errexit(tmp_path, command):
    # the guarantee must not depend on the caller's set -e (an `if` or `||` caller turns it off)
    log = tmp_path / "log"
    log.write_text("")
    rc, out = _bash(
        _DEPLOY_STUBS + f"set +e; {command}; echo rc=$?",
        LOG=str(log),
        RANGE_VPC_CIDR="10.50.0.0/15",
    )
    assert "rc=1" in out and log.read_text() == "", (out, log.read_text())


_GARBAGE = {"RANGE_VPC_CIDR": "8.8.0.0/8", "POSTURE_VPC_CIDR": "not-a-cidr", "TF_VAR_vpc_cidr": "garbage",
            "TF_VAR_range_vpc_cidr": "garbage", "TF_VAR_posture_vpc_cidr": "garbage", "STUB_S3_ERROR": "403"}  # fmt: skip


def test_posture_down_pins_the_default_ranges_whatever_is_set(tmp_path):
    # -var beats TF_VAR_* and any tfvars file: no setting, and no backstop that never saw one, can stop it
    log = tmp_path / "log"
    log.write_text("")
    stubs = """
cmd_posture_disconnect() { :; }; network_domain_init() { :; }; network_domain_disarm_backstop() { :; }
network_domain_forget_pins() { :; }; network_domain_cost_check() { :; }
network_domain_tf() { echo "network_domain_tf $*" >> "$LOG"; }
"""
    rc, out = _bash(stubs + "cmd_posture_down", LOG=str(log), **_GARBAGE)
    destroys = [line for line in log.read_text().splitlines() if "destroy" in line]
    assert rc == 0 and len(destroys) == 1, (out, log.read_text())
    assert "-var=vpc_cidr=10.60.0.0/16 -var=range_vpc_cidr=10.50.0.0/16" in destroys[0]


def test_range_destroy_pins_the_default_ranges_whatever_is_set(tmp_path):
    log = tmp_path / "log"
    log.write_text("")
    guard = tmp_path / "cost-check.sh"
    guard.write_text("#!/bin/sh\nexit 0\n")
    guard.chmod(0o755)
    stubs = f"""
tf_init() {{ :; }}; empty_artifact_bucket() {{ :; }}
tf() {{ echo "tf $*" >> "$LOG"; }}
HERE={shlex.quote(str(tmp_path))}
"""
    rc, out = _bash(stubs + "range_destroy", LOG=str(log), **_GARBAGE)
    destroys = [
        line for line in log.read_text().splitlines() if line.startswith("tf destroy")
    ]
    assert rc == 0 and len(destroys) == 1, (out, log.read_text())
    assert (
        "-var=vpc_cidr=10.50.0.0/16 -var=posture_vpc_cidr=10.60.0.0/16" in destroys[0]
    )


@pytest.mark.parametrize("secret", ["scan_password", "dsrm_password", "audit_password"])
def test_the_cost_check_looks_for_every_network_domain_secret(secret):
    rc, out = _bash("network_domain_cost_check", STUB_PARAM_NAME=secret)
    assert (
        rc != 0 and f"LEFT: /crowdsentinel-range/posture-network-domain/{secret}" in out
    )


# ── the lab certificate authority (-AdcsLab): a setup account that never outlives the setup ─────
LAB = {**DC, "AdcsLab": True}
EA = "S-1-5-21-1-2-3-519"
EA_DN = "CN=Enterprise Admins,CN=Users,DC=posture,DC=internal"
SETUP_ACCOUNT = {
    "exists": True,
    "sid": "S-1-5-21-1-2-3-1200",
    "primaryGroupID": 513,
    "memberOf": [EA_DN],
}


def _lab_calls(run):
    return [c for c in run["calls"] if "ca-setup" in c or "Adcs" in c]


@needs_pwsh
def test_the_lab_ca_is_installed_by_a_setup_account_that_is_disabled_and_leaves_the_group(
    tmp_path,
):
    run = _bootstrap(tmp_path, domain_role=5, params=LAB)
    assert run["error"] == "harness: end", "it reached the template reads"
    assert _lab_calls(run) == [
        "New-ADUser posture-ca-setup",
        f"Add-ADGroupMember {EA} posture-ca-setup",
        "Install-AdcsCertificationAuthority EnterpriseRootCA POSTURE-LAB-CA credential=True",
        "Disable-ADAccount posture-ca-setup",
        f"Remove-ADGroupMember {EA} posture-ca-setup",
    ], "disabled first, then out of Enterprise Admins, although the run failed"
    assert "aA1!" not in json.dumps(run), (
        "the password is never in a call, a file or an error"
    )


@needs_pwsh
def test_a_failed_group_add_still_disables_the_account(tmp_path):
    run = _bootstrap(tmp_path, domain_role=5, params=LAB, fail_add_group=True)
    assert "adding to Enterprise Admins failed" in run["error"]
    assert _lab_calls(run)[-2:] == [
        "Disable-ADAccount posture-ca-setup",
        f"Remove-ADGroupMember {EA} posture-ca-setup",
    ]
    assert not [c for c in run["calls"] if c.startswith("Install-Adcs")]


@needs_pwsh
def test_a_failed_group_removal_never_skips_the_disable_and_stops_the_run(tmp_path):
    run = _bootstrap(tmp_path, domain_role=5, params=LAB, fail_remove_group=True)
    assert "Disable-ADAccount posture-ca-setup" in run["calls"]
    assert run["error"] == (
        "harness: end; and lab CA: posture-ca-setup is still enabled or in Enterprise Admins: "
        "disable it and remove it by hand"
    ), "both reasons kept; the run never reports ready"


@needs_pwsh
def test_a_failed_disable_never_skips_the_group_removal_and_stops_the_run(tmp_path):
    run = _bootstrap(tmp_path, domain_role=5, params=LAB, fail_disable=True)
    assert f"Remove-ADGroupMember {EA} posture-ca-setup" in run["calls"]
    assert "still enabled or in Enterprise Admins" in run["error"]
    assert "ready" not in run["files"]


@needs_pwsh
def test_an_account_a_killed_run_left_behind_is_cleaned_up_first_and_on_every_dc_run(
    tmp_path,
):
    users = {"posture-scan": STANDARD, "posture-ca-setup": SETUP_ACCOUNT}
    run = _bootstrap(tmp_path, domain_role=5, params=LAB, users=users)
    calls = _lab_calls(run)
    assert calls[:2] == [
        "Disable-ADAccount posture-ca-setup",
        f"Remove-ADGroupMember {EA} posture-ca-setup",
    ]
    assert (
        "Set-ADAccountPassword posture-ca-setup" in calls
        and "Enable-ADAccount posture-ca-setup" in calls
    )
    plain = _bootstrap(tmp_path / "plain", domain_role=5, users=users)
    assert _lab_calls(plain) == [
        "Disable-ADAccount posture-ca-setup",
        f"Remove-ADGroupMember {EA} posture-ca-setup",
    ]
    assert plain["calls"].index("Disable-ADAccount posture-ca-setup") < plain[
        "calls"
    ].index("New-ADUser posture-scan"), (
        "before the scan account, so no earlier failure can skip it"
    )


@needs_pwsh
def test_a_stopped_pipeline_still_cleans_up_the_setup_account(tmp_path):
    """An SSM command cancelled mid-way stops the pipeline: catch blocks are skipped, finally
    blocks run. The clean-up is in a finally, so the account is still disabled and removed."""
    run = _bootstrap(tmp_path, domain_role=5, params=LAB, stop_at_templates=True)
    assert run["stopped"] is True and run["error"] is None
    assert _lab_calls(run)[-2:] == [
        "Disable-ADAccount posture-ca-setup",
        f"Remove-ADGroupMember {EA} posture-ca-setup",
    ]


@needs_pwsh
def test_a_setup_account_whose_primary_group_is_enterprise_admins_stops_the_run(
    tmp_path,
):
    users = {
        "posture-scan": STANDARD,
        "posture-ca-setup": {**SETUP_ACCOUNT, "memberOf": [], "primaryGroupID": 519},
    }
    run = _bootstrap(tmp_path, domain_role=5, users=users)
    assert "still enabled or in Enterprise Admins" in (run["error"] or "")


@needs_pwsh
def test_a_left_behind_account_that_cannot_be_cleaned_up_stops_a_plain_dc_run_before_anything_changes(
    tmp_path,
):
    users = {"posture-scan": STANDARD, "posture-ca-setup": SETUP_ACCOUNT}
    run = _bootstrap(tmp_path, domain_role=5, users=users, fail_remove_group=True)
    assert (
        run["error"]
        == "lab CA: posture-ca-setup is still enabled or in Enterprise Admins: disable it and remove it by hand"
    )
    assert not [c for c in run["calls"] if "posture-scan" in c], (
        "the scan account is not touched"
    )


@needs_pwsh
def test_a_configured_ca_is_kept_and_no_lab_ca_without_the_switch(tmp_path):
    again = _bootstrap(tmp_path, domain_role=5, params=LAB, ca_configured=True)
    assert not [c for c in again["calls"] if c.startswith("Install-Adcs")]
    plain = _bootstrap(tmp_path / "plain", domain_role=5)
    assert _lab_calls(plain) == []


@needs_pwsh
def test_the_lab_ca_is_refused_on_a_member_server(tmp_path):
    run = _bootstrap(tmp_path, params={**MEMBER, "AdcsLab": True}, domain_role=2)
    assert "domain controller only" in run["error"] and run["calls"] == []


def test_the_lab_ca_flag_reaches_only_a_domain_controller(tmp_path):
    out = tmp_path / "cmd"
    lab = PROVISION.replace(
        'network_domain_provision_windows dc2022 i-0 false "" dc',
        'network_domain_provision_windows dc2022 i-0 false "" dc true',
    )
    rc, log = _bash(lab, CMD_OUT=str(out), **DC_OUTPUTS)
    assert rc == 0, log
    assert out.read_text().count(" -AdcsLab") == 1
    for bad in ("member true", "dc yes"):
        out.unlink(missing_ok=True)
        refused = PROVISION.replace(
            'network_domain_provision_windows dc2022 i-0 false "" dc',
            f'network_domain_provision_windows dc2022 i-0 false "" {bad}',
        )
        assert (
            _bash(refused, CMD_OUT=str(out), **DC_OUTPUTS)[0] != 0 and not out.exists()
        ), bad


# ── The local Linux box (POSTURE_LINUX=local, the default): scripts/posture_local_linux.sh ──────────
LOCAL_SH = (REPO / "scripts" / "posture_local_linux.sh").read_text(encoding="utf-8")
DOCKERFILE = (
    REPO / "provisioning" / "posture" / "linux" / "local" / "Dockerfile"
).read_text(encoding="utf-8")
PLANT_LINUX = (REPO / "provisioning" / "posture" / "linux" / "plant.sh").read_text(
    encoding="utf-8"
)
PLANT_WINDOWS = (REPO / "provisioning" / "posture" / "windows" / "plant.ps1").read_text(
    encoding="utf-8"
)
_ALL_BUT_LINUX = '["win2025","win2022","dc2022","ubuntu2204"]'


def _function(text, name):
    return text.split(f"{name}() {{", 1)[1].split("\n}\n", 1)[0]


@pytest.mark.parametrize(
    ("targets", "aws", "local"),
    [("", _ALL_BUT_LINUX, True), ("ubuntu2404", "[]", True), ("ubuntu2404,win2025", '["win2025"]', True),
     ("win2022 dc2022", '["win2022","dc2022"]', False)],
)  # fmt: skip
def test_the_linux_box_runs_locally_by_default_and_never_on_aws_then(
    targets, aws, local
):
    rc, out = _bash(
        "network_domain_selected; echo; network_domain_local_selected && echo local",
        POSTURE_TARGETS=targets,
    )
    assert out.split() == [aws, *(["local"] if local else [])] and rc == (
        0 if local else 1
    ), out


def test_posture_linux_takes_local_or_aws_only():
    rc, out = _bash("network_domain_selected", POSTURE_LINUX="vm")
    assert rc != 0 and "POSTURE_LINUX must be local, aws or keep" in out, out


def test_the_target_list_is_terraforms():
    tf = (REPO / "terraform" / "posture-network-domain" / "variables.tf").read_text(
        encoding="utf-8"
    )
    block = tf.split('variable "targets" {', 1)[1].split("\n}\n", 1)[0]
    names = re.findall(r"^    ([a-z0-9]+) = \{", block, re.MULTILINE)
    rc, out = _bash('echo "${NETWORK_DOMAIN_TARGETS[@]}"')
    assert rc == 0 and sorted(out.split()) == sorted(names) and len(names) == 5, (
        out,
        names,
    )


def test_the_local_box_is_the_aws_target_s_stand_in():
    # the same accounts and the same 127.0.0.1 port: one posture inventory serves both
    rc, out = _bash(
        'echo "$LOCAL_LINUX_SCAN_USER $LOCAL_LINUX_PATCH_USER $LOCAL_LINUX_PORT $LOCAL_LINUX_TARGET"'
    )
    assert rc == 0, out
    tf = "terraform/posture-network-domain/variables.tf"
    port = re.search(r'"ubuntu2404:22:(\d+)"', NETWORK_DOMAIN_SH).group(1)
    assert out.split() == [
        _tf_default(tf, "scan_user"),
        _tf_default(tf, "patch_user"),
        port,
        "ubuntu2404",
    ]


def test_the_local_box_is_published_on_loopback_only_and_never_privileged():
    up = _function(LOCAL_SH, "local_linux_up")
    assert '-p "127.0.0.1:${LOCAL_LINUX_PORT}:22"' in up and up.count(" -p ") == 1
    assert (
        "--privileged" not in LOCAL_SH
        and "--network host" not in LOCAL_SH
        and "--net=host" not in LOCAL_SH
    )
    assert "--memory 1g --pids-limit 1024" in up
    # a fresh box every up: a demo never starts from the last demo's fixes
    assert up.index('local_linux_dk rm -f "${LOCAL_LINUX_NAME}"') < up.index(
        "docker run -d"
    )


def test_the_local_box_image_is_pinned_and_bakes_no_host_key():
    assert re.search(
        r"^FROM ubuntu:24\.04@sha256:[0-9a-f]{64}$", DOCKERFILE, re.MULTILINE
    )
    assert "rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub" in DOCKERFILE
    assert (
        "[ -s /etc/ssh/ssh_host_ed25519_key ] || ssh-keygen -q -A\n  systemctl enable --quiet ssh.service"
        in LINUX
    )
    assert (
        "systemctl disable ssh.service ssh.socket" in DOCKERFILE
    )  # no sshd races the bootstrap at boot
    # nothing of posture's in the image (the bootstrap and fixtures arrive on stdin), and none of
    # Docker's minimal-image stubs a scan would report as programs no package installed
    assert "COPY" not in DOCKERFILE and "ADD " not in DOCKERFILE
    assert (
        "rm -f /usr/sbin/policy-rc.d /usr/sbin/initctl /usr/bin/man /etc/update-motd.d/60-unminimize"
        in DOCKERFILE
    )
    bootstrap = _function(LOCAL_SH, "local_linux_bootstrap")
    assert (
        'docker exec -i "${LOCAL_LINUX_NAME}" bash -s -- "${args[@]}" <"$(local_linux_dir)/bootstrap.sh"'
        in bootstrap
    )


def test_the_bootstrap_skips_only_the_ec2_parts_locally():
    assert (
        'die "--local takes no --safety-hours: posture-down removes the container"'
        in LINUX
    )
    # metadata rule, safety power-off: EC2 only; the accounts, keys, sshd and updates-off: both
    ec2_only = [
        b.split("\nfi\n", 1)[0]
        for b in LINUX.split('if [ "${is_local}" = 0 ]; then')[1:]
    ]
    assert len(ec2_only) == 3, ec2_only
    assert (
        "169.254.169.254" in ec2_only[0]
        and "posture-safety-stop.service" in ec2_only[1]
    )
    assert "systemctl restart posture-imds-block.service" in ec2_only[2]
    assert "ensure_account" in LINUX.split('if [ "${is_local}" = 0 ]; then', 1)[0]


_NO_CLOUD = "local_linux_on_cloud_vm() { return 1; }\n"  # this machine is no cloud VM, whatever it is


def _local_up(tmp_path, **env):
    log, docker = tmp_path / "log", tmp_path / "docker"
    log.write_text("")
    docker.write_text("")
    rc, out = _bash(_DEPLOY_STUBS + _NO_CLOUD + "cmd_posture_up", LOG=str(log), STUB_DOCKER_LOG=str(docker),
                    POSTURE_NETWORK_DOMAIN_DIR=str(tmp_path / "pnd"), **env)  # fmt: skip
    return rc, out, log.read_text(), docker.read_text()


def test_posture_up_with_only_the_local_box_never_touches_aws(tmp_path):
    rc, out, log, docker = _local_up(tmp_path, POSTURE_TARGETS="ubuntu2404")
    assert rc == 0 and "nothing deployed on AWS" in out, out
    assert log == "", log  # no apply, no destroy
    run = [line for line in docker.splitlines() if line.startswith("docker run -d")]
    assert len(run) == 1 and "-p 127.0.0.1:2324:22" in run[0], docker
    assert "--scan-user posture-scan" in docker, docker
    known = (tmp_path / "pnd" / "known_hosts").read_text()
    assert known.startswith(
        "[127.0.0.1]:2324 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDB0Rn6"
    ), known


def test_posture_up_deploys_the_rest_on_aws_besides_the_local_box(tmp_path):
    rc, out, log, docker = _local_up(tmp_path, POSTURE_TARGETS="ubuntu2404,win2022")
    assert rc == 0 and "docker run -d" in docker, out
    assert len(_applies(tmp_path / "log", "network_domain_tf apply")) == 1, log


def test_posture_linux_aws_removes_a_local_box_on_its_port(tmp_path):
    rc, out, log, docker = _local_up(
        tmp_path, POSTURE_TARGETS="ubuntu2404", POSTURE_LINUX="aws", STUB_DOCKER_BOX="1"
    )
    assert rc == 0 and "docker rm -f crowdsentinel-posture-ubuntu2404" in docker, (
        out,
        docker,
    )
    assert "docker run" not in docker and "network_domain_tf apply" in log, (
        docker,
        log,
    )


def test_a_refused_range_starts_no_local_box(tmp_path):
    rc, out, log, docker = _local_up(tmp_path, RANGE_VPC_CIDR="10.50.0.0/24")
    assert rc != 0 and "/16 to /20" in out, out
    assert (log, docker) == ("", ""), (log, docker)


def test_the_local_box_goes_down_with_its_pin_only(tmp_path):
    pnd = tmp_path / "pnd"
    pnd.mkdir()
    (pnd / "ubuntu2404-ssh-hostkey").write_text(_KEY_A.rsplit(" ", 1)[0] + "\n")
    (pnd / "ubuntu2204-ssh-hostkey").write_text(_KEY_B.rsplit(" ", 1)[0] + "\n")
    docker = tmp_path / "docker"
    rc, out = _bash(
        "local_linux_down",
        STUB_DOCKER_BOX="1",
        STUB_DOCKER_LOG=str(docker),
        POSTURE_NETWORK_DOMAIN_DIR=str(pnd),
    )
    assert (
        rc == 0
        and "docker rm -f crowdsentinel-posture-ubuntu2404" in docker.read_text()
    ), out
    assert sorted(p.name for p in pnd.iterdir()) == [
        "known_hosts",
        "ubuntu2204-ssh-hostkey",
    ]
    assert (pnd / "known_hosts").read_text().startswith("[127.0.0.1]:2325 ")
    # no box: nothing to remove, and an AWS ubuntu2404's pin (POSTURE_LINUX=aws) is left alone
    (pnd / "ubuntu2404-ssh-hostkey").write_text(_KEY_A.rsplit(" ", 1)[0] + "\n")
    docker.write_text("")
    rc, out = _bash(
        "local_linux_down",
        STUB_DOCKER_LOG=str(docker),
        POSTURE_NETWORK_DOMAIN_DIR=str(pnd),
    )
    assert (
        rc == 0
        and (pnd / "ubuntu2404-ssh-hostkey").exists()
        and "rm" not in docker.read_text()
    ), out


def test_teardown_removes_the_local_box_last_and_it_never_fails_a_teardown():
    down = _function(NETWORK_DOMAIN_SH, "cmd_posture_down")
    assert down.index("network_domain_tf destroy") < down.index("local_linux_teardown")
    teardown = _function(
        LOCAL_SH, "local_linux_teardown"
    )  # keep: left as it is; otherwise removed
    assert 'local_linux_down || log "WARN' in teardown and "return 1" not in teardown
    local_down = _function(LOCAL_SH, "local_linux_down")
    assert local_down.lstrip().startswith(
        "local rc=0 err\n  command -v docker >/dev/null || return 0"
    )
    assert "return 1" not in local_down
    assert not re.search(
        r"^\s*docker ", local_down, re.MULTILINE
    )  # every Docker call has a timeout (local_linux_dk)


_DOWN_STUBS = """
network_domain_init() { :; }; network_domain_disarm_backstop() { :; }; network_domain_cost_check() { :; }
network_domain_tf() { echo "network_domain_tf $*" >> "$LOG"; }
"""


@pytest.mark.parametrize(
    "trouble",
    [{"STUB_DOCKER_FAIL": "1"}, {"STUB_DOCKER_HANG": "1"}, {"POSTURE_LINUX": "bogus"}],
)
def test_the_aws_teardown_runs_whatever_the_local_box_does(tmp_path, trouble):
    # an unwritable pin folder, a failing or hung Docker daemon, a bad setting: the destroy still runs
    pnd = tmp_path / "pnd"
    pnd.mkdir()
    (pnd / "ubuntu2404-ssh-hostkey").write_text(_KEY_A.rsplit(" ", 1)[0] + "\n")
    pnd.chmod(0o500)
    log = tmp_path / "log"
    log.write_text("")
    try:
        r = subprocess.run(["bash", "-c", f'source "{RANGE_SH}" >/dev/null 2>&1; {_DOWN_STUBS} cmd_posture_down'],
                           capture_output=True, text=True, cwd=str(REPO), timeout=60,
                           env={**_without_settings(), "PATH": _stub_bin() + os.pathsep + os.environ.get("PATH", ""),
                                "AWS_REGION": "eu-west-2", "LOG": str(log), "STUB_DOCKER_BOX": "1",
                                "LOCAL_LINUX_DOCKER_TIMEOUT": "2", "POSTURE_NETWORK_DOMAIN_DIR": str(pnd), **trouble})  # fmt: skip
    finally:
        pnd.chmod(0o700)
    assert r.returncode == 0 and "network_domain_tf destroy" in log.read_text(), (
        r.stdout,
        r.stderr,
        log.read_text(),
    )


def test_run_by_its_full_path_the_script_does_not_source_itself_again():
    # posture_network_domain.sh sources it back: once, not without end
    r = subprocess.run([str(REPO / "scripts" / "posture_local_linux.sh"), "status"], capture_output=True, text=True,
                       timeout=30, cwd="/", env={**_without_settings(), "PATH": _stub_bin() + os.pathsep + os.environ.get("PATH", "")})  # fmt: skip
    assert r.returncode == 0 and "local Linux box: not running" in r.stderr, (
        r.stdout,
        r.stderr,
    )


def test_posture_up_with_a_bad_posture_linux_starts_nothing(tmp_path):
    rc, out, log, docker = _local_up(tmp_path, POSTURE_LINUX="vm")
    assert rc != 0 and "POSTURE_LINUX must be local, aws or keep" in out, out
    assert (log, docker) == ("", ""), (log, docker)


@pytest.mark.parametrize("targets", [",", " ", " , "])
def test_separators_alone_select_every_target_both_ways(targets):
    rc, out = _bash(
        "network_domain_selected; echo; network_domain_local_selected && echo local",
        POSTURE_TARGETS=targets,
    )
    assert rc == 0 and out.split() == [_ALL_BUT_LINUX, "local"], out


def test_the_aws_linux_provisioning_never_asks_for_local_mode():
    provision = _function(NETWORK_DOMAIN_SH, "network_domain_provision_linux")
    assert "--local" not in provision and "--safety-hours" in provision
    assert (
        'systemd-detect-virt --container --quiet || die "--local runs only inside'
        in LINUX
    )


@pytest.mark.parametrize(
    ("env", "expected", "warned"),
    [({"STUB_DOCKER_VERSION": "28.0.1"}, "--cgroupns private --security-opt writable-cgroups=true", False),
     ({"STUB_DOCKER_VERSION": "27.5.1"}, "--cgroupns host -v /sys/fs/cgroup:/sys/fs/cgroup:rw", True)],
)  # fmt: skip
def test_the_box_gets_its_own_cgroups_where_docker_can_give_them(env, expected, warned):
    rc, out = _bash("local_linux_cgroup_args | paste -sd' ' -", **env)
    assert rc == 0 and expected in out and ("WARNING" in out) == warned, out


def test_cgroup_v1_is_refused(tmp_path):
    rc, out, log, docker = _local_up(
        tmp_path, POSTURE_TARGETS="ubuntu2404", STUB_DOCKER_CGROUP="1"
    )
    assert rc != 0 and "needs cgroup v2" in out and "docker run" not in docker, out


def test_a_taken_port_or_a_cloud_vm_starts_no_box(tmp_path):
    rc, out, log, docker = _local_up(
        tmp_path, POSTURE_TARGETS="ubuntu2404", STUB_SS_LISTEN="127.0.0.1:2324"
    )
    assert (
        rc != 0 and "127.0.0.1:2324 is in use" in out and "docker run" not in docker
    ), out
    (tmp_path / "docker").write_text("")
    rc, out = _bash(_DEPLOY_STUBS + "local_linux_on_cloud_vm() { :; }; cmd_posture_up", POSTURE_TARGETS="ubuntu2404",
                    LOG=str(tmp_path / "log"), STUB_DOCKER_LOG=str(tmp_path / "docker"))  # fmt: skip
    assert (
        rc != 0
        and "cloud metadata service" in out
        and "docker run" not in (tmp_path / "docker").read_text()
    ), out


def test_the_box_runs_on_its_own_network_with_traffic_between_containers_off(tmp_path):
    rc, out, log, docker = _local_up(tmp_path, POSTURE_TARGETS="ubuntu2404")
    assert (
        rc == 0
        and "network create -o com.docker.network.bridge.enable_icc=false crowdsentinel-posture"
        in docker
    )
    assert (
        "--network crowdsentinel-posture"
        in [line for line in docker.splitlines() if "docker run" in line][0]
    )


_PLANT_STUBS = """
network_domain_init() { :; }; network_domain_deployed() { :; }
network_domain_targets() { printf '%s\\n' 'win2022 i-1 windows false member false' 'dc2022 i-2 windows false dc true' \\
  'ubuntu2204 i-3 ubuntu false member false'; }
ssm_run_print() { printf '%s %s %s\\n' "$1" "$2" "$(printf '%s' "$3" | head -c 400 | tr -d '\\n')" >> "$LOG";
  [ "$1" != "${FAIL_ON:-none}" ]; }
"""


def test_posture_plant_sends_each_target_its_own_fixtures(tmp_path):
    log, docker = tmp_path / "log", tmp_path / "docker"
    log.write_text("")
    rc, out = _bash(
        _PLANT_STUBS + "cmd_posture_plant",
        LOG=str(log),
        STUB_DOCKER_BOX="1",
        STUB_DOCKER_LOG=str(docker),
    )
    calls = log.read_text().splitlines()
    assert rc == 0 and [c.split()[:2] for c in calls] == [["i-1", "AWS-RunPowerShellScript"], ["i-2", "AWS-RunPowerShellScript"],
                                                         ["i-3", "AWS-RunShellScript"]], (out, calls)  # fmt: skip
    # a Windows target's command opens with Defender off (test_windows_defender.py runs it end to end)
    assert (
        "Turns Microsoft Defender Antivirus off" in calls[0]
        and "POSTURE_PLANT_EOF" in calls[2]
    ), calls
    assert (
        "docker exec -i crowdsentinel-posture-ubuntu2404 bash -s" in docker.read_text()
    )


def test_the_fixtures_say_they_are_for_lab_hosts_only_and_refuse_anything_else():
    for text in (PLANT_LINUX, PLANT_WINDOWS):
        assert "Never run it on a host you care about" in text
    head = PLANT_LINUX.split("planted=()", 1)[0]
    assert (
        '[ "$(id -u)" = 0 ] || die "run as root"' in head
        and '[ "${ID:-}" = ubuntu ]' in head
    )
    # a mirror-less host (the AWS network domain) still gets every other fixture
    assert (
        'planted+=("outdated packages: skipped (no package mirror reachable)")'
        in PLANT_LINUX
    )
    assert (
        "exit 1" in PLANT_WINDOWS.splitlines()[-1]
    )  # a fixture that failed fails the SSM command


_PLANT_CODE = "\n".join(
    line for line in PLANT_LINUX.splitlines() if not line.lstrip().startswith("#")
)


def test_the_linux_fixtures_listen_on_the_box_s_loopback_only():
    # every listener a fixture opens is the box's own loopback; sshd (the bootstrap's) is the only other
    found = re.findall(
        r"ListenStream=(\S+)|httpd -f -p (\S+)|^address = (\S+)",
        PLANT_LINUX,
        re.MULTILINE,
    )
    addresses = sorted(a for group in found for a in group if a)
    assert addresses == ["127.0.0.1", "127.0.0.1:6310", "127.0.0.1:8088"], addresses
    # redis keeps its packaged loopback bind, or the script stops
    assert "grep -q '^bind 127\\.0\\.0\\.1' /etc/redis/redis.conf || die" in PLANT_LINUX


def test_the_sshd_fixtures_never_loosen_who_may_log_in_or_how():
    drops = re.findall(r">/etc/ssh/sshd_config\.d/(\S+)", _PLANT_CODE)
    assert drops == ["00-authorized-keys.conf", "00-hostbased.conf"], drops
    for setting in ("PermitRootLogin", "AuthenticationMethods", "PasswordAuthentication",
                    "PermitEmptyPasswords", "AllowUsers", "ListenAddress"):  # fmt: skip
        assert setting not in _PLANT_CODE, setting
    # read before the bootstrap's drop-in, so it keeps sshd's current key locations first
    assert (
        "keys=\"$(sshd -T 2>/dev/null | sed -n 's/^authorizedkeysfile //p'"
        in _PLANT_CODE
        and "printf 'AuthorizedKeysFile %s /etc/ssh/keys.d/%%u\\n' \"${keys}\""
        in _PLANT_CODE
        and "sshd -t\n" in _PLANT_CODE
    )


def test_the_fixture_downloads_are_https_and_pinned_by_sha256():
    calls = re.findall(r"fetch (\S+) \\\n\s+(\S+) ", _PLANT_CODE)
    assert [u.rsplit("/", 1)[1] for u, _ in calls] == [
        "log4j-core-2.14.1.jar", "react-server-dom-webpack-19.0.0.tgz"]  # fmt: skip
    assert all(
        u.startswith("https://") and re.fullmatch(r"[0-9a-f]{64}", h) for u, h in calls
    )
    assert (
        "curl -fsSL --proto '=https'" in _PLANT_CODE
        and "sha256sum -c --status" in _PLANT_CODE
    )


def test_the_fixtures_that_receive_input_do_nothing_with_it():
    # the pam_exec scripts read and drop what PAM gives them (su's password); the triggers only log
    assert "cat >/dev/null 2>&1\nprintf" in PLANT_LINUX
    assert "*relay-7f3a*) date +%s >>/var/log/auth-relay.log ;;" in PLANT_LINUX
    assert "date +%s >>/var/log/spool-sync.log" in PLANT_LINUX


def test_release_pins_take_the_release_pocket_of_any_component(tmp_path):
    stub = tmp_path / "apt-cache"
    stub.write_text(
        "#!/bin/sh\n"
        'case "$2" in\n'
        "  busybox) printf '%s\\n' '   busybox | 1:1.36.1-6ubuntu3.1 | http://a noble-updates/universe amd64 Packages'"
        " '   busybox | 1:1.36.1-6ubuntu3 | http://a noble/universe amd64 Packages' ;;\n"
        "  sudo) printf '%s\\n' '      sudo | 1.9.15p5-3ubuntu5 | http://a noble/main amd64 Packages' ;;\n"
        "esac\n"
    )
    stub.chmod(0o755)
    fn = "release_pins() {" + _function(PLANT_LINUX, "release_pins") + "\n}\n"
    r = subprocess.run(["bash", "-c", fn + "VERSION_CODENAME=noble release_pins busybox sudo nosuch"],
                       capture_output=True, text=True,
                       env={"PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"})  # fmt: skip
    assert r.returncode == 0 and r.stdout.split() == [
        "busybox=1:1.36.1-6ubuntu3", "sudo=1.9.15p5-3ubuntu5"], r.stdout + r.stderr  # fmt: skip


def test_an_aws_re_pin_keeps_the_local_box_s_host_key(tmp_path):
    # cmd_posture_pin forgets every pin first (hosts that no longer exist): the local box is pinned again
    stubs = ("network_domain_targets() { :; }; network_domain_tf() { echo pw; }; "
             "network_domain_pin_dc_password() { :; }\n")  # fmt: skip
    pnd = tmp_path / "pnd"
    rc, out = _bash(
        stubs + "cmd_posture_pin",
        STUB_DOCKER_BOX="1",
        POSTURE_NETWORK_DOMAIN_DIR=str(pnd),
    )
    assert rc == 0 and (pnd / "known_hosts").read_text().startswith(
        "[127.0.0.1]:2324 ssh-ed25519 "
    ), out
    rc, out = _bash(
        stubs + "cmd_posture_pin",
        STUB_DOCKER_BOX="1",
        POSTURE_LINUX="aws",
        POSTURE_NETWORK_DOMAIN_DIR=str(pnd),
    )
    assert rc == 0 and (pnd / "known_hosts").read_text() == "", (
        out
    )  # POSTURE_LINUX=aws: the box is not a target


def test_a_target_whose_fixtures_fail_keeps_no_other_from_its_own(tmp_path):
    log = tmp_path / "log"
    log.write_text("")
    rc, out = _bash(_PLANT_STUBS + "cmd_posture_plant", LOG=str(log), FAIL_ON="i-1")
    assert rc != 0 and "fixtures failed on: win2022" in out, out
    assert [c.split()[0] for c in log.read_text().splitlines()] == ["i-1", "i-2", "i-3"]


def test_the_package_fixture_is_release_aware_and_never_fatal():
    assert (
        'noble) packages="curl libcurl4t64' in PLANT_LINUX
        and 'jammy) packages="curl libcurl4 ' in PLANT_LINUX
    )
    # a mirror really answered; and never `madison | grep -q`: under pipefail its SIGPIPE reads as no mirror
    assert (
        'grep -q " ${VERSION_CODENAME}-updates/" <<<"$(apt-cache madison curl 2>/dev/null || true)"'
        in PLANT_LINUX
    )
    assert not re.search(r"madison[^\n]*\| *grep -q", PLANT_LINUX)
    assert 'planted+=("outdated packages: skipped (the install failed)")' in PLANT_LINUX


def test_a_docker_that_does_not_answer_is_refused_with_a_reason(tmp_path):
    rc, out, log, docker = _local_up(
        tmp_path, POSTURE_TARGETS="ubuntu2404", STUB_DOCKER_CGROUP=""
    )
    assert (
        rc != 0
        and "needs cgroup v2 and a running Docker" in out
        and "docker run" not in docker
    ), out


def test_teardown_survives_a_tunnel_pid_it_cannot_remove_and_keeps_the_backstop_when_the_destroy_fails(
    tmp_path,
):
    pnd = tmp_path / "pnd"
    pnd.mkdir()
    (pnd / "tunnel-win2022-5986.pid").write_text("999999\n")
    pnd.chmod(0o500)
    log = tmp_path / "log"
    log.write_text("")
    stubs = (
        _DOWN_STUBS + 'network_domain_disarm_backstop() { echo DISARMED >> "$LOG"; }\n'
    )
    try:
        rc, out = _bash(
            stubs + "cmd_posture_down",
            LOG=str(log),
            POSTURE_NETWORK_DOMAIN_DIR=str(pnd),
        )
        assert (
            rc == 0
            and "network_domain_tf destroy" in log.read_text()
            and "DISARMED" in log.read_text()
        ), out
        log.write_text("")
        failing = (
            stubs
            + 'network_domain_tf() { echo "network_domain_tf $*" >> "$LOG"; return 1; }\n'
        )
        failing += 'network_domain_cost_check() { echo COST_CHECKED >> "$LOG"; }\n'
        rc, out = _bash(
            failing + "cmd_posture_down || echo FAILED",
            LOG=str(log),
            POSTURE_NETWORK_DOMAIN_DIR=str(pnd),
        )
        # the backstop is the next try, and the cost check still shows what is left
        assert (
            "FAILED" in out
            and "DISARMED" not in log.read_text()
            and "COST_CHECKED" in log.read_text()
        ), (out, log.read_text())
    finally:
        pnd.chmod(0o700)


def test_rootless_docker_is_refused():
    rc, out = _bash(
        "local_linux_cgroup_args", STUB_DOCKER_SECURITY="name=seccomp name=rootless"
    )
    assert rc != 0 and "rootless Docker" in out, out


def test_a_docker_daemon_that_does_not_answer_is_said_at_teardown():
    rc, out = _bash("local_linux_down", STUB_DOCKER_DOWN="1")
    assert rc == 0 and "WARN: Docker did not answer" in out, out
    rc, out = _bash("local_linux_down")  # no such box: nothing to say
    assert rc == 0 and "WARN" not in out, out


# ── POSTURE_LINUX=keep: a Windows-only run beside a running local box leaves that box as it is ──
@pytest.mark.parametrize("targets", ["", "dc2022", "ubuntu2404,win2022"])
def test_keep_never_puts_ubuntu2404_on_aws_nor_starts_a_local_box(targets):
    rc, out = _bash(
        "network_domain_selected; echo; network_domain_local_selected && echo local",
        POSTURE_TARGETS=targets,
        POSTURE_LINUX="keep",
    )
    words = out.split()
    assert "ubuntu2404" not in words[0] and "local" not in words[1:], out


def test_keep_tears_down_nothing_local_and_pins_the_box_again(tmp_path):
    pnd = tmp_path / "pnd"
    pnd.mkdir()
    docker = tmp_path / "docker"
    rc, out = _bash(
        "local_linux_teardown",
        POSTURE_LINUX="keep",
        STUB_DOCKER_BOX="1",
        STUB_DOCKER_LOG=str(docker),
        POSTURE_NETWORK_DOMAIN_DIR=str(pnd),
    )
    log = docker.read_text()
    assert rc == 0 and "rm -f" not in log and "exec" in log, (out, log)
    assert (pnd / "ubuntu2404-ssh-hostkey").read_text().startswith("ssh-ed25519 "), out
    assert (
        (pnd / "known_hosts").read_text().startswith("[127.0.0.1]:2324 ssh-ed25519 ")
    ), out


def test_the_default_teardown_still_removes_the_local_box(tmp_path):
    docker = tmp_path / "docker"
    rc, out = _bash(
        "local_linux_teardown",
        STUB_DOCKER_BOX="1",
        STUB_DOCKER_LOG=str(docker),
        POSTURE_NETWORK_DOMAIN_DIR=str(tmp_path / "pnd"),
    )
    assert (
        rc == 0
        and "docker rm -f crowdsentinel-posture-ubuntu2404" in docker.read_text()
    ), out


def _plant(tmp_path, **env):
    docker = tmp_path / "docker"
    docker.write_text("")
    rc, out = _bash(_DEPLOY_STUBS + _NO_CLOUD + "network_domain_targets() { :; }; cmd_posture_plant",
                    STUB_DOCKER_BOX="1", STUB_DOCKER_LOG=str(docker), **env)  # fmt: skip
    return out, docker.read_text()


_PLANT_EXEC = "docker exec -i crowdsentinel-posture-ubuntu2404 bash -s"


def test_keep_plants_nothing_on_the_local_box(tmp_path):
    out, docker = _plant(tmp_path, POSTURE_LINUX="keep")
    assert "planting on the local Linux box" not in out and _PLANT_EXEC not in docker, (
        out,
        docker,
    )


@pytest.mark.parametrize("mode", ["local", "aws", "bogus"])
def test_local_aws_and_a_bad_value_still_plant_a_running_local_box(tmp_path, mode):
    out, docker = _plant(tmp_path, POSTURE_LINUX=mode)
    assert "planting on the local Linux box" in out and _PLANT_EXEC in docker, (
        out,
        docker,
    )


def _arm(tmp_path, **env):
    calls = tmp_path / "systemd-run.log"
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "systemd-run").write_text(
        f'#!/bin/sh\nfor a in "$@"; do printf "%s\\n" "$a"; done > "{calls}"\n'
    )
    (stub / "systemctl").write_text("#!/bin/sh\nexit 0\n")
    for name in ("systemd-run", "systemctl"):
        (stub / name).chmod(0o755)
    rc, out = _bash("network_domain_arm_backstop", PATH=f"{stub}{os.pathsep}{_stub_bin()}{os.pathsep}{os.environ['PATH']}",
                    POSTURE_BACKSTOP_HOURS="4", **env)  # fmt: skip
    assert rc == 0, out
    return calls.read_text().splitlines()


def test_the_backstop_keeps_keep_and_an_absolute_pin_folder(tmp_path):
    args = _arm(
        tmp_path, POSTURE_LINUX="keep", POSTURE_NETWORK_DOMAIN_DIR="rel dir/pnd"
    )
    assert "--setenv=POSTURE_LINUX=keep" in args, args
    folder = next(
        a for a in args if a.startswith("--setenv=POSTURE_NETWORK_DOMAIN_DIR=")
    )
    assert folder == f"--setenv=POSTURE_NETWORK_DOMAIN_DIR={REPO}/rel dir/pnd", folder


def test_the_default_backstop_names_no_linux_mode(tmp_path):
    assert not [a for a in _arm(tmp_path) if a.startswith("--setenv=POSTURE_LINUX=")]


def test_keep_up_rebuilds_nothing_and_removes_nothing(tmp_path):
    rc, out, log, docker = _local_up(
        tmp_path, POSTURE_TARGETS="dc2022", POSTURE_LINUX="keep", STUB_DOCKER_BOX="1"
    )
    assert rc == 0 and "network_domain_tf apply" in log, (out, log)
    assert not [
        line
        for line in docker.splitlines()
        if line.startswith(("docker run", "docker rm", "docker build"))
    ], docker


def test_keep_pins_the_running_box_again(tmp_path):
    pnd = tmp_path / "pnd"
    rc, out = _bash("network_domain_targets() { :; }; network_domain_tf() { :; }; network_domain_pin_dc_password() { :; }; "
                    "cmd_posture_pin", POSTURE_LINUX="keep", STUB_DOCKER_BOX="1", POSTURE_NETWORK_DOMAIN_DIR=str(pnd))  # fmt: skip
    assert rc == 0 and (pnd / "ubuntu2404-ssh-hostkey").read_text().startswith(
        "ssh-ed25519 "
    ), out


_PIN_STUBS = "network_domain_targets() { :; }; network_domain_tf() { :; }; network_domain_pin_dc_password() { :; }; "


def test_a_local_box_that_cannot_be_pinned_still_fails_the_pin():
    rc, out = _bash(_PIN_STUBS + "local_linux_pin() { return 1; }; set -e; cmd_posture_pin; echo AFTER",
                    POSTURE_LINUX="local", STUB_DOCKER_BOX="1")  # fmt: skip
    assert rc != 0 and "AFTER" not in out, out


def test_keep_with_no_running_box_says_so_and_never_advises_replacing_it():
    rc, out = _bash(
        _PIN_STUBS + "cmd_posture_pin",
        POSTURE_LINUX="keep",
        STUB_DOCKER_BOX="1",
        STUB_DOCKER_STOPPED="1",
    )
    assert (
        rc == 0
        and "not running" in out
        and "docker start crowdsentinel-posture-ubuntu2404" in out
    ), out
    assert "posture-linux-up would replace it" in out, (
        "the rebuild is named only as what not to run"
    )


def test_a_kept_box_that_cannot_be_pinned_is_a_warning_not_a_failure():
    rc, out = _bash(_PIN_STUBS + "local_linux_pin() { return 1; }; set -e; cmd_posture_pin", POSTURE_LINUX="keep",
                    STUB_DOCKER_BOX="1")  # fmt: skip
    assert rc == 0 and "WARN: could not pin the local Linux box again" in out, out


def test_keep_teardown_says_when_docker_does_not_answer():
    rc, out = _bash("local_linux_teardown", POSTURE_LINUX="keep", STUB_DOCKER_DOWN="1")
    assert (
        rc == 0 and "WARN: Docker did not answer" in out and "not pinned again" in out
    ), out
    rc, out = _bash(
        "local_linux_teardown", POSTURE_LINUX="keep"
    )  # no such box: nothing to say
    assert rc == 0 and "WARN" not in out, out


def test_keep_teardown_says_when_the_kept_box_is_stopped_and_leaves_it(tmp_path):
    docker = tmp_path / "docker"
    rc, out = _bash("local_linux_teardown", POSTURE_LINUX="keep", STUB_DOCKER_BOX="1", STUB_DOCKER_STOPPED="1",
                    STUB_DOCKER_LOG=str(docker))  # fmt: skip
    assert (
        rc == 0
        and "is not running: not pinned again" in out
        and "make posture-linux-pin" in out
    ), out
    assert "docker rm" not in docker.read_text(), docker.read_text()


def test_posture_linux_pin_pins_a_running_box_and_only_that(tmp_path):
    pnd, docker = tmp_path / "pnd", tmp_path / "docker"
    env = {**_without_settings(), "PATH": _stub_bin() + os.pathsep + os.environ.get("PATH", ""),
           "POSTURE_NETWORK_DOMAIN_DIR": str(pnd), "STUB_DOCKER_BOX": "1", "STUB_DOCKER_LOG": str(docker)}  # fmt: skip
    script = str(REPO / "scripts" / "posture_local_linux.sh")
    r = subprocess.run(
        [script, "pin"],
        capture_output=True,
        text=True,
        cwd=str(REPO),
        env=env,
        timeout=60,
    )
    assert r.returncode == 0 and (
        pnd / "ubuntu2404-ssh-hostkey"
    ).read_text().startswith("ssh-ed25519 "), r.stderr
    assert [line.split()[1] for line in docker.read_text().splitlines()] == [
        "inspect",
        "exec",
    ], docker.read_text()
    r = subprocess.run([script, "pin"], capture_output=True, text=True, cwd=str(REPO), timeout=60,
                       env={**env, "STUB_DOCKER_STOPPED": "1"})  # fmt: skip
    assert (
        r.returncode != 0
        and "docker start crowdsentinel-posture-ubuntu2404" in r.stderr
    ), r.stderr


@pytest.mark.parametrize("mode", ["keep", "local"])
def test_posture_down_destroys_aws_and_keeps_or_removes_the_box(tmp_path, mode):
    log, docker, pnd = tmp_path / "log", tmp_path / "docker", tmp_path / "pnd"
    log.write_text("")
    docker.write_text("")
    pnd.mkdir()
    rc, out = _bash(_DOWN_STUBS + "cmd_posture_down", LOG=str(log), STUB_DOCKER_LOG=str(docker), STUB_DOCKER_BOX="1",
                    POSTURE_LINUX=mode, POSTURE_NETWORK_DOMAIN_DIR=str(pnd))  # fmt: skip
    assert rc == 0 and "network_domain_tf destroy" in log.read_text(), (
        out,
        log.read_text(),
    )
    removed = "docker rm -f crowdsentinel-posture-ubuntu2404" in docker.read_text()
    assert removed is (mode == "local"), docker.read_text()
    if mode == "keep":
        assert (
            (pnd / "ubuntu2404-ssh-hostkey").read_text().startswith("ssh-ed25519 ")
        ), out


@pytest.mark.parametrize(
    "snippet",
    [
        "local_linux_teardown",  # Docker down
        "STUB_DOCKER_STOPPED=1 local_linux_teardown",  # a stopped box
        "local_linux_pin() { return 1; }; local_linux_teardown",  # the pin fails
        _PIN_STUBS + "local_linux_pin() { return 1; }; cmd_posture_pin",
        _PIN_STUBS + "STUB_DOCKER_STOPPED=1 cmd_posture_pin",
    ],
)
def test_every_keep_hint_names_posture_linux_pin_and_never_the_rebuild(snippet):
    extra = (
        {"STUB_DOCKER_DOWN": "1"}
        if snippet == "local_linux_teardown"
        else {"STUB_DOCKER_BOX": "1"}
    )
    rc, out = _bash(snippet, POSTURE_LINUX="keep", **extra)
    assert rc == 0 and "make posture-linux-pin" in out, out
    assert "make posture-linux-up" not in out and "make posture-pin" not in out, out


def test_posture_linux_pin_is_a_make_target():
    makefile = (REPO / "Makefile").read_text()
    assert "\nposture-linux-pin:" in makefile
    assert "./scripts/posture_local_linux.sh pin" in makefile
    phony = next(ln for ln in makefile.splitlines() if ln.startswith(".PHONY:"))
    assert "posture-linux-pin" in phony.split(), ".PHONY"


@pytest.mark.parametrize(
    ("env", "hint"),
    [
        (
            {"STUB_DOCKER_BOX": "1", "STUB_DOCKER_STOPPED": "1"},
            "docker start crowdsentinel-posture-ubuntu2404",
        ),
        ({}, "make posture-linux-up makes one"),
        ({"STUB_DOCKER_DOWN": "1"}, "Docker did not answer"),
    ],
)
def test_posture_linux_pin_says_what_to_do_when_no_box_runs(tmp_path, env, hint):
    run_env = {
        **_without_settings(),
        "PATH": _stub_bin() + os.pathsep + os.environ.get("PATH", ""),
        "POSTURE_NETWORK_DOMAIN_DIR": str(tmp_path / "pnd"),
        **env,
    }
    r = subprocess.run(
        [str(REPO / "scripts" / "posture_local_linux.sh"), "pin"],
        capture_output=True,
        text=True,
        cwd=str(REPO),
        env=run_env,
        timeout=60,
    )
    assert r.returncode != 0 and hint in r.stderr, r.stderr
