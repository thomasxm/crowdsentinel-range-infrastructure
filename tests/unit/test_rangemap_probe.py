"""Range map probes: the check lines, the rendered Linux script and how its answers are read."""

import shutil
import subprocess

import pytest

from range_tools import rangemap as rm
from range_tools import rangemap_probe as rp


@pytest.fixture(scope="module")
def linux_plants():
    inventory = rm.load_inventory()
    return [p for p in inventory["plants"] if p["set"] == "linux"]


def test_check_lines_give_each_kind_its_arguments_in_order(linux_plants):
    lines = rp.check_lines(linux_plants)
    assert len(lines) == sum(len(p["artefacts"]) for p in linux_plants)
    assert "L06\t0\tmode\t/usr/bin/find\t4000" in lines
    assert "L08\t1\taccount\topsadmin\tdes" in lines
    # an optional argument is sent when given, dropped when not
    assert (
        "L16\t0\tline\t/etc/redis/redis.conf\t^protected-mode +no\t^requirepass +[^ ]"
        in lines
    )
    assert "L07\t0\tline\t/etc/sudoers.d/developers\tNOPASSWD" in lines


def test_the_rendered_linux_probe_is_valid_bash_with_every_check(linux_plants):
    script = rp.render_linux_probe(linux_plants)
    assert script.startswith("#!/usr/bin/env bash")
    assert f"rangemap_probe <<'{rp.CHECKS_END}'" in script and script.rstrip().endswith(
        rp.CHECKS_END
    )
    assert all(line in script for line in rp.check_lines(linux_plants))
    assert subprocess.run(["bash", "-n"], input=script, text=True).returncode == 0


def test_the_linux_probe_body_changes_nothing():
    body = rp.LINUX_PROBE.read_text()
    for verb in (
        "rm -",
        "chmod",
        "chown",
        "setcap ",
        "systemctl stop",
        "systemctl disable",
        "usermod",
        "apt-get",
        " > /",
        ">/etc",
    ):
        assert verb not in body, verb


def test_parse_probe_output_reads_results_and_ignores_the_rest():
    text = "noise\r\nR\tL07\t0\t1\t1\t/etc/sudoers.d/developers: x\r\nR\tL07\t1\t0\t0\tgone\nR\tL05\t0\t?\t?\tgetcap not installed\nR\tbad\n"
    parsed = rp.parse_probe_output(text)
    assert parsed["L07"][0] == {
        "exists": True,
        "weak": True,
        "detail": "/etc/sudoers.d/developers: x",
    }
    assert parsed["L07"][1] == {"exists": False, "weak": False, "detail": "gone"}
    assert parsed["L05"][0] == {
        "exists": None,
        "weak": None,
        "detail": "getcap not installed",
    }
    assert set(parsed) == {"L07", "L05"}


def test_plant_results_line_up_with_the_artefacts(linux_plants):
    l07 = next(p for p in linux_plants if p["id"] == "L07")
    parsed = rp.parse_probe_output("R\tL07\t0\t1\t0\tcommented\n")
    assert rp.plant_results(l07, parsed) == [
        {"exists": True, "weak": False, "detail": "commented"},
        None,
    ]
    unknown = rp.parse_probe_output("R\tL07\t0\t?\t?\tx\nR\tL07\t1\t0\t0\tgone\n")
    assert rp.plant_results(l07, unknown)[0] is None
    assert rm.plant_state(rp.plant_results(l07, unknown)) == "unknown"


def test_the_rendered_windows_probe_has_every_check():
    plants = [
        p for p in rm.load_inventory()["plants"] if p["set"] in ("windows", "adcs")
    ]
    script = rp.render_windows_probe(plants)
    assert "$RangeMapChecks = @'\n" in script and script.rstrip().endswith(
        "Invoke-RangeMapProbe -Checks $RangeMapChecks"
    )
    assert all(line in script for line in rp.check_lines(plants))


def test_the_windows_probe_runs_its_checks_on_a_lowest_priority_thread():
    """In a heartbeat session's runspace or over Run Command alike, and never failing the probe."""
    script = rp.render_windows_probe([])
    lines = script.splitlines()
    low = lines.index(rp.WINDOWS_LOW_PRIORITY)
    assert lines[low + 1] == "Invoke-RangeMapProbe -Checks $RangeMapChecks"
    assert (
        rp.WINDOWS_LOW_PRIORITY.startswith("try {")
        and "ThreadPriority]::Lowest" in rp.WINDOWS_LOW_PRIORITY
    )
    assert (
        '"' not in rp.WINDOWS_LOW_PRIORITY and "\\" not in rp.WINDOWS_LOW_PRIORITY
    )  # travels in the heartbeat


def test_the_windows_probe_body_changes_nothing():
    body = rp.WINDOWS_PROBE.read_text()
    for verb in (
        "Set-",
        "Remove-",
        "New-Item",
        "Disable-",
        "Stop-",
        "Unregister-",
        "icacls",
        "sc.exe config",
        "Out-File",
    ):
        assert verb not in body, verb


def test_the_windows_probe_looks_for_templates_in_the_configuration_partition():
    # found on the live dc2022: a plain Get-ADObject -Filter searches the domain partition only,
    # so every certificate template read as gone
    body = rp.WINDOWS_PROBE.read_text()
    assert (
        "Get-ADObject -SearchBase $templates" in body
        and "CN=Certificate Templates" in body
    )


def test_the_windows_probe_reads_acls_with_get_acl_path():
    # found on the live win2022/dc2022: Windows PowerShell 5.1's Get-Acl -LiteralPath cannot find a
    # registry key (HKLM:\...) that exists, so W05 read unknown
    code = [
        line
        for line in rp.WINDOWS_PROBE.read_text().splitlines()
        if not line.lstrip().startswith("#")
    ]
    assert any("(Get-Acl -Path $Path).Sddl" in line for line in code)
    assert not any("Get-Acl -LiteralPath" in line for line in code)


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh not installed")
def test_the_windows_probe_runs_its_checks_and_answers_each(tmp_path):
    there = tmp_path / "there.exe"
    there.write_text("x")
    plants = [{"id": "W01", "set": "windows", "title": "t", "artefacts": [
        {"kind": "file", "path": str(there)}, {"kind": "file", "path": str(tmp_path / "gone.exe")},
        {"kind": "path_entry", "entry": "C:\\LabPath"}]}]  # fmt: skip
    script = rp.render_windows_probe(plants).replace(
        "'@\n", "X9\t0\tteleport\tx\n'@\n"
    )  # plus a kind it does not know
    path = tmp_path / "probe.ps1"
    path.write_text(script)
    run = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(path)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    parsed = rp.parse_probe_output(run.stdout)
    assert [
        (parsed["W01"][i]["exists"], parsed["W01"][i]["weak"]) for i in range(3)
    ] == [(True, True), (False, False), (False, False)], run.stderr
    assert parsed["X9"][0] == {
        "exists": None,
        "weak": None,
        "detail": "unknown kind teleport",
    }


@pytest.mark.parametrize(
    ("artefact", "label"),
    [
        ({"kind": "mode", "path": "/usr/bin/find", "bits": "4000"}, "/usr/bin/find"),
        ({"kind": "unit", "name": "ipp-diag.socket"}, "ipp-diag.socket"),
        ({"kind": "pkgold", "package": "curl"}, "curl"),
        (
            {"kind": "regvalue", "key": "HKLM:\\Run", "name": "LabUpd"},
            "HKLM:\\Run\\LabUpd",
        ),
        (
            {"kind": "wmi", "class": "__EventFilter", "name": "LabFilter"},
            "__EventFilter LabFilter",
        ),
        (
            {"kind": "adcs_ace", "template": "Machine", "right": "writedacl"},
            "template Machine (writedacl)",
        ),
        ({"kind": "path_entry", "entry": "C:\\LabPath"}, "C:\\LabPath"),
    ],
)
def test_artefact_label(artefact, label):
    assert rp.artefact_label(artefact) == label


def test_a_box_cannot_crash_the_parser_or_send_long_evidence():
    text = (
        "R\tL01\t²\t1\t1\tsuperscript index\nR\tL01\t0\t1\t1\t"
        + "e" * 5000
        + "\nR\tL02\t99999\t1\t1\tx"
    )
    parsed = rp.parse_probe_output(text)
    assert (
        list(parsed) == ["L01"] and len(parsed["L01"][0]["detail"]) == rp.EVIDENCE_LEN
    )
