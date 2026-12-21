"""Range map collectors: parsing docker/EC2/SSM answers and the commands they run (no real calls)."""

import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

from range_tools import rangemap_collect as rc

INSPECT = {
    "Id": "0123456789abcdef",
    "State": {"Running": True, "StartedAt": "2026-12-06T22:41:07.123456789Z"},
    "NetworkSettings": {"Networks": {"crowdsentinel-posture": {"IPAddress": "172.22.0.2"}},
                        "Ports": {"22/tcp": [{"HostIp": "127.0.0.1", "HostPort": "2324"}], "80/tcp": None}},
}  # fmt: skip


def _instance(
    iid, role, state="running", ip="10.20.1.5", launched="2026-12-06T20:00:00+00:00"
):
    return {"InstanceId": iid, "State": {"Name": state}, "PrivateIpAddress": ip, "LaunchTime": launched,
            "Tags": [{"Key": "Project", "Value": "crowdsentinel-range"}, {"Key": "Role", "Value": role}]}  # fmt: skip


def test_parse_docker_inspect():
    obs = rc.parse_docker_inspect(INSPECT, now=50.0)
    assert obs["running"] and obs["agent_online"] and obs["checked_at"] == 50.0
    assert (obs["ip"], obs["address"], obs["instance_id"]) == (
        "172.22.0.2",
        "127.0.0.1:2324",
        "0123456789ab",
    )
    started = datetime(2026, 12, 6, 22, 41, 7, 123456, tzinfo=timezone.utc).timestamp()
    assert obs["launched_at"] == pytest.approx(started)  # nanoseconds and Z parsed
    stopped = rc.parse_docker_inspect(
        {**INSPECT, "State": {"Running": False}}, now=50.0
    )
    assert stopped["running"] is False and stopped["checked_at"] is None


def test_docker_observe_reads_the_container_or_reports_it_missing(monkeypatch):
    calls = []
    monkeypatch.setattr(
        rc,
        "run",
        lambda cmd, timeout, stdin=None: calls.append(cmd) or json.dumps([INSPECT]),
    )
    assert rc.docker_observe("box", now=1.0)["ip"] == "172.22.0.2"
    assert calls == [["docker", "inspect", "--type", "container", "box"]]

    def missing(cmd, timeout, stdin=None):
        raise rc.CollectError("docker inspect exited 1: Error: No such container: box")

    monkeypatch.setattr(rc, "run", missing)
    assert rc.docker_observe("box", now=1.0) == {"deployed": False}

    def daemon_down(cmd, timeout, stdin=None):
        raise rc.CollectError(
            "docker inspect exited 1: Cannot connect to the Docker daemon"
        )

    monkeypatch.setattr(rc, "run", daemon_down)
    with pytest.raises(rc.CollectError):  # shown as an error, not as "not deployed"
        rc.docker_observe("box", now=1.0)


def test_parse_ec2_instances_keeps_the_newest_instance_of_each_role():
    found = rc.parse_ec2_instances([
        _instance("i-old", "posture-win2022", launched="2026-12-06T18:00:00+00:00"),
        _instance("i-new", "posture-win2022", launched="2026-12-06T21:00:00+00:00"),
        _instance("i-dc", "posture-dc2022", state="pending", ip=None),
        {**_instance("i-x", "x"), "Tags": []},
    ])  # fmt: skip
    assert set(found) == {"posture-win2022", "posture-dc2022"}
    assert (
        found["posture-win2022"]["instance_id"] == "i-new"
        and found["posture-dc2022"]["ec2_state"] == "pending"
    )


def test_parse_ssm_info():
    assert rc.parse_ssm_info(
        [{"InstanceId": "i-1", "PingStatus": "Online"}, {"InstanceId": "i-2"}]
    ) == {"i-1": "Online", "i-2": ""}


@pytest.mark.parametrize(
    ("ec2_state", "ping", "expect"),
    [
        (None, None, {"deployed": False}),
        ("terminated", None, {"deployed": False}),
        (
            "running",
            "Online",
            {
                "deployed": True,
                "running": True,
                "agent_online": True,
                "checked_at": 9.0,
            },
        ),
        (
            "running",
            "ConnectionLost",
            {
                "deployed": True,
                "running": True,
                "agent_online": False,
                "checked_at": None,
            },
        ),
        ("pending", None, {"deployed": True, "running": None, "agent_online": False}),
        ("stopped", None, {"deployed": True, "running": False}),
    ],
)
def test_aws_observation(ec2_state, ping, expect):
    ec2 = (
        None
        if ec2_state is None
        else {
            "instance_id": "i-1",
            "ec2_state": ec2_state,
            "ip": "10.0.0.9",
            "launched_at": 1.0,
        }
    )
    obs = rc.aws_observation(ec2, ping, now=9.0)
    assert {k: obs[k] for k in expect} == expect
    if obs["deployed"]:
        assert obs["ip"] == "10.0.0.9" and obs["address"] == "10.0.0.9"


def test_aws_discover_asks_for_the_project_s_instances(monkeypatch):
    calls = []

    def fake(cmd, timeout, stdin=None):
        calls.append(cmd)
        return json.dumps(
            [_instance("i-1", "posture-win2022")]
            if "ec2" in cmd
            else [{"InstanceId": "i-1", "PingStatus": "Online"}]
        )

    monkeypatch.setattr(rc, "run", fake)
    ec2, pings = rc.aws_discover("eu-west-2")
    assert ec2["posture-win2022"]["instance_id"] == "i-1" and pings == {"i-1": "Online"}
    assert (
        calls[0][:3] == ["aws", "--region", "eu-west-2"]
        and "Name=tag:Project,Values=crowdsentinel-range" in calls[0]
    )


def test_run_raises_collect_error_with_a_short_reason():
    assert rc.run(["sh", "-c", "printf ok"], timeout=5) == "ok"
    with pytest.raises(rc.CollectError, match="exited 3: boom"):
        rc.run(["sh", "-c", "echo boom >&2; exit 3"], timeout=5)
    with pytest.raises(rc.CollectError, match="FileNotFoundError"):
        rc.run(["/nonexistent-range-map-tool", "x"], timeout=5)
    with pytest.raises(rc.CollectError, match="TimeoutExpired"):
        rc.run(["sleep", "5"], timeout=0.2)


def test_probe_docker_sends_the_script_on_stdin_at_the_lowest_priority(monkeypatch):
    seen = {}
    monkeypatch.setattr(
        rc,
        "run",
        lambda cmd, timeout, stdin=None: (
            seen.update(cmd=cmd, stdin=stdin) or "R\tL01\t0\t1\t1\tx\n"
        ),
    )
    assert rc.probe_docker("box", "SCRIPT") == "R\tL01\t0\t1\t1\tx\n"
    assert seen["stdin"] == "SCRIPT"
    assert seen["cmd"] == [
        "docker",
        "exec",
        "-i",
        "box",
        "sh",
        "-c",
        rc.LOW_PRIORITY_BASH,
    ]


# what bash reads on stdin: its own niceness, and its disk priority class when ionice is there
PRIORITY_REPORT = 'read -r -a s < /proc/$$/stat; echo "nice=${s[18]} io=$(ionice -p $$ 2>/dev/null)"\n'


@pytest.mark.skipif(not Path("/proc/self/stat").exists(), reason="needs Linux /proc")
@pytest.mark.parametrize(
    "box, report",
    [
        ({"nice": "real", "ionice": "real"}, "nice=19 io=idle"),
        (
            {"nice": "real", "ionice": "exit 1"},
            "nice=19 io=",
        ),  # busybox: no -t, not used
        ({"ionice": "real"}, "nice=0 io=idle"),  # no nice: ionice still used
        ({"nice": "exit 1", "ionice": "real"}, "nice=0 io=idle"),  # a nice that fails
        ({}, "nice=0 io="),  # neither: bash runs all the same
    ],
)
def test_low_priority_bash_runs_the_probe_as_low_as_the_box_allows(
    tmp_path, box, report
):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("bash", "true"):  # every box has these
        (bin_dir / name).symlink_to(shutil.which(name))
    for name, how in box.items():
        if how == "real":
            (bin_dir / name).symlink_to(shutil.which(name))
        else:
            (bin_dir / name).write_text(f"#!/bin/sh\n{how}\n")
            (bin_dir / name).chmod(0o755)
    done = subprocess.run(["/bin/sh", "-c", rc.LOW_PRIORITY_BASH], input=PRIORITY_REPORT, text=True,
                          capture_output=True, env={"PATH": str(bin_dir)}, timeout=30)  # fmt: skip
    assert done.stdout.strip() == report, done.stderr


def test_ssm_command_runs_linux_at_low_priority_in_bash_and_sends_windows_as_is():
    doc, params = rc.ssm_command("linux", "echo hi")
    assert doc == "AWS-RunShellScript" and json.loads(params)["commands"][0].startswith(
        f"sh -c '{rc.LOW_PRIORITY_BASH}' <<'RANGEMAP_PROBE_EOF'\necho hi"
    )
    assert "'" not in rc.LOW_PRIORITY_BASH  # it travels in single quotes
    doc, params = rc.ssm_command("windows", "Write-Output hi")
    assert doc == "AWS-RunPowerShellScript" and json.loads(params)["commands"] == [
        "Write-Output hi"
    ]


def test_probe_ssm_waits_for_the_command_and_returns_its_output(monkeypatch):
    answers = iter(
        [
            json.dumps(["InProgress", ""]),
            json.dumps(["Success", "R\tW01\t0\t1\t1\tthere\n"]),
        ]
    )

    def fake(cmd, timeout, stdin=None):
        return "cmd-1\n" if "send-command" in cmd else next(answers)

    monkeypatch.setattr(rc, "run", fake)
    monkeypatch.setattr(rc.time, "sleep", lambda s: None)
    assert (
        rc.probe_ssm("eu-west-2", "i-1", "windows", "S") == "R\tW01\t0\t1\t1\tthere\n"
    )

    monkeypatch.setattr(
        rc,
        "run",
        lambda cmd, timeout, stdin=None: (
            "cmd-2" if "send-command" in cmd else json.dumps(["Failed", "boom"])
        ),
    )
    with pytest.raises(rc.CollectError, match="Failed"):
        rc.probe_ssm(None, "i-1", "linux", "S")
