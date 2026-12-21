"""Range map collectors: what each box is doing right now, and its probe's answers.

The local posture box is read with `docker inspect` and probed with `docker exec`; AWS boxes are
found by their Project and Role tags (`aws ec2 describe-instances`), their agent health comes from
`aws ssm describe-instance-information`, and they are probed with SSM Run Command, as range.sh does.
Every call is read-only, takes a fixed argument list (no shell) and has a timeout.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from datetime import datetime

PROJECT = "crowdsentinel-range"
LIVE_STATES = "pending,running,stopping,stopped"
SSM_DOCUMENTS = {"linux": "AWS-RunShellScript", "windows": "AWS-RunPowerShellScript"}
PROBE_TIMEOUT = 90.0
# sh that runs bash reading the probe on stdin at the lowest CPU priority where nice works, and idle
# disk priority where the box's ionice takes these options (busybox's has no -t), each tried first:
# the same prefix the heartbeat builds for its check (watch.sh); $p is split into words on purpose
LOW_PRIORITY_BASH = (
    'p=""; if nice -n 19 true >/dev/null 2>&1; then p="nice -n 19"; fi; '
    'if ionice -t -c 3 true >/dev/null 2>&1; then p="$p ionice -t -c 3"; fi; exec $p bash -s'
)


class CollectError(RuntimeError):
    """A docker or aws call failed; the message is safe to show."""


def run(cmd: list[str], timeout: float, stdin: str | None = None) -> str:
    """Run one command, return its stdout, raise CollectError (first line of stderr) on failure."""
    try:
        done = subprocess.run(
            cmd,
            input=stdin,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CollectError(f"{cmd[0]} {cmd[1]}: {type(exc).__name__}") from exc
    if done.returncode != 0:
        reason = (done.stderr.strip().splitlines() or ["no error output"])[0][:200]
        raise CollectError(f"{cmd[0]} {cmd[1]} exited {done.returncode}: {reason}")
    return done.stdout


# ── local Docker box ──────────────────────────────────────────────────────────────────────────
def parse_docker_inspect(data: dict, now: float) -> dict:
    """An observation of a container from `docker inspect` output (one object)."""
    state = data.get("State") or {}
    running = bool(state.get("Running"))
    networks = (data.get("NetworkSettings") or {}).get("Networks") or {}
    ips = [n.get("IPAddress") for n in networks.values() if n.get("IPAddress")]
    ports = (data.get("NetworkSettings") or {}).get("Ports") or {}
    forwards = [
        f"{b['HostIp']}:{b['HostPort']}"
        for binds in ports.values()
        if binds
        for b in binds
    ]
    return {
        "deployed": True,
        "running": running,
        "agent_online": running,
        "checked_at": now if running else None,
        "instance_id": (data.get("Id") or "")[:12],
        "ip": ips[0] if ips else None,
        "address": forwards[0] if forwards else None,
        "launched_at": _epoch(state.get("StartedAt")),
    }


def docker_observe(name: str, now: float) -> dict:
    """The local container's observation; not deployed when there is no such container."""
    try:
        out = run(["docker", "inspect", "--type", "container", name], timeout=15)
    except CollectError as exc:
        if "No such" in str(
            exc
        ):  # anything else (docker not running) is an error, shown as such
            return {"deployed": False}
        raise
    return parse_docker_inspect(json.loads(out)[0], now)


# ── AWS boxes ─────────────────────────────────────────────────────────────────────────────────
def parse_ec2_instances(instances: list[dict]) -> dict[str, dict]:
    """By Role tag: the newest instance of each role (id, state, private IP, launch time)."""
    by_role: dict[str, dict] = {}
    for inst in instances:
        tags = {t["Key"]: t["Value"] for t in inst.get("Tags") or []}
        role = tags.get("Role")
        launched = _epoch(inst.get("LaunchTime"))
        if not role or (
            role in by_role and (by_role[role]["launched_at"] or 0) > (launched or 0)
        ):
            continue
        by_role = {**by_role, role: {"instance_id": inst["InstanceId"], "ec2_state": inst["State"]["Name"],
                                     "ip": inst.get("PrivateIpAddress"), "launched_at": launched}}  # fmt: skip
    return by_role


def parse_ssm_info(items: list[dict]) -> dict[str, str]:
    """Instance id -> SSM agent ping status (Online, ConnectionLost, Inactive)."""
    return {i["InstanceId"]: i.get("PingStatus", "") for i in items}


def aws_observation(ec2: dict | None, ping: str | None, now: float) -> dict:
    """One box's observation from its EC2 instance (None: none found) and its agent's ping."""
    if ec2 is None or ec2["ec2_state"] in ("terminated", "shutting-down"):
        return {"deployed": False}
    running = ec2["ec2_state"] == "running"
    online = ping == "Online"
    return {
        "deployed": True,
        "running": running if ec2["ec2_state"] != "pending" else None,
        "ec2_state": ec2["ec2_state"],
        "agent_online": online,
        "checked_at": now if running and online else None,
        "instance_id": ec2["instance_id"],
        "ip": ec2["ip"],
        "address": ec2["ip"],
        "launched_at": ec2["launched_at"],
    }


def aws_discover(region: str | None) -> tuple[dict[str, dict], dict[str, str]]:
    """EC2 instances by Role tag, and SSM ping status by instance id, for the project's boxes."""
    base = ["aws", *(["--region", region] if region else []), "--output", "json"]
    instances = json.loads(run([*base, "ec2", "describe-instances", "--filters",
                                f"Name=tag:Project,Values={PROJECT}", f"Name=instance-state-name,Values={LIVE_STATES}",
                                "--query", "Reservations[].Instances[]"], timeout=30))  # fmt: skip
    info = json.loads(run([*base, "ssm", "describe-instance-information", "--filters",
                           f"Key=tag:Project,Values={PROJECT}", "--query", "InstanceInformationList[]"], timeout=30))  # fmt: skip
    return parse_ec2_instances(instances or []), parse_ssm_info(info or [])


# ── probes ────────────────────────────────────────────────────────────────────────────────────
def probe_docker(name: str, script: str) -> str:
    """Run a rendered Linux probe in the local container (bash on stdin, at the lowest priority, as
    the heartbeat runs its check), return its output."""
    return run(
        ["docker", "exec", "-i", name, "sh", "-c", LOW_PRIORITY_BASH],
        timeout=60,
        stdin=script,
    )


def ssm_command(os_name: str, script: str) -> tuple[str, str]:
    """The SSM document and the --parameters JSON that run a rendered probe on an AWS box (at the
    lowest priority: Linux through LOW_PRIORITY_BASH, Windows on the probe's own lowest-priority
    thread, see rangemap_probe)."""
    if (
        os_name == "linux"
    ):  # AWS-RunShellScript runs sh: hand the bash script over on stdin
        script = f"sh -c '{LOW_PRIORITY_BASH}' <<'RANGEMAP_PROBE_EOF'\n{script}\nRANGEMAP_PROBE_EOF"
    return SSM_DOCUMENTS[os_name], json.dumps(
        {"commands": [script], "executionTimeout": ["120"]}
    )


def probe_ssm(region: str | None, instance_id: str, os_name: str, script: str) -> str:
    """Run a rendered probe over SSM Run Command and wait for its output."""
    base = ["aws", *(["--region", region] if region else []), "--output", "text"]
    document, params = ssm_command(os_name, script)
    command_id = run([*base, "ssm", "send-command", "--instance-ids", instance_id, "--document-name", document,
                      "--parameters", params, "--query", "Command.CommandId"], timeout=30).strip()  # fmt: skip
    deadline = time.monotonic() + PROBE_TIMEOUT
    while time.monotonic() < deadline:
        time.sleep(2)
        try:
            out = run([*base[:-1], "json", "ssm", "get-command-invocation", "--command-id", command_id,
                       "--instance-id", instance_id, "--query", "[Status,StandardOutputContent]"], timeout=30)  # fmt: skip
        except CollectError:
            continue  # the invocation is not registered yet
        status, output = json.loads(out)
        if status in ("Success", "Failed", "Cancelled", "TimedOut"):
            if status != "Success" and "\nR\t" not in f"\n{output}":
                raise CollectError(f"probe on {instance_id}: {status}")
            return output
    raise CollectError(f"probe on {instance_id}: no answer in {PROBE_TIMEOUT:.0f} s")


def _epoch(stamp: str | None) -> float | None:
    if not stamp or stamp.startswith("0001-"):
        return None
    try:  # Docker gives nanoseconds and a Z; fromisoformat (3.10) wants at most microseconds
        return datetime.fromisoformat(
            re.sub(r"(\.\d{6})\d+", r"\1", stamp.replace("Z", "+00:00"))
        ).timestamp()
    except ValueError:
        return None
