"""Tier-2: the range map's heartbeat session, run for real against throwaway Ubuntu containers.

The real Watcher opens `docker exec -i` with provisioning/rangemap/watch.sh, reads its heartbeats and
its plant check, follows the box's ready file, and leaves nothing running in the box when it stops.
The plant check runs by time, at the lowest priority, in the background (heartbeats keep coming),
is stopped with what it started when it runs too long, and waits while the box is busy, never
longer than its limit. Every test runs on Ubuntu 24.04, 22.04 and 20.04 (bash 5.2, 5.1, 5.0): the
heartbeat's timed read must carry on while the background check ends.
"""

from __future__ import annotations

import shutil
import subprocess
import threading
import time
import uuid

import pytest

from range_tools import rangemap as rm
from range_tools import rangemap_collect as rc
from range_tools import rangemap_probe as rp
from range_tools import rangemap_watch as rw

pytestmark = pytest.mark.integration

IMAGES = ["ubuntu:24.04", "ubuntu:22.04", "ubuntu:20.04"]
LOAD = "/tmp/rm-load"  # a stand-in for /proc/loadavg the tests write
# stand-in plant checks (bash, run by the heartbeat as its check would be)
NICE_PROBE = r"""read -r -a rm_stat </proc/$$/stat
printf 'R\tL06\t0\t1\t1\tnice=%s io=%s\n' "${rm_stat[18]}" "$(ionice -p $$ 2>&1)"
"""
SLOW_PROBE = r"""sleep 9
printf 'R\tL06\t0\t1\t1\tslow\n'
"""
HEARTBEAT = "[R]ange map heartbeat"  # in the heartbeat's command line (it holds the whole script)
CHECK = "^[b]ash -s $"  # the plant check itself: nothing but bash reading stdin
SLEEP = "^[s]leep 9 $"  # what the slow check started


def _docker(*args: str) -> str:
    return subprocess.run(
        ["docker", *args], capture_output=True, text=True, check=True, timeout=60
    ).stdout


def _wait(predicate, seconds: float = 20.0):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.25)
    return predicate()


@pytest.fixture(params=IMAGES)
def container(request):
    if (
        shutil.which("docker") is None
        or subprocess.run(["docker", "info"], capture_output=True).returncode
    ):
        pytest.skip("docker is not available")
    name = f"rangemap-watch-{uuid.uuid4().hex[:8]}"
    _docker("run", "-d", "--rm", "--name", name, request.param, "sleep", "600")
    try:
        yield name
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


def _plants() -> list[dict]:
    return [p for p in rm.load_inventory()["plants"] if p["id"] in ("L06", "L07")]


def _procs(container: str, pattern: str) -> int:
    """Processes in the container whose command line (arguments joined by spaces) matches the
    extended regex `pattern` (read from /proc: no ps needed). Each pattern brackets a character,
    so the counting command, which holds the pattern, never matches it."""
    count = 'n=0; for f in /proc/[0-9]*/cmdline; do tr "\\0" " " <"$f" 2>/dev/null | grep -qE -- "$1" && n=$((n+1)); done; echo "$n"'
    return int(_docker("exec", container, "sh", "-c", count, "count", pattern).strip())


def _set_load(container: str, one_minute: str) -> None:
    _docker(
        "exec",
        container,
        "sh",
        "-c",
        f'printf "%s 0.00 0.00 1/1 1\\n" "$1" > {LOAD}',
        "load",
        one_minute,
    )


def _session(container: str, timing: dict, probe: str | None = None):
    """The box's heartbeat session as the map opens it, with these timings and, when given, a
    stand-in for the plant check. Returns the session and its (time, kind, value) lines."""
    plants = _plants()
    box = {"id": "t", "os": "linux", "zone": "local", "docker": container}
    argv = rw.watch_argv(box, {"instance_id": "c"}, plants, None, timing=timing)
    if probe is not None:
        real = rp.render_linux_probe(plants)
        assert any(real in arg for arg in argv)
        argv = [arg.replace(real, probe) for arg in argv]
    lines, lock = [], threading.Lock()

    def handler(box_id, kind, value):
        with lock:
            lines.append((time.monotonic(), kind, value))

    return rw.Session("t", argv, handler), lines


def _of(lines: list, kind: str) -> list[tuple[float, str | None]]:
    return [(at, value) for at, k, value in list(lines) if k == kind]


def _gaps(times: list[float]) -> list[float]:
    return [b - a for a, b in zip(times, times[1:])]


def _notes(lines: list) -> list[str | None]:
    return [value for _, value in _of(lines, "note")]


def test_a_heartbeat_session_follows_the_box_and_leaves_nothing_behind(container):
    plants = _plants()
    box = {"id": "t", "os": "linux", "zone": "local", "docker": container}
    probes = []
    watcher = rw.Watcher()
    watcher.on_probe = lambda box_id, output, at: probes.append(output)
    watcher.sync({"t": rw.watch_argv(box, {"instance_id": "c"}, plants, None)})
    try:
        assert _wait(lambda: (watcher.state("t") or {}).get("status") == "setup")
        _docker(
            "exec",
            container,
            "sh",
            "-c",
            "mkdir -p /var/lib/posture-target && touch /var/lib/posture-target/ready",
        )
        assert _wait(lambda: watcher.state("t")["status"] == "ready", 6)
        assert _wait(lambda: any(probes), 15)
        parsed = rp.parse_probe_output(next(p for p in probes if p))
        assert set(parsed) == {"L06", "L07"}  # every artefact answered, as root
        _docker(
            "exec",
            container,
            "sh",
            "-c",
            "echo 'bootstrap.sh line 9: exit 1' > /var/lib/posture-target/error.txt",
        )
        assert _wait(lambda: watcher.state("t")["status"] == "failed", 6)
        assert watcher.state("t")["detail"] == "bootstrap.sh line 9: exit 1"
        assert watcher.state("t")["beats"] >= 3
    finally:
        watcher.close()
    assert _wait(lambda: _procs(container, HEARTBEAT) == 0, 10)


def test_plant_checks_are_spaced_by_time_and_run_at_the_lowest_priority(container):
    session, lines = _session(container, {"probe_seconds": 4}, NICE_PROBE)
    try:
        assert _wait(lambda: len(_of(lines, "probe")) >= 3, 25)
    finally:
        session.stop()
    probes = _of(lines, "probe")
    first = next(value for _, value in probes if value)
    assert "nice=19" in first and "io=idle" in first, first
    assert all(3.0 <= gap <= 7.0 for gap in _gaps([at for at, _ in probes])), probes
    assert (
        max(_gaps([at for at, _ in _of(lines, "beat")])) < 3.5
    )  # still a beat every 2 s


def test_heartbeats_keep_their_rhythm_while_a_slow_plant_check_runs(container):
    session, lines = _session(container, {"probe_seconds": 60}, SLOW_PROBE)
    try:
        assert _wait(lambda: _of(lines, "probe"), 20)
    finally:
        session.stop()
    beats = [at for at, _ in _of(lines, "beat")]
    assert len(beats) >= 5 and max(_gaps(beats)) < 3.5, _gaps(beats)
    assert "slow" in (_of(lines, "probe")[0][1] or "")


def test_a_check_running_too_long_is_stopped_with_what_it_started_and_answers_nothing(
    container,
):
    session, lines = _session(
        container, {"probe_seconds": 60, "check_max": 3}, SLOW_PROBE
    )
    try:
        assert _wait(lambda: _procs(container, SLEEP) == 1, 10)  # under way
        assert _wait(
            lambda: _procs(container, SLEEP) == 0 and _procs(container, CHECK) == 0, 8
        )
        beats = len(_of(lines, "beat"))
        assert _wait(
            lambda: len(_of(lines, "beat")) >= beats + 3, 10
        )  # the heartbeat carries on
    finally:
        session.stop()
    assert not _of(lines, "probe")


def test_a_session_that_ends_mid_check_stops_its_check(container):
    session, lines = _session(container, {"probe_seconds": 60}, SLOW_PROBE)
    try:
        assert _wait(lambda: len(_of(lines, "beat")) >= 2, 10)
        assert _wait(lambda: _procs(container, SLEEP) == 1, 5)  # the check is under way
    finally:
        session.stop()
    assert _wait(lambda: _procs(container, HEARTBEAT) == 0, 10)
    assert _wait(
        lambda: _procs(container, CHECK) == 0 and _procs(container, SLEEP) == 0, 5
    )
    assert not _of(lines, "probe")


# the heartbeat loop itself: a process with the heartbeat's command line whose parent has another
# (the check's subshell is a fork of the loop, so it has the same command line)
SIGNAL_LOOP = r"""
holds() { tr "\0" " " <"/proc/$1/cmdline" 2>/dev/null | grep -qE -- "$2"; }
for d in /proc/[0-9]*; do
  p=${d#/proc/}
  holds "$p" "$2" || continue
  read -r _ _ _ pp _ <"$d/stat"
  holds "$pp" "$2" || kill "-$1" "$p"
done
true
"""


@pytest.mark.parametrize("signal_name", ["HUP", "TERM"])
def test_a_heartbeat_hung_up_mid_check_stops_its_check(container, signal_name):
    """The loop is signalled (an SSM session that ends): the check under way goes with it."""
    session, lines = _session(container, {"probe_seconds": 60}, SLOW_PROBE)
    try:
        assert _wait(
            lambda: _procs(container, SLEEP) == 1, 10
        )  # the check is under way
        _docker(
            "exec", container, "sh", "-c", SIGNAL_LOOP, "signal", signal_name, HEARTBEAT
        )
        assert _wait(lambda: _procs(container, HEARTBEAT) == 0, 5)
        assert _wait(
            lambda: _procs(container, CHECK) == 0 and _procs(container, SLEEP) == 0, 5
        )
    finally:
        session.stop()


def test_a_busy_box_defers_its_plant_check_once_and_resumes_when_the_load_drops(
    container,
):
    _set_load(container, "0.10")
    session, lines = _session(
        container,
        {"probe_seconds": 2, "busy_max": 300, "load_every": 1, "loadavg": LOAD},
    )
    try:
        assert _wait(lambda: _of(lines, "probe"), 10)
        _set_load(container, "999.00")
        assert _wait(lambda: _of(lines, "note"), 8)
        busy_at = _of(lines, "note")[0][0]
        time.sleep(7)
        assert _notes(lines) == [rw.BUSY_NOTE]
        assert not [
            at for at, _ in _of(lines, "probe") if at > busy_at + 3.0
        ]  # no check while busy
        assert (
            max(_gaps([at for at, _ in _of(lines, "beat")])) < 3.5
        )  # the heartbeat carries on
        _set_load(container, "0.10")
        assert _wait(lambda: len(_of(lines, "note")) == 2, 8)
        resumed_at = _of(lines, "note")[1][0]
        assert _wait(
            lambda: [at for at, _ in _of(lines, "probe") if at > resumed_at], 8
        )
    finally:
        session.stop()
    assert _notes(lines) == [rw.BUSY_NOTE, rw.RESUMED_NOTE]


def test_under_sustained_load_a_check_runs_once_per_limit_and_stays_deferred(container):
    _set_load(container, "0.10")
    session, lines = _session(
        container, {"probe_seconds": 2, "busy_max": 6, "load_every": 1, "loadavg": LOAD}
    )
    try:
        assert _wait(lambda: _of(lines, "probe"), 10)
        _set_load(container, "999.00")
        assert _wait(lambda: len(_of(lines, "probe")) >= 4, 30)
    finally:
        session.stop()
    assert _notes(lines) == [
        rw.BUSY_NOTE
    ]  # said once: no resumed/deferred pair per forced check
    busy_from = _of(lines, "note")[0][0]
    while_busy = [at for at, _ in _of(lines, "probe") if at > busy_from]
    assert all(4.5 <= gap <= 9.0 for gap in _gaps(while_busy)), (
        while_busy
    )  # once per limit


def test_on_a_box_busy_from_the_start_the_first_check_runs_at_once_and_says_so(
    container,
):
    _set_load(container, "999.00")
    session, lines = _session(
        container,
        {"probe_seconds": 2, "busy_max": 300, "load_every": 1, "loadavg": LOAD},
    )
    try:
        assert _wait(lambda: _of(lines, "probe"), 10)
        time.sleep(5)
    finally:
        session.stop()
    assert _notes(lines) == [rw.BUSY_NOTE]
    assert len(_of(lines, "probe")) == 1  # the first check only, then it waits


def test_the_map_s_own_plant_check_runs_at_the_lowest_priority(container):
    out = rc.probe_docker(container, NICE_PROBE)
    assert "nice=19" in out and "io=idle" in out, out
