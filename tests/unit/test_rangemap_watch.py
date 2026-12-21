"""Range map heartbeats: the scripts sent to a box, the commands that open a session, one real
session (a local command standing in for docker exec or SSM), and the watcher's reconnect rules."""

from __future__ import annotations

import json
import re
import shlex
import shutil
import subprocess
import sys
import time

import pytest

from range_tools import rangemap as rm
from range_tools import rangemap_probe as rp
from range_tools import rangemap_watch as rw


def _box(box_id):
    return next(b for b in rm.load_inventory()["boxes"] if b["id"] == box_id)


def _plants(box_id):
    return rm.plants_for_box(rm.load_inventory(), _box(box_id))


# ── scripts and commands ──────────────────────────────────────────────────────────────────────
def test_the_unix_watch_gets_its_ready_dir_its_probe_and_how_it_pauses():
    plants = _plants("ubuntu2204")
    script = rw.render_unix_watch("/var/lib/posture-target", plants, stdin=False)
    assert "RM_DIR='/var/lib/posture-target'" in script and "RM_HAS_PROBE='1'" in script
    assert "RM_STDIN='0'" in script and rp.render_linux_probe(plants) in script
    assert "RANGEMAP_PROBE_EOF" not in rp.render_linux_probe(
        plants
    )  # cannot end the here-document early
    code = [line for line in script.splitlines() if not line.lstrip().startswith("#")]
    assert not any("__RANGEMAP_" in line for line in code)
    plain = rw.render_unix_watch("/var/lib/crowdsentinel-range", [], stdin=True)
    assert (
        "RM_HAS_PROBE='0'" in plain
        and "RM_STDIN='1'" in plain
        and "rangemap_probe <<" not in plain
    )


def test_the_unix_watch_checks_its_plants_by_time_and_reads_the_load_from_proc():
    script = rw.render_unix_watch(
        "/var/lib/posture-target", _plants("ubuntu2204"), stdin=False
    )
    assert (rw.PROBE_SECONDS, rw.CHECK_MAX, rw.BUSY_MAX, rw.LOAD_EVERY, rw.LOADAVG) == (
        60,
        300,
        600,
        10,
        "/proc/loadavg",
    )
    assert f"RM_PROBE_SECONDS='{rw.PROBE_SECONDS}'" in script
    assert f"RM_CHECK_MAX='{rw.CHECK_MAX}'" in script
    assert f"RM_BUSY_MAX='{rw.BUSY_MAX}'" in script
    assert f"RM_LOAD_EVERY='{rw.LOAD_EVERY}'" in script
    assert f"RM_LOADAVG='{rw.LOADAVG}'" in script
    assert "RM_PROBE_EVERY" not in script  # no longer counted in heartbeats
    # the notes the map recognises, word for word
    assert f"RMNOTE\\t{rw.BUSY_NOTE}\\n" in script
    assert f"RMNOTE\\t{rw.RESUMED_NOTE}\\n" in script


def test_tests_can_shorten_the_unix_watch_s_timing_and_point_it_at_another_load_file():
    timing = {"probe_seconds": 3, "check_max": 4, "busy_max": 9, "load_every": 1,
              "loadavg": "/tmp/rm-load"}  # fmt: skip
    script = rw.render_unix_watch("/x", [], stdin=True, timing=timing)
    assert "RM_PROBE_SECONDS='3'" in script and "RM_BUSY_MAX='9'" in script
    assert "RM_CHECK_MAX='4'" in script and "RM_LOAD_EVERY='1'" in script
    assert "RM_LOADAVG='/tmp/rm-load'" in script


@pytest.mark.parametrize(
    "timing",
    [
        {"probe_seconds": 0},
        {"busy_max": -1},
        {"check_max": 0},
        {"load_every": "10"},
        {"probe_seconds": True},
        {"probe_seconds": "6; reboot"},
        {"loadavg": "/tmp/x'y"},
        {"loadavg": "relative/path"},
        {"beat": 1},
    ],
)
def test_a_timing_that_could_break_the_unix_watch_is_refused(timing):
    with pytest.raises(ValueError):
        rw.render_unix_watch("/x", [], stdin=True, timing=timing)


def _watch_function(name: str) -> str:
    """One function of watch.sh, as written (its body ends at a closing brace in column 0)."""
    text = (rw.WATCH_DIR / "watch.sh").read_text(encoding="utf-8")
    found = re.search(rf"^{name}\(\) {{.*?^}}\n", text, re.S | re.M)
    assert found, name
    return found.group(0)


def _run_bash(script: str, bin_dir) -> str:
    """bash running `script` with only `bin_dir` on its PATH (stand-ins for the box's commands)."""
    done = subprocess.run([shutil.which("bash"), "-c", script], env={"PATH": str(bin_dir)},
                          capture_output=True, text=True, timeout=30)  # fmt: skip
    return done.stdout


def _stand_ins(tmp_path, commands: dict[str, str]):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in commands.items():
        path = bin_dir / name
        path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        path.chmod(0o755)
    return bin_dir


@pytest.mark.parametrize(
    "commands, cpus",
    [
        ({"getconf": "echo 8"}, "8"),
        (
            {"getconf": "exit 1", "nproc": "echo 3"},
            "3",
        ),  # Linux, getconf with no answer
        (
            {"getconf": "exit 1", "nproc": "exit 1"},
            "1",
        ),  # cannot tell
        ({"getconf": "echo 0"}, "1"),
    ],
)
def test_the_heartbeat_counts_cpus_with_getconf_then_nproc(tmp_path, commands, cpus):
    bin_dir = _stand_ins(tmp_path, commands)
    out = _run_bash(
        _watch_function("rm_cpus") + 'rm_cpus; printf "%s" "$RM_CPUS"', bin_dir
    )
    assert out == cpus


def test_the_heartbeat_reads_the_load_at_most_every_load_every_seconds(tmp_path):
    load = tmp_path / "load"
    bin_dir = _stand_ins(tmp_path, {})
    script = (_watch_function("rm_busy") + f"RM_LOADAVG={load}; RM_LOAD_EVERY=10; RM_CPUS=4\n"
              'check() { RM_NOW=$1; if rm_busy; then printf "busy "; else printf "idle "; fi; }\n'
              f"echo '0.50 0.1 0.1 1/1 1' > {load}; check 100\n"
              f"echo '9.00 0.1 0.1 1/1 1' > {load}; check 105; check 110\n"
              f"echo '1.00 0.1 0.1 1/1 1' > {load}; check 119; check 120\n")  # fmt: skip
    # read at 100, 110 and 120 only: what it read stands in between
    assert _run_bash(script, bin_dir) == "idle idle busy busy idle "


def test_the_windows_watch_checks_its_plants_by_time_on_a_low_priority_thread():
    script = rw.render_windows_watch("posture-target", _plants("win2022"))
    assert f"$RmProbeSeconds = {rw.PROBE_SECONDS}" in script
    code = [line for line in script.splitlines() if not line.lstrip().startswith("#")]
    assert "RmProbeEvery" not in script and not any(
        "__RANGEMAP_" in line for line in code
    )
    assert "[System.Threading.ThreadPriority]::Lowest" in script


@pytest.mark.skipif(not shutil.which("pwsh"), reason="pwsh not installed")
@pytest.mark.parametrize("box_id", ["win2022", None])
def test_the_windows_watch_parses_as_powershell(tmp_path, box_id):
    path = tmp_path / "watch.ps1"
    plants = _plants(box_id) if box_id else []
    path.write_text(rw.render_windows_watch("posture-target", plants), encoding="utf-8")
    check = tmp_path / "check.ps1"
    check.write_text(
        "$errors = $null\n"
        f"[void][System.Management.Automation.Language.Parser]::ParseFile('{path}', [ref]$null, [ref]$errors)\n"
        "$errors | ForEach-Object { $_.Message }\n"
        "exit $errors.Count\n",
        encoding="utf-8",
    )
    run = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File", str(check)],
                         capture_output=True, text=True, timeout=120)  # fmt: skip
    assert run.returncode == 0, run.stdout + run.stderr


def test_the_windows_watch_holds_no_double_quote_or_backslash_and_carries_its_probe_with_tokens():
    plants = _plants("win2022")
    script = rw.render_windows_watch("posture-target", plants)
    assert "Join-Path $env:ProgramData 'posture-target'" in script
    assert (
        '"' not in script and "\\" not in script
    )  # what lets every agent pass it through unchanged
    probe = rp.render_windows_probe(plants)
    carried = (
        probe.replace("\\", rw.BACKSLASH_TOKEN)
        .replace('"', rw.QUOTE_TOKEN)
        .replace("'", "''")
    )
    assert f"$RmProbe = [scriptblock]::Create(('{carried}')" in script
    assert "# __RANGEMAP_PROBE_BLOCK__" not in script
    plain = rw.render_windows_watch("crowdsentinel-range", [])
    assert (
        "[scriptblock]::Create" not in plain and "'crowdsentinel-range'" in plain
    )  # the range box: plain text


def test_the_local_box_session_is_docker_exec_with_stdin_held_open():
    argv = rw.watch_argv(
        _box("local-ubuntu2404"),
        {"instance_id": "c1"},
        _plants("local-ubuntu2404"),
        None,
    )
    assert argv[:4] == ["docker", "exec", "-i", "crowdsentinel-posture-ubuntu2404"]
    assert argv[4:6] == ["sh", "-c"] and argv[7] == "rangemap-watch" and argv[9] == "1"
    assert "RM_STDIN='1'" in argv[8]


def test_an_aws_linux_box_session_is_an_interactive_ssm_session_sh_reads_back_exactly():
    plants = _plants("ubuntu2204")
    argv = rw.watch_argv(
        _box("ubuntu2204"), {"instance_id": "i-0abc"}, plants, "eu-west-2"
    )
    assert argv[:5] == ["aws", "--region", "eu-west-2", "ssm", "start-session"]
    assert argv[argv.index("--target") + 1] == "i-0abc"
    # Linux boxes use an interactive session (lines arrive as printed; a hangup ends the loop)
    assert argv[argv.index("--document-name") + 1] == "AWS-StartInteractiveCommand"
    command = json.loads(argv[argv.index("--parameters") + 1])["command"][0]
    words = shlex.split(command)  # the agent runs it with sh -c: the same POSIX quoting
    assert (
        words[:2] == ["sh", "-c"]
        and words[2] == (rw.WATCH_DIR / "launch.sh").read_text()
    )
    assert (
        words[4] == rw.render_unix_watch("/var/lib/posture-target", plants, stdin=False)
        and words[5] == "1"
    )


def test_a_box_without_plants_runs_the_heartbeat_unprivileged():
    argv = rw.watch_argv(_box("siem-linux"), {"instance_id": "i-1"}, [], None)
    words = shlex.split(json.loads(argv[-1])["command"][0])
    assert (
        "--region" not in argv
        and words[5] == "0"
        and "/var/lib/crowdsentinel-range" in words[4]
    )


def test_an_aws_windows_box_session_runs_powershell_with_the_watch_as_its_command():
    argv = rw.watch_argv(_box("windows"), {"instance_id": "i-2"}, [], "eu-west-2")
    command = json.loads(argv[-1])["command"][0]
    assert argv[argv.index("--document-name") + 1] == "AWS-StartNonInteractiveCommand"
    # without it the agent sends the output only when the command ends (seen on Windows Server 2022)
    assert json.loads(argv[-1])["separateOutputStream"] == ["true"]
    # agents split the command with shlex rules (3.3.4851) or Windows rules (3.3.5700): one pair of
    # double quotes around a script with no double quote and no backslash reads the same both ways
    script = rw.render_windows_watch("crowdsentinel-range", [])
    assert command == f'-NoProfile -NonInteractive -Command "{script}"'
    assert shlex.split(command) == ["-NoProfile", "-NonInteractive", "-Command", script]
    for box_id in ("win2022", "dc2022"):
        big = json.loads(
            rw.watch_argv(_box(box_id), {"instance_id": "i-3"}, _plants(box_id), None)[
                -1
            ]
        )
        assert len(big["command"][0]) < 32767  # the Windows command-line limit


def test_a_probe_holding_a_carrying_token_is_refused(monkeypatch):
    monkeypatch.setattr(
        rw.rp, "render_windows_probe", lambda plants: "Write-Output '~rmB~'"
    )
    with pytest.raises(ValueError):
        rw.render_windows_watch("posture-target", _plants("win2022"))


def test_a_box_the_map_has_no_ready_file_for_gets_no_session():
    assert (
        rw.watch_argv(
            {"id": "x", "os": "linux", "zone": "elsewhere"},
            {"instance_id": "i"},
            [],
            None,
        )
        is None
    )


# ── one real session ──────────────────────────────────────────────────────────────────────────
TALKER = r"""
import sys, time
out = sys.stdout
out.write("\nStarting session with SessionId: op-123\n")
out.write("RMHB\t100\tsetup\n")
out.write("RMNOTE\tnot root here: plants are checked by Run Command\n")
out.write("RMPROBE\t101\nR\tL01\t0\t1\t1\tweak\nR\tL01\t1\t0\t0\tgone\nRMPROBE_END\n")
out.write("RMSAME\t111\n")
out.write("RMHB\t102\tfailed\tinstall.sh failed (exit 1)\n")
out.write("An error occurred (TargetNotConnected) when calling the StartSession operation\n")
out.write("\nExiting session with sessionId: op-123.\n")
out.flush()
"""


def _record():
    events = []
    return events, lambda box, kind, value: events.append((box, kind, value))


def _aws(tmp_path):
    """A stand-in for the AWS client: Python under the name `aws` (only it may name a session)."""
    link = tmp_path / "aws"
    link.symlink_to(sys.executable)
    return str(link)


def test_a_session_hands_over_every_kind_of_line_and_its_end(tmp_path):
    events, handler = _record()
    session = rw.Session("b1", [_aws(tmp_path), "-c", TALKER], handler)
    deadline = time.monotonic() + 10
    while (not events or events[-1][1] != "ended") and time.monotonic() < deadline:
        time.sleep(0.05)
    assert [(k, v) for _, k, v in events] == [
        ("session", "op-123"),
        ("beat", "setup"),
        ("note", "not root here: plants are checked by Run Command"),
        ("probe", "R\tL01\t0\t1\t1\tweak\nR\tL01\t1\t0\t0\tgone"),
        ("probe", None),
        ("beat", "failed\tinstall.sh failed (exit 1)"),
        (
            "message",
            "An error occurred (TargetNotConnected) when calling the StartSession operation",
        ),
        ("ended", "0"),
    ]
    assert not session.alive()


def test_stopping_a_session_ends_its_command_and_what_it_started():
    events, handler = _record()
    session = rw.Session("b1", ["sh", "-c", "sleep 30 & wait"], handler)
    assert session.alive()
    session.stop()
    assert not session.alive() and events[-1][1] == "ended"


# ── the watcher ───────────────────────────────────────────────────────────────────────────────
class FakeSession:
    def __init__(self, box_id, argv, handler):
        self.box_id, self.argv, self.handler, self.running, self.stopped = (
            box_id,
            argv,
            handler,
            True,
            False,
        )

    def alive(self):
        return self.running

    def stop(self):
        self.stopped, self.running = True, False

    def end(self):
        self.running = False
        self.handler(self.box_id, "ended", "1")


def _settle(w):
    """Wait for the watcher's terminate-session calls (they run on their own threads)."""
    for thread in list(w._ending):
        thread.join(timeout=5)


@pytest.fixture
def watcher():
    clock = {"now": 1000.0}
    launched, terminated = [], []

    def launch(box_id, argv, handler):
        session = FakeSession(box_id, argv, handler)
        launched.append(session)
        return session

    w = rw.Watcher(region="eu-west-2", clock=lambda: clock["now"], launch=launch,
                   terminate=lambda region, sid: terminated.append((region, sid)))  # fmt: skip
    return w, clock, launched, terminated


def test_a_heartbeat_records_the_setup_state_and_resets_the_failures(watcher):
    w, clock, launched, _ = watcher
    w.sync({"b": ["cmd"]})
    launched[0].handler("b", "beat", "ready")
    assert w.state("b")["status"] == "ready" and w.state("b")["beat_at"] == 1000.0
    launched[0].handler("b", "beat", "failed\tinstall.sh failed (exit 1)")
    state = w.state("b")
    assert (
        state["status"] == "failed"
        and state["detail"] == "install.sh failed (exit 1)"
        and state["beats"] == 2
    )
    assert w.state("other") is None


def test_a_session_that_never_reported_in_is_retried_after_a_growing_pause(watcher):
    w, clock, launched, _ = watcher
    w.sync({"b": ["cmd"]})
    launched[0].end()
    assert w.state("b")["failures"] == 1
    w.sync({"b": ["cmd"]})
    assert len(launched) == 1  # still pausing
    clock["now"] += rw.RECONNECT_AFTER[0]
    w.sync({"b": ["cmd"]})
    assert len(launched) == 2
    launched[1].end()
    clock["now"] += rw.RECONNECT_AFTER[0]
    w.sync({"b": ["cmd"]})
    assert (
        len(launched) == 2 and w.state("b")["failures"] == 2
    )  # the second pause is longer
    clock["now"] += rw.RECONNECT_AFTER[1]
    w.sync({"b": ["cmd"]})
    assert len(launched) == 3


def test_a_session_that_ended_after_reporting_in_is_opened_again_at_once(watcher):
    w, _, launched, _ = watcher
    w.sync({"b": ["cmd"]})
    launched[0].handler("b", "beat", "ready")
    launched[0].end()  # e.g. the loop's own time limit
    w.sync({"b": ["cmd"]})
    assert len(launched) == 2 and w.state("b")["failures"] == 0
    assert (
        w.state("b")["beat_at"] == 1000.0
    )  # the last heartbeat is kept until the new one


def test_a_new_instance_or_a_box_that_went_away_closes_its_session_and_ends_it_on_aws(
    watcher,
):
    w, _, launched, terminated = watcher
    w.sync({"b": ["cmd", "i-1"], "c": ["cmd"]})
    launched[0].handler("b", "session", "op-1")
    w.sync({"b": ["cmd", "i-2"]})
    _settle(w)
    assert (
        launched[0].stopped
        and launched[1].stopped
        and terminated == [("eu-west-2", "op-1")]
    )
    assert [s.argv for s in launched if s.running] == [["cmd", "i-2"]]


def test_lines_from_a_replaced_session_are_dropped(watcher):
    w, _, launched, _ = watcher
    w.sync({"b": ["cmd", "1"]})
    old = launched[0]
    w.sync({"b": ["cmd", "2"]})
    old.handler("b", "beat", "failed")
    assert w.state("b").get("status") is None


def test_the_session_s_plant_check_counts_while_it_is_fresh_and_reaches_the_map(
    watcher,
):
    w, clock, launched, _ = watcher
    seen = []
    w.on_probe = lambda box, out, at: seen.append((box, out, at))
    w.sync({"b": ["cmd"]})
    assert not w.probing("b", clock["now"])
    launched[0].handler("b", "probe", "R\tL01\t0\t1\t1\tx")
    assert seen == [("b", "R\tL01\t0\t1\t1\tx", 1000.0)] and w.probing(
        "b", clock["now"]
    )
    assert not w.probing("b", clock["now"] + rw.PROBE_FRESH + 1)


def test_a_busy_box_s_held_back_checks_stay_the_session_s_and_its_resuming_too(watcher):
    w, clock, launched, _ = watcher
    w.sync({"b": ["cmd"]})
    launched[0].handler("b", "beat", "ready")
    launched[0].handler("b", "probe", "R\tL01\t0\t1\t1\tx")
    launched[0].handler("b", "note", rw.BUSY_NOTE)
    assert w.state("b")["deferred"] and w.state("b")["note"] == rw.BUSY_NOTE
    clock["now"] += rw.BUSY_MAX  # long after the last answers went stale
    launched[0].handler("b", "beat", "ready")
    w.sync({"b": ["cmd"]})
    assert w.deferring("b", clock["now"]) and w.probing(
        "b", clock["now"]
    )  # the map adds no probe of its own
    launched[0].handler(
        "b", "probe", None
    )  # a check run anyway (every BUSY_MAX): still busy
    assert w.deferring("b", clock["now"])
    clock["now"] += rw.PROBE_SECONDS
    launched[0].handler("b", "note", rw.RESUMED_NOTE)
    assert not w.state("b")["deferred"] and w.state("b")["note"] is None
    # its next answers are on their way: the session stands in for them, not the map
    assert not w.deferring("b", clock["now"])
    assert w.probing("b", clock["now"] + rw.PROBE_FRESH - 1)
    assert not w.probing("b", clock["now"] + rw.PROBE_FRESH + 1)


def test_held_back_checks_outlast_a_session_until_a_new_one_says_otherwise(watcher):
    """No timeline flicker every time a session ends (RM_MAX, a stall, a box going down)."""
    w, clock, launched, _ = watcher
    w.sync({"b": ["cmd"]})
    launched[0].handler("b", "beat", "ready")
    launched[0].handler("b", "note", rw.BUSY_NOTE)
    launched[0].end()
    assert w.state("b")["deferred"] and not w.deferring(
        "b", clock["now"]
    )  # no session: the map may probe
    w.sync({"b": ["cmd"]})
    launched[1].handler(
        "b", "note", rw.BUSY_NOTE
    )  # still busy: says so, then checks anyway
    launched[1].handler("b", "probe", "R\tL01\t0\t1\t1\tx")
    clock["now"] += rw.DEFER_GRACE + rw.BUSY_MAX  # it said so itself: no grace runs out
    launched[1].handler("b", "beat", "ready")
    w.sync({"b": ["cmd"]})
    assert w.deferring("b", clock["now"]) and w.state("b")["deferred"]
    w.sync({})  # the map closes that session itself (what it last said is kept)
    assert w.state("b")["deferred"]
    w.sync({"b": ["cmd"]})
    launched[2].handler(
        "b", "probe", "R\tL01\t0\t1\t1\tx"
    )  # answers without saying it is busy
    assert not w.state("b")["deferred"] and w.state("b")["note"] is None


def test_an_inherited_hold_lasts_a_grace_only_when_the_new_session_never_says_busy(
    watcher,
):
    """The last session said busy; the next one cannot check (not root, no bash, no temporary
    file, every check stopped) and never says so. The map must probe again, the page stop waiting."""
    w, clock, launched, _ = watcher
    w.sync({"b": ["cmd"]})
    launched[0].handler("b", "beat", "ready")
    launched[0].handler("b", "probe", "R\tL01\t0\t1\t1\tx")
    launched[0].handler("b", "note", rw.BUSY_NOTE)
    launched[0].end()  # RM_MAX, a stall, an SSM drop
    w.sync({"b": ["cmd"]})  # a new session that cannot check
    launched[1].handler("b", "note", "not root here: plants are checked by Run Command")
    assert w.deferring(
        "b", clock["now"]
    )  # its first moments: the last session's word stands
    clock["now"] += rw.DEFER_GRACE
    launched[1].handler("b", "beat", "ready")
    assert not w.deferring("b", clock["now"])
    w.sync({"b": ["cmd"]})  # the map's next round
    state = w.state("b")
    assert not state["deferred"]
    assert state["note"] == "not root here: plants are checked by Run Command"
    for _ in range(3):
        clock["now"] += 1800
        launched[1].handler("b", "beat", "ready")
        w.sync({"b": ["cmd"]})
        assert not w.deferring("b", clock["now"]) and not w.probing("b", clock["now"])
        assert not w.state("b")["deferred"]


def test_other_notes_do_not_defer_the_check(watcher):
    w, clock, launched, _ = watcher
    w.sync({"b": ["cmd"]})
    launched[0].handler("b", "note", "not root here: plants are checked by Run Command")
    assert not w.state("b").get("deferred") and not w.probing("b", clock["now"])


def test_closing_the_watcher_ends_every_session(watcher):
    w, _, launched, terminated = watcher
    w.sync({"b": ["x"], "c": ["y"]})
    launched[1].handler("c", "session", "op-9")
    w.close()
    assert all(s.stopped for s in launched) and terminated == [("eu-west-2", "op-9")]
    assert w.state("b") is None


def test_a_command_that_cannot_start_is_recorded_and_retried_later(watcher):
    w, clock, _, _ = watcher

    def broken(box_id, argv, handler):
        raise FileNotFoundError(argv[0])

    w._launch = broken
    w.sync({"b": ["session-manager-plugin"]})
    state = w.state("b")
    assert state["message"] == "cannot start session-manager-plugin: FileNotFoundError"
    assert state["failures"] == 1 and not state["open"]


def test_a_session_that_says_nothing_for_too_long_is_stopped_and_counts_as_a_failure(
    watcher,
):
    w, clock, launched, _ = watcher
    w.sync({"b": ["cmd"]})
    clock["now"] += rw.STALL_AFTER - 1
    w.sync({"b": ["cmd"]})
    assert not launched[0].stopped
    clock["now"] += 2
    w.sync({"b": ["cmd"]})
    assert launched[0].stopped
    launched[0].handler(
        "b", "ended", "-15"
    )  # what the reader thread reports once it has stopped
    assert w.state("b")["failures"] == 1 and not w.state("b")["open"]


def test_a_session_that_keeps_reporting_is_never_called_stalled(watcher):
    w, clock, launched, _ = watcher
    w.sync({"b": ["cmd"]})
    for _ in range(30):
        clock["now"] += 2
        launched[0].handler("b", "beat", "ready")
        w.sync({"b": ["cmd"]})
    assert not launched[0].stopped and len(launched) == 1


def test_a_session_that_ended_by_itself_is_ended_on_aws_too(watcher):
    w, _, launched, terminated = watcher
    w.sync({"b": ["cmd"]})
    launched[0].handler("b", "session", "op-7")
    launched[0].handler("b", "beat", "ready")
    launched[
        0
    ].end()  # e.g. the client lost the link: the loop on the box would carry on
    _settle(w)
    assert terminated == [("eu-west-2", "op-7")]
    w.close()
    assert terminated == [("eu-west-2", "op-7")]  # once only


def test_after_close_no_session_is_opened(watcher):
    w, _, launched, _ = watcher
    w.close()
    w.sync({"b": ["cmd"]})
    assert launched == []


def test_a_failed_terminate_is_logged_not_raised(monkeypatch, caplog):
    def fake_run(argv, **kwargs):
        return subprocess.CompletedProcess(
            argv, 254, "", "An error occurred (AccessDeniedException)\nmore"
        )

    monkeypatch.setattr(rw.subprocess, "run", fake_run)
    with caplog.at_level("WARNING", logger="range-map"):
        rw.terminate_ssm_session("eu-west-2", "op-1")
    assert (
        "could not end SSM session op-1: An error occurred (AccessDeniedException)"
        in caplog.text
    )

    def boom(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, 20)

    monkeypatch.setattr(rw.subprocess, "run", boom)
    with caplog.at_level("WARNING", logger="range-map"):
        rw.terminate_ssm_session(None, "op-2")
    assert "could not end SSM session op-2: TimeoutExpired" in caplog.text


def test_windows_command_wraps_a_quote_free_script_in_one_pair_of_double_quotes():
    script = "Write-RmLine ('RMHB' + $Tab + 'it''s ready')\n$RmDir = Join-Path $env:ProgramData 'x'"
    command = rw.windows_command(script)
    assert command == f'-NoProfile -NonInteractive -Command "{script}"'
    assert (
        shlex.split(command)[3] == script
    )  # what the agents that split with shlex rules pass on


def _run(argv, handler):
    session = rw.Session("b1", argv, handler)
    deadline = time.monotonic() + 10
    while session.alive() and time.monotonic() < deadline:
        time.sleep(0.05)
    session._thread.join(timeout=5)
    return session


def test_a_handler_error_is_logged_and_the_session_still_reports_its_end(caplog):
    talker = "print('RMPROBE\\t1'); print('R\\tL01\\t0\\t1\\t1\\tx'); print('RMPROBE_END'); print('RMHB\\t2\\tready')"
    events = []

    def handler(box, kind, value):
        events.append(kind)
        if kind == "probe":
            raise OSError("disk full")  # e.g. the history file could not be written

    with caplog.at_level("ERROR", logger="range-map"):
        _run([sys.executable, "-c", talker], handler)
    assert (
        events == ["probe", "beat", "ended"]
        and "could not handle a probe line" in caplog.text
    )


def test_a_box_cannot_send_an_unbounded_line_or_name_the_session(tmp_path):
    talker = (
        "import sys; w = sys.stdout.write; w('Starting session with SessionId: op-1\\n'); "
        "w('RMHB\\t1\\tready\\n'); w('Starting session with SessionId: evil\\n'); "
        "w('x' * 100000 + '\\n'); w('RMHB\\t2\\tready\\n')"
    )
    events, handler = _record()
    _run([_aws(tmp_path), "-c", talker], handler)
    kinds = [(k, v if k != "message" else len(v)) for _, k, v in events]
    second_id = len(
        "Starting session with SessionId: evil"
    )  # a plain message now, not a session
    assert kinds == [
        ("session", "op-1"),
        ("beat", "ready"),
        ("message", second_id),
        ("message", rw.MESSAGE_LEN),
        ("beat", "ready"),
        ("ended", "0"),
    ]
    assert ("session", "evil") not in kinds


def test_a_docker_session_never_names_an_ssm_session():
    talker = "print('Starting session with SessionId: op-9'); print('RMHB\\t1\\tready')"
    events, handler = _record()
    _run([sys.executable, "-c", talker], handler)
    assert [k for _, k, _ in events] == ["message", "beat", "ended"]


def test_a_session_id_must_look_like_one(tmp_path):
    talker = "print('Starting session with SessionId: op-1; rm -rf /'); print('RMHB\\t1\\tready')"
    events, handler = _record()
    _run([_aws(tmp_path), "-c", talker], handler)
    assert "session" not in [k for _, k, _ in events]


def test_bounded_lines_cuts_long_lines_and_keeps_the_next_one_whole():
    import io

    stream = io.StringIO("a" * (rw.MAX_LINE + 50) + "\nnext\r\nlast")
    assert [len(x) for x in rw._bounded_lines(stream)][:1] == [rw.MAX_LINE]
    stream.seek(0)
    assert list(rw._bounded_lines(stream))[1:] == ["next", "last"]
    assert list(rw._bounded_lines(None)) == []


def test_a_box_that_drops_out_keeps_what_it_last_said_and_a_new_instance_starts_afresh(
    watcher,
):
    w, clock, launched, _ = watcher
    w.sync({"b": ["cmd", "i-1"]})
    launched[0].handler("b", "beat", "setup")
    w.sync({})  # the agent went away (the box reboots during its setup)
    state = w.state("b")
    assert launched[0].stopped and state["status"] == "setup" and not state["open"]
    w.sync({"b": ["cmd", "i-1"]})  # back: the same box
    assert w.state("b")["status"] == "setup"
    w.sync({"b": ["cmd", "i-2"]})  # a new instance
    assert w.state("b").get("status") is None


def test_a_setup_run_is_timed_from_its_first_heartbeat(watcher):
    w, clock, launched, _ = watcher
    w.sync({"b": ["cmd"]})
    launched[0].handler("b", "beat", "setup")
    clock["now"] += 100
    launched[0].handler("b", "beat", "setup")
    assert w.state("b")["setup_since"] == 1000.0
    launched[0].handler("b", "beat", "ready")
    assert w.state("b")["setup_since"] is None
    launched[0].handler("b", "beat", "setup")  # set up again (posture-provision)
    assert w.state("b")["setup_since"] == 1100.0


def test_unix_timing_fills_in_the_defaults_and_rejects_unsafe_values():
    timing = rw.unix_timing({"probe_seconds": 5})
    assert timing["probe_seconds"] == "5"
    assert timing["check_max"] == str(rw.CHECK_MAX) and timing["loadavg"] == rw.LOADAVG
    for bad in (
        {"probe_seconds": 0},
        {"busy_max": True},
        {"load_every": "1"},
        {"loadavg": "x'; rm"},
        {"nope": 1},
    ):
        with pytest.raises(ValueError):
            rw.unix_timing(bad)
