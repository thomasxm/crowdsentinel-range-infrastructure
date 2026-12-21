"""Range map state: health, probing, plant history per box incarnation, the timeline (fake collectors)."""

import pytest

from range_tools import rangemap as rm
from range_tools import rangemap_collect as rc
from range_tools import rangemap_watch as rw
from range_tools.rangemap_state import PROBE_INTERVAL, RangeMap

LOCAL = "local-ubuntu2404"


class Fake:
    """Collectors whose answers a test sets: one local container, AWS boxes by role."""

    def __init__(self, inventory):
        self.inventory = inventory
        self.container = {"deployed": True, "running": True, "agent_online": True, "instance_id": "c1",
                          "ip": "172.22.0.2", "address": "127.0.0.1:2324"}  # fmt: skip
        self.plants = {}  # plant id -> "weak" | "fixed" | "gone"; anything else: gone
        self.aws_error = None
        self.ec2, self.pings = {}, {}
        self.probe_error = None

    def collectors(self):
        return {"docker_observe": self.docker_observe, "aws_discover": self.aws_discover,
                "probe_docker": self.probe, "probe_ssm": lambda region, iid, os_name, script: self.probe("", script)}  # fmt: skip

    def docker_observe(self, name, now):
        return {
            **self.container,
            "checked_at": now if self.container.get("running") else None,
        }

    def aws_discover(self, region):
        if self.aws_error:
            raise rc.CollectError(self.aws_error)
        return self.ec2, self.pings

    def probe(self, name, script):
        if self.probe_error:
            raise rc.CollectError(self.probe_error)
        flags = {"weak": "1\t1", "fixed": "1\t0"}
        gone = "0\t0"
        lines = [f"R\t{p['id']}\t{i}\t{flags.get(self.plants.get(p['id']), gone)}\tx"
                 for p in self.inventory["plants"] for i in range(len(p["artefacts"]))]  # fmt: skip
        return "\n".join(lines)


@pytest.fixture
def world(tmp_path):
    inventory = rm.load_inventory()
    fake = Fake(inventory)
    clock = {"now": 1000.0}
    rmap = RangeMap(
        inventory, tmp_path, clock=lambda: clock["now"], collectors=fake.collectors()
    )
    return rmap, fake, clock


def _box(rmap, box_id):
    return next(b for b in rmap.snapshot()["boxes"] if b["id"] == box_id)


def _states(rmap, box_id=LOCAL):
    return {p["id"]: p["state"] for p in _box(rmap, box_id)["plants"]}


def _cycle(rmap, box_id=LOCAL):
    rmap.refresh_health()
    rmap.probe_box(box_id)


def test_a_box_goes_from_not_planted_to_planted_to_fixed_to_regressed(world):
    rmap, fake, clock = world
    _cycle(rmap)
    assert set(_states(rmap).values()) == {"not_planted"}  # a clean box earns no credit
    fake.plants = {"L07": "weak", "L11": "weak", "L24": "weak"}
    clock["now"] += 20
    _cycle(rmap)
    assert [_states(rmap)[p] for p in ("L07", "L11", "L24", "L01")] == [
        "present",
        "present",
        "present",
        "not_planted",
    ]
    fake.plants = {"L07": "fixed", "L11": "gone", "L24": "weak"}
    clock["now"] += 20
    _cycle(rmap)
    assert [_states(rmap)[p] for p in ("L07", "L11", "L24")] == [
        "remediated",
        "removed",
        "present",
    ]
    fake.plants = {"L07": "fixed", "L11": "weak", "L24": "weak"}
    clock["now"] += 20
    _cycle(rmap)
    assert _states(rmap)["L11"] == "regressed"
    changes = [(e["plant"], e["from"], e["to"]) for e in rmap.snapshot()["events"]]
    assert ("L11", "removed", "regressed") in changes and (
        "L07",
        "present",
        "remediated",
    ) in changes
    assert ("L07", "not_planted", "present") in changes


def test_a_rebuilt_box_starts_again_from_not_planted(world):
    rmap, fake, clock = world
    fake.plants = {"L07": "weak"}
    _cycle(rmap)
    fake.container = {
        **fake.container,
        "instance_id": "c2",
    }  # posture-linux-down, then up
    fake.plants = {}
    clock["now"] += 20
    _cycle(rmap)
    assert _states(rmap)["L07"] == "not_planted"


def test_history_and_events_survive_a_restart(world, tmp_path):
    rmap, fake, clock = world
    fake.plants = {"L07": "weak"}
    _cycle(rmap)
    fake.plants = {"L07": "fixed"}
    clock["now"] += 20
    _cycle(rmap)
    again = RangeMap(
        rm.load_inventory(),
        tmp_path,
        clock=lambda: clock["now"],
        collectors=fake.collectors(),
    )
    _cycle(again)
    assert _states(again)["L07"] == "remediated"
    assert any(
        e["plant"] == "L07" and e["to"] == "remediated"
        for e in again.snapshot()["events"]
    )


def test_a_failed_probe_marks_plants_unknown_but_keeps_what_was_last_known(world):
    rmap, fake, clock = world
    fake.plants = {"L07": "weak"}
    _cycle(rmap)
    fake.probe_error = "docker exec exited 1: boom"
    clock["now"] += 20
    _cycle(rmap)
    box = _box(rmap, LOCAL)
    l07 = next(p for p in box["plants"] if p["id"] == "L07")
    assert box["probe_error"] == "docker exec exited 1: boom" and (
        l07["state"],
        l07["last_known"],
    ) == ("unknown", "present")


def test_a_stopped_box_is_down_and_its_plants_go_stale(world):
    rmap, fake, clock = world
    fake.plants = {"L07": "weak"}
    _cycle(rmap)
    fake.container = {**fake.container, "running": False}
    rmap.refresh_health()
    box = _box(rmap, LOCAL)
    assert box["state"] == "down" and {p["state"] for p in box["plants"]} == {"unknown"}
    assert LOCAL not in rmap.due_probes()
    assert rmap.snapshot()["events"][0]["to"] == "down"


def test_aws_boxes_follow_ec2_and_ssm(world):
    rmap, fake, clock = world
    fake.ec2 = {"posture-win2022": {"instance_id": "i-1", "ec2_state": "running", "ip": "10.20.1.5", "launched_at": 900.0},
                "posture-dc2022": {"instance_id": "i-2", "ec2_state": "running", "ip": "10.20.1.6", "launched_at": 990.0}}  # fmt: skip
    fake.pings = {"i-1": "Online"}
    rmap.refresh_health()
    win, dc, siem = (_box(rmap, b) for b in ("win2022", "dc2022", "siem-linux"))
    assert (win["state"], win["ip"], win["transport"]) == ("up", "10.20.1.5", "ssm")
    assert dc["state"] == "provisioning" and siem["state"] == "not_deployed"
    fake.plants = {"W02": "weak"}
    rmap.probe_box("win2022")
    assert _states(rmap, "win2022")["W02"] == "present"


def test_an_aws_error_leaves_aws_boxes_unknown_with_the_reason(world):
    rmap, fake, clock = world
    fake.aws_error = "aws ec2 exited 255: Unable to locate credentials"
    rmap.refresh_health()
    win = _box(rmap, "win2022")
    assert win["state"] == "unknown" and "credentials" in win["error"]
    assert _box(rmap, LOCAL)["state"] == "up"


def test_with_aws_off_the_aws_boxes_say_so(tmp_path):
    inventory = rm.load_inventory()
    fake = Fake(inventory)
    rmap = RangeMap(inventory, tmp_path, aws=False, collectors=fake.collectors())
    rmap.refresh_health()
    win = _box(rmap, "win2022")
    assert (win["state"], win["error"]) == ("unknown", "AWS checks are off (--no-aws)")
    assert _box(rmap, LOCAL)["error"] is None


def test_due_probes_follow_the_interval_and_rechecks(world):
    rmap, fake, clock = world
    rmap.refresh_health()
    assert rmap.due_probes() == [LOCAL]
    rmap.probe_box(LOCAL)
    assert rmap.due_probes() == []
    assert rmap.request_probe(LOCAL) and not rmap.request_probe("nope")
    assert rmap.due_probes() == [LOCAL]
    rmap.probe_box(LOCAL)
    assert (
        PROBE_INTERVAL["docker"] == 60
    )  # the local box is checked once a minute, as its session does
    clock["now"] += PROBE_INTERVAL["docker"] - 1
    rmap.refresh_health()
    assert rmap.due_probes() == []
    clock["now"] += 1
    rmap.refresh_health()
    assert rmap.due_probes() == [LOCAL]


def test_snapshot_totals_count_only_deployed_boxes(world):
    rmap, fake, clock = world
    fake.plants = {"L07": "weak", "L11": "gone"}
    _cycle(rmap)
    totals = rmap.snapshot()["totals"]
    assert (
        totals["boxes_up"] == 1
        and totals["plants"]["present"] == 1
        and totals["plants"]["not_planted"] == 24
    )


# ── posture ───────────────────────────────────────────────────────────────────────────────────
def _found(state, check, obj, last_seen):
    return {"fingerprint": "f", "state": state, "layer": "integrity", "check": check, "object": obj,
            "title": f"{obj} finding", "last_seen": last_seen}  # fmt: skip


def test_posture_findings_are_matched_to_plants_since_the_box_started(tmp_path):
    inventory = rm.load_inventory()
    fake = Fake(inventory)
    fake.container = {**fake.container, "launched_at": 900.0}
    asked = []

    def findings(host):
        asked.append(host)
        return [_found("open", "triage.sudo_root_rule", "%developers", 950.0),
                _found("fixed", "triage.uid0_account", "svcmaint", 950.0),
                _found("open", "triage.weak_password_hash", "opsadmin", 100.0)]  # fmt: skip

    rmap = RangeMap(
        inventory,
        tmp_path,
        clock=lambda: 1000.0,
        collectors={**fake.collectors(), "posture_findings": findings},
    )
    rmap.refresh_health()
    assert rmap.due_posture() == [LOCAL]
    rmap.refresh_posture(LOCAL)
    assert (
        asked == ["ubuntu2404"] and rmap.due_posture() == []
    )  # its posture name, and not again for a minute
    plants = {p["id"]: p for p in _box(rmap, LOCAL)["plants"]}
    assert plants["L07"]["posture"]["state"] == "open"
    assert (
        plants["L08"]["posture"]["state"] == "fixed"
    )  # the opsadmin finding predates this box
    assert plants["L25"]["posture"]["state"] == "not_reported"
    assert _box(rmap, LOCAL)["posture_read_at"] == 1000.0


def test_a_posture_error_is_shown_and_posture_can_be_off(tmp_path):
    inventory = rm.load_inventory()
    fake = Fake(inventory)

    def broken(host):
        raise rc.CollectError("crowdsentinel posture: FileNotFoundError")

    rmap = RangeMap(
        inventory,
        tmp_path,
        collectors={**fake.collectors(), "posture_findings": broken},
    )
    rmap.refresh_health()
    rmap.refresh_posture(LOCAL)
    box = _box(rmap, LOCAL)
    assert "FileNotFoundError" in box["posture_error"] and all(
        p["posture"] is None for p in box["plants"]
    )
    off = RangeMap(inventory, tmp_path, posture=False, collectors=fake.collectors())
    off.refresh_health()
    assert off.due_posture() == []


# ── heartbeat sessions (a fake watcher; tests/unit/test_rangemap_watch.py covers the real one) ──
class FakeWatcher:
    def __init__(self):
        self.wanted, self.states, self.checking, self.on_probe = None, {}, set(), None

    def sync(self, wanted):
        self.wanted = wanted

    def state(self, box_id):
        return self.states.get(box_id)

    def probing(self, box_id, now):
        return box_id in self.checking

    def deferring(self, box_id, now):
        state = self.states.get(box_id) or {}
        return bool(state.get("open") and state.get("deferred"))


@pytest.fixture
def watched(tmp_path):
    inventory = rm.load_inventory()
    fake, watcher, clock = Fake(inventory), FakeWatcher(), {"now": 1000.0}
    calls = {"aws": 0}

    def aws_discover(region):
        calls["aws"] += 1
        return fake.aws_discover(region)

    rmap = RangeMap(inventory, tmp_path, clock=lambda: clock["now"], watcher=watcher,
                    collectors={**fake.collectors(), "aws_discover": aws_discover})  # fmt: skip
    return rmap, fake, watcher, clock, calls


EC2_UBUNTU = {
    "posture-ubuntu2204": {
        "instance_id": "i-9",
        "ec2_state": "running",
        "ip": "10.60.1.9",
        "launched_at": 0.0,
    }
}


def test_running_boxes_get_a_heartbeat_session_and_others_do_not(watched):
    rmap, fake, watcher, clock, _ = watched
    fake.ec2 = {**EC2_UBUNTU, "posture-win2022": {"instance_id": "i-1", "ec2_state": "running", "ip": "10.60.1.5",
                                                  "launched_at": 0.0}}  # fmt: skip
    fake.pings = {
        "i-9": "Online"
    }  # win2022's agent has not registered yet: no session possible
    rmap.refresh_health()
    assert (
        set(watcher.wanted) == {LOCAL, "ubuntu2204"}
        and rmap.watcher.on_probe == rmap.record_session_probe
    )
    assert watcher.wanted[LOCAL][:3] == ["docker", "exec", "-i"]
    assert (
        watcher.wanted["ubuntu2204"][0] == "aws"
        and "i-9" in watcher.wanted["ubuntu2204"]
    )
    fake.container = {**fake.container, "running": False}
    rmap.refresh_health()
    assert LOCAL not in watcher.wanted


def test_the_heartbeat_sets_health_and_when_the_box_was_last_heard(watched):
    rmap, fake, watcher, clock, _ = watched
    watcher.states[LOCAL] = {"open": True, "beat_at": 998.0, "status": "setup"}
    rmap.refresh_health()
    box = _box(rmap, LOCAL)
    assert (box["state"], box["checked_at"], box["beat_at"]) == (
        "provisioning",
        998.0,
        998.0,
    )
    watcher.states[LOCAL] = {"open": True, "beat_at": 999.0, "status": "ready"}
    assert _box(rmap, LOCAL)["state"] == "up"
    watcher.states[LOCAL] = {
        "open": True,
        "beat_at": 999.0,
        "status": "failed",
        "detail": "bootstrap.sh line 40: exit 1",
    }
    box = _box(rmap, LOCAL)
    assert (box["state"], box["setup_detail"]) == (
        "failed",
        "bootstrap.sh line 40: exit 1",
    )
    clock["now"] += rm.BEAT_DOWN + 2
    assert _box(rmap, LOCAL)["state"] == "down"


def test_a_box_whose_session_failed_before_any_heartbeat_is_late_not_up_and_says_why(
    watched,
):
    rmap, fake, watcher, clock, _ = watched
    watcher.states[LOCAL] = {
        "open": False,
        "beat_at": None,
        "failures": 2,
        "message": "Error: No such container",
    }
    rmap.refresh_health()
    box = _box(rmap, LOCAL)
    assert (
        box["state"] == "late"
        and box["error"]
        == "Heartbeat session ended: Error: No such container. Reconnecting."
    )


def test_the_sessions_plant_check_fills_the_plants_and_spares_the_probe(watched):
    rmap, fake, watcher, clock, _ = watched
    watcher.states[LOCAL] = {"open": True, "beat_at": 1000.0, "status": "ready"}
    rmap.refresh_health()
    fake.plants = {"L06": "weak"}
    rmap.record_session_probe(LOCAL, fake.probe("", ""), 1000.0)
    assert (
        _states(rmap)["L06"] == "present" and _box(rmap, LOCAL)["probed_at"] == 1000.0
    )
    rmap.record_session_probe(LOCAL, None, 1010.0)  # checked again, nothing changed
    assert (
        _box(rmap, LOCAL)["probed_at"] == 1010.0 and _states(rmap)["L06"] == "present"
    )
    rmap.record_session_probe("not-a-box", None, 1010.0)
    watcher.checking = {LOCAL}
    clock["now"] += 100
    watcher.states[LOCAL] = {"open": True, "beat_at": clock["now"], "status": "ready"}
    assert rmap.due_probes() == []
    rmap.request_probe(LOCAL)
    assert rmap.due_probes() == [LOCAL]  # Re-check still runs a probe at once


def test_a_busy_box_s_deferred_checks_reach_the_timeline_and_leave_its_health_alone(
    watched,
):
    rmap, fake, watcher, clock, _ = watched
    ready = {"open": True, "beat_at": clock["now"], "status": "ready"}
    watcher.states[LOCAL] = ready
    rmap.refresh_health()
    assert (
        _box(rmap, LOCAL)["state"] == "up" and not _box(rmap, LOCAL)["probe_deferred"]
    )
    clock["now"] += 2
    watcher.states[LOCAL] = {
        **ready,
        "beat_at": clock["now"],
        "deferred": True,
        "note": rw.BUSY_NOTE,
    }
    rmap.refresh_health()
    box = _box(rmap, LOCAL)
    assert (
        box["state"] == "up"
        and box["probe_deferred"]
        and box["watch_note"] == rw.BUSY_NOTE
    )
    clock["now"] += (
        2  # the session ends (RM_MAX) and a new one opens: still held back, no event
    )
    watcher.states[LOCAL] = {**ready, "open": False, "beat_at": clock["now"], "deferred": True,
                             "note": rw.BUSY_NOTE}  # fmt: skip
    rmap.refresh_health()
    watcher.states[LOCAL] = {**watcher.states[LOCAL], "open": True}
    rmap.refresh_health()
    clock["now"] += 2
    watcher.states[LOCAL] = {
        **ready,
        "beat_at": clock["now"],
        "deferred": False,
        "note": None,
    }
    rmap.refresh_health()
    events = [
        (e["box"], e["plant"], e.get("kind"), e["from"], e["to"])
        for e in rmap.snapshot()["events"]
    ]
    assert events == [  # newest first
        (LOCAL, None, "plant_checks", "deferred", "checking"),
        (LOCAL, None, "plant_checks", "checking", "deferred"),
    ]
    assert _box(rmap, LOCAL)["state"] == "up"


def test_a_busy_box_gets_no_probe_of_the_map_s_own_even_after_one_failed(watched):
    rmap, fake, watcher, clock, _ = watched
    watcher.states[LOCAL] = {"open": True, "beat_at": clock["now"], "status": "ready"}
    rmap.refresh_health()
    fake.probe_error = (
        "docker exec timed out"  # the map's own probe failed on the loaded box
    )
    rmap.probe_box(LOCAL)
    clock["now"] += PROBE_INTERVAL["docker"] + 1
    watcher.states[LOCAL] = {"open": True, "beat_at": clock["now"], "status": "ready",
                             "deferred": True, "note": rw.BUSY_NOTE}  # fmt: skip
    assert _box(rmap, LOCAL)["probe_error"] and rmap.due_probes() == []


def test_the_session_s_answers_stand_again_after_a_probe_of_the_map_s_own_failed(
    watched,
):
    rmap, fake, watcher, clock, _ = watched
    watcher.states[LOCAL] = {"open": True, "beat_at": clock["now"], "status": "ready"}
    watcher.checking = {LOCAL}
    rmap.refresh_health()
    fake.plants = {"L06": "weak"}
    rmap.record_session_probe(LOCAL, fake.probe("", ""), clock["now"])
    assert _states(rmap)["L06"] == "present"
    fake.probe_error = "docker exec timed out"
    rmap.request_probe(LOCAL)
    assert rmap.due_probes() == [LOCAL]
    rmap.probe_box(LOCAL)  # the re-check, which failed: plants unknown, an error stored
    assert _box(rmap, LOCAL)["probe_error"] and _states(rmap)["L06"] == "unknown"
    clock["now"] += 60
    watcher.states[LOCAL] = {"open": True, "beat_at": clock["now"], "status": "ready"}
    rmap.record_session_probe(LOCAL, None, clock["now"])  # the session: nothing changed
    box = _box(rmap, LOCAL)
    assert box["probe_error"] is None and box["probed_at"] == clock["now"]
    assert _states(rmap)["L06"] == "present" and rmap.due_probes() == []


class _Session:
    """A heartbeat session the test speaks for (the real watcher holds it)."""

    def __init__(self, box_id, argv, handler):
        self.box_id, self.argv, self.handler, self.running = box_id, argv, handler, True

    def alive(self):
        return self.running

    def stop(self):
        self.running = False


def test_the_map_runs_no_probe_of_its_own_between_a_session_s_checks(tmp_path):
    """With the real watcher: a slow session check (up to CHECK_MAX) is not overtaken by the map."""
    inventory = rm.load_inventory()
    fake, clock, sessions = Fake(inventory), {"now": 1000.0}, []

    def launch(box_id, argv, handler):
        sessions.append(_Session(box_id, argv, handler))
        return sessions[-1]

    watcher = rw.Watcher(
        clock=lambda: clock["now"], launch=launch, terminate=lambda r, s: None
    )
    rmap = RangeMap(inventory, tmp_path, clock=lambda: clock["now"], aws=False,
                    collectors=fake.collectors(), watcher=watcher)  # fmt: skip
    rmap.refresh_health()
    session = next(s for s in sessions if s.box_id == LOCAL)
    session.handler(LOCAL, "beat", "ready")
    session.handler(LOCAL, "probe", fake.probe("", ""))
    for gap in (PROBE_INTERVAL["docker"] + 1, rw.PROBE_SECONDS + rw.CHECK_MAX - 1):
        clock["now"] = 1000.0 + gap
        session.handler(LOCAL, "beat", "ready")
        assert LOCAL not in rmap.due_probes(), (
            gap
        )  # the session's next answers are on their way
    clock["now"] = (
        1000.0 + rw.PROBE_FRESH + 1
    )  # nothing for too long: the map checks itself
    session.handler(LOCAL, "beat", "ready")
    assert LOCAL in rmap.due_probes()


def test_a_box_whose_new_session_never_says_busy_is_probed_by_the_map_again(tmp_path):
    """With the real watcher: a hold left by an earlier session does not outlast a new session
    that cannot check (here: not root) beyond its grace, on the map or on the page."""
    inventory = rm.load_inventory()
    fake, clock, sessions = Fake(inventory), {"now": 1000.0}, []

    def launch(box_id, argv, handler):
        sessions.append(_Session(box_id, argv, handler))
        return sessions[-1]

    watcher = rw.Watcher(
        clock=lambda: clock["now"], launch=launch, terminate=lambda r, s: None
    )
    rmap = RangeMap(inventory, tmp_path, clock=lambda: clock["now"], aws=False,
                    collectors=fake.collectors(), watcher=watcher)  # fmt: skip
    rmap.refresh_health()
    first = next(s for s in sessions if s.box_id == LOCAL)
    first.handler(LOCAL, "beat", "ready")
    first.handler(LOCAL, "probe", fake.probe("", ""))
    first.handler(LOCAL, "note", rw.BUSY_NOTE)
    first.running = False
    first.handler(LOCAL, "ended", "0")  # RM_MAX: a new session opens at once
    rmap.refresh_health()
    second = [s for s in sessions if s.box_id == LOCAL][-1]
    assert second is not first
    second.handler(LOCAL, "note", "not root here: plants are checked by Run Command")
    second.handler(LOCAL, "beat", "ready")
    assert (
        _box(rmap, LOCAL)["probe_deferred"] and LOCAL not in rmap.due_probes()
    )  # its grace
    clock["now"] += rw.DEFER_GRACE
    second.handler(LOCAL, "beat", "ready")
    rmap.refresh_health()
    assert not _box(rmap, LOCAL)["probe_deferred"]  # the page stops waiting
    clock["now"] = (
        1000.0 + rw.PROBE_FRESH + 1
    )  # the first session's answers have gone stale
    second.handler(LOCAL, "beat", "ready")
    rmap.refresh_health()
    assert LOCAL in rmap.due_probes()  # and the map checks the box itself


def test_aws_is_read_every_few_seconds_while_a_box_is_starting_and_less_often_after(
    watched,
):
    rmap, fake, watcher, clock, calls = watched
    fake.ec2 = {
        "posture-ubuntu2204": {
            **EC2_UBUNTU["posture-ubuntu2204"],
            "ec2_state": "pending",
        }
    }
    rmap.refresh_health()
    clock["now"] += 3
    rmap.refresh_health()
    assert calls["aws"] == 2
    fake.ec2, fake.pings = EC2_UBUNTU, {"i-9": "Online"}
    watcher.states["ubuntu2204"] = {
        "open": True,
        "beat_at": clock["now"],
        "status": "ready",
    }
    clock["now"] += 3
    rmap.refresh_health()
    assert calls["aws"] == 3 and _box(rmap, "ubuntu2204")["state"] == "up"
    clock["now"] += 3
    watcher.states["ubuntu2204"] = {
        "open": True,
        "beat_at": clock["now"],
        "status": "ready",
    }
    rmap.refresh_health()
    assert (
        calls["aws"] == 3
    )  # everything steady: the next read waits out the slow interval


def test_a_probe_error_stored_after_the_session_s_answers_lets_run_command_try_again(
    watched,
):
    rmap, fake, watcher, clock, _ = watched
    watcher.states[LOCAL] = {"open": True, "beat_at": 1000.0, "status": "ready"}
    watcher.checking = {LOCAL}
    rmap.refresh_health()
    fake.probe_error = "docker exec exited 1: container restarting"
    rmap.probe_box(LOCAL)  # e.g. a re-check that failed
    rmap.record_session_probe(LOCAL, None, 1001.0)  # the session says: nothing changed
    assert _box(rmap, LOCAL)["probe_error"] and rmap.due_probes() == []  # just tried
    clock["now"] += (
        PROBE_INTERVAL["docker"]
        + 1  # past the probe interval, the session still answering "nothing changed"
    )
    watcher.states[LOCAL] = {"open": True, "beat_at": clock["now"], "status": "ready"}
    assert rmap.due_probes() == [LOCAL]


def test_a_new_box_ssm_still_calls_online_but_no_session_reaches_is_provisioning(
    watched,
):
    rmap, fake, watcher, clock, _ = watched
    fake.ec2 = {
        "posture-dc2022": {
            "instance_id": "i-2",
            "ec2_state": "running",
            "ip": "10.60.1.6",
            "launched_at": 900.0,
        }
    }
    fake.pings = {
        "i-2": "Online"
    }  # rebooting to become a domain controller: SSM has not noticed
    watcher.states["dc2022"] = {
        "open": False,
        "beat_at": None,
        "failures": 3,
        "message": "An error occurred (TargetNotConnected) when calling the StartSession operation",
    }
    rmap.refresh_health()
    assert _box(rmap, "dc2022")["state"] == "provisioning"
    watcher.states["dc2022"] = {
        "open": True,
        "beat_at": None,
        "failures": 0,
    }  # the map just started
    clock["now"] = 900.0 + rm.PROVISIONING_GRACE + 1
    fake.ec2 = {"posture-dc2022": {**fake.ec2["posture-dc2022"]}}
    rmap.refresh_health()
    assert (
        _box(rmap, "dc2022")["state"] == "up"
    )  # an old box: SSM's word until a session fails


def test_once_the_map_is_stopping_nothing_more_reaches_the_timeline(watched):
    rmap, fake, watcher, clock, _ = watched
    watcher.states[LOCAL] = {"open": True, "beat_at": clock["now"], "status": "ready"}
    rmap.refresh_health()
    rmap.stop()
    clock["now"] += rm.BEAT_LATE + 5  # the sessions are being ended: no more heartbeats
    rmap.refresh_health()
    assert _box(rmap, LOCAL)["state"] == "late" and rmap.snapshot()["events"] == []


def test_a_damaged_timeline_line_is_skipped_not_fatal(tmp_path):
    (tmp_path / "events.jsonl").write_text(
        '{"at": 1, "box": "b"}\n{"at": 2, "bo\n[1, 2]\n\n', encoding="utf-8"
    )
    rmap = RangeMap(
        rm.load_inventory(), tmp_path, collectors=Fake(rm.load_inventory()).collectors()
    )
    assert rmap.snapshot()["events"] == [{"at": 1, "box": "b"}]
