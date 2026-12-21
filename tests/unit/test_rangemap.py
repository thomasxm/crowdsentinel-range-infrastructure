"""Range map: the plant manifest, plant states, box health and the timeline (pure logic, no I/O)."""

import re
from pathlib import Path

import pytest

from range_tools import rangemap as rm

REPO = Path(__file__).resolve().parents[2]
PLANT_SH = (REPO / "provisioning/posture/linux/plant.sh").read_text()
PLANT_PS1 = (REPO / "provisioning/posture/windows/plant.ps1").read_text()


@pytest.fixture(scope="module")
def inventory():
    return rm.load_inventory()


# ── the manifest ──────────────────────────────────────────────────────────────────────────────
def test_the_shipped_manifest_is_valid(inventory):
    assert rm.validate_inventory(inventory) == []
    assert {b["id"] for b in inventory["boxes"]} >= {
        "local-ubuntu2404",
        "win2022",
        "dc2022",
        "siem-linux",
    }


def test_every_linux_fixture_in_plant_sh_has_exactly_one_plant(inventory):
    # the code's own "# N. ..." headings (the header list at the top pads its numbers)
    fixtures = sorted(int(n) for n in re.findall(r"^\s*# (\d+)\. ", PLANT_SH, re.M))
    manifest = sorted(p["fixture"] for p in inventory["plants"] if p["set"] == "linux")
    assert fixtures == list(range(1, 26)) and manifest == fixtures


def test_every_windows_step_in_plant_ps1_has_exactly_one_plant(inventory):
    steps = re.findall(r"^Step '([^']+)'", PLANT_PS1, re.M)
    manifest = [p["step"] for p in inventory["plants"] if p["set"] == "windows"]
    assert len(steps) == 14 and manifest == steps


@pytest.mark.parametrize(
    ("mutate", "expected"),
    [
        (lambda d: d["plants"].append(dict(d["plants"][0])), "duplicate plant id L01"),
        (
            lambda d: d["boxes"][0].update(plant_sets=["nope"]),
            "unknown plant set 'nope'",
        ),
        (
            lambda d: d["plants"][0]["artefacts"].append({"kind": "teleport"}),
            "unknown kind 'teleport'",
        ),
        (
            lambda d: d["plants"][4]["artefacts"][0].pop("path"),
            "L05 artefact 0 (cap): missing path",
        ),
        (
            lambda d: d["plants"][6]["artefacts"][0].update(pattern="a\tb"),
            "L07 artefact 0: a tab or a newline",
        ),
        (
            lambda d: d["boxes"][0].pop("role"),
            "box siem-linux: needs a role or a docker name",
        ),
        (
            lambda d: d["plants"][6].update(posture=[{"path": "/x"}]),
            "L07 posture matcher 0: give one or more of",
        ),
        (
            lambda d: d["plants"][6].update(posture=[{"text": ""}]),
            "L07 posture matcher 0: every field must be non-empty",
        ),
    ],
)
def test_a_broken_manifest_is_refused_with_a_reason(inventory, mutate, expected):
    broken = {"boxes": [dict(b) for b in inventory["boxes"]],
              "plants": [{**p, "artefacts": [dict(a) for a in p["artefacts"]]} for p in inventory["plants"]]}  # fmt: skip
    mutate(broken)
    assert any(expected in e for e in rm.validate_inventory(broken)), (
        rm.validate_inventory(broken)
    )


def test_load_inventory_raises_on_an_invalid_file(tmp_path):
    bad = tmp_path / "plants.yaml"
    bad.write_text(
        "version: 1\nboxes: [{id: a, zone: z, os: linux, plant_sets: []}]\nplants: []\n"
    )
    with pytest.raises(ValueError, match="needs a role or a docker name"):
        rm.load_inventory(bad)


def test_plants_for_box_follows_its_plant_sets(inventory):
    by_id = {b["id"]: b for b in inventory["boxes"]}
    dc = [p["id"] for p in rm.plants_for_box(inventory, by_id["dc2022"])]
    assert dc[:14] == [f"W{n:02d}" for n in range(1, 15)] and dc[14:] == ["AD1", "AD2"]
    assert len(rm.plants_for_box(inventory, by_id["local-ubuntu2404"])) == 25
    assert rm.plants_for_box(inventory, by_id["siem-linux"]) == []


# ── plant state from one probe ────────────────────────────────────────────────────────────────
def _r(exists, weak):
    return {"exists": exists, "weak": weak, "detail": ""}


@pytest.mark.parametrize(
    ("results", "state"),
    [
        ([_r(True, True), _r(True, True)], "present"),
        ([_r(True, True), _r(True, False)], "partial"),
        ([_r(True, True), _r(False, False)], "partial"),
        ([_r(True, False), _r(False, False)], "remediated"),
        ([_r(True, False)], "remediated"),
        ([_r(False, False), _r(False, False)], "removed"),
        ([_r(True, True), None], "unknown"),
        ([], "unknown"),
    ],
)
def test_plant_state(results, state):
    assert rm.plant_state(results) == state


@pytest.mark.parametrize(
    ("raw", "seen_present", "previous", "state"),
    [
        ("present", False, None, "present"),
        (
            "removed",
            False,
            None,
            "not_planted",
        ),  # never seen: no credit for removing it
        ("remediated", False, None, "not_planted"),
        ("removed", True, "present", "removed"),
        ("remediated", True, "partial", "remediated"),
        ("present", True, "removed", "regressed"),  # it came back
        ("partial", True, "remediated", "regressed"),
        ("present", True, "regressed", "regressed"),  # stays regressed while weak
        ("remediated", True, "regressed", "remediated"),
        ("unknown", True, "present", "unknown"),
    ],
)
def test_resolve_state_uses_the_box_history(raw, seen_present, previous, state):
    assert rm.resolve_state(raw, seen_present, previous) == state


# ── box health ────────────────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize(
    ("obs", "state"),
    [
        ({"deployed": False}, "not_deployed"),
        ({"deployed": True, "running": False, "checked_at": 100.0}, "down"),
        (
            {
                "deployed": True,
                "running": True,
                "agent_online": False,
                "launched_at": 90.0,
                "checked_at": 100.0,
            },
            "provisioning",
        ),
        (
            {
                "deployed": True,
                "running": True,
                "agent_online": False,
                "launched_at": -2000.0,
                "checked_at": 100.0,
            },
            "down",
        ),
        (
            {
                "deployed": True,
                "running": True,
                "agent_online": True,
                "checked_at": 98.0,
            },
            "up",
        ),
        (
            {
                "deployed": True,
                "running": True,
                "agent_online": True,
                "checked_at": 70.0,
            },
            "late",
        ),
        (
            {
                "deployed": True,
                "running": True,
                "agent_online": True,
                "checked_at": 30.0,
            },
            "down",
        ),
        (
            {
                "deployed": True,
                "running": True,
                "agent_online": True,
                "checked_at": None,
            },
            "down",
        ),
    ],
)
def test_box_health(obs, state):
    assert rm.box_health(obs, now=100.0, interval=10.0) == state


# ── timeline and totals ───────────────────────────────────────────────────────────────────────
def _box(state, plants):
    return {"id": "b1", "label": "b1", "state": state,
            "plants": [{"id": pid, "title": f"t{pid}", "state": s} for pid, s in plants.items()]}  # fmt: skip


def test_diff_events_reports_box_and_plant_changes_only():
    old = [_box("down", {"L01": "not_planted", "L02": "present"})]
    new = [_box("up", {"L01": "present", "L02": "removed"})]
    events = rm.diff_events(old, new, now=5.0)
    assert [(e["plant"], e["from"], e["to"]) for e in events] == [
        (None, "down", "up"),
        ("L01", "not_planted", "present"),
        ("L02", "present", "removed"),
    ]
    assert all(e["at"] == 5.0 and e["box"] == "b1" for e in events)
    assert events[1]["title"] == "tL01"


def test_diff_events_is_silent_on_first_sight_and_no_change():
    box = _box("up", {"L01": "present"})
    assert rm.diff_events([], [box], now=1.0) == []
    assert rm.diff_events([box], [box], now=2.0) == []


def test_diff_events_skips_plants_going_to_or_from_unknown():
    old = [_box("up", {"L01": "present", "L02": "unknown"})]
    new = [_box("down", {"L01": "unknown", "L02": "removed"})]
    assert [(e["plant"], e["to"]) for e in rm.diff_events(old, new, now=3.0)] == [
        (None, "down")
    ]


def test_diff_events_records_a_busy_box_s_plant_checks_pausing_and_resuming():
    idle = {**_box("up", {"L01": "present"}), "probe_deferred": False}
    busy = {**idle, "probe_deferred": True}
    events = rm.diff_events([idle], [busy], now=7.0)
    assert [
        (e["plant"], e["kind"], e["title"], e["from"], e["to"]) for e in events
    ] == [(None, "plant_checks", "Plant checks", "checking", "deferred")]
    assert [(e["from"], e["to"]) for e in rm.diff_events([busy], [idle], now=8.0)] == [
        ("deferred", "checking")
    ]
    assert rm.diff_events([], [busy], now=9.0) == []  # nothing on first sight
    older = _box("up", {"L01": "present"})  # a snapshot from before the field existed
    assert rm.diff_events([older], [idle], now=9.0) == []


def test_summarise_leaves_out_plants_of_boxes_not_deployed_or_unknown():
    boxes = [_box("up", {"L01": "present"}), {**_box("not_deployed", {"W01": "unknown"}), "id": "b2"},
             {**_box("unknown", {"W02": "unknown"}), "id": "b3"}]  # fmt: skip
    totals = rm.summarise(boxes)
    assert (
        totals["plants"] == {"present": 1}
        and totals["boxes_deployed"] == 1
        and totals["fixed_pct"] == 0
    )


def test_summarise_counts_boxes_and_plants():
    boxes = [_box("up", {"L01": "present", "L02": "removed", "L03": "not_planted"}),
             {**_box("not_deployed", {}), "id": "b2"}, {**_box("late", {"W01": "remediated"}), "id": "b3"}]  # fmt: skip
    totals = rm.summarise(boxes)
    assert (
        totals["boxes_up"] == 2
        and totals["boxes_deployed"] == 2
        and totals["boxes"] == 3
    )
    assert totals["plants"] == {
        "present": 1,
        "removed": 1,
        "not_planted": 1,
        "remediated": 1,
    }
    assert (
        totals["fixed_pct"] == 67
    )  # 2 of the 3 planted plants are remediated or removed


RUNNING = {
    "deployed": True,
    "running": True,
    "agent_online": True,
    "checked_at": 99.0,
    "launched_at": -5000.0,
}


@pytest.mark.parametrize(
    ("beat", "state"),
    [
        ({"beat_at": 99.0, "status": "ready"}, "up"),
        ({"beat_at": 99.0, "status": "setup"}, "provisioning"),
        ({"beat_at": 99.0, "status": "failed"}, "failed"),
        ({"beat_at": 100.0 - rm.BEAT_LATE - 1, "status": "ready"}, "late"),
        ({"beat_at": 100.0 - rm.BEAT_DOWN - 1, "status": "ready"}, "down"),
        (
            {"beat_at": None},
            "up",
        ),  # watched, no heartbeat yet, an old box: polled health
    ],
)
def test_a_heartbeat_decides_the_health_of_a_running_box(beat, state):
    assert rm.box_health(RUNNING, now=100.0, interval=10.0, beat=beat) == state


def test_before_its_first_heartbeat_a_new_box_is_provisioning_at_most():
    new = {**RUNNING, "launched_at": 90.0}
    assert (
        rm.box_health(new, now=100.0, interval=10.0, beat={"beat_at": None})
        == "provisioning"
    )
    assert (
        rm.box_health(new, now=100.0, interval=10.0) == "up"
    )  # not watched: polled health only


def test_a_stopped_or_gone_box_ignores_its_last_heartbeat():
    beat = {"beat_at": 99.0, "status": "ready"}
    assert (
        rm.box_health(
            {**RUNNING, "running": False}, now=100.0, interval=10.0, beat=beat
        )
        == "down"
    )
    assert (
        rm.box_health({"deployed": False}, now=100.0, interval=10.0, beat=beat)
        == "not_deployed"
    )


def test_a_setup_run_still_going_long_after_it_began_has_failed_even_if_it_could_not_say_so():
    fresh = {
        "beat_at": 99.0,
        "status": "setup",
        "setup_since": 100.0 - rm.SETUP_GRACE + 60,
    }
    stale = {
        "beat_at": 99.0,
        "status": "setup",
        "setup_since": 100.0 - rm.SETUP_GRACE - 60,
    }
    assert (
        rm.box_health(RUNNING, now=100.0, interval=10.0, beat=fresh) == "provisioning"
    )
    assert rm.box_health(RUNNING, now=100.0, interval=10.0, beat=stale) == "failed"
    assert (
        rm.box_health(
            RUNNING, now=100.0, interval=10.0, beat={"beat_at": 99.0, "status": "??"}
        )
        == "provisioning"
    )


def test_a_box_that_goes_quiet_while_it_sets_up_is_still_provisioning():
    quiet = {
        "beat_at": 100.0 - rm.BEAT_DOWN - 300,
        "status": "setup",
        "setup_since": 0.0,
    }  # rebooting
    assert (
        rm.box_health(RUNNING, now=100.0, interval=10.0, beat=quiet) == "provisioning"
    )
    ready = {**quiet, "status": "ready"}
    assert (
        rm.box_health(RUNNING, now=100.0, interval=10.0, beat=ready) == "down"
    )  # a ready box that goes quiet is down
