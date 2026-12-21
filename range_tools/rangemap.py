"""Range map: the plant manifest, plant states, box health and the timeline.

Pure logic, no I/O beyond reading the manifest: the collectors (range_tools/rangemap_collect.py)
observe the boxes and run the read-only probes, and this module turns what they saw into the
states the map shows. The manifest is provisioning/posture/plants.yaml.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import yaml

MANIFEST = (
    Path(__file__).resolve().parent.parent / "provisioning" / "posture" / "plants.yaml"
)

# kind -> (required arguments, optional arguments); the probes take them in this order
LINUX_KINDS = {
    "mode": (("path", "bits"), ()),
    "cap": (("path",), ()),
    "exists": (("path",), ()),
    "line": (("path", "pattern"), ("absent",)),
    "unit": (("name",), ()),
    "account": (("name", "check"), ()),
    "pkgold": (("package",), ()),
    "dpkgmod": (("path",), ()),
}
WINDOWS_KINDS = {
    "file": (("path",), ()),
    "regvalue": (("key", "name"), ()),
    "service": (("name",), ()),
    "service_sddl": (("name", "pattern"), ()),
    "acl": (("path", "pattern"), ()),
    "task": (("name",), ()),
    "path_entry": (("entry",), ()),
    "wmi": (("class", "name"), ()),
    "adcs_ace": (("template", "right"), ()),
}
SET_KINDS = {"linux": LINUX_KINDS, "windows": WINDOWS_KINDS, "adcs": WINDOWS_KINDS}

WEAK_STATES = ("present", "partial")
FIXED_STATES = ("remediated", "removed")
OFF_STATES = ("not_deployed", "unknown")  # boxes whose plants the totals leave out
MATCHER_FIELDS = {
    "check",
    "object",
    "text",
    "layer",
}  # a plant's posture matchers (range_tools/rangemap_posture.py)
PROVISIONING_GRACE = (
    1200.0  # seconds a new instance may take before its agent first reports
)
DOWN_AFTER = 60.0  # seconds without a good check before a running box counts as down
BEAT_LATE = 8.0  # seconds without a heartbeat (one every 2 s) before a box is late
BEAT_DOWN = 20.0  # ... and before it is down
# A setup run still going this long after its first heartbeat has failed even if it could not say
# so (a setup killed by a timeout leaves no error.txt). The domain controller's setup takes longest.
SETUP_GRACE = 5400.0
SETUP_HEALTH = {
    "ready": "up",
    "setup": "provisioning",
    "failed": "failed",
}  # heartbeat -> health


def load_inventory(path: str | Path | None = None) -> dict:
    """Read the manifest; raise ValueError naming every problem if it is not valid."""
    data = yaml.safe_load(Path(path or MANIFEST).read_text(encoding="utf-8")) or {}
    errors = validate_inventory(data)
    if errors:
        raise ValueError("plants manifest: " + "; ".join(errors))
    return data


def validate_inventory(data: dict) -> list[str]:
    """Every problem with a manifest, as readable messages (empty when it is valid)."""
    return [
        *_box_errors(data.get("boxes") or []),
        *_plant_errors(data.get("plants") or []),
    ]


def _box_errors(boxes: list) -> list[str]:
    errors, seen = [], set()
    for box in boxes:
        bid = box.get("id", "?")
        if bid in seen:
            errors.append(f"duplicate box id {bid}")
        seen.add(bid)
        if not box.get("role") and not box.get("docker"):
            errors.append(f"box {bid}: needs a role or a docker name")
        errors += [
            f"box {bid}: unknown plant set '{s}'"
            for s in box.get("plant_sets") or []
            if s not in SET_KINDS
        ]
    return errors


def _plant_errors(plants: list) -> list[str]:
    errors, seen = [], set()
    for plant in plants:
        pid = plant.get("id", "?")
        if pid in seen:
            errors.append(f"duplicate plant id {pid}")
        seen.add(pid)
        kinds = SET_KINDS.get(plant.get("set"))
        if kinds is None:
            errors.append(f"plant {pid}: unknown plant set '{plant.get('set')}'")
            continue
        if not plant.get("title") or not plant.get("artefacts"):
            errors.append(f"plant {pid}: needs a title and at least one artefact")
        for index, artefact in enumerate(plant.get("artefacts") or []):
            errors += _artefact_errors(pid, index, artefact, kinds)
        errors += _matcher_errors(pid, plant.get("posture") or [])
    return errors


def _matcher_errors(pid: str, matchers: list) -> list[str]:
    errors = []
    for index, matcher in enumerate(matchers):
        if (
            not isinstance(matcher, dict)
            or not matcher
            or set(matcher) - MATCHER_FIELDS
        ):
            errors.append(
                f"{pid} posture matcher {index}: give one or more of {', '.join(sorted(MATCHER_FIELDS))}"
            )
        elif not all(isinstance(v, str) and v for v in matcher.values()):
            errors.append(
                f"{pid} posture matcher {index}: every field must be non-empty text"
            )
    return errors


def _artefact_errors(pid: str, index: int, artefact: dict, kinds: dict) -> list[str]:
    kind = artefact.get("kind")
    if kind not in kinds:
        return [f"{pid} artefact {index}: unknown kind '{kind}'"]
    required, optional = kinds[kind]
    errors = [
        f"{pid} artefact {index} ({kind}): missing {arg}"
        for arg in required
        if not artefact.get(arg)
    ]
    for arg in (*required, *optional):
        value = str(artefact.get(arg, ""))
        if (
            "\t" in value or "\n" in value
        ):  # the probes read one check per line, fields split on tabs
            errors.append(f"{pid} artefact {index}: a tab or a newline in {arg}")
    return errors


def plants_for_box(inventory: dict, box: dict) -> list[dict]:
    """The plants a box receives, set by set in the box's order, each set in manifest order."""
    return [
        p
        for s in box.get("plant_sets") or []
        for p in inventory["plants"]
        if p["set"] == s
    ]


def plant_state(results: list) -> str:
    """One probe's verdict on a plant: present, partial, remediated, removed or unknown.

    results: one entry per artefact, {"exists": bool, "weak": bool}, or None where the probe gave
    no answer for it.
    """
    if not results or any(r is None for r in results):
        return "unknown"
    weak = sum(1 for r in results if r["weak"])
    if weak == len(results):
        return "present"
    if weak:
        return "partial"
    return "remediated" if any(r["exists"] for r in results) else "removed"


def resolve_state(raw: str, seen_present: bool, previous: str | None) -> str:
    """The state the map shows, given the box's history of this plant.

    A plant never seen present is "not planted" (a skipped fixture earns no credit as removed); one
    that is weak again after a fix is "regressed", and stays so until it is fixed again.
    """
    if raw == "unknown":
        return "unknown"
    if raw in WEAK_STATES:
        return "regressed" if previous in (*FIXED_STATES, "regressed") else raw
    return raw if seen_present else "not_planted"


def box_health(obs: dict, now: float, interval: float, beat: dict | None = None) -> str:
    """up, late, down, provisioning, failed or not_deployed, from what the collectors last saw.

    With a heartbeat (`beat`, from rangemap_watch), the box's own setup state decides: up once
    its ready file is there, provisioning before, failed when its setup wrote error.txt. It is late
    after BEAT_LATE seconds without a heartbeat and down after BEAT_DOWN (the C2 rule: interval
    plus jitter plus grace); while it sets up, silence is expected (setups reboot), and a setup run
    still going SETUP_GRACE seconds after its first heartbeat is failed. Before the
    first heartbeat a new box is provisioning at most, and an older one whose session failed is late.

    Without one, the polled health: a box is late once its last good check is older than
    interval x 1.5 + 10 s, and down after DOWN_AFTER seconds.
    """
    if not obs.get("deployed"):
        return "not_deployed"
    if obs.get("running") is False:
        return "down"
    launched = obs.get("launched_at")
    if beat is not None and beat.get("beat_at") is not None:
        if beat.get("status") == "setup":
            # a box setting up may go quiet (its setup reboots it); judge it by how long this
            # setup run has taken, not by its heartbeat
            since = beat.get("setup_since") or beat["beat_at"]
            return "failed" if now - since > SETUP_GRACE else "provisioning"
        age = now - beat["beat_at"]
        if age > BEAT_DOWN:
            return "down"
        if age > BEAT_LATE:
            return "late"
        return SETUP_HEALTH.get(beat.get("status"), "provisioning")
    polled = _polled_health(obs, now, interval)
    if beat is None or polled != "up":
        return polled
    # watched but not heard from yet: SSM's word is enough only until a session has failed
    if launched is not None and now - launched < PROVISIONING_GRACE:
        return "provisioning"
    return "late" if beat.get("failures") else "up"


def _polled_health(obs: dict, now: float, interval: float) -> str:
    if obs.get("agent_online") is False:
        launched = obs.get("launched_at")
        return (
            "provisioning"
            if launched is not None and now - launched < PROVISIONING_GRACE
            else "down"
        )
    checked = obs.get("checked_at")
    if checked is None or now - checked > DOWN_AFTER:
        return "down"
    return "late" if now - checked > interval * 1.5 + 10 else "up"


def diff_events(old_boxes: list[dict], new_boxes: list[dict], now: float) -> list[dict]:
    """Timeline events: each box or plant whose state changed between two snapshots, and a box's
    plant checks pausing while it is busy and resuming (kind "plant_checks").

    Nothing on first sight, and nothing for a plant moving to or from unknown (a box going down
    would otherwise flood the timeline).
    """
    before = {b["id"]: b for b in old_boxes}
    events = []
    for box in new_boxes:
        prev = before.get(box["id"])
        if prev is None:
            continue
        if prev["state"] != box["state"]:
            events.append(
                _event(
                    now,
                    box,
                    None,
                    box.get("label", box["id"]),
                    prev["state"],
                    box["state"],
                )
            )
        deferred = bool(box.get("probe_deferred"))
        if bool(prev.get("probe_deferred")) != deferred:
            checks = ("checking", "deferred") if deferred else ("deferred", "checking")
            events.append(
                {
                    **_event(now, box, None, "Plant checks", *checks),
                    "kind": "plant_checks",
                }
            )
        was = {p["id"]: p["state"] for p in prev.get("plants", [])}
        for plant in box.get("plants", []):
            old = was.get(plant["id"])
            if old not in (None, plant["state"]) and "unknown" not in (
                old,
                plant["state"],
            ):
                events.append(
                    _event(now, box, plant["id"], plant["title"], old, plant["state"])
                )
    return events


def _event(
    now: float, box: dict, plant: str | None, title: str, old: str, new: str
) -> dict:
    return {
        "at": now,
        "box": box["id"],
        "plant": plant,
        "title": title,
        "from": old,
        "to": new,
    }


def summarise(boxes: list[dict]) -> dict:
    """Totals for the top bar: boxes up and deployed, plants by state (on deployed boxes only), and
    the share of planted plants that are fixed."""
    counts = Counter(
        p["state"]
        for b in boxes
        if b["state"] not in OFF_STATES
        for p in b.get("plants", [])
    )
    fixed = sum(counts[s] for s in FIXED_STATES)
    planted = fixed + sum(counts[s] for s in (*WEAK_STATES, "regressed"))
    return {
        "boxes": len(boxes),
        "boxes_up": sum(1 for b in boxes if b["state"] in ("up", "late")),
        "boxes_deployed": sum(1 for b in boxes if b["state"] not in OFF_STATES),
        "plants": dict(counts),
        "fixed_pct": round(100 * fixed / planted) if planted else None,
    }
