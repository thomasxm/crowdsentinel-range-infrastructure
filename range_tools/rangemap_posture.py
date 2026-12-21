"""Range map and CrowdSentinel posture: what the posture scanner says about each plant.

The box's probe is the ground truth (is the artefact there, is it weak); posture is the defender's
tool. Showing both side by side shows what posture found, what it says it fixed, and where the two
disagree. Findings are read through the posture CLI (`crowdsentinel posture findings list -o json`),
read-only, and matched to plants by the `posture` matchers in provisioning/posture/plants.yaml.
"""

from __future__ import annotations

import json
import os
from datetime import datetime

from range_tools import rangemap_collect as rc

POSTURE_CLI = os.environ.get("RANGEMAP_POSTURE_CLI", "crowdsentinel")
PLANT_LAYERS = ("integrity", "triage", "config", "hardening", "local_weakness", "app_dependencies", "network",
                "active_directory")  # fmt: skip
ACTIVE_STATES = ("new", "open", "reopened")
PAGE_SIZE = 500
MAX_PAGES = 4
SHOWN = 12  # findings listed per plant


def normalise(finding: dict) -> dict:
    """The fields of a posture finding (ECS-shaped JSON) the map needs."""
    posture = finding.get("posture") or {}
    rule = finding.get("rule") or {}
    vulnerability = finding.get("vulnerability") or {}
    title = (
        (posture.get("untrusted") or {}).get("title") or vulnerability.get("id") or ""
    )
    return {
        "fingerprint": str(posture.get("fingerprint", ""))[:12],
        "state": posture.get("state", ""),
        "layer": posture.get("layer", ""),
        "check": posture.get("check_id")
        or rule.get("id")
        or vulnerability.get("id")
        or "",
        "object": (finding.get("package") or {}).get("name") or "",
        "title": str(title)[:300],
        "last_seen": _epoch(posture.get("last_seen")),
    }


def fetch_findings(host: str) -> list[dict]:
    """Every posture finding about this host in the layers plants show up in (all states), plus its
    active os_packages findings (for outdated-package plants), normalised."""
    layers = [arg for layer in PLANT_LAYERS for arg in ("--layer", layer)]
    found = _pages(["--host", host, "--all-states", *layers]) + _pages(
        ["--host", host, "--layer", "os_packages"]
    )
    return [normalise(f) for f in found]


def _pages(args: list[str]) -> list[dict]:
    found, offset = [], 0
    for _ in range(MAX_PAGES):
        out = rc.run([POSTURE_CLI, "posture", "findings", "list", *args, "--limit", str(PAGE_SIZE), "--offset",
                      str(offset), "-o", "json"], timeout=90)  # fmt: skip
        try:
            data = json.loads(out)
        except ValueError as exc:
            raise rc.CollectError("posture findings list: not JSON") from exc
        found += data.get("findings") or []
        offset += data.get("returned") or 0
        if not data.get("returned") or offset >= (data.get("total") or 0):
            break
    return found


def matchers_for(plant: dict) -> list[dict]:
    """The plant's own matchers, plus one per outdated-package artefact (its os_packages findings)."""
    packages = [
        {"layer": "os_packages", "object": a["package"]}
        for a in plant["artefacts"]
        if a["kind"] == "pkgold"
    ]
    return [*(plant.get("posture") or []), *packages]


def finding_matches(matcher: dict, finding: dict) -> bool:
    """True when every field the matcher gives matches the finding."""
    checks = (
        ("layer", lambda v: finding["layer"] == v),
        (
            "check",
            lambda v: finding["check"] == v or finding["check"].startswith(f"{v}:"),
        ),
        ("object", lambda v: finding["object"] == v),
        ("text", lambda v: v in f"{finding['title']} {finding['object']}"),
    )
    return all(test(matcher[key]) for key, test in checks if key in matcher)


def plant_posture(
    plant: dict, findings: list[dict], since: float | None
) -> dict | None:
    """What posture says about a plant: open, fixed, excepted or not_reported, from the findings
    last seen since `since` (the box's start: an older box's findings say nothing about this one).
    None when the plant has no matchers."""
    matchers = matchers_for(plant)
    if not matchers:
        return None
    hits = [f for f in findings if (since is None or (f["last_seen"] or 0) >= since)
            and any(finding_matches(m, f) for m in matchers)]  # fmt: skip
    states = {f["state"] for f in hits}
    if not hits:
        state = "not_reported"
    elif states & set(ACTIVE_STATES):
        state = "open"
    elif "fixed" in states:
        state = "fixed"
    else:
        state = "excepted"
    hits = sorted(
        hits, key=lambda f: (f["state"] not in ACTIVE_STATES, -(f["last_seen"] or 0))
    )
    return {"state": state, "count": len(hits), "findings": hits[:SHOWN]}


def _epoch(stamp: str | None) -> float | None:
    if not stamp:
        return None
    try:
        return datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None
