"""Range map probes: build the read-only check script for a box and read its answers.

The probe bodies are provisioning/posture/linux/probe.sh and windows/probe.ps1; the checks they run
come from the plant manifest (range_tools/rangemap.py), one tab-separated line per artefact.
"""

from __future__ import annotations

import re
from pathlib import Path

from range_tools.rangemap import SET_KINDS

POSTURE = Path(__file__).resolve().parent.parent / "provisioning" / "posture"
LINUX_PROBE = POSTURE / "linux" / "probe.sh"
WINDOWS_PROBE = POSTURE / "windows" / "probe.ps1"
CHECKS_END = "RANGEMAP_CHECKS_END"
INDEX = re.compile(r"[0-9]{1,4}")
EVIDENCE_LEN = 200  # the probes cut evidence to this too
# the Windows checks run on their thread at the lowest priority, in a heartbeat session or Run
# Command alike (a Linux probe gets nice/ionice from whatever starts bash); no quote, no backslash
WINDOWS_LOW_PRIORITY = (
    "try { [System.Threading.Thread]::CurrentThread.Priority = [System.Threading.ThreadPriority]::Lowest } "
    "catch { }"
)


def check_lines(plants: list[dict]) -> list[str]:
    """One line per artefact: plant, index, kind, then the kind's arguments in order."""
    lines = []
    for plant in plants:
        kinds = SET_KINDS[plant["set"]]
        for index, artefact in enumerate(plant["artefacts"]):
            required, optional = kinds[artefact["kind"]]
            fields = [
                plant["id"],
                str(index),
                artefact["kind"],
                *(str(artefact[a]) for a in required),
            ]
            fields += [str(artefact.get(a, "")) for a in optional]
            while fields[-1] == "":
                fields.pop()
            lines.append("\t".join(fields))
    return lines


def render_linux_probe(plants: list[dict]) -> str:
    """probe.sh with the checks for these plants fed to it as a here-document (bash)."""
    checks = "\n".join(check_lines(plants))
    return f"{LINUX_PROBE.read_text(encoding='utf-8')}\nrangemap_probe <<'{CHECKS_END}'\n{checks}\n{CHECKS_END}\n"


def render_windows_probe(plants: list[dict]) -> str:
    """probe.ps1 with the checks for these plants in a single-quoted here-string (PowerShell), run
    at the lowest thread priority."""
    checks = "\n".join(check_lines(plants))
    body = WINDOWS_PROBE.read_text(encoding="utf-8")
    return (f"{body}\n$RangeMapChecks = @'\n{checks}\n'@\n{WINDOWS_LOW_PRIORITY}\n"
            "Invoke-RangeMapProbe -Checks $RangeMapChecks\n")  # fmt: skip


def parse_probe_output(text: str) -> dict[str, dict[int, dict]]:
    """Result lines by plant and artefact index: {"exists", "weak"} (None when the box could not
    tell) and the evidence. Lines that are not results are ignored."""
    parsed: dict[str, dict[int, dict]] = {}
    for line in text.splitlines():
        fields = line.rstrip("\r").split("\t")
        # an index is ASCII digits only ("²".isdigit() is true, int("²") is not), and a box's
        # evidence is cut here whatever it sends
        if len(fields) < 6 or fields[0] != "R" or not INDEX.fullmatch(fields[2]):
            continue
        _, plant, index, exists, weak, detail = fields[:6]
        known = exists in ("0", "1") and weak in ("0", "1")
        result = {"exists": exists == "1" if known else None, "weak": weak == "1" if known else None,
                  "detail": detail[:EVIDENCE_LEN]}  # fmt: skip
        parsed = {**parsed, plant: {**parsed.get(plant, {}), int(index): result}}
    return parsed


def plant_results(plant: dict, parsed: dict[str, dict[int, dict]]) -> list[dict | None]:
    """The probe's answer for each of a plant's artefacts, None where it gave none."""
    answers = parsed.get(plant["id"], {})
    results = []
    for index in range(len(plant["artefacts"])):
        answer = answers.get(index)
        results.append(answer if answer and answer["exists"] is not None else None)
    return results


def artefact_label(artefact: dict) -> str:
    """What the artefact is, for people: a path, unit, account, package, key or template."""
    kind = artefact["kind"]
    if kind == "regvalue":
        return f"{artefact['key']}\\{artefact['name']}"
    if kind == "wmi":
        return f"{artefact['class']} {artefact['name']}"
    if kind == "adcs_ace":
        return f"template {artefact['template']} ({artefact['right']})"
    for field in ("path", "name", "package", "entry"):
        if artefact.get(field):
            return str(artefact[field])
    return kind
