"""The committed CS IR demo plants are what generate_plants.py writes, and they hide every C2 URL."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

DEMO = Path(__file__).resolve().parents[2] / "scenarios" / "ir-demo"
_spec = importlib.util.spec_from_file_location(
    "generate_plants", DEMO / "generate_plants.py"
)
generate_plants = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(generate_plants)


def test_main_check_passes_on_the_committed_plants():
    assert generate_plants.main(["--check"]) == 0, "run: make gen-ir-demo, then commit"


def test_no_c2_host_is_in_plain_text_in_what_the_boxes_run():
    truth = json.loads((DEMO / "ground-truth.json").read_text())
    scripts = (DEMO / "plant-windows.generated.ps1").read_text() + (
        DEMO / "plant-linux.generated.sh"
    ).read_text()
    assert len(truth["plants"]) == 7
    for plant in truth["plants"]:
        assert plant["c2_host"] not in scripts, plant["id"]
