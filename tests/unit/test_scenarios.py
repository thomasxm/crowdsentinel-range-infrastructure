"""Tier-3 unit tests for scenario-manifest validation (free, no AWS)."""

from pathlib import Path

import pytest

from range_tools.scenarios import load_manifest

REPO = Path(__file__).resolve().parents[2]
EXAMPLE = REPO / "scenarios" / "t1059-encoded-powershell.yml"
ALL_MANIFESTS = sorted(p for p in (REPO / "scenarios").rglob("*.yml"))


@pytest.mark.parametrize("manifest_path", ALL_MANIFESTS, ids=lambda p: p.name)
def test_every_shipped_manifest_is_schema_valid(manifest_path):
    """Every scenario in scenarios/ (incl. apt/ packs) must pass the schema."""
    manifest = load_manifest(manifest_path)
    assert manifest["name"]
    assert manifest["mitre_techniques"]
    assert all(d["type"] in {"lucene", "eql"} for d in manifest["expected_detections"])


def test_apt_packs_present_and_attributed():
    """The CTID-style named-APT packs ship and declare linux kill-chain steps."""
    apt = {p.stem for p in (REPO / "scenarios" / "apt").glob("*.yml")}
    assert {"fin6-linux-discovery-to-exfil", "apt29-linux-stealth-persistence"} <= apt
    fin6 = load_manifest(
        REPO / "scenarios" / "apt" / "fin6-linux-discovery-to-exfil.yml"
    )
    assert any(step["host"] == "linux" for step in fin6["kill_chain"])
    assert "T1003.008" in fin6["mitre_techniques"]  # /etc/shadow credential access


def test_example_manifest_is_valid():
    manifest = load_manifest(EXAMPLE)
    assert manifest["name"] == "t1059-encoded-powershell"
    assert "T1059.001" in manifest["mitre_techniques"]
    # Every expected detection must be a type CrowdSentinel `detect` supports (review M-1).
    assert all(d["type"] in {"lucene", "eql"} for d in manifest["expected_detections"])
    # A deterministic sentinel must exist for the E2E money-test (review H1).
    assert manifest["ground_truth"]["sentinel"]


def test_missing_required_field_raises(tmp_path):
    bad = tmp_path / "bad.yml"
    bad.write_text("name: broken\n", encoding="utf-8")  # missing required keys
    with pytest.raises(ValueError):
        load_manifest(bad)


def test_esql_detection_type_is_rejected(tmp_path):
    bad = tmp_path / "esql.yml"
    bad.write_text(
        "\n".join(
            [
                "name: esql-scenario",
                "mitre_techniques: [T1059.001]",
                "kill_chain:",
                "  - id: s1",
                "    executor: powershell",
                "    command: whoami",
                "ground_truth:",
                "  techniques: [T1059.001]",
                "expected_detections:",
                "  - rule: some_rule",
                "    type: esql",  # unsupported for the E2E assertion
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_manifest(bad)
