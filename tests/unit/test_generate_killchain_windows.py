"""Unit tests for the APT-profile selector in generate-killchain-windows.py (design P2).

Mirrors the Linux suite: transparent refactor (byte-identical default), subset selection in
profile order, pinned-only + single-verified-test enforcement, no-overrides-yet, and the
Windows-registry invariant for each APT manifest. The executed .ps1 is deliberately
scrub-clean (no ATT&CK ids), so profile attribution is asserted from the YAML, not the file.
"""

from __future__ import annotations

import importlib.util
import io
import urllib.error
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
GEN_PATH = (
    REPO / "provisioning" / "windows" / "attack" / "generate-killchain-windows.py"
)
COMMITTED = (
    REPO / "provisioning" / "windows" / "attack" / "windows-killchain.generated.ps1"
)
APT_DIR = REPO / "scenarios" / "apt"


def _load_module():
    spec = importlib.util.spec_from_file_location(
        "generate_killchain_windows", GEN_PATH
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # top-level only; main() is __main__-guarded
    return mod


gen = _load_module()


# ── transparent refactor ───────────────────────────────────────────────────


def test_default_entries_equal_chain():
    assert gen.default_entries() == list(gen.CHAIN)


def test_registry_covers_every_chain_technique():
    for stage, tech, n, ov, do_clean in gen.CHAIN:
        assert tech in gen.REGISTRY
        assert gen.REGISTRY[tech] == (stage, n, ov, do_clean)


def test_registry_preserves_do_clean_flag():
    # T1547.001 persists (no cleanup); T1053.005 self-cleans — the 5th element must survive.
    assert gen.REGISTRY["T1547.001"][3] is False
    assert gen.REGISTRY["T1053.005"][3] is True


def test_registry_has_no_duplicate_windows_techniques():
    techs = [tech for _, tech, _, _, _ in gen.CHAIN]
    assert len(techs) == len(set(techs))


def test_default_render_is_byte_identical_to_committed():
    """Golden test: no --profile must reproduce the committed .ps1 byte-for-byte (incl. BOM)."""
    buf = io.BytesIO()
    try:
        gen.render(gen.default_entries(), buf)
    except (urllib.error.URLError, TimeoutError) as exc:  # offline dev, no cache
        pytest.skip(f"atomics unreachable and no KC_ATOMICS_CACHE: {exc}")
    assert buf.getvalue() == COMMITTED.read_bytes()


# ── load_profile: subset selection, ordering, pinned-only ──────────────────


def _write(tmp_path, doc):
    p = tmp_path / "prof.yml"
    p.write_text(yaml.safe_dump(doc), encoding="utf-8")
    return p


def test_load_profile_selects_windows_art_in_order(tmp_path):
    doc = {
        "kill_chain": [
            {"id": "a", "host": "windows", "technique": "T1033", "tool": "art"},
            {"id": "b", "host": "windows", "technique": "T1082", "tool": "art"},
        ]
    }
    entries = gen.load_profile(_write(tmp_path, doc))
    assert [tech for _, tech, _, _, _ in entries] == ["T1033", "T1082"]  # profile order
    assert entries[0][0] == gen.REGISTRY["T1033"][0]  # stage from registry


def test_load_profile_skips_gated_nongap_and_otherhost(tmp_path):
    doc = {
        "kill_chain": [
            {"id": "art", "host": "windows", "technique": "T1082", "tool": "art"},
            {"id": "gap", "host": "windows", "technique": "T1190", "tool": "none-gap"},
            {
                "id": "gat",
                "host": "windows",
                "technique": "T1003.003",
                "tool": "netexec",
                "gated": "enable_ad",
            },
            {"id": "lin", "host": "linux", "technique": "T1082", "tool": "art"},
        ]
    }
    entries = gen.load_profile(_write(tmp_path, doc), host="windows")
    assert [tech for _, tech, _, _, _ in entries] == ["T1082"]


def test_load_profile_aborts_on_unpinned_technique(tmp_path):
    doc = {
        "kill_chain": [
            {"id": "x", "host": "windows", "technique": "T1574.002", "tool": "art"}
        ]
    }
    with pytest.raises(SystemExit) as exc:
        gen.load_profile(_write(tmp_path, doc))
    assert exc.value.code == 2


def test_load_profile_accepts_matching_art_test(tmp_path):
    # T1057 registry test is 2; naming it explicitly is fine.
    doc = {
        "kill_chain": [
            {
                "id": "x",
                "host": "windows",
                "technique": "T1057",
                "tool": "art",
                "art_tests": [2],
            }
        ]
    }
    entries = gen.load_profile(_write(tmp_path, doc))
    assert entries[0][1] == "T1057" and entries[0][2] == 2


def test_load_profile_aborts_on_wrong_art_test(tmp_path):
    # naming a DIFFERENT (unverified) test number of a pinned technique -> abort.
    doc = {
        "kill_chain": [
            {
                "id": "x",
                "host": "windows",
                "technique": "T1057",
                "tool": "art",
                "art_tests": [9],
            }
        ]
    }
    with pytest.raises(SystemExit) as exc:
        gen.load_profile(_write(tmp_path, doc))
    assert exc.value.code == 2


def test_load_profile_aborts_on_overrides(tmp_path):
    doc = {
        "kill_chain": [
            {
                "id": "x",
                "host": "windows",
                "technique": "T1082",
                "tool": "art",
                "overrides": {"foo": "bar"},
            }
        ]
    }
    with pytest.raises(SystemExit):
        gen.load_profile(_write(tmp_path, doc))


def test_load_profile_aborts_when_no_windows_steps(tmp_path):
    doc = {
        "kill_chain": [
            {"id": "l", "host": "linux", "technique": "T1082", "tool": "art"}
        ]
    }
    with pytest.raises(SystemExit):
        gen.load_profile(_write(tmp_path, doc), host="windows")


# ── real manifests: fin7 loads on Windows; Windows techniques are pinned ────


def test_extra_registry_is_selectable_and_disjoint_from_chain():
    chain_techs = {t for _, t, _, _, _ in gen.CHAIN}
    extra_techs = {t for _, t, _, _, _ in gen.EXTRA}
    assert extra_techs, "EXTRA should hold profile-only signature atomics"
    assert chain_techs.isdisjoint(extra_techs), (
        "EXTRA must not duplicate a CHAIN technique"
    )
    for _, t, _, _, _ in gen.EXTRA:
        assert t in gen.REGISTRY, f"{t} must be selectable by a profile"
    # the default chain excludes EXTRA, so `make attack-windows` stays byte-identical
    assert extra_techs.isdisjoint({t for _, t, _, _, _ in gen.default_entries()})


def test_apt41_windows_leg_loads_fodhelper():
    entries = gen.load_profile(
        APT_DIR / "apt41-cross-platform-espionage.yml", host="windows"
    )
    assert [t for _, t, _, _, _ in entries] == ["T1548.002"]  # the sole Windows step
    assert entries[0][2] == gen.REGISTRY["T1548.002"][1]  # pinned registry test number


def test_fin7_manifest_loads_on_windows():
    manifest = APT_DIR / "fin7-windows-carbanak.yml"
    entries = gen.load_profile(manifest, host="windows")
    doc = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    assert {tech for _, tech, _, _, _ in entries} == set(
        doc["ground_truth"]["techniques"]
    )


@pytest.mark.parametrize(
    "manifest", sorted(APT_DIR.glob("*.yml")), ids=lambda p: p.stem
)
def test_windows_host_techniques_are_pinned(manifest):
    doc = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    win_exec = {
        s["technique"]
        for s in doc.get("kill_chain", [])
        if s.get("tool", "art") == "art"
        and not s.get("gated")
        and s.get("host") == "windows"
        and "technique" in s
    }
    assert win_exec <= set(gen.REGISTRY), (
        f"{manifest.name}: {sorted(win_exec - set(gen.REGISTRY))} not in the pinned Windows registry"
    )
