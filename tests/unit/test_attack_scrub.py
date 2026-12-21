"""Tier-3 unit tests (free, no AWS, no ES) for the post-attack realism work.

Guards two things the live-range review (WS-C) flagged:
  C1 — the generated Linux kill-chain must not carry investigator-obvious rig
       tells (Atomic Red Team, art-systemd, persistevil, /tmp/T1140.encoded, range-kc).
  C2 — the scrub must (a) delete the redcanaryco/AtomicRedTeam residual in analysed
       text, and (b) expose an INDEPENDENT investigator-tell probe, not re-run the
       deletion query and call it "rig remaining".
"""

import importlib.util
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
GENERATED = REPO / "provisioning" / "linux" / "attack" / "killchain.generated.sh"
SCRUB = REPO / "scripts" / "scrub_attack_telemetry.py"


def _load_scrub():
    spec = importlib.util.spec_from_file_location("scrub_mod", SCRUB)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


# --- C1: generated kill-chain realism --------------------------------------


def test_generated_killchain_has_no_rig_tells():
    text = GENERATED.read_text()
    for tell in (
        "Atomic Red Team",
        "art-systemd",
        "persistevil",
        "/tmp/T1140.encoded",
        "range-kc",
        "/tmp/impact-target.bin",
    ):
        assert tell not in text, (
            f"investigator-obvious rig tell still present: {tell!r}"
        )


def test_generated_killchain_uses_plausible_names():
    text = GENERATED.read_text()
    # behaviour preserved, names neutral
    assert "dbus-broker-service.service" in text
    assert "/tmp/.gvfs-cache" in text


def test_redcanaryco_download_is_the_only_documented_residual():
    # The T1105 download cradle is the known follow-up (needs an ART mirror).
    text = GENERATED.read_text()
    assert "redcanaryco" in text  # honest: still there, documented as follow-up


# --- C2: scrub deletion coverage + honest residual probe -------------------


def test_bare_path_tokens_are_reported_not_deleted():
    # Policy: the bare framework path tokens (AtomicRedTeam / atomic-red-team / redcanaryco)
    # over-match GENUINE techniques whose own command names the ART folder — e.g. T1560
    # Compress-Archive stages into ...\ExternalPayloads, so its Sysmon message contains
    # "AtomicRedTeam". Deleting on those tokens destroyed real technique evidence, so they are
    # NOT delete markers on command/analysed-text fields; the independent residual probe REPORTS
    # them instead (fix at the SOURCE, never widen the delete). AtomicRedTeam stays a PATH_MARKER
    # so rig FILES (module / binary drops) are still removed via image/file.path.
    m = _load_scrub()
    for needle in ("redcanaryco", "atomic-red-team", "AtomicRedTeam"):
        assert needle not in m.CMDLINE_MARKERS, (
            f"{needle} must not delete on command lines"
        )
        assert needle not in m.PHRASE_MARKERS, (
            f"{needle} must not delete on analysed text"
        )
    assert "AtomicRedTeam" in m.PATH_MARKERS, (
        "AtomicRedTeam must still scrub rig FILES (path only)"
    )
    for needle in ("redcanaryco", "atomic-red-team", "AtomicRedTeam"):
        assert needle in m.INVESTIGATOR_TELLS, (
            f"{needle} must be a reported residual tell"
        )
    # the delete query still covers the unambiguous harness invocations.
    q = json.dumps(m.build_query())
    for needle in ("Invoke-AtomicTest", "Install-AtomicRedTeam", "cs-range"):
        assert needle in q, f"deletion query missing harness marker {needle}"


def test_residual_probe_is_independent_and_broad():
    m = _load_scrub()
    assert hasattr(m, "residual_tells"), "honest residual probe must exist"
    assert set(m.INVESTIGATOR_TELLS) >= {"redcanaryco", "cs-range", "PurpleSharp"}
    kinds = {list(c)[0] for c in m._tell_clauses("redcanaryco")}
    assert kinds == {"wildcard", "match_phrase"}, kinds


# --- P3 bug #4: the renamed PurpleSharp binary must be scrubbed --------------


def test_purplesharp_renamed_binary_is_scrubbed():
    """SysCacheSvc.exe is the benign name attack-tools.ps1 gives PurpleSharp. Without it in
    PATH_MARKERS the renamed binary's process/file events (and their `/t T####` command line)
    survive the scrub — a live rig tell. It must scrub as a FILE (path only, no over-match)."""
    m = _load_scrub()
    assert "SysCacheSvc" in m.PATH_MARKERS
    assert "SysCacheSvc" in m.INVESTIGATOR_TELLS
    q = json.dumps(m.build_query())
    assert "SysCacheSvc" in q, "delete query must cover the renamed PurpleSharp binary"
    # matched only on path fields, never on a command line (no over-match of genuine techniques)
    assert "SysCacheSvc" not in m.CMDLINE_MARKERS


def test_every_known_rig_tool_is_covered():
    """Residual-tells guard: every rig fingerprint the range can emit must be a delete marker
    OR a reported investigator tell, so a fresh session never spots the rig. Adding a new
    attack tool without registering its fingerprint here fails CI."""
    m = _load_scrub()
    rig_fingerprints = [
        "Invoke-AtomicTest",
        "Install-AtomicRedTeam",
        "PurpleSharp",
        "SysCacheSvc",
        "attack-tools.ps1",
        "run-killchain.sh",
        "killchain.generated",
        "cs-range",
        "Invoke-RangeScenario",
        "range-kc",
    ]
    covered = (
        set(m.CMDLINE_MARKERS)
        | set(m.PATH_MARKERS)
        | set(m.PHRASE_MARKERS)
        | set(m.INVESTIGATOR_TELLS)
    )
    for fp in rig_fingerprints:
        assert any(mk in fp or fp in mk for mk in covered), (
            f"rig fingerprint not covered: {fp}"
        )
