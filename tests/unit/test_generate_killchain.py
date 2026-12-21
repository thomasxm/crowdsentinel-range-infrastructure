"""Unit tests for the APT-profile selector in generate-killchain.py (design P1).

Covered:
- the refactor is transparent: default_entries() == the committed CHAIN, and rendering
  with no profile is byte-identical to the committed killchain.generated.sh (golden test);
- a profile selects only its own techniques, in profile order, as a SUBSET of the pinned
  registry (never a bare/unpinned technique);
- profile overrides are allowlist- and scratch-scope-validated (low-trust input);
- the CI invariant: each APT manifest's executable techniques == its ground_truth.techniques.

Network is only needed by the golden render test (skipped offline unless KC_ATOMICS_CACHE
points at a populated atomics cache).
"""

from __future__ import annotations

import importlib.util
import io
import urllib.error
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
GEN_PATH = REPO / "provisioning" / "linux" / "attack" / "generate-killchain.py"
COMMITTED = REPO / "provisioning" / "linux" / "attack" / "killchain.generated.sh"
APT_DIR = REPO / "scenarios" / "apt"


def _load_module():
    spec = importlib.util.spec_from_file_location("generate_killchain", GEN_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # top-level only; main() is __main__-guarded
    return mod


gen = _load_module()


# ── the refactor is transparent ────────────────────────────────────────────


def test_default_entries_equal_chain():
    assert gen.default_entries() == list(gen.CHAIN)


def test_registry_covers_every_chain_technique():
    for tactic, tech, tests, ov in gen.CHAIN:
        assert tech in gen.REGISTRY
        assert gen.REGISTRY[tech] == (tactic, tests, ov)


def test_registry_has_no_duplicate_linux_techniques():
    techs = [tech for _, tech, _, _ in gen.CHAIN]
    assert len(techs) == len(set(techs)), "a dict-keyed registry would drop a duplicate"


def test_default_render_is_byte_identical_to_committed():
    """Golden test: no --profile must reproduce the committed file exactly."""
    buf = io.StringIO()
    try:
        gen.render(gen.default_entries(), buf, profile=None)
    except (urllib.error.URLError, TimeoutError) as exc:  # offline dev, no cache
        pytest.skip(f"atomics unreachable and no KC_ATOMICS_CACHE: {exc}")
    assert buf.getvalue() == COMMITTED.read_text(encoding="utf-8")


# ── override allowlist (low-trust profile input) ───────────────────────────


@pytest.mark.parametrize(
    "overrides",
    [
        {"file_or_folder": "/tmp/.cache.db"},
        {"output_file": "/var/tmp/.backup.tgz"},
        {"input_file_folder": "/etc/hostname"},
        {"search_path": "/home/user"},
        {"overwrite_source": "/dev/zero"},
        {"overwrite_source": "/tmp/.seed"},
        {},
        None,
    ],
)
def test_validate_overrides_accepts_safe(overrides):
    assert gen.validate_overrides("T1485", overrides) == dict(overrides or {})


@pytest.mark.parametrize(
    "overrides",
    [
        {"file_to_overwrite": "/etc/passwd"},  # write outside scratch
        {"file_or_folder": "/usr/bin/x"},  # write outside scratch
        {"overwrite_source": "/dev/sda"},  # disk device, not zero/urandom/scratch
        {"search_path": "/etc"},  # read outside allowed roots
        {"totally_unknown_key": "/tmp/x"},  # key not on the allowlist
        {"output_file": "relative/path"},  # not absolute scratch
    ],
)
def test_validate_overrides_rejects_dangerous(overrides):
    with pytest.raises(SystemExit) as exc:
        gen.validate_overrides("T1485", overrides)
    assert exc.value.code == 2


# Codex review P1 (generate-killchain.py:242): the scratch-scope check is a raw string
# `startswith()`, so a traversal like /tmp/../../etc/passwd or a shell metacharacter slips
# through even though it resolves outside scratch — and these values feed destructive
# T1485/T1222 atomics. The resolved path must be canonicalized + kept under scratch, and
# metacharacters rejected. RED until validate_overrides canonicalizes and rejects metachars.
@pytest.mark.parametrize(
    "overrides",
    [
        {"file_to_overwrite": "/tmp/../../etc/passwd"},  # traversal escapes /tmp
        {"output_file": "/var/tmp/../../../etc/shadow"},  # traversal escapes /var/tmp
        {"file_or_folder": "/tmp/x; rm -rf /"},  # shell metachar -> extra command/path
        {"file_to_overwrite": "/tmp/$(cat /etc/passwd)"},  # command substitution
        {"file_to_overwrite": "/tmp/a`id`"},  # backtick substitution
    ],
)
def test_validate_overrides_rejects_traversal_and_metachars(overrides):
    with pytest.raises(SystemExit) as exc:
        gen.validate_overrides("T1485", overrides)
    assert exc.value.code == 2


# ── load_profile: subset selection, ordering, pinned-only ──────────────────


def _write(tmp_path, doc):
    p = tmp_path / "prof.yml"
    p.write_text(yaml.safe_dump(doc), encoding="utf-8")
    return p


def test_load_profile_selects_art_linux_in_order(tmp_path):
    doc = {
        "kill_chain": [
            {"id": "a", "host": "linux", "technique": "T1082", "tool": "art"},
            {"id": "b", "host": "linux", "technique": "T1059.004", "tool": "art"},
        ]
    }
    entries = gen.load_profile(_write(tmp_path, doc))
    assert [tech for _, tech, _, _ in entries] == [
        "T1082",
        "T1059.004",
    ]  # profile order
    # tactic + tests come from the pinned registry
    assert entries[0][0] == gen.REGISTRY["T1082"][0]
    assert entries[1][2] == gen.REGISTRY["T1059.004"][1]


def test_load_profile_skips_gated_nongap_and_otherhost(tmp_path):
    doc = {
        "kill_chain": [
            {"id": "art", "host": "linux", "technique": "T1082", "tool": "art"},
            {"id": "gap", "host": "linux", "technique": "T1190", "tool": "none-gap"},
            {
                "id": "gat",
                "host": "linux",
                "technique": "T1003.008",
                "tool": "netexec",
                "gated": "enable_ad",
            },
            {"id": "win", "host": "windows", "technique": "T1059.004", "tool": "art"},
        ]
    }
    entries = gen.load_profile(_write(tmp_path, doc), host="linux")
    assert [tech for _, tech, _, _ in entries] == ["T1082"]


def test_load_profile_aborts_on_unpinned_technique(tmp_path):
    doc = {
        "kill_chain": [
            {"id": "x", "host": "linux", "technique": "T1574.006", "tool": "art"}
        ]
    }
    with pytest.raises(SystemExit) as exc:
        gen.load_profile(_write(tmp_path, doc))
    assert exc.value.code == 2


def test_load_profile_accepts_art_tests_subset_of_registry(tmp_path):
    # T1059.004 registry default is [5, 8, 9]; selecting a subset [5] is allowed.
    doc = {
        "kill_chain": [
            {
                "id": "x",
                "host": "linux",
                "technique": "T1059.004",
                "tool": "art",
                "art_tests": [5],
            }
        ]
    }
    entries = gen.load_profile(_write(tmp_path, doc))
    assert entries[0][2] == [5]


def test_load_profile_aborts_on_art_tests_outside_registry(tmp_path):
    # 99 is not among T1059.004's pinned/verified registry tests -> abort (never run an
    # unverified test of a pinned technique).
    doc = {
        "kill_chain": [
            {
                "id": "x",
                "host": "linux",
                "technique": "T1059.004",
                "tool": "art",
                "art_tests": [5, 99],
            }
        ]
    }
    with pytest.raises(SystemExit) as exc:
        gen.load_profile(_write(tmp_path, doc))
    assert exc.value.code == 2


def test_load_profile_aborts_on_bad_override(tmp_path):
    doc = {
        "kill_chain": [
            {
                "id": "x",
                "host": "linux",
                "technique": "T1485",
                "tool": "art",
                "overrides": {"file_to_overwrite": "/etc/passwd"},
            },
        ]
    }
    with pytest.raises(SystemExit):
        gen.load_profile(_write(tmp_path, doc))


def test_load_profile_aborts_when_no_executable_steps(tmp_path):
    doc = {
        "kill_chain": [
            {"id": "g", "host": "linux", "technique": "T1190", "tool": "none-gap"}
        ]
    }
    with pytest.raises(SystemExit):
        gen.load_profile(_write(tmp_path, doc))


def test_profile_override_merges_over_registry_default(tmp_path):
    # T1560.001 default overrides set input_file_folder + output_file; a profile that
    # overrides only output_file (to scratch) keeps the registry's input_file_folder.
    doc = {
        "kill_chain": [
            {
                "id": "c",
                "host": "linux",
                "technique": "T1560.001",
                "tool": "art",
                "overrides": {"output_file": "/tmp/.exfil.tgz"},
            },
        ]
    }
    entries = gen.load_profile(_write(tmp_path, doc))
    merged = entries[0][3]
    assert merged["output_file"] == "/tmp/.exfil.tgz"  # profile wins
    assert (
        merged["input_file_folder"] == gen.REGISTRY["T1560.001"][2]["input_file_folder"]
    )


# ── CI invariant: executable techniques == ground_truth (per real manifest) ─


@pytest.mark.parametrize(
    "manifest", sorted(APT_DIR.glob("*.yml")), ids=lambda p: p.stem
)
def test_apt_manifest_executable_techniques_match_ground_truth(manifest):
    doc = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    executable = {
        s["technique"]
        for s in doc.get("kill_chain", [])
        if s.get("tool", "art") == "art" and not s.get("gated") and "technique" in s
    }
    ground_truth = set(doc.get("ground_truth", {}).get("techniques", []))
    assert executable == ground_truth, (
        f"{manifest.name}: executable ART techniques {sorted(executable)} != "
        f"ground_truth {sorted(ground_truth)} — what runs must equal what is scored"
    )
    # every LINUX-host executable technique must be pinned in the Linux registry (Windows-host
    # steps are validated against the Windows registry in test_generate_killchain_windows.py).
    linux_exec = {
        s["technique"]
        for s in doc.get("kill_chain", [])
        if s.get("tool", "art") == "art"
        and not s.get("gated")
        and s.get("host") == "linux"
        and "technique" in s
    }
    assert linux_exec <= set(gen.REGISTRY), (
        f"{manifest.name}: {sorted(linux_exec - set(gen.REGISTRY))} not in the pinned Linux registry"
    )


# ── committed profile kill-chains must not drift from their manifest (offline) ─

ATTACK_DIR = REPO / "provisioning" / "linux" / "attack"


def _committed_profile_files():
    return sorted(
        p
        for p in ATTACK_DIR.glob("killchain.*.generated.sh")
        if p.name != "killchain.generated.sh"
    )


@pytest.mark.parametrize(
    "profile_file", _committed_profile_files(), ids=lambda p: p.name
)
def test_committed_profile_matches_manifest(profile_file):
    """A committed killchain.<slug>.generated.sh must fire exactly its manifest's
    executable techniques — catches a manifest edit that forgot `make gen-killchain`."""
    import re

    slug = profile_file.name[len("killchain.") : -len(".generated.sh")]
    manifests = sorted(APT_DIR.glob(f"{slug}*.yml"))
    assert manifests, f"committed {profile_file.name} has no scenarios/apt/{slug}*.yml"
    doc = yaml.safe_load(manifests[0].read_text(encoding="utf-8"))
    # Host-aware: a killchain.<slug>.generated.sh carries ONLY the manifest's Linux-host
    # steps — the generator filters with `step.get("host", "linux") != "linux"` (generate-
    # killchain.py). A cross-platform profile (e.g. apt41) routes its Windows-host steps to
    # windows-killchain.<slug>.generated.ps1, so they must NOT be expected here. Mirror the
    # generator's default-host filter exactly.
    expected = {
        s["technique"]
        for s in doc.get("kill_chain", [])
        if s.get("tool", "art") == "art"
        and not s.get("gated")
        and s.get("host", "linux") == "linux"
        and "technique" in s
    }
    got = set(
        re.findall(
            r'KC_STAGES\+=\("[^|]+\|(T\d{4}(?:\.\d{3})?)\|',
            profile_file.read_text(encoding="utf-8"),
        )
    )
    assert got == expected, (
        f"{profile_file.name} is stale vs {manifests[0].name}: fires {sorted(got)}, "
        f"manifest expects {sorted(expected)} — run `make gen-killchain APT={slug}`"
    )


# Codex re-review P1 (generate-killchain.py:159): the atomics cache is keyed by technique path
# only, so a cache populated under a DIFFERENT (older/local) ART SHA would be trusted and feed
# unverified commands into the executed kill-chain. Namespace the cache by SHA -> stale = MISS.
def test_atomics_cache_is_namespaced_by_sha(tmp_path, monkeypatch):
    import urllib.request

    t = "T9999"
    stale = tmp_path / t  # old un-namespaced layout (or a different SHA's cache)
    stale.mkdir()
    (stale / f"{t}.yaml").write_text("stale: true\n", encoding="utf-8")
    monkeypatch.setenv("KC_ATOMICS_CACHE", str(tmp_path))

    class _Resp:
        def read(self):
            return b"fresh: true\n"

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: _Resp())
    result = gen.fetch(t)
    assert result == {"fresh": True}, (
        "stale cache under the wrong SHA namespace was trusted"
    )
    assert (
        tmp_path / gen.SHA / t / f"{t}.yaml"
    ).is_file()  # fresh content cached SHA-namespaced
