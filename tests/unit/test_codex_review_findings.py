"""RED tests for the codex-review findings on the P1-P4 branch (verified true positives).

Each test captures a defect and MUST fail against current code; the corresponding fix flips it
green. Behavioural where a harness is practical (bash function calls, apply mock); structural
(source-level) where a full behavioural harness isn't — PowerShell logic, and coverage.sh whose
real run needs Elasticsearch + Sigma.
"""

import json
import os
import subprocess
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
RANGE_SH = REPO / "scripts" / "range.sh"
WIN_GEN = REPO / "provisioning" / "windows" / "attack" / "generate-killchain-windows.py"


def _stub_bin():
    """range.sh runs `aws sts get-caller-identity` at top level (on source) under `set -e`, which
    aborts the source when there are no AWS creds (CI). Provide a stub `aws` so the PURE-logic
    functions below can be sourced + called without a live account."""
    d = Path(tempfile.gettempdir()) / "range_test_stub_bin"
    d.mkdir(exist_ok=True)
    aws = d / "aws"
    if not aws.exists():
        aws.write_text("#!/bin/sh\necho 000000000000\n")
        aws.chmod(0o755)
    return str(d)


def _bash(snippet, cwd=None):
    """source range.sh (its `BASH_SOURCE == $0` guard keeps the dispatch from running) and run
    the snippet against the sourced functions; return (returncode, combined output)."""
    env = {
        **os.environ,
        "PATH": _stub_bin() + os.pathsep + os.environ.get("PATH", ""),
        "AWS_REGION": "us-east-1",
    }
    r = subprocess.run(
        ["bash", "-c", f'source "{RANGE_SH}" >/dev/null 2>&1; {snippet}'],
        capture_output=True,
        text=True,
        cwd=str(cwd or REPO),
        env=env,
    )
    return r.returncode, r.stdout + r.stderr


# ── #7 (range.sh:484): resolve_apt_manifest must fail closed on an ambiguous prefix ──
def test_resolve_apt_manifest_rejects_ambiguous_prefix():
    rc, out = _bash("resolve_apt_manifest apt")  # matches apt29* AND apt41*
    assert rc != 0, (
        f"ambiguous 'apt' silently resolved instead of failing closed -> {out!r}"
    )


def test_resolve_apt_manifest_exact_slug_still_resolves():
    rc, out = _bash("resolve_apt_manifest apt29")
    assert rc == 0 and "apt29" in out, out


# ── #5 (range.sh:455): default attack-windows manifest must not claim profile-only T1548.002 ──
def test_default_windows_manifest_excludes_profile_only_technique(tmp_path):
    (tmp_path / ".runs").mkdir()
    (tmp_path / "scripts").mkdir()
    # override HERE so the manifest writes into tmp (not the repo .runs), but grep the REAL
    # generator via src_override so we exercise the real default-technique derivation.
    snippet = (
        f'HERE="{tmp_path}/scripts"; '
        f'write_run_manifest windows 2026-01-01T00:00:00Z 2026-01-01T00:01:00Z "{WIN_GEN}"'
    )
    rc, out = _bash(snippet)
    manifest = tmp_path / ".runs" / "attack-windows.json"
    assert manifest.exists(), f"manifest not written (rc={rc}): {out!r}"
    techs = json.loads(manifest.read_text())["techniques"]
    assert "T1548.002" not in techs, (
        f"default windows run falsely claims fodhelper fired: {techs}"
    )


# ── #4 (range.sh:543): the Windows-profile YAML parse must run in the project env (uv) ──
def test_profile_host_techniques_parses_yaml_in_project_env():
    block = RANGE_SH.read_text().split("profile_host_techniques()", 1)[1][:1200]
    assert "uv run" in block, (
        "profile_host_techniques parses the manifest with bare python3; on a fresh uv-only "
        "install system python3 lacks pyyaml, so every Windows profile run dies on 'import yaml'"
    )


# ── #3 (stage_attack_dwell.py:370 + coverage.sh): DWELL widens the window; coverage must follow ──
def test_dwell_manifest_carries_techniques():
    src = (REPO / "scripts" / "stage_attack_dwell.py").read_text()
    block = src.split('f"dwell-{slug}.json"', 1)[1][:600]
    assert "techniques" in block, (
        "dwell-<slug>.json omits techniques, so make coverage can't score the moved TTPs"
    )


def test_coverage_accounts_for_dwell_window():
    cov = (REPO / "scripts" / "coverage.sh").read_text().lower()
    assert "dwell" in cov, (
        "coverage.sh never selects dwell-<slug>.json, so it searches only the narrow burst "
        "window and reports the DWELL-moved TTPs as false misses"
    )


# ── #6 (attack-tools.ps1:94): sentinel must not fire during profile-only runs ──
def test_sentinel_not_fired_unconditionally_in_profile_mode():
    ps = (REPO / "provisioning" / "windows" / "attack-tools.ps1").read_text()
    run_block = ps.split("if ($RunScenario)", 1)[1]
    before_sentinel = run_block.split("Invoke-RangeScenario", 1)[0]
    assert "KillChainFile" in before_sentinel, (
        "Invoke-RangeScenario (the cs-range T1059.001 cradle) runs unconditionally before the "
        "profile chain, adding an undeclared technique to every fin7/apt41 profile run"
    )


# ══ Codex RE-REVIEW findings (round 2) ══════════════════════════════════════

import subprocess as _sp  # noqa: E402


# #4 (README:109): the documented launcher scripts/range-mcp.sh must be tracked, or a fresh
# checkout of this branch fails at the primary setup command with "No such file or directory".
def test_range_mcp_launcher_is_tracked():
    r = _sp.run(
        ["git", "-C", str(REPO), "ls-files", "scripts/range-mcp.sh"],
        capture_output=True,
        text=True,
    )
    assert r.stdout.strip(), (
        "scripts/range-mcp.sh is referenced by README but not tracked in git"
    )


# #6 (coverage.sh:129): a dwell manifest may replace the attack manifest ONLY for the same host,
# else a newer Linux dwell hijacks Windows coverage. The dwell-selection loop must check host.
def test_coverage_dwell_selection_filters_by_host():
    cov = (REPO / "scripts" / "coverage.sh").read_text()
    block = cov.split("dwell-*.json", 1)[1][:500]
    assert "COV_HOST" in block and ("host" in block.lower()), (
        "coverage.sh selects a dwell manifest without checking its host -> cross-host hijack"
    )


# #7 (range.sh:723): a bad/leg-less Windows profile must fail closed BEFORE the EVTX ingest,
# not after mutating ES. The profile validation must precede run_evtx_ingest in the function.
def test_windows_profile_resolved_before_evtx_ingest():
    src = RANGE_SH.read_text()
    fn = src.split("cmd_attack_windows()", 1)[1].split("\n}\n", 1)[0]
    guard = fn.find("no executable Windows steps")  # the early fail-closed guard
    ingest = fn.find("run_evtx_ingest")
    assert guard != -1 and ingest != -1 and guard < ingest, (
        "Windows profile is resolved/validated only AFTER run_evtx_ingest -> a bad APT still "
        "ingests the EVTX corpus"
    )
