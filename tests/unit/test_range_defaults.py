"""Defaults that work for anyone who clones the repo (free, no AWS, no network).

The CrowdSentinel MCP server is found by scripts/cs_repo.sh (CS_REPO, else a sibling clone under
the names it is usually cloned as), the CEF seed runs only when a file is named, and `make help`
gives the real tunnel port.
"""

import os
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPTS = REPO / "scripts"


def _find(range_repo, **env):
    base = {k: v for k, v in os.environ.items() if k not in ("CS_REPO", "CS_MCP_DIR")}
    script = f'. "{SCRIPTS / "cs_repo.sh"}"; find_cs_repo "{range_repo}"'
    r = subprocess.run(
        ["bash", "-c", script],
        capture_output=True,
        text=True,
        env={**base, **env},
        timeout=30,
    )
    return r.returncode, r.stdout


def _clone(parent, name, executable=True):
    checkout = parent / name
    checkout.mkdir()
    launcher = checkout / "switch-transport.sh"
    launcher.write_text("#!/bin/sh\n")
    launcher.chmod(0o755 if executable else 0o644)
    return checkout.resolve()


@pytest.fixture
def range_repo(tmp_path):
    repo = tmp_path / "crowdsentinel-range"
    repo.mkdir()
    return repo


def test_a_sibling_clone_under_the_github_name_is_found(tmp_path, range_repo):
    cs = _clone(tmp_path, "CrowdSentinels-AI-MCP")
    assert _find(range_repo) == (0, str(cs))


def test_the_package_name_is_the_second_choice(tmp_path, range_repo):
    cs = _clone(tmp_path, "crowdsentinel-mcp-server")
    assert _find(range_repo) == (0, str(cs))


def test_cs_repo_beats_a_sibling(tmp_path, range_repo):
    _clone(tmp_path, "CrowdSentinels-AI-MCP")
    assert _find(range_repo, CS_REPO="/opt/cs") == (0, "/opt/cs")


def test_the_older_cs_mcp_dir_still_works(range_repo):
    assert _find(range_repo, CS_MCP_DIR="/opt/cs") == (0, "/opt/cs")


def test_a_checkout_without_an_executable_launcher_is_skipped(tmp_path, range_repo):
    _clone(tmp_path, "CrowdSentinels-AI-MCP", executable=False)
    assert _find(range_repo)[0] != 0


def test_no_personal_folder_names_are_searched(tmp_path, range_repo):
    _clone(tmp_path, "new-repo")
    assert _find(range_repo)[0] != 0
    for script in ("range.sh", "range-mcp.sh", "cs_repo.sh"):
        source = (SCRIPTS / script).read_text(encoding="utf-8")
        assert "new-repo" not in source, script


def _range(tmp_path, snippet, **env):
    """Source range.sh (aws stubbed) and run `snippet`; returns (exit code, stdout, stderr)."""
    stub = tmp_path / "bin"
    stub.mkdir(exist_ok=True)
    (stub / "aws").write_text("#!/bin/sh\necho 000000000000\n")
    (stub / "aws").chmod(0o755)
    base = {k: v for k, v in os.environ.items() if k != "SEED_DATA"}
    full = {
        **base,
        "PATH": f"{stub}{os.pathsep}{os.environ['PATH']}",
        "AWS_REGION": "eu-west-2",
        **env,
    }
    script = f'source "{SCRIPTS / "range.sh"}" >/dev/null 2>&1; {snippet}'
    r = subprocess.run(
        ["bash", "-c", script], capture_output=True, text=True, env=full, timeout=60
    )
    return r.returncode, r.stdout, r.stderr


def test_make_up_skips_the_cef_seed_when_no_file_is_named(tmp_path):
    rc, _, err = _range(tmp_path, "auto_seed")
    assert rc == 0 and "SEED_DATA" in err


def test_make_seed_without_a_file_says_how_to_name_one(tmp_path):
    rc, _, err = _range(tmp_path, "cmd_seed")
    assert rc != 0 and "FILE=" in err


def test_no_personal_seed_path_in_range_sh():
    assert "Desktop" not in (SCRIPTS / "range.sh").read_text(encoding="utf-8")


def test_make_help_gives_the_real_tunnel_port():
    out = subprocess.run(
        ["make", "help"], cwd=REPO, capture_output=True, text=True, check=True
    ).stdout
    connect = next(line for line in out.splitlines() if line.split()[:1] == ["connect"])
    assert "19200" in connect and "localhost:9200 " not in connect
