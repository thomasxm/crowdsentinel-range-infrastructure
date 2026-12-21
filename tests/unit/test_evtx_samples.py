"""scripts/range.sh resolve_evtx_dir: where the EVTX attack samples come from (free, no AWS, no network).

Anyone who clones the repo gets the samples: an existing EVTX_DIR is used as is, a missing one is
filled with the public sbousseaden set at a pinned commit. Nothing points at one person's folders
or at a private repository. The fetch is tested against a local git repository with two commits,
the older one pinned.
"""

import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
RANGE_SH = REPO / "scripts" / "range.sh"
GIT = [
    "git",
    "-c",
    "user.name=t",
    "-c",
    "user.email=t@example.invalid",
    "-c",
    "commit.gpgsign=false",
]


def _git(*args, cwd):
    return subprocess.run(
        [*GIT, *args], cwd=cwd, check=True, capture_output=True, text=True
    ).stdout.strip()


@pytest.fixture
def samples(tmp_path):
    """A bare repository: commit 1 has a/one.evtx, commit 2 adds b/two.evtx. Returns (url, commit 1)."""
    src = tmp_path / "src"
    (src / "a").mkdir(parents=True)
    _git("init", "-q", cwd=src)
    (src / "a" / "one.evtx").write_bytes(b"ElfFile\x00one")
    _git("add", "-A", cwd=src)
    _git("commit", "-q", "-m", "one", cwd=src)
    first = _git("rev-parse", "HEAD", cwd=src)
    (src / "b").mkdir()
    (src / "b" / "two.evtx").write_bytes(b"ElfFile\x00two")
    _git("add", "-A", cwd=src)
    _git("commit", "-q", "-m", "two", cwd=src)
    bare = tmp_path / "samples.git"
    _git("clone", "-q", "--bare", str(src), str(bare), cwd=tmp_path)
    _git("config", "uploadpack.allowReachableSHA1InWant", "true", cwd=bare)
    return f"file://{bare}", first


def _env(tmp_path, **env):
    """The environment for sourcing range.sh: aws stubbed, no EVTX_* from the caller's shell."""
    stub = tmp_path / "bin"
    stub.mkdir(exist_ok=True)
    (stub / "aws").write_text("#!/bin/sh\necho 000000000000\n")
    (stub / "aws").chmod(0o755)
    base = {k: v for k, v in os.environ.items() if not k.startswith("EVTX_")}
    return {
        **base,
        "PATH": f"{stub}{os.pathsep}{os.environ['PATH']}",
        "AWS_REGION": "eu-west-2",
        **env,
    }


def _script(*args):
    quoted = " ".join(f"'{a}'" for a in args)
    return f'source "{RANGE_SH}" >/dev/null 2>&1; rc=0; resolve_evtx_dir {quoted} || rc=$?; exit "$rc"'


def _resolve(tmp_path, *args, **env):
    """Source range.sh (aws stubbed) and run resolve_evtx_dir; returns (exit code, stdout, stderr)."""
    r = subprocess.run(
        ["bash", "-c", _script(*args)],
        capture_output=True,
        text=True,
        env=_env(tmp_path, **env),
        timeout=120,
    )
    return r.returncode, r.stdout, r.stderr


def _git_wrapper(tmp_path, on_fetch):
    """A `git` first on PATH that runs the shell snippet `on_fetch` before a fetch, then the real git."""
    stub = tmp_path / "bin"
    stub.mkdir(exist_ok=True)
    real = shutil.which("git")
    (stub / "git").write_text(
        f'#!/bin/sh\ncase " $* " in *" fetch "*) {on_fetch} ;; esac\nexec "{real}" "$@"\n'
    )
    (stub / "git").chmod(0o755)


def _leftovers(parent):
    return sorted(p.name for p in parent.iterdir() if ".partial." in p.name)


def test_an_existing_folder_is_used_as_is_without_fetching(tmp_path):
    mine = tmp_path / "my-samples"
    mine.mkdir()
    rc, out, _ = _resolve(
        tmp_path, EVTX_DIR=str(mine), EVTX_SAMPLES_URL="file:///nonexistent"
    )
    assert (rc, out) == (0, str(mine))


def test_the_argument_beats_evtx_dir(tmp_path):
    arg, env_dir = tmp_path / "arg", tmp_path / "env"
    arg.mkdir()
    env_dir.mkdir()
    rc, out, _ = _resolve(
        tmp_path,
        str(arg),
        EVTX_DIR=str(env_dir),
        EVTX_SAMPLES_URL="file:///nonexistent",
    )
    assert (rc, out) == (0, str(arg))


def test_a_missing_folder_gets_the_pinned_commit(tmp_path, samples):
    url, first = samples
    target = tmp_path / "cache" / "evtx"
    rc, out, err = _resolve(
        tmp_path, EVTX_DIR=str(target), EVTX_SAMPLES_URL=url, EVTX_SAMPLES_COMMIT=first
    )
    assert (rc, out) == (0, str(target)), err
    assert (target / "a" / "one.evtx").read_bytes() == b"ElfFile\x00one"
    assert not (target / "b").exists(), "the commit after the pin was fetched"
    assert _git("rev-parse", "HEAD", cwd=target) == first
    assert _leftovers(target.parent) == []


def test_a_fetched_folder_is_reused_next_time(tmp_path, samples):
    url, first = samples
    target = tmp_path / "evtx"
    assert (
        _resolve(
            tmp_path,
            EVTX_DIR=str(target),
            EVTX_SAMPLES_URL=url,
            EVTX_SAMPLES_COMMIT=first,
        )[0]
        == 0
    )
    rc, out, _ = _resolve(
        tmp_path, EVTX_DIR=str(target), EVTX_SAMPLES_URL="file:///nonexistent"
    )
    assert (rc, out) == (0, str(target))


def test_a_failed_fetch_leaves_nothing_behind(tmp_path):
    target = tmp_path / "evtx"
    rc, out, err = _resolve(
        tmp_path,
        EVTX_DIR=str(target),
        EVTX_SAMPLES_URL=f"file://{tmp_path}/missing.git",
    )
    assert rc != 0 and out == ""
    assert not target.exists()
    assert _leftovers(tmp_path) == []
    assert "EVTX_DIR" in err


def test_the_default_folder_is_in_this_checkout_and_gitignored(tmp_path):
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "aws").write_text("#!/bin/sh\necho 000000000000\n")
    (stub / "aws").chmod(0o755)
    base = {k: v for k, v in os.environ.items() if not k.startswith("EVTX_")}
    env = {
        **base,
        "PATH": f"{stub}{os.pathsep}{os.environ['PATH']}",
        "AWS_REGION": "eu-west-2",
    }
    script = f'source "{RANGE_SH}" >/dev/null 2>&1; printf "%s\\n%s\\n%s" "$EVTX_DIR" "$EVTX_SAMPLES_URL" "$EVTX_SAMPLES_COMMIT"'
    evtx_dir, url, commit = subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env,
                                           timeout=60, check=True).stdout.split("\n")  # fmt: skip
    assert evtx_dir == str(REPO / ".cache" / "evtx-attack-samples")
    assert (
        subprocess.run(["git", "check-ignore", "-q", evtx_dir], cwd=REPO).returncode
        == 0
    )
    assert url == "https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES"
    assert len(commit) == 40 and int(commit, 16) >= 0


def test_no_personal_folder_or_private_fork_in_range_sh():
    source = RANGE_SH.read_text(encoding="utf-8")
    for gone in (
        "siem/elasticsearch-mcp-server",
        "EVTX-ATTACK-SAMPLES-FORK",
        ".evtx-tmp-clone",
    ):
        assert gone not in source, gone


def test_a_folder_that_appears_during_the_fetch_wins_and_nothing_nests(
    tmp_path, samples
):
    # two runs at once (make up and make attack-windows): the slower one must not move its copy
    # inside the faster one's folder, or every later ingest loads the samples twice
    url, first = samples
    target = tmp_path / "evtx"
    _git_wrapper(
        tmp_path, f'mkdir -p "{target}" && echo winner > "{target}/other.evtx"'
    )
    rc, out, err = _resolve(
        tmp_path, EVTX_DIR=str(target), EVTX_SAMPLES_URL=url, EVTX_SAMPLES_COMMIT=first
    )
    assert (rc, out) == (0, str(target)), err
    assert sorted(p.name for p in target.iterdir()) == ["other.evtx"]
    assert _leftovers(tmp_path) == []


def test_a_trailing_slash_on_a_missing_folder_still_fetches(tmp_path, samples):
    url, first = samples
    target = tmp_path / "evtx"
    rc, out, err = _resolve(
        tmp_path, EVTX_DIR=f"{target}/", EVTX_SAMPLES_URL=url, EVTX_SAMPLES_COMMIT=first
    )
    assert (rc, out) == (0, str(target)), err
    assert (target / "a" / "one.evtx").exists()


def test_an_interrupted_fetch_leaves_no_partial_folder(tmp_path, samples):
    url, first = samples
    target = tmp_path / "evtx"
    _git_wrapper(tmp_path, "sleep 2")
    env = _env(
        tmp_path, EVTX_DIR=str(target), EVTX_SAMPLES_URL=url, EVTX_SAMPLES_COMMIT=first
    )
    proc = subprocess.Popen(
        ["bash", "-c", _script()],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + 10
    while not _leftovers(tmp_path) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert _leftovers(tmp_path), "the fetch never started"
    proc.send_signal(signal.SIGTERM)
    assert proc.wait(timeout=30) != 0
    assert _leftovers(tmp_path) == []
    assert not target.exists()


def test_a_folder_on_another_commit_is_kept_but_warned_about(tmp_path, samples):
    url, first = samples
    target = tmp_path / "evtx"
    assert (
        _resolve(
            tmp_path,
            EVTX_DIR=str(target),
            EVTX_SAMPLES_URL=url,
            EVTX_SAMPLES_COMMIT=first,
        )[0]
        == 0
    )
    rc, out, err = _resolve(
        tmp_path, EVTX_DIR=str(target), EVTX_SAMPLES_COMMIT="0" * 40
    )
    assert (rc, out) == (0, str(target))
    assert "warning" in err and first[:12] in err
    assert _git("rev-parse", "HEAD", cwd=target) == first


def test_a_plain_folder_inside_a_git_checkout_is_not_warned_about(tmp_path):
    # no .git of its own: git would answer with the enclosing repository's HEAD
    outer = tmp_path / "outer"
    (outer / "samples").mkdir(parents=True)
    _git("init", "-q", cwd=outer)
    _git("commit", "-q", "--allow-empty", "-m", "x", cwd=outer)
    rc, out, err = _resolve(tmp_path, EVTX_DIR=str(outer / "samples"))
    assert (rc, out) == (0, str(outer / "samples"))
    assert "warning" not in err


def test_coverage_evtx_fetches_the_pinned_samples_when_missing(tmp_path, samples):
    url, first = samples
    target = tmp_path / "evtx"
    stub = tmp_path / "bin"
    stub.mkdir(exist_ok=True)
    (stub / "hayabusa").write_text(
        f'#!/bin/sh\necho "$@" > "{tmp_path}/hayabusa-args"\n'
    )
    (stub / "hayabusa").chmod(0o755)
    base = {k: v for k, v in os.environ.items() if not k.startswith("EVTX_")}
    env = {
        **base,
        "PATH": f"{stub}{os.pathsep}{os.environ['PATH']}",
        "EVTX_DIR": str(target),
        "EVTX_SAMPLES_URL": url,
        "EVTX_SAMPLES_COMMIT": first,
        "OUT_DIR": str(tmp_path / "out"),
    }
    r = subprocess.run(
        ["bash", str(REPO / "scripts" / "coverage_evtx.sh")],
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )
    assert r.returncode == 0, r.stderr
    assert f"-d {target} " in (tmp_path / "hayabusa-args").read_text()
    assert (target / "a" / "one.evtx").exists()


def test_the_samples_helper_sets_its_defaults_without_aws(tmp_path):
    # coverage-evtx is offline: the shared helper must not call AWS (range.sh does, at load)
    stub = tmp_path / "bin"
    stub.mkdir()
    (stub / "aws").write_text(f'#!/bin/sh\ntouch "{tmp_path}/aws-called"\nexit 99\n')
    (stub / "aws").chmod(0o755)
    base = {k: v for k, v in os.environ.items() if not k.startswith("EVTX_")}
    env = {**base, "PATH": f"{stub}{os.pathsep}{os.environ['PATH']}"}
    helper = REPO / "scripts" / "evtx_samples.sh"
    out = subprocess.run(
        ["bash", "-c", f'. "{helper}"; printf %s "$EVTX_DIR"'],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    ).stdout
    assert out == str(REPO / ".cache" / "evtx-attack-samples")
    assert not (tmp_path / "aws-called").exists()
