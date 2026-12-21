"""Unit tests for the safety-critical PURE helpers in both kill-chain generators.

Surfaced by the test-per-function policy gate: `deny_check` (the destructive-command backstop),
`apply_rewrite` (rig-tell neutralisation), and `escape_batch_for_vars` (Windows batch-var
escaping) are pure + safety-critical and must be tested directly, not just via the golden tests.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]


def _load(rel: str, name: str):
    spec = importlib.util.spec_from_file_location(name, REPO / rel)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


lin = _load("provisioning/linux/attack/generate-killchain.py", "gen_lin")
win = _load("provisioning/windows/attack/generate-killchain-windows.py", "gen_win")


# ── deny_check: the destructive-command backstop MUST abort on a denied pattern ──


@pytest.mark.parametrize("mod", [lin, win], ids=["linux", "windows"])
def test_deny_check_aborts_on_destructive(mod):
    with pytest.raises(SystemExit) as exc:
        mod.deny_check("t", "rm -rf / --no-preserve-root")
    assert exc.value.code == 2


@pytest.mark.parametrize("mod", [lin, win], ids=["linux", "windows"])
def test_deny_check_passes_benign(mod):
    mod.deny_check("t", "systeminfo && whoami")  # must NOT raise


def test_linux_deny_check_catches_mkfs_and_reboot():
    for bad in ("mkfs.ext4 /dev/sda", "shutdown -h now", "dd if=/dev/zero of=/dev/sda"):
        with pytest.raises(SystemExit):
            lin.deny_check("t", bad)


def test_windows_deny_check_catches_format_and_vssadmin():
    for bad in ("format c:", "vssadmin delete shadows /all", "bcdedit /set x"):
        with pytest.raises(SystemExit):
            win.deny_check("t", bad)


# ── apply_rewrite: neutralise the "this is a lab rig" tells ──


def test_linux_apply_rewrite_strips_art_and_attack_ids():
    out = lin.apply_rewrite('echo "Atomic Red Team"; touch /tmp/T1059.txt')
    assert "Atomic Red Team" not in out  # literal rig tell renamed
    assert "T1059" not in out  # bare ATT&CK id neutralised


def test_windows_apply_rewrite_strips_framework_path():
    out = win.apply_rewrite(r"copy payload C:\AtomicRedTeam\atomics\x")
    assert (
        "AtomicRedTeam" not in out
    )  # framework path renamed to the benign staging dir


# ── escape_batch_for_vars: FOR-loop vars doubled, %ENV% refs untouched ──


def test_windows_escape_batch_for_vars():
    assert win.escape_batch_for_vars("for /F %i in (x) do @echo %i") == (
        "for /F %%i in (x) do @echo %%i"
    )
    assert (
        win.escape_batch_for_vars(r"%TEMP%\out.txt") == r"%TEMP%\out.txt"
    )  # env ref intact
