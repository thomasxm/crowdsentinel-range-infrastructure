"""Tier-2: the range map's Linux probe, run for real in a throwaway ubuntu:24.04 container.

Each check kind is set up twice, weak and fixed, so the shell logic in
provisioning/posture/linux/probe.sh is proven on a real Ubuntu without planting anything.
"""

from __future__ import annotations

import shutil
import subprocess
import uuid

import pytest

from range_tools import rangemap_probe as rp

pytestmark = pytest.mark.integration

SETUP = r"""
set -e
mkdir -p /tmp/rm
install -m 4755 /dev/null /tmp/rm/suid; install -m 0755 /dev/null /tmp/rm/plain
touch /tmp/rm/there
printf 'x ALL=(ALL) NOPASSWD: ALL\n' >/tmp/rm/sudo-on
printf '# x ALL=(ALL) NOPASSWD: ALL\n' >/tmp/rm/sudo-off
printf 'protected-mode no\n' >/tmp/rm/redis-open
printf 'protected-mode no\nrequirepass s3cret\n' >/tmp/rm/redis-pass
useradd -o -u 0 -M zz0; useradd -M zz1
useradd -M nopw; passwd -d nopw >/dev/null
useradd -M deshash; usermod -p 'k77L9r3oJsYbg' deshash
useradd -M locked; passwd -l locked >/dev/null
printf 'x' >>/usr/bin/tac
"""

# (check line, expected exists, expected weak); None means "this box cannot tell"
CASES = [
    ("mode\t/tmp/rm/suid\t4000", True, True),
    ("mode\t/tmp/rm/plain\t4000", True, False),
    ("mode\t/tmp/rm/none\t4000", False, False),
    ("exists\t/tmp/rm/there", True, True),
    ("exists\t/tmp/rm/gone", False, False),
    ("exists\t/tmp/r*/there", True, True),
    ("line\t/tmp/rm/sudo-on\tNOPASSWD", True, True),
    ("line\t/tmp/rm/sudo-off\tNOPASSWD", True, False),
    ("line\t/tmp/rm/redis-open\t^protected-mode +no\t^requirepass +[^ ]", True, True),
    ("line\t/tmp/rm/redis-pass\t^protected-mode +no\t^requirepass +[^ ]", True, False),
    ("line\t/tmp/rm/none\tx", False, False),
    ("account\tzz0\tuid0", True, True),
    ("account\tzz1\tuid0", True, False),
    ("account\tnopw\tnopass", True, True),
    ("account\tlocked\tnopass", True, False),
    ("account\tdeshash\tdes", True, True),
    ("account\tzz1\tdes", True, False),
    ("account\tnobody-here\tuid0", False, False),
    ("dpkgmod\t/usr/bin/tac", True, True),
    ("dpkgmod\t/usr/bin/tail", True, False),
    (
        "pkgold\tcoreutils",
        True,
        False,
    ),  # no apt lists in the image: no newer version known
    ("pkgold\tredis-server", False, False),
    ("unit\tssh.service", None, None),  # no systemd in a plain container
]


@pytest.fixture(scope="module")
def box():
    if (
        not shutil.which("docker")
        or subprocess.run(["docker", "info"], capture_output=True).returncode
    ):
        pytest.skip("Docker is not available")
    name = f"rangemap-probe-{uuid.uuid4().hex[:8]}"
    subprocess.run(["docker", "run", "-d", "--rm", "--name", name, "ubuntu:24.04", "sleep", "600"],
                   check=True, capture_output=True)  # fmt: skip
    try:
        subprocess.run(
            ["docker", "exec", "-i", name, "bash", "-s"],
            input=SETUP,
            text=True,
            check=True,
        )
        yield name
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)


def test_every_check_kind_reads_weak_and_fixed_correctly(box):
    checks = "\n".join(f"T{i}\t0\t{line}" for i, (line, _, _) in enumerate(CASES))
    script = f"{rp.LINUX_PROBE.read_text()}\nrangemap_probe <<'{rp.CHECKS_END}'\n{checks}\n{rp.CHECKS_END}\n"
    run = subprocess.run(["docker", "exec", "-i", box, "bash", "-s"], input=script, text=True,
                         capture_output=True, timeout=60)  # fmt: skip
    parsed = rp.parse_probe_output(run.stdout)
    got = {
        i: (parsed[f"T{i}"][0]["exists"], parsed[f"T{i}"][0]["weak"])
        for i in range(len(CASES))
    }
    want = {i: (exists, weak) for i, (_, exists, weak) in enumerate(CASES)}
    wrong = {
        CASES[i][0]: (got[i], want[i], parsed[f"T{i}"][0]["detail"])
        for i in want
        if got[i] != want[i]
    }
    assert not wrong, wrong


def test_dpkgmod_finds_the_owner_of_a_lib_path_on_jammy():
    """Ubuntu 22.04 packages record /lib/... while the plant (and the manifest) use /usr/lib/...:
    the probe must find the package either way (found on the live AWS ubuntu2204 target)."""
    if (
        not shutil.which("docker")
        or subprocess.run(["docker", "info"], capture_output=True).returncode
    ):
        pytest.skip("Docker is not available")
    path = "/usr/lib/x86_64-linux-gnu/security/pam_env.so"
    checks = f"J\t0\tdpkgmod\t{path}"
    script = f"{rp.LINUX_PROBE.read_text()}\nrangemap_probe <<'{rp.CHECKS_END}'\n{checks}\n{rp.CHECKS_END}\n"
    setup = f"{script}\nprintf x >>{path}\n{script}"  # clean, then modified in place
    run = subprocess.run(["docker", "run", "--rm", "-i", "ubuntu:22.04", "bash", "-s"], input=setup, text=True,
                         capture_output=True, timeout=180)  # fmt: skip
    answers = [
        line.split("\t") for line in run.stdout.splitlines() if line.startswith("R\t")
    ]
    assert [(a[3], a[4]) for a in answers] == [("1", "0"), ("1", "1")], (
        run.stdout + run.stderr
    )


def test_a_capability_check_without_getcap_says_it_cannot_tell(box):
    script = f"{rp.LINUX_PROBE.read_text()}\nrangemap_probe <<'E'\nC\t0\tcap\t/usr/bin/tac\nE\n"
    run = subprocess.run(
        ["docker", "exec", "-i", box, "bash", "-s"],
        input=script,
        text=True,
        capture_output=True,
    )
    result = rp.parse_probe_output(run.stdout)["C"][0]
    has_getcap = (
        subprocess.run(
            ["docker", "exec", box, "sh", "-c", "command -v getcap"]
        ).returncode
        == 0
    )
    assert (result["exists"], result["weak"]) == (
        (True, False) if has_getcap else (None, None)
    ), result
