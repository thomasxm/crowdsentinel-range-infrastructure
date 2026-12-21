"""The Terraform state bucket (free, no AWS): its name, and that it must belong to this account.

The default name is predictable (crowdsentinel-range-tfstate-<account id>, and account ids are
not secret), so another account could create it first and grant this one access. Nothing may then
write state, which holds the generated Elasticsearch password, into it. TF_STATE_BUCKET picks
another name. `aws` and `terraform` are stubbed; STUB_OWNED / STUB_EXISTS / STUB_CREATE set the
exit codes of `head-bucket --expected-bucket-owner`, plain `head-bucket` and `create-bucket`.
"""

import os
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
RANGE_SH = REPO / "scripts" / "range.sh"
BOOTSTRAP = REPO / "bootstrap" / "state-backend" / "create-state-bucket.sh"
ACCOUNT = "111122223333"

STUB_AWS = f"""#!/bin/sh
echo "aws $*" >> "$STUB_LOG"
case "$*" in
  *"sts get-caller-identity"*) echo {ACCOUNT} ;;
  *"head-bucket"*"--expected-bucket-owner"*) exit "${{STUB_OWNED:-0}}" ;;
  *"head-bucket"*) exit "${{STUB_EXISTS:-0}}" ;;
  *"create-bucket"*) exit "${{STUB_CREATE:-0}}" ;;
esac
exit 0
"""
STUB_TERRAFORM = '#!/bin/sh\necho "terraform $*" >> "$STUB_LOG"\n'


def _env(tmp_path, **env):
    stub = tmp_path / "bin"
    stub.mkdir(exist_ok=True)
    for name, body in (("aws", STUB_AWS), ("terraform", STUB_TERRAFORM)):
        (stub / name).write_text(body)
        (stub / name).chmod(0o755)
    (tmp_path / "log").write_text("")
    base = {k: v for k, v in os.environ.items() if k != "TF_STATE_BUCKET"}
    return {
        **base,
        "PATH": f"{stub}{os.pathsep}{os.environ['PATH']}",
        "AWS_REGION": "eu-west-2",
        "STUB_LOG": str(tmp_path / "log"),
        **env,
    }


def _run(tmp_path, argv, **env):
    r = subprocess.run(
        argv, capture_output=True, text=True, env=_env(tmp_path, **env), timeout=60
    )
    return (
        r.returncode,
        r.stdout + r.stderr,
        (tmp_path / "log").read_text().splitlines(),
    )


def _range(tmp_path, snippet, **env):
    script = (
        f'source "{RANGE_SH}" >/dev/null 2>&1; rc=0; {snippet} || rc=$?; exit "$rc"'
    )
    return _run(tmp_path, ["bash", "-c", script], **env)


def _inits(log):
    return [line for line in log if line.startswith("terraform ") and " init " in line]


def test_the_state_bucket_name_is_per_account(tmp_path):
    rc, out, _ = _range(tmp_path, 'printf "%s" "$STATE_BUCKET"')
    assert (rc, out) == (0, f"crowdsentinel-range-tfstate-{ACCOUNT}")


def test_tf_state_bucket_overrides_the_name(tmp_path):
    rc, out, _ = _range(
        tmp_path, 'printf "%s" "$STATE_BUCKET"', TF_STATE_BUCKET="my-state"
    )
    assert (rc, out) == (0, "my-state")


def test_terraform_init_runs_on_a_bucket_this_account_owns(tmp_path):
    rc, _, log = _range(tmp_path, "tf_init", STUB_OWNED="0")
    assert rc == 0
    assert any(f"--expected-bucket-owner {ACCOUNT}" in line for line in log)
    assert (
        _inits(log)
        and f"bucket=crowdsentinel-range-tfstate-{ACCOUNT}" in _inits(log)[0]
    )


def test_a_bucket_owned_by_another_account_is_refused(tmp_path):
    rc, out, log = _range(tmp_path, "tf_init", STUB_OWNED="1", STUB_EXISTS="0")
    assert rc != 0 and "another account" in out
    assert _inits(log) == []


def test_a_missing_bucket_points_at_make_state_backend(tmp_path):
    rc, out, log = _range(tmp_path, "tf_init", STUB_OWNED="1", STUB_EXISTS="1")
    assert rc != 0 and "make state-backend" in out
    assert _inits(log) == []


def test_the_posture_network_domain_init_checks_the_owner_too(tmp_path):
    rc, out, log = _range(
        tmp_path, "network_domain_init", STUB_OWNED="1", STUB_EXISTS="0"
    )
    assert rc != 0 and "another account" in out
    assert _inits(log) == []


def test_reading_the_deployed_ranges_checks_the_owner(tmp_path):
    _range(tmp_path, "deployed_vpc_cidr range/terraform.tfstate")
    copies = [
        line
        for line in (tmp_path / "log").read_text().splitlines()
        if " s3 cp " in line
    ]
    assert copies and all(
        f"--expected-bucket-owner {ACCOUNT}" in line for line in copies
    )


PUTS = ("put-bucket-versioning", "put-bucket-encryption", "put-public-access-block",
        "put-bucket-lifecycle-configuration", "put-bucket-policy")  # fmt: skip


def _puts(log):
    return [line for line in log if any(put in line for put in PUTS)]


def test_bootstrap_configures_a_bucket_this_account_owns(tmp_path):
    rc, out, log = _run(tmp_path, ["bash", str(BOOTSTRAP)], STUB_OWNED="0")
    assert rc == 0, out
    assert not any("create-bucket" in line for line in log)
    assert len(_puts(log)) == len(PUTS)
    assert all(f"--expected-bucket-owner {ACCOUNT}" in line for line in _puts(log))


def test_bootstrap_refuses_a_bucket_owned_by_another_account(tmp_path):
    rc, out, log = _run(
        tmp_path, ["bash", str(BOOTSTRAP)], STUB_OWNED="1", STUB_EXISTS="0"
    )
    assert rc != 0 and "another account" in out and "TF_STATE_BUCKET" in out
    assert _puts(log) == [] and not any("create-bucket" in line for line in log)


def test_bootstrap_creates_a_missing_bucket(tmp_path):
    rc, out, log = _run(
        tmp_path,
        ["bash", str(BOOTSTRAP)],
        STUB_OWNED="1",
        STUB_EXISTS="1",
        STUB_CREATE="0",
    )
    assert rc == 0, out
    assert any("create-bucket" in line for line in log)
    assert len(_puts(log)) == len(PUTS)
    assert all(f"--expected-bucket-owner {ACCOUNT}" in line for line in _puts(log))


def test_bootstrap_says_what_to_do_when_the_name_is_taken(tmp_path):
    rc, out, log = _run(
        tmp_path,
        ["bash", str(BOOTSTRAP)],
        STUB_OWNED="1",
        STUB_EXISTS="1",
        STUB_CREATE="254",
    )
    assert rc != 0 and "TF_STATE_BUCKET" in out
    assert _puts(log) == []


def test_bootstrap_uses_tf_state_bucket(tmp_path):
    rc, _, log = _run(
        tmp_path, ["bash", str(BOOTSTRAP)], STUB_OWNED="0", TF_STATE_BUCKET="my-state"
    )
    assert rc == 0
    assert all("--bucket my-state" in line for line in _puts(log))
