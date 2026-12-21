# crowdsentinel-range — Development Rules

## MANDATORY: Validate provisioning scripts in a local container BEFORE any cloud spin-up

**If you are unsure a provisioning/install script works, `docker pull` the base image
locally, `docker run` it, and run your half-baked scripts there to test that they actually
work — BEFORE you spin up on the cloud.**

A cloud `make up` is ~10–15 min. Bugs in `provisioning/linux/install.sh` (apt IPv6 / no-egress,
the S3 upload race, the ART invoke-module copy path) each burned a full cloud cycle that a
local `ubuntu:22.04` container would have caught in seconds. So:

```bash
# Validate install logic locally first (no AWS):
docker run --rm -it ubuntu:22.04 bash
#   ... copy in provisioning/linux/*, run the apt/clone/copy steps, confirm they succeed ...
```

- Test the **installation/parsing** logic locally (apt installs, repo adds, git clone/copy
  paths, config rendering).
- Only after it passes locally do you run `make up` against AWS.

## HARD RULE: NEVER run Atomic Red Team (ART) on the local machine

**Do NOT run `run-killchain.sh`, `Invoke-AtomicTest`, or any atomic on this machine — ever.**

ART contains genuinely destructive atomics (e.g. `T1070.004` test #8 "Delete Filesystem"
= `rm -rf / --no-preserve-root`). The kill-chain runs **only** on the disposable AWS range
box, via `make attack`. Locally you may validate *installation/parsing* of the ART engine,
never *execution* of atomics.

## Everything must be tear-down-able — no persistent AWS artifacts

`make destroy` must leave **nothing** billing. Do not introduce standing artifacts that live
outside the terraform lifecycle (e.g. baked golden AMIs / EBS snapshots). The range is fully
ephemeral by design; keep it that way.
