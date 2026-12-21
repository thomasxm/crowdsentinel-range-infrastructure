# State backend bootstrap

Creates the **persistent S3 bucket** that holds this range's Terraform state, so state
lives in AWS (shared, locked, versioned) instead of on an operator's laptop.

This is a **one-time, per-account prerequisite** — like `bootstrap/operator-role/`, it
cannot be Terraform-managed, because it *is* where Terraform's state lives (chicken-and-egg).

## Run once

```bash
make state-backend          # or: ./bootstrap/state-backend/create-state-bucket.sh
```

Creates `crowdsentinel-range-tfstate-<ACCOUNT_ID>` in `eu-west-2` (override `AWS_REGION`; another
name with `TF_STATE_BUCKET`) with versioning, SSE-S3 (AES256, $0), all Block-Public-Access flags, a TLS-only policy,
and a lifecycle rule that expires non-current state versions after 30 days.

## How it's wired

- `terraform/backend.tf` declares `backend "s3" {}` (partial config).
- `scripts/range.sh` (`tf_init`) injects `bucket / key / region / encrypt / use_lockfile`
  at `terraform init` time, so no account-specific values are hardcoded in HCL.
- `use_lockfile=true` gives **native S3 state locking** (Terraform >= 1.10) — no DynamoDB.
- State key: `range/terraform.tfstate`.
- Bucket names are global and this one is predictable, so another account could create it first.
  The script and every `terraform init` use it only when this account owns it
  (`--expected-bucket-owner`); otherwise they stop. Then set `TF_STATE_BUCKET` for every command.

## Persistence vs. `make destroy`

This bucket is **intentionally persistent** and is **not** removed by `make destroy` — it
must outlive the ephemeral range (it stores the state that `destroy` reads). Cost is
negligible (a few KB of versioned state). To remove it entirely:

```bash
aws s3 rm "s3://crowdsentinel-range-tfstate-$(aws sts get-caller-identity --query Account --output text)" --recursive
aws s3 rb "s3://crowdsentinel-range-tfstate-$(aws sts get-caller-identity --query Account --output text)"
```
