# Remote state backend — S3 with native S3 state locking (use_lockfile, Terraform >= 1.10),
# so no DynamoDB lock table is needed.
#
# The backend BUCKET is created out-of-band by bootstrap/state-backend/create-state-bucket.sh
# (run once per account). It is intentionally persistent — it stores this stack's own state,
# so it must outlive the ephemeral range and is NOT managed here; `make destroy` never touches it.
#
# Partial configuration: bucket / key / region / encrypt / use_lockfile are supplied at init
# time via -backend-config (see scripts/range.sh `tf_init`), so no account-specific values are
# hardcoded. The free validation pipeline (`make verify` / CI) runs `terraform init -backend=false`
# and ignores this block entirely.
terraform {
  backend "s3" {}
}
