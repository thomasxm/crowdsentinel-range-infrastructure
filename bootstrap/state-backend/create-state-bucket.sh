#!/usr/bin/env bash
# Create the S3 remote-state backend bucket for crowdsentinel-range. Run ONCE per
# account by an admin (it is a prerequisite, NOT part of the range stack — the range's
# own state lives IN this bucket, so it cannot create itself).
#
# This bucket is intentionally PERSISTENT: it must outlive the ephemeral range, so
# `make destroy` does NOT remove it. The cost is negligible (a few KB of versioned
# state; non-current versions expire after 30 days). To remove it entirely later, empty
# it and `aws s3 rb s3://<bucket>`.
#
# Hardening mirrors the artifact bucket: versioning, default SSE, all four Block-Public-
# Access flags, TLS-only bucket policy, and a lifecycle rule so versioning stays bounded.
#
# The default name is predictable (account ids are not secret), so another account could create it
# first. An existing bucket is used only when this account owns it, and every call below names the
# expected owner. If the name is taken, set TF_STATE_BUCKET to a name of your own, here and for
# every make command.
#
# Env:
#   AWS_REGION        region for the bucket + state (default eu-west-2)
#   TF_STATE_BUCKET   bucket name (default crowdsentinel-range-tfstate-<account id>)
set -euo pipefail

REGION="${AWS_REGION:-eu-west-2}"
ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
BUCKET="${TF_STATE_BUCKET:-crowdsentinel-range-tfstate-${ACCOUNT}}"
OWNER=(--expected-bucket-owner "${ACCOUNT}")

echo "[*] Region=${REGION} Account=${ACCOUNT} Bucket=${BUCKET}"

if aws s3api head-bucket --bucket "${BUCKET}" "${OWNER[@]}" 2>/dev/null; then
  echo "[=] Bucket already exists (owned by this account): ${BUCKET}"
elif aws s3api head-bucket --bucket "${BUCKET}" 2>/dev/null; then
  echo "[!] ${BUCKET} exists and belongs to another account: refusing to use it." >&2
  echo "    Set TF_STATE_BUCKET to a name of your own, for this script and every make command." >&2
  exit 1
else
  location=()
  [ "${REGION}" = "us-east-1" ] || location=(--create-bucket-configuration "LocationConstraint=${REGION}")
  if ! aws s3api create-bucket --bucket "${BUCKET}" --region "${REGION}" ${location[@]+"${location[@]}"} >/dev/null; then
    echo "[!] Could not create ${BUCKET}: the name may be taken by another account (bucket names are global)." >&2
    echo "    Set TF_STATE_BUCKET to a name of your own, for this script and every make command." >&2
    exit 1
  fi
  echo "[✓] Created bucket: ${BUCKET}"
fi

# Versioning — state history + recovery.
aws s3api put-bucket-versioning --bucket "${BUCKET}" "${OWNER[@]}" \
  --versioning-configuration Status=Enabled

# Default SSE-S3 (AES256). Encrypted at rest with S3-managed keys — strictly $0 (no KMS
# key charge, no KMS per-request charge), which is why we use it over SSE-KMS here. The
# state still carries secrets (e.g. random_password.es); SSE-S3 covers encryption-at-rest,
# and access is already locked down by Block-Public-Access + the TLS-only bucket policy.
aws s3api put-bucket-encryption --bucket "${BUCKET}" "${OWNER[@]}" \
  --server-side-encryption-configuration \
  '{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"},"BucketKeyEnabled":true}]}'

# Block ALL public access.
aws s3api put-public-access-block --bucket "${BUCKET}" "${OWNER[@]}" \
  --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true

# Expire non-current state versions so the bucket stays tiny.
aws s3api put-bucket-lifecycle-configuration --bucket "${BUCKET}" "${OWNER[@]}" \
  --lifecycle-configuration \
  '{"Rules":[{"ID":"expire-noncurrent-state","Status":"Enabled","Filter":{},"NoncurrentVersionExpiration":{"NoncurrentDays":30},"AbortIncompleteMultipartUpload":{"DaysAfterInitiation":7}}]}'

# TLS-only: deny any non-secure-transport access.
aws s3api put-bucket-policy --bucket "${BUCKET}" "${OWNER[@]}" --policy "$(cat <<JSON
{"Version":"2012-10-17","Statement":[{"Sid":"DenyInsecureTransport","Effect":"Deny","Principal":"*","Action":"s3:*","Resource":["arn:aws:s3:::${BUCKET}","arn:aws:s3:::${BUCKET}/*"],"Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}
JSON
)"

echo "[✓] State backend ready."
echo "    Backend config:  bucket=${BUCKET}  key=range/terraform.tfstate  region=${REGION}  use_lockfile=true"
echo "    The range deploy (scripts/range.sh) wires these into 'terraform init' automatically."
