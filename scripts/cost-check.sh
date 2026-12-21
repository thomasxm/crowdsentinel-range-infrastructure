#!/usr/bin/env bash
# cost-check.sh — Cost guard: verify the range leaves ZERO billable AWS resources.
#
# Queries AWS directly (NOT terraform state) for every resource type that costs money,
# scoped to the range's Project tag so it ignores unrelated account resources
# (cloud-workstation, SageMaker, GuardDuty, ...). Prints a per-type table and:
#   exit 0 + "CLEAN" when nothing bills, exit 1 + a list when something survives.
#
# Run standalone any time:            make cost-check   (or ./scripts/cost-check.sh)
# Runs automatically after teardown:  make destroy      (via range.sh cmd_destroy)
#
# Env: AWS_REGION (default eu-west-2), RANGE_PROJECT (default crowdsentinel-range).
set -uo pipefail

REGION="${AWS_REGION:-eu-west-2}"
PROJECT="${RANGE_PROJECT:-crowdsentinel-range}"
TAGF="Name=tag:Project,Values=${PROJECT}"
fail=0

# report LABEL LIST  — count the space-separated LIST; flag if non-empty.
report() {
  local label="$1" list="$2" n
  n=$(printf '%s' "$list" | wc -w | tr -d ' ')
  if [ "$n" -gt 0 ]; then
    printf '  [!!] %-24s %s   %s\n' "$label" "$n" "$list"
    fail=$((fail + n))
  else
    printf '  [ok] %-24s 0\n' "$label"
  fi
}

# Fail closed: if we cannot authenticate we must NOT report a false "clean".
if ! aws sts get-caller-identity >/dev/null 2>&1; then
  echo "cost-check: ERROR — no working AWS credentials; cannot verify. Treating as NOT clean." >&2
  exit 2
fi

echo "cost-check: project=${PROJECT} region=${REGION}"

vpcs=$(aws ec2 describe-vpcs --region "$REGION" --filters "$TAGF" \
  --query 'Vpcs[].VpcId' --output text 2>/dev/null)
report "range VPC" "$vpcs"

inst=$(aws ec2 describe-instances --region "$REGION" --filters "$TAGF" \
  "Name=instance-state-name,Values=pending,running,stopping,stopped" \
  --query 'Reservations[].Instances[].InstanceId' --output text 2>/dev/null)
report "EC2 instances" "$inst"

nat=$(aws ec2 describe-nat-gateways --region "$REGION" \
  --filter "$TAGF" "Name=state,Values=pending,available" \
  --query 'NatGateways[].NatGatewayId' --output text 2>/dev/null)
report "NAT gateways" "$nat"

# Range-tagged EIPs OR any UNASSOCIATED EIP (idle public IPv4 always bills, even untagged).
eip_tagged=$(aws ec2 describe-addresses --region "$REGION" --filters "$TAGF" \
  --query 'Addresses[].PublicIp' --output text 2>/dev/null)
# shellcheck disable=SC2016  # backtick `null` is a JMESPath literal, not shell — must stay single-quoted
eip_idle=$(aws ec2 describe-addresses --region "$REGION" \
  --query 'Addresses[?AssociationId==`null`].PublicIp' --output text 2>/dev/null)
eips=$(printf '%s\n%s\n' "$eip_tagged" "$eip_idle" | tr -s '[:space:]' '\n' | grep -v '^$' | sort -u | tr '\n' ' ')
report "Elastic IPs (range/idle)" "$eips"

# Endpoints may not carry the Project tag, so match by range VPC when one exists.
if [ -n "$vpcs" ]; then
  vpc_csv=$(printf '%s' "$vpcs" | tr ' \t' ',,')
  eps=$(aws ec2 describe-vpc-endpoints --region "$REGION" \
    --filters "Name=vpc-id,Values=${vpc_csv}" "Name=vpc-endpoint-state,Values=available,pending" \
    --query 'VpcEndpoints[].VpcEndpointId' --output text 2>/dev/null)
else
  eps=$(aws ec2 describe-vpc-endpoints --region "$REGION" --filters "$TAGF" \
    --query 'VpcEndpoints[].VpcEndpointId' --output text 2>/dev/null)
fi
report "VPC endpoints" "$eps"

vols=$(aws ec2 describe-volumes --region "$REGION" --filters "$TAGF" \
  --query 'Volumes[].VolumeId' --output text 2>/dev/null)
report "EBS volumes" "$vols"

snaps=$(aws ec2 describe-snapshots --region "$REGION" --owner-ids self --filters "$TAGF" \
  --query 'Snapshots[].SnapshotId' --output text 2>/dev/null)
report "EBS snapshots" "$snaps"

amis=$(aws ec2 describe-images --region "$REGION" --owners self --filters "$TAGF" \
  --query 'Images[].ImageId' --output text 2>/dev/null)
report "AMIs" "$amis"

# KMS keys tagged for THIS project that are not already scheduled for deletion.
kms_hits=""
for k in $(aws kms list-keys --region "$REGION" --query 'Keys[].KeyId' --output text 2>/dev/null); do
  st=$(aws kms describe-key --region "$REGION" --key-id "$k" \
    --query 'KeyMetadata.KeyState' --output text 2>/dev/null)
  [ "$st" = "PendingDeletion" ] && continue
  proj=$(aws kms list-resource-tags --region "$REGION" --key-id "$k" \
    --query "Tags[?TagKey=='Project'].TagValue | [0]" --output text 2>/dev/null)
  [ "$proj" = "$PROJECT" ] && kms_hits="${kms_hits} ${k}"
done
report "KMS keys" "$kms_hits"

# Flow-log / other log groups named after the project.
lgs=$(aws logs describe-log-groups --region "$REGION" \
  --query "logGroups[?contains(logGroupName, '${PROJECT}')].logGroupName" --output text 2>/dev/null)
report "CloudWatch log groups" "$lgs"

echo
if [ "$fail" -eq 0 ]; then
  echo "CLEAN — 0 billable ${PROJECT} resources in ${REGION}. Range down = \$0."
  exit 0
fi
echo "COST GUARD TRIPPED — ${fail} billable ${PROJECT} resource(s) still exist (see [!!])."
echo "They will keep charging. Remove them before assuming \$0."
exit 1
