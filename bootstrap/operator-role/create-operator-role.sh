#!/usr/bin/env bash
# Create the scoped `crowdsentinel-range-operator` IAM role. Run ONCE by an account
# admin (it's a prerequisite, NOT part of the range stack — the range is deployed BY
# this role, so it can't create itself).
#
# The role: admin-for-deploy in one region, but SSM tunnel limited to Project=
# crowdsentinel-range boxes, params scoped to /crowdsentinel-range/*, S3 to the range
# bucket, IAM to crowdsentinel-range-* roles, region-locked. No privilege escalation.
#
# Env:
#   AWS_REGION              region to lock deploy perms to (default eu-west-2)
#   OPERATOR_PRINCIPAL_ARN  who may assume it (default: the caller)
#   REQUIRE_MFA=true        require MFA on assume (recommended once you have an MFA CLI session)
set -euo pipefail

REGION="${AWS_REGION:-eu-west-2}"
ROLE="crowdsentinel-range-operator"
ACCOUNT="$(aws sts get-caller-identity --query Account --output text)"
PRINCIPAL="${OPERATOR_PRINCIPAL_ARN:-$(aws sts get-caller-identity --query Arn --output text)}"
REQUIRE_MFA="${REQUIRE_MFA:-false}"
tmp="$(mktemp -d)"

# --- trust policy ---
if [ "${REQUIRE_MFA}" = "true" ]; then
  cond=',"Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}'
else
  cond=''
fi
cat > "${tmp}/trust.json" <<JSON
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"${PRINCIPAL}"},"Action":"sts:AssumeRole"${cond}}]}
JSON

# --- permissions policy (scoped) ---
cat > "${tmp}/perms.json" <<JSON
{
  "Version": "2012-10-17",
  "Statement": [
    { "Sid":"DeployVpcCompute","Effect":"Allow","Action":"ec2:*","Resource":"*",
      "Condition":{"StringEquals":{"aws:RequestedRegion":"${REGION}"}} },
    { "Sid":"DeployLogs","Effect":"Allow",
      "Action":["logs:CreateLogGroup","logs:DeleteLogGroup","logs:PutRetentionPolicy","logs:TagResource","logs:UntagResource","logs:ListTagsForResource","logs:ListTagsLogGroup","logs:DescribeLogGroups","logs:CreateLogStream","logs:PutLogEvents"],
      "Resource":"*","Condition":{"StringEquals":{"aws:RequestedRegion":"${REGION}"}} },
    { "Sid":"DeployArtifactBucketOnly","Effect":"Allow","Action":"s3:*",
      "Resource":["arn:aws:s3:::crowdsentinel-range-artifacts-*","arn:aws:s3:::crowdsentinel-range-artifacts-*/*"] },
    { "Sid":"ManageRangeIamRolesOnly","Effect":"Allow",
      "Action":["iam:CreateRole","iam:DeleteRole","iam:GetRole","iam:TagRole","iam:UntagRole","iam:ListRoleTags","iam:UpdateAssumeRolePolicy","iam:AttachRolePolicy","iam:DetachRolePolicy","iam:ListAttachedRolePolicies","iam:PutRolePolicy","iam:DeleteRolePolicy","iam:GetRolePolicy","iam:ListRolePolicies","iam:CreateInstanceProfile","iam:DeleteInstanceProfile","iam:GetInstanceProfile","iam:AddRoleToInstanceProfile","iam:RemoveRoleFromInstanceProfile","iam:ListInstanceProfilesForRole"],
      "Resource":["arn:aws:iam::${ACCOUNT}:role/crowdsentinel-range-*","arn:aws:iam::${ACCOUNT}:instance-profile/crowdsentinel-range-*"] },
    { "Sid":"PassOnlyRangeRoles","Effect":"Allow","Action":"iam:PassRole",
      "Resource":"arn:aws:iam::${ACCOUNT}:role/crowdsentinel-range-*",
      "Condition":{"StringEquals":{"iam:PassedToService":["ec2.amazonaws.com","vpc-flow-logs.amazonaws.com"]}} },
    { "Sid":"RangeSsmParametersOnly","Effect":"Allow",
      "Action":["ssm:PutParameter","ssm:GetParameter","ssm:GetParameters","ssm:DeleteParameter","ssm:AddTagsToResource","ssm:RemoveTagsFromResource","ssm:ListTagsForResource"],
      "Resource":"arn:aws:ssm:${REGION}:${ACCOUNT}:parameter/crowdsentinel-range/*" },
    { "Sid":"SsmDiscovery","Effect":"Allow",
      "Action":["ssm:DescribeParameters","ssm:DescribeInstanceInformation","ssm:DescribeSessions","ssm:GetCommandInvocation","ssm:ListCommands","ssm:ListCommandInvocations"],
      "Resource":"*" },
    { "Sid":"SendCommandDocuments","Effect":"Allow","Action":"ssm:SendCommand",
      "Resource":["arn:aws:ssm:${REGION}::document/AWS-RunShellScript","arn:aws:ssm:${REGION}::document/AWS-RunPowerShellScript"] },
    { "Sid":"SendCommandRangeInstancesOnly","Effect":"Allow","Action":"ssm:SendCommand",
      "Resource":"arn:aws:ec2:${REGION}:${ACCOUNT}:instance/*",
      "Condition":{"StringEquals":{"ssm:resourceTag/Project":"crowdsentinel-range"}} },
    { "Sid":"StartSessionDocuments","Effect":"Allow","Action":"ssm:StartSession",
      "Resource":["arn:aws:ssm:${REGION}::document/AWS-StartPortForwardingSession","arn:aws:ssm:${REGION}::document/AWS-StartPortForwardingSessionToRemoteHost"] },
    { "Sid":"TunnelOnlyToRangeBoxes","Effect":"Allow","Action":"ssm:StartSession",
      "Resource":"arn:aws:ec2:${REGION}:${ACCOUNT}:instance/*",
      "Condition":{"StringEquals":{"ssm:resourceTag/Project":"crowdsentinel-range"}} },
    { "Sid":"ManageOwnSessions","Effect":"Allow","Action":["ssm:TerminateSession","ssm:ResumeSession"],
      "Resource":"arn:aws:ssm:*:*:session/\${aws:username}-*" },
    { "Sid":"DeployNetworkDomainDnsFirewall","Effect":"Allow",
      "Action":["route53resolver:CreateFirewallDomainList","route53resolver:DeleteFirewallDomainList","route53resolver:GetFirewallDomainList","route53resolver:ListFirewallDomainLists","route53resolver:UpdateFirewallDomains","route53resolver:ListFirewallDomains","route53resolver:CreateFirewallRuleGroup","route53resolver:DeleteFirewallRuleGroup","route53resolver:GetFirewallRuleGroup","route53resolver:ListFirewallRuleGroups","route53resolver:CreateFirewallRule","route53resolver:DeleteFirewallRule","route53resolver:UpdateFirewallRule","route53resolver:ListFirewallRules","route53resolver:AssociateFirewallRuleGroup","route53resolver:DisassociateFirewallRuleGroup","route53resolver:GetFirewallRuleGroupAssociation","route53resolver:ListFirewallRuleGroupAssociations","route53resolver:UpdateFirewallRuleGroupAssociation","route53resolver:GetFirewallConfig","route53resolver:UpdateFirewallConfig","route53resolver:ListFirewallConfigs","route53resolver:TagResource","route53resolver:UntagResource","route53resolver:ListTagsForResource"],
      "Resource":"*","Condition":{"StringEquals":{"aws:RequestedRegion":"${REGION}"}} },
    { "Sid":"WhoAmI","Effect":"Allow","Action":"sts:GetCallerIdentity","Resource":"*" }
  ]
}
JSON

echo "[*] Region=${REGION} Account=${ACCOUNT} Principal=${PRINCIPAL} MFA=${REQUIRE_MFA}"
# Re-runnable: an existing role keeps its trust policy and gets the current permissions (e.g. the
# posture network domain's DNS Firewall statement, added 2026-11-14).
if aws iam get-role --role-name "${ROLE}" >/dev/null 2>&1; then
  echo "[*] ${ROLE} exists: updating its permissions policy only (trust policy unchanged)"
  done_msg="Updated role"
else
  aws iam create-role --role-name "${ROLE}" \
    --assume-role-policy-document "file://${tmp}/trust.json" \
    --description "Scoped operator role for crowdsentinel-range" \
    --tags Key=Project,Value=crowdsentinel-range >/dev/null
  done_msg="Created role"
fi
aws iam put-role-policy --role-name "${ROLE}" \
  --policy-name "${ROLE}-policy" --policy-document "file://${tmp}/perms.json"
rm -rf "${tmp}"
echo "[✓] ${done_msg}: arn:aws:iam::${ACCOUNT}:role/${ROLE}"
echo "    Use it:  export TF_VAR_operator_role_arn=arn:aws:iam::${ACCOUNT}:role/${ROLE}"
