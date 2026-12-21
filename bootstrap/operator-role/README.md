# Range operator role (prerequisite)

`crowdsentinel-range-operator` is the **scoped IAM role the range is deployed as.** It is
created **once, by an account admin** — it's a prerequisite, not part of the range stack
(the range is deployed *by* this role, so it can't create itself).

## What it can / can't do

- ✅ Deploy the range in one region (`ec2:*`, logs, the range S3 bucket, `crowdsentinel-range-*` IAM roles), region-locked.
- ✅ SSM **only** to `Project=crowdsentinel-range` boxes (port-forward to ES); read `/crowdsentinel-range/*` params.
- ✅ Route 53 Resolver **DNS Firewall** objects (region-locked): the posture network domain limits its hosts'
  DNS to AWS names with it. Re-run the script on an existing role to add this (it updates the
  permissions only; the trust policy is left as it is).
- ❌ Touch other accounts' resources, tunnel into non-range hosts, read other secrets, escalate, or act outside the region.

(Verified: assume works; out-of-range param read, other-region EC2, list-all-S3, and assuming unrelated roles all return AccessDenied.)

## Create it

```bash
# as an account admin:
AWS_REGION=eu-west-2 ./create-operator-role.sh
# optional hardening once you have an MFA-authenticated CLI session:
REQUIRE_MFA=true AWS_REGION=eu-west-2 ./create-operator-role.sh
```

## Use it

The Terraform AWS provider assumes it automatically when `operator_role_arn` is set:

```bash
export TF_VAR_operator_role_arn=arn:aws:iam::<ACCOUNT>:role/crowdsentinel-range-operator
terraform -chdir=terraform apply        # runs AS the scoped role, not your admin creds
```

In CI, leave it empty — the GitHub OIDC role is already the scoped identity.

## MFA

`admin_test` currently has **no MFA device**, so the trust is created without an MFA
requirement (works with static keys). You log into the console with MFA; to also require
MFA for assuming this role from the CLI, register an MFA device, get an MFA session
(`aws sts get-session-token --serial-number <mfa-arn> --token-code <code>`), then recreate
with `REQUIRE_MFA=true`.
