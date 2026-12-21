# Posture network domain: Windows and Linux targets for CrowdSentinel posture testing (PSRP, SSH).
# Design and rationale: docs/plans/2026-11-14-posture-network-domain-design.md.
#
# A second composition root beside terraform/ (the range). Same account, operator role, tags,
# state bucket and modules (ec2_host); its own VPC and state key, so it is deployed and
# destroyed independently of the SIEM. Hosts are configured through SSM Run Command
# (scripts/range.sh posture-up), like the range's hosts: provisioning/posture/windows/
# bootstrap.ps1 and provisioning/posture/linux/bootstrap.sh.
provider "aws" {
  region = var.region

  dynamic "assume_role" {
    for_each = var.operator_role_arn != "" ? [1] : []
    content {
      role_arn     = var.operator_role_arn
      session_name = "crowdsentinel-range-posture-network-domain"
    }
  }
}

data "aws_caller_identity" "current" {}

check "dedicated_account" {
  assert {
    condition     = var.range_account_id == "" || data.aws_caller_identity.current.account_id == var.range_account_id
    error_message = "Refusing posture network domain deploy: current account != range_account_id (${var.range_account_id})."
  }
}

locals {
  name           = "${var.project}-posture"
  parameter_path = "/crowdsentinel-range/posture-network-domain"
  # never a scan, audit or patch account: their passwords would be reset and their rights kept
  # built-in accounts, and the lab CA's own setup account (disabled after each run): never a posture account
  built_in_accounts = ["administrator", "guest", "krbtgt", "defaultaccount", "wdagutilityaccount", "posture-ca-setup"]
  # The publisher whose images each OS family is taken from, never a marketplace look-alike.
  # 099720109477: Canonical
  ami_owners = { windows = "amazon", ubuntu = "099720109477" }
  targets = {
    for name, target in var.targets : name => target
    if var.enabled_targets == null || contains(coalesce(var.enabled_targets, []), name)
  }
}

# An older pin (see var.targets) is usually already deprecated by its publisher: still launchable,
# but hidden from lookups unless asked for. Amazon also deregisters Windows images after about three
# months; once a pin is gone, the target takes the second-newest image of the pin's family (the same
# name with its build date as a wildcard) and the `target_amis` check warns in the plan and apply output.
data "aws_ami_ids" "pinned" {
  for_each           = local.targets
  owners             = [local.ami_owners[each.value.os]]
  include_deprecated = true

  filter {
    name   = "name"
    values = [each.value.ami_name]
  }
}

data "aws_ami_ids" "family" {
  for_each = local.targets
  owners   = [local.ami_owners[each.value.os]]

  filter {
    name   = "name"
    values = [replace(each.value.ami_name, "/([0-9]{4}\\.[0-9]{2}\\.[0-9]{2}|[0-9]{8})$/", "*")]
  }
}

locals {
  ami_pin_live = { for key in keys(local.targets) : key => length(data.aws_ami_ids.pinned[key].ids) > 0 }
  # ids are newest first: the pin (the newest match, for a wildcard pin), else the family's second-newest
  target_ami_id = {
    for key in keys(local.targets) : key => (
      local.ami_pin_live[key]
      ? data.aws_ami_ids.pinned[key].ids[0]
      : try(data.aws_ami_ids.family[key].ids[1], data.aws_ami_ids.family[key].ids[0], "")
    )
  }
}

check "target_amis" {
  assert {
    condition     = alltrue(values(local.ami_pin_live))
    error_message = "Pinned images gone (the publisher deregistered them), using the second-newest of each family instead: ${join(", ", [for key, live in local.ami_pin_live : "${key} ${local.targets[key].ami_name} -> ${local.target_ami_id[key]}" if !live])}. Update ami_name in terraform/posture-network-domain/variables.tf."
  }
}

data "aws_ami" "target" {
  for_each           = local.targets
  owners             = [local.ami_owners[each.value.os]]
  include_deprecated = true

  filter {
    name   = "image-id"
    values = [local.target_ami_id[each.key]]
  }

  lifecycle {
    # a gone pin with no image left in its family has nothing to fall back to
    precondition {
      condition     = local.target_ami_id[each.key] != ""
      error_message = "${each.key}: no image named ${each.value.ami_name} exists any more, and it has no dated family to fall back to. Set a live ami_name for ${each.key} in terraform/posture-network-domain/variables.tf."
    }
  }
}

module "network" {
  source       = "../modules/network_domain_vpc"
  project      = var.project
  name         = local.name
  vpc_cidr     = var.vpc_cidr
  dns_firewall = var.enable_dns_firewall
}

module "iam" {
  source         = "../modules/network_domain_iam"
  project        = var.project
  name           = local.name
  parameter_path = local.parameter_path
}

# The Windows scan account's password (NTLM): generated here, read by the guest from SSM during
# provisioning. Linux targets use keys only.
resource "random_password" "scan" {
  length           = 32
  min_upper        = 2
  min_lower        = 2
  min_numeric      = 2
  min_special      = 2
  override_special = "-_."
}

resource "aws_ssm_parameter" "scan_password" {
  name        = "${local.parameter_path}/scan_password"
  description = "Posture network domain scan account password (lab only, destroyed with the network domain)."
  type        = "SecureString"
  value       = random_password.scan.result
  # checkov:skip=CKV_AWS_337: The AWS-managed SSM key suffices for a throwaway lab password that
  # dies with the network domain; a CMK would be one more billable resource to forget.
  tags = { Project = var.project }
}

# The domain controller's Directory Services Restore Mode password: made and stored only when a
# `dc` target is deployed, destroyed with the network domain.
resource "random_password" "dsrm" {
  count            = length([for t in values(local.targets) : t if t.role == "dc"]) > 0 ? 1 : 0
  length           = 32
  min_upper        = 2
  min_lower        = 2
  min_numeric      = 2
  min_special      = 2
  override_special = "-_."
}

# The domain controller's audit account (an administrator CrowdSentinel reads administrator-only
# settings with, read-only): made and stored only with a `dc` target, destroyed with the network domain.
resource "random_password" "audit" {
  count            = length(random_password.dsrm)
  length           = 32
  min_upper        = 2
  min_lower        = 2
  min_numeric      = 2
  min_special      = 2
  override_special = "-_."
}

resource "aws_ssm_parameter" "audit_password" {
  count       = length(random_password.audit)
  name        = "${local.parameter_path}/audit_password"
  description = "Posture network domain: domain controller audit account password (lab only, destroyed with the network domain)."
  type        = "SecureString"
  value       = random_password.audit[0].result
  # checkov:skip=CKV_AWS_337: as for the scan password: a lab secret that dies with the network domain.
  tags = { Project = var.project }
}

# The domain controller's Windows patch account (an administrator of the domain controller that
# CrowdSentinel installs approved updates with): made and stored only with a `dc` target.
resource "random_password" "windows_patch" {
  count            = length(random_password.dsrm)
  length           = 32
  min_upper        = 2
  min_lower        = 2
  min_numeric      = 2
  min_special      = 2
  override_special = "-_."
}

resource "aws_ssm_parameter" "windows_patch_password" {
  count       = length(random_password.windows_patch)
  name        = "${local.parameter_path}/windows_patch_password"
  description = "Posture network domain: domain controller Windows patch account password (lab only, destroyed with the network domain)."
  type        = "SecureString"
  value       = random_password.windows_patch[0].result
  # checkov:skip=CKV_AWS_337: as for the scan password: a lab secret that dies with the network domain.
  tags = { Project = var.project }
}

resource "aws_ssm_parameter" "dsrm_password" {
  count       = length(random_password.dsrm)
  name        = "${local.parameter_path}/dsrm_password"
  description = "Posture network domain: domain controller DSRM password (lab only, destroyed with the network domain)."
  type        = "SecureString"
  value       = random_password.dsrm[0].result
  # checkov:skip=CKV_AWS_337: as for the scan password: a lab secret that dies with the network domain.
  tags = { Project = var.project }
}

module "host" {
  source   = "../modules/ec2_host"
  for_each = local.targets

  project               = var.project
  name                  = "posture-${each.key}"
  ami_id                = data.aws_ami.target[each.key].id
  instance_type         = coalesce(each.value.instance_type, var.instance_type)
  subnet_id             = module.network.private_subnet_id
  security_group_ids    = [module.network.host_sg_id]
  instance_profile_name = module.iam.instance_profile_name
  root_volume_gb        = coalesce(each.value.root_volume_gb, var.root_volume_gb)

  depends_on = [module.network]
}
