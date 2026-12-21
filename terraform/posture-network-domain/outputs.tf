output "vpc_cidr" {
  description = "CIDR block of the network domain VPC (vpc_cidr, from POSTURE_VPC_CIDR)."
  value       = var.vpc_cidr
}

output "targets" {
  description = "Instance id, OS family, role, lab CA flag, AMI, instance type and OpenSSH flag per deployed target (read by scripts/range.sh)."
  value = {
    for key, host in module.host : key => {
      instance_id   = host.instance_id
      os            = local.targets[key].os
      role          = local.targets[key].role
      adcs          = local.targets[key].adcs
      ami_name      = data.aws_ami.target[key].name
      instance_type = coalesce(local.targets[key].instance_type, var.instance_type)
      openssh       = local.targets[key].os != "windows" || local.targets[key].openssh
    }
  }
}

output "patch_user" {
  description = "Patch account name: Linux targets (only with a patch key) and the dc target's Windows patch account."
  value       = var.patch_user
}

output "scan_user" {
  description = "Local non-administrator account posture scans as."
  value       = var.scan_user
}

output "scan_password_parameter" {
  description = "SSM SecureString holding the scan account password."
  value       = aws_ssm_parameter.scan_password.name
}

output "scan_password" {
  description = "Lab-only scan account password; written to a 0600 file by `range.sh posture-pin`."
  value       = random_password.scan.result
  sensitive   = true
}

# ── Contract-test surface ────────────────────────────────────────────────────────────────
output "route_destinations" {
  description = "Explicit routes in the network domain route table (empty: local route only)."
  value       = module.network.route_destinations
}

output "host_egress" {
  description = "The hosts' only egress rule."
  value       = module.network.host_egress
}

output "nacl_cidrs" {
  description = "CIDRs the subnet NACL admits."
  value       = module.network.nacl_cidrs
}

output "interface_endpoint_services" {
  description = "SSM interface endpoints."
  value       = module.network.interface_endpoint_services
}

output "flow_logs_enabled" {
  description = "VPC flow logs capture ALL traffic."
  value       = module.network.flow_logs_enabled
}

output "default_sg_locked" {
  description = "The default SG has no rules."
  value       = module.network.default_sg_locked
}

output "parameter_arn_pattern" {
  description = "The only SSM parameters the hosts may read."
  value       = module.iam.parameter_arn_pattern
}

output "target_ami_ids" {
  description = "The image each target launches: its pin while the publisher still has it, else the second-newest image of the pin's family."
  value       = local.target_ami_id
}

output "target_ami_owners" {
  description = "The image publisher each deployed target is launched from."
  value       = { for key, image in data.aws_ami.target : key => image.owners }
}

output "all_hosts_imdsv2_required" {
  description = "True when every host requires IMDSv2."
  value       = alltrue([for host in module.host : host.imdsv2_required])
}

output "all_hosts_ebs_encrypted" {
  description = "True when every host's root volume is encrypted."
  value       = alltrue([for host in module.host : host.ebs_encrypted])
}

output "all_hosts_public_ip_disabled" {
  description = "True when no host has a public IP."
  value       = alltrue([for host in module.host : host.public_ip_disabled])
}

output "dns_firewall" {
  description = "DNS limited to AWS names, fail-closed."
  value       = module.network.dns_firewall
}

output "ssm_endpoint_policy_account_locked" {
  description = "The SSM endpoint admits only this account's principals."
  value       = module.network.ssm_endpoint_policy_account_locked
}

output "dsrm_password_parameter" {
  description = "SSM SecureString holding the domain controller's DSRM password (null without a dc target)."
  value       = one(aws_ssm_parameter.dsrm_password[*].name)
}

output "domain_name" {
  description = "The lab forest a dc target creates."
  value       = var.domain_name
}

output "audit_password_parameter" {
  description = "SSM SecureString holding the domain controller audit account's password (null without a dc target)."
  value       = one(aws_ssm_parameter.audit_password[*].name)
}

output "audit_password" {
  description = "The domain controller audit account's password (pinned by posture-pin for CrowdSentinel's inventory)."
  value       = one(random_password.audit[*].result)
  sensitive   = true
}

output "windows_patch_password_parameter" {
  description = "SSM SecureString holding the domain controller Windows patch account's password (null without a dc target)."
  value       = one(aws_ssm_parameter.windows_patch_password[*].name)
}

output "windows_patch_password" {
  description = "The domain controller Windows patch account's password (pinned by posture-pin for CrowdSentinel's inventory)."
  value       = one(random_password.windows_patch[*].result)
  sensitive   = true
}

output "audit_user" {
  description = "The domain controller's audit account name."
  value       = var.audit_user
}
