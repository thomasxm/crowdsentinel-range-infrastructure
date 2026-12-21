output "vpc_id" {
  description = "ID of the isolated range VPC."
  value       = module.network.vpc_id
}

output "operator_sg_id" {
  description = "Security group locked to the operator CIDR."
  value       = module.network.operator_sg_id
}

output "operator_ingress_cidr" {
  description = "The single ingress CIDR permitted into the range (should equal operator_cidr)."
  value       = module.network.ingress_cidr
}

output "operator_egress_cidr" {
  description = "The single egress CIDR permitted out of the operator SG (intra-VPC only)."
  value       = module.network.egress_cidr
}

output "artifact_bucket" {
  description = "Name of the S3 artifact bucket."
  value       = module.artifacts.bucket_id
}

output "siem_linux_instance_id" {
  description = "Instance ID of the Linux SIEM host."
  value       = module.siem_linux.instance_id
}

output "siem_linux_private_ip" {
  description = "Private IP of the SIEM host (ES endpoint the Windows host ships to)."
  value       = module.siem_linux.private_ip
}

output "windows_ami_id" {
  description = "The Windows image the range launches: the pin while Amazon still has it, else the second-newest Server 2022 image."
  value       = local.windows_ami
}

output "windows_instance_id" {
  description = "Instance ID of the Windows host (null when enable_windows=false)."
  value       = one(module.windows_host[*].instance_id)
}

# ── Contract-test surface (asserted by terraform test, mocked provider) ──────
output "interface_endpoint_services" {
  description = "Interface endpoints created for private-subnet SSM."
  value       = module.network.interface_endpoint_services
}

output "flow_logs_enabled" {
  value = module.network.flow_logs_enabled
}

output "default_sg_locked" {
  value = module.network.default_sg_locked
}

output "block_public_access_all" {
  value = module.artifacts.block_public_access_all
}

output "hosts_imdsv2_required" {
  description = "True when all deployed hosts require IMDSv2 (alltrue([]) handles Windows disabled)."
  value       = module.siem_linux.imdsv2_required && alltrue(module.windows_host[*].imdsv2_required)
}

output "hosts_ebs_encrypted" {
  description = "True when all deployed hosts have encrypted root volumes."
  value       = module.siem_linux.ebs_encrypted && alltrue(module.windows_host[*].ebs_encrypted)
}

output "hosts_no_public_ip" {
  description = "True when no deployed host has a public IP."
  value       = module.siem_linux.public_ip_disabled && alltrue(module.windows_host[*].public_ip_disabled)
}

output "es_password_is_securestring" {
  description = "True when the ES password is stored as an SSM SecureString."
  value       = module.provisioning.es_password_is_securestring
}

output "provisioning_bundle_count" {
  description = "Number of provisioning files uploaded to S3 (must be > 0)."
  value       = module.provisioning.bundle_object_count
}

output "vpc_cidr" {
  description = "CIDR block of the range VPC (vpc_cidr, from RANGE_VPC_CIDR)."
  value       = module.network.vpc_cidr
}

output "subnet_cidrs" {
  description = "CIDR blocks of the range's public and private subnets."
  value       = module.network.subnet_cidrs
}
