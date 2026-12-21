output "vpc_id" {
  description = "ID of the range VPC."
  value       = aws_vpc.this.id
}

output "private_subnet_id" {
  description = "ID of the private subnet."
  value       = aws_subnet.private.id
}

output "operator_sg_id" {
  description = "ID of the operator-only security group."
  value       = aws_security_group.operator.id
}

output "ingress_cidr" {
  description = "The single permitted ingress CIDR (must equal operator_cidr)."
  value       = aws_vpc_security_group_ingress_rule.operator_es.cidr_ipv4
}

output "egress_cidr" {
  description = "The single permitted egress CIDR (intra-VPC)."
  value       = aws_vpc_security_group_egress_rule.intra_vpc.cidr_ipv4
}

# ── Phase-1 contract-test surface ────────────────────────────────────────────
output "interface_endpoint_services" {
  description = "Short names of the interface endpoints created (for SSM in a private subnet)."
  value       = [for e in aws_vpc_endpoint.interface : split(".", e.service_name)[length(split(".", e.service_name)) - 1]]
}

output "s3_gateway_endpoint_id" {
  description = "ID of the S3 gateway endpoint."
  value       = aws_vpc_endpoint.s3.id
}

output "flow_logs_enabled" {
  description = "True when a VPC flow log capturing ALL traffic is configured."
  value       = aws_flow_log.this.traffic_type == "ALL"
}

output "default_sg_locked" {
  description = "True when the default SG has no ingress and no egress rules."
  value       = length(aws_default_security_group.this.ingress) == 0 && length(aws_default_security_group.this.egress) == 0
}

output "vpc_cidr" {
  description = "CIDR block of the range VPC."
  value       = aws_vpc.this.cidr_block
}

output "subnet_cidrs" {
  description = "CIDR blocks of the public and private subnets."
  value       = { public = aws_subnet.public.cidr_block, private = aws_subnet.private.cidr_block }
}
