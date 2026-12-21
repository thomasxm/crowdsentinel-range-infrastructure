output "vpc_id" {
  description = "ID of the network domain VPC."
  value       = aws_vpc.this.id
}

output "private_subnet_id" {
  description = "ID of the network domain's private subnet."
  value       = aws_subnet.private.id
}

output "host_sg_id" {
  description = "Security group for network domain hosts (no ingress)."
  value       = aws_security_group.host.id
}

# ── Contract-test surface ────────────────────────────────────────────────────────────────
output "route_destinations" {
  description = "Destinations of explicit routes in the private route table (must be empty: local route only)."
  value       = [for r in aws_route_table.private.route : coalesce(r.cidr_block, r.ipv6_cidr_block, "other")]
}

output "host_egress" {
  description = "The host SG's only egress rule: protocol/port and the security group it may reach."
  value = {
    protocol  = aws_vpc_security_group_egress_rule.host_to_endpoints.ip_protocol
    port      = aws_vpc_security_group_egress_rule.host_to_endpoints.from_port
    reference = aws_vpc_security_group_egress_rule.host_to_endpoints.referenced_security_group_id
    cidr      = aws_vpc_security_group_egress_rule.host_to_endpoints.cidr_ipv4
  }
}

output "nacl_cidrs" {
  description = "CIDRs the subnet NACL admits (must be the VPC CIDR only)."
  value       = distinct([aws_network_acl_rule.in_vpc.cidr_block, aws_network_acl_rule.out_vpc.cidr_block])
}

output "interface_endpoint_services" {
  description = "Short names of the interface endpoints created."
  value       = [for e in aws_vpc_endpoint.interface : split(".", e.service_name)[length(split(".", e.service_name)) - 1]]
}

output "flow_logs_enabled" {
  description = "True when a VPC flow log capturing ALL traffic is configured."
  value       = aws_flow_log.this.traffic_type == "ALL"
}

output "default_sg_locked" {
  description = "True when the default SG has no ingress and no egress rules."
  value       = length(aws_default_security_group.this.ingress) == 0 && length(aws_default_security_group.this.egress) == 0
}

output "dns_firewall" {
  description = "Whether DNS is limited to AWS names (fail-closed) and the domains it allows."
  value = {
    enabled   = var.dns_firewall
    fail_open = var.dns_firewall ? aws_route53_resolver_firewall_config.this[0].firewall_fail_open : null
    allowed   = var.dns_firewall ? aws_route53_resolver_firewall_domain_list.allowed[0].domains : []
  }
}

output "ssm_endpoint_policy_account_locked" {
  description = "True when the SSM endpoint admits only this account's principals."
  value       = strcontains(local.ssm_endpoint_policy, "aws:PrincipalAccount") && aws_vpc_endpoint.interface["ssm"].policy == local.ssm_endpoint_policy
}
