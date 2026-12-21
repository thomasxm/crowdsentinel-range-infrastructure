# Posture network domain VPC (docs/plans/2026-11-14-posture-network-domain-design.md).
#
# Stricter than the range network on purpose. The range's hosts need NAT egress to install
# their tooling; network domain hosts install nothing from the internet, so the network domain has:
# - NO internet gateway, NO NAT, NO EIP, NO public IP: the route table has only the local
#   route, there is no IP route off the VPC in either direction;
# - DNS limited by Route 53 Resolver DNS Firewall (fail-closed) to AWS service names, the VPC's
#   own host names and reverse zone: the resolver cannot be used as a tunnel to the internet;
# - an SSM endpoint policy admitting only this account's principals: a host cannot use another
#   account's keys through it (e.g. to register itself as that account's managed instance);
# - a host security group with NO ingress rule; egress is TCP 443 to the SSM endpoints only;
# - a NACL admitting only the VPC's own addresses, both ways; a locked default SG; flow logs.
# Operators reach the hosts only through SSM port forwarding to services the bootstrap binds
# to 127.0.0.1 inside the guest. Do not add an IGW, NAT, EIP or ingress rule here: the unit
# test tests/unit/test_posture_network_domain.py fails if one appears.
data "aws_region" "current" {}

resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = var.name, Project = var.project }
}

resource "aws_subnet" "private" {
  vpc_id                  = aws_vpc.this.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, 1)
  map_public_ip_on_launch = false
  tags                    = { Name = "${var.name}-private", Project = var.project }
}

# Only the implicit local route: this is what keeps the network domain off the internet. `route = []`
# makes Terraform own the route set as exactly empty: a route added outside Terraform is
# removed on the next apply (and the set is known at plan time for the contract tests).
resource "aws_route_table" "private" {
  vpc_id = aws_vpc.this.id
  route  = []
  tags   = { Name = "${var.name}-private", Project = var.project }
}

resource "aws_route_table_association" "private" {
  subnet_id      = aws_subnet.private.id
  route_table_id = aws_route_table.private.id
}

resource "aws_default_security_group" "this" {
  vpc_id  = aws_vpc.this.id
  ingress = []
  egress  = []
  tags    = { Name = "${var.name}-default-locked", Project = var.project }
}

resource "aws_security_group" "host" {
  name        = "${var.name}-host"
  description = "Posture network domain hosts: no ingress; HTTPS to the SSM endpoints only."
  vpc_id      = aws_vpc.this.id
  # checkov:skip=CKV2_AWS_5: Attached to the hosts in the posture-network-domain root (cross-module
  # string-ID reference checkov cannot trace).
  tags = { Name = "${var.name}-host", Project = var.project }
}

resource "aws_security_group" "endpoints" {
  name        = "${var.name}-endpoints"
  description = "SSM interface endpoints: HTTPS from the network domain hosts only."
  vpc_id      = aws_vpc.this.id
  tags        = { Name = "${var.name}-endpoints", Project = var.project }
}

resource "aws_vpc_security_group_egress_rule" "host_to_endpoints" {
  security_group_id            = aws_security_group.host.id
  description                  = "SSM agent to the interface endpoints."
  referenced_security_group_id = aws_security_group.endpoints.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
  tags                         = { Project = var.project }
}

resource "aws_vpc_security_group_ingress_rule" "endpoints_from_host" {
  security_group_id            = aws_security_group.endpoints.id
  description                  = "HTTPS from the network domain hosts."
  referenced_security_group_id = aws_security_group.host.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
  tags                         = { Project = var.project }
}

data "aws_caller_identity" "current" {}

# Only this account's principals through the SSM endpoint (ssmmessages / ec2messages calls need a
# managed-instance registration, which goes through this one).
locals {
  # jsonencode, not a policy-document data source: the policy is then known at plan time and the
  # contract tests check the real document
  ssm_endpoint_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "ThisAccountOnly"
      Effect    = "Allow"
      Principal = "*"
      Action    = "*"
      Resource  = "*"
      Condition = { StringEquals = { "aws:PrincipalAccount" = data.aws_caller_identity.current.account_id } }
    }]
  })
}

resource "aws_vpc_endpoint" "interface" {
  for_each            = toset(["ssm", "ssmmessages", "ec2messages"])
  vpc_id              = aws_vpc.this.id
  service_name        = "com.amazonaws.${data.aws_region.current.name}.${each.key}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = [aws_subnet.private.id]
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true
  policy              = each.key == "ssm" ? local.ssm_endpoint_policy : null
  tags                = { Name = "${var.name}-${each.key}", Project = var.project }
}

# ── NACL: the VPC's own addresses only, both ways (stateless second layer) ──────────────
resource "aws_network_acl" "private" {
  vpc_id     = aws_vpc.this.id
  subnet_ids = [aws_subnet.private.id]
  tags       = { Name = "${var.name}-private", Project = var.project }
}

resource "aws_network_acl_rule" "in_vpc" {
  # checkov:skip=CKV_AWS_352: All ports within the network domain's own private CIDR (host <-> SSM
  # endpoint); nothing outside the VPC is admitted and the VPC has no internet route.
  network_acl_id = aws_network_acl.private.id
  rule_number    = 100
  egress         = false
  protocol       = "-1"
  rule_action    = "allow"
  cidr_block     = var.vpc_cidr
}

resource "aws_network_acl_rule" "out_vpc" {
  # checkov:skip=CKV_AWS_352: As above, egress side: the network domain's own private CIDR only.
  network_acl_id = aws_network_acl.private.id
  rule_number    = 100
  egress         = true
  protocol       = "-1"
  rule_action    = "allow"
  cidr_block     = var.vpc_cidr
}

# ── Flow logs (as the range network) ─────────────────────────────────────────────────────
resource "aws_cloudwatch_log_group" "flow" {
  name              = "/crowdsentinel-range/${var.name}/flow-logs"
  retention_in_days = 30
  # checkov:skip=CKV_AWS_158: Flow logs are network metadata for a throwaway network domain;
  # AWS-managed at-rest encryption suffices (an encryption choice, not an exposure one).
  # checkov:skip=CKV_AWS_338: 30-day retention is intentional for an ephemeral network domain.
  tags = { Project = var.project }
}

data "aws_iam_policy_document" "flow_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "flow" {
  name               = "${var.name}-flow-logs"
  assume_role_policy = data.aws_iam_policy_document.flow_assume.json
  tags               = { Project = var.project }
}

data "aws_iam_policy_document" "flow" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
    resources = ["${aws_cloudwatch_log_group.flow.arn}:*"]
  }
}

resource "aws_iam_role_policy" "flow" {
  name   = "${var.name}-flow-logs"
  role   = aws_iam_role.flow.id
  policy = data.aws_iam_policy_document.flow.json
}

resource "aws_flow_log" "this" {
  iam_role_arn    = aws_iam_role.flow.arn
  log_destination = aws_cloudwatch_log_group.flow.arn
  traffic_type    = "ALL"
  vpc_id          = aws_vpc.this.id
  tags            = { Name = "${var.name}-flow", Project = var.project }
}

# ── DNS Firewall: AWS names, the VPC's own names and reverse zone; nothing else ─────────────
# Needs the operator role's DeployNetworkDomainDnsFirewall statement (bootstrap/operator-role).
resource "aws_route53_resolver_firewall_domain_list" "allowed" {
  count   = var.dns_firewall ? 1 : 0
  name    = "${var.name}-allowed"
  domains = ["amazonaws.com.", "*.amazonaws.com.", "*.compute.internal.", "*.${local.reverse_zone}."]
  tags    = { Project = var.project }
}

resource "aws_route53_resolver_firewall_domain_list" "everything" {
  count   = var.dns_firewall ? 1 : 0
  name    = "${var.name}-everything"
  domains = ["*."]
  tags    = { Project = var.project }
}

resource "aws_route53_resolver_firewall_rule_group" "this" {
  count = var.dns_firewall ? 1 : 0
  name  = "${var.name}-dns"
  tags  = { Project = var.project }
}

resource "aws_route53_resolver_firewall_rule" "allow" {
  count                   = var.dns_firewall ? 1 : 0
  name                    = "allow-aws-and-vpc"
  action                  = "ALLOW"
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.allowed[0].id
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.this[0].id
  priority                = 100
}

resource "aws_route53_resolver_firewall_rule" "block" {
  count                   = var.dns_firewall ? 1 : 0
  name                    = "block-everything-else"
  action                  = "BLOCK"
  block_response          = "NXDOMAIN"
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.everything[0].id
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.this[0].id
  priority                = 200
}

resource "aws_route53_resolver_firewall_rule_group_association" "this" {
  count                  = var.dns_firewall ? 1 : 0
  name                   = "${var.name}-dns"
  firewall_rule_group_id = aws_route53_resolver_firewall_rule_group.this[0].id
  vpc_id                 = aws_vpc.this.id
  priority               = 101
  tags                   = { Project = var.project }
}

# Fail closed: if the firewall cannot evaluate a query, the query is dropped, not answered.
resource "aws_route53_resolver_firewall_config" "this" {
  count              = var.dns_firewall ? 1 : 0
  resource_id        = aws_vpc.this.id
  firewall_fail_open = "DISABLED"
}

locals {
  # in-addr.arpa zone of the VPC's first two octets, e.g. 60.10.in-addr.arpa for 10.60.0.0/16. The
  # VPC is a /16 to /20 (variables.tf), so this /16 zone always covers it.
  reverse_zone = "${join(".", reverse(slice(split(".", split("/", var.vpc_cidr)[0]), 0, 2)))}.in-addr.arpa"
}
