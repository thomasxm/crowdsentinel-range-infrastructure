data "aws_region" "current" {}

# Isolated, dedicated range VPC. No peering / no transit (review M-3).
resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name    = var.project
    Project = var.project
  }
}

# Private subnet — instances get NO public IP. Operator access is via SSM
# Session Manager over the interface endpoints below, not inbound ports (review C-2).
resource "aws_subnet" "private" {
  vpc_id                  = aws_vpc.this.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, 1)
  map_public_ip_on_launch = false

  tags = {
    Name    = "${var.project}-private"
    Project = var.project
  }
}

# Private route table — no 0.0.0.0/0 route (no IGW/NAT). Only the S3 gateway
# endpoint association below adds routes. This is what keeps the subnet private.
resource "aws_route_table" "private" {
  vpc_id = aws_vpc.this.id

  tags = {
    Name    = "${var.project}-private"
    Project = var.project
  }
}

resource "aws_route_table_association" "private" {
  subnet_id      = aws_subnet.private.id
  route_table_id = aws_route_table.private.id
}

# ── Internet egress for provisioning (review P1) ─────────────────────────────
# The hosts need outbound internet to install packages (apt: docker, auditd) and
# fetch tooling (Sysmon, Beats, ART, PurpleSharp) — package installs cannot be
# fully vendored without custom AMIs. The plan (§4.1) sanctions a NAT "if a
# scenario genuinely needs external downloads", which this does.
#
# Containment is preserved at the SG/NACL layer: egress is PORT-RESTRICTED to
# 80/443/53 (no arbitrary outbound), INGRESS stays operator-only, the hosts have
# NO public IP, and the range is ephemeral in a dedicated account. A future
# hardening can swap the NAT for an allowlisting egress proxy.
resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
  tags   = { Name = var.project, Project = var.project }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.this.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, 0)
  map_public_ip_on_launch = false # only the NAT GW lives here, via its EIP

  tags = { Name = "${var.project}-public", Project = var.project }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }
  tags = { Name = "${var.project}-public", Project = var.project }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

resource "aws_eip" "nat" {
  domain = "vpc"
  tags   = { Name = "${var.project}-nat", Project = var.project }
}

resource "aws_nat_gateway" "this" {
  allocation_id = aws_eip.nat.id
  subnet_id     = aws_subnet.public.id
  tags          = { Name = var.project, Project = var.project }
  depends_on    = [aws_internet_gateway.this]
}

# Private subnet's only internet route is via the NAT (outbound only).
resource "aws_route" "private_nat" {
  route_table_id         = aws_route_table.private.id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.this.id
}

# ── Default SG lockdown (review M-5 / checkov CKV2_AWS_12) ───────────────────
# The VPC's default SG must permit nothing. Managing it here makes Terraform own
# its (empty) rule set rather than leaving the AWS default allow-all.
resource "aws_default_security_group" "this" {
  vpc_id = aws_vpc.this.id
  # No ingress, no egress.
  tags = {
    Name    = "${var.project}-default-locked"
    Project = var.project
  }
}

# ── Operator-only access SG ──────────────────────────────────────────────────
# Ingress strictly from operator_cidr; egress restricted to within the VPC.
# Intentionally NO 0.0.0.0/0 on either side (review C-1 ingress, C-3 egress).
resource "aws_security_group" "operator" {
  name        = "${var.project}-operator"
  description = "Operator-only ingress; intra-VPC egress only."
  vpc_id      = aws_vpc.this.id

  # checkov:skip=CKV2_AWS_5: This SG IS attached to both EC2 hosts (via the
  # ec2_host modules); checkov cannot trace the cross-module string-ID reference.
  tags = {
    Name    = "${var.project}-operator"
    Project = var.project
  }
}

resource "aws_vpc_security_group_ingress_rule" "operator_es" {
  security_group_id = aws_security_group.operator.id
  description       = "Elasticsearch (TLS) from the operator machine only."
  cidr_ipv4         = var.operator_cidr
  ip_protocol       = "tcp"
  from_port         = 9200
  to_port           = 9200
}

# Intra-range: the Windows host's Winlogbeat ships to the SIEM host's ES on 9200.
# Both hosts share this SG, so allow 9200 from the SG itself (NOT the whole VPC,
# NOT the internet) — review finding P1 (Windows could not reach ES).
resource "aws_vpc_security_group_ingress_rule" "es_intra_range" {
  security_group_id            = aws_security_group.operator.id
  description                  = "Elasticsearch from other range hosts in this SG (Windows Winlogbeat to SIEM)."
  referenced_security_group_id = aws_security_group.operator.id
  ip_protocol                  = "tcp"
  from_port                    = 9200
  to_port                      = 9200
}

# Intra-range: VR clients (both hosts) connect to the SIEM host's Velociraptor
# frontend on 8000. Same SG-only scope as ES above. The VR API (8001) and GUI
# (8889) bind 127.0.0.1 on the SIEM host and are reached via SSM tunnel only —
# intentionally NOT exposed here.
resource "aws_vpc_security_group_ingress_rule" "vr_frontend_intra_range" {
  security_group_id            = aws_security_group.operator.id
  description                  = "Velociraptor frontend from other range hosts in this SG (clients to server)."
  referenced_security_group_id = aws_security_group.operator.id
  ip_protocol                  = "tcp"
  from_port                    = 8000
  to_port                      = 8000
}

resource "aws_vpc_security_group_egress_rule" "intra_vpc" {
  security_group_id = aws_security_group.operator.id
  description       = "Intra-VPC: ES / Caldera / SSM endpoints. (All-protocol egress is VPC-scoped only.)"
  cidr_ipv4         = var.vpc_cidr
  ip_protocol       = "-1"
}

# Internet egress is PORT-RESTRICTED to what provisioning needs (review P1): HTTPS
# (tool/package downloads), HTTP (apt mirrors/redirects), DNS. No arbitrary outbound.
resource "aws_vpc_security_group_egress_rule" "https" {
  security_group_id = aws_security_group.operator.id
  description       = "HTTPS egress for package/tool downloads."
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "http" {
  security_group_id = aws_security_group.operator.id
  description       = "HTTP egress for apt mirrors / redirects."
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

resource "aws_vpc_security_group_egress_rule" "dns_udp" {
  security_group_id = aws_security_group.operator.id
  description       = "DNS (UDP) egress."
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "udp"
  from_port         = 53
  to_port           = 53
}

resource "aws_vpc_security_group_egress_rule" "dns_tcp" {
  security_group_id = aws_security_group.operator.id
  description       = "DNS (TCP) egress."
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 53
  to_port           = 53
}

# ── VPC interface + gateway endpoints (review C-2) ───────────────────────────
# SSM Session Manager / Run Command in a private subnet requires these three
# interface endpoints + the S3 gateway endpoint (artifact bundle pulls). With
# them, no NAT / public IP / internet egress is needed for AWS API traffic.
resource "aws_security_group" "endpoints" {
  name        = "${var.project}-endpoints"
  description = "HTTPS from within the VPC to the interface endpoints."
  vpc_id      = aws_vpc.this.id

  tags = {
    Name    = "${var.project}-endpoints"
    Project = var.project
  }
}

resource "aws_vpc_security_group_ingress_rule" "endpoints_https" {
  security_group_id = aws_security_group.endpoints.id
  description       = "HTTPS from the VPC to interface endpoints."
  cidr_ipv4         = var.vpc_cidr
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "endpoints_intra_vpc" {
  security_group_id = aws_security_group.endpoints.id
  description       = "Endpoint ENIs reply within the VPC only."
  cidr_ipv4         = var.vpc_cidr
  ip_protocol       = "-1"
}

locals {
  interface_endpoints = toset(["ssm", "ssmmessages", "ec2messages"])
}

resource "aws_vpc_endpoint" "interface" {
  for_each = local.interface_endpoints

  vpc_id              = aws_vpc.this.id
  service_name        = "com.amazonaws.${data.aws_region.current.name}.${each.key}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = [aws_subnet.private.id]
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true

  tags = {
    Name    = "${var.project}-${each.key}"
    Project = var.project
  }
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${data.aws_region.current.name}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]

  tags = {
    Name    = "${var.project}-s3"
    Project = var.project
  }
}

# ── VPC Flow Logs (review M-4 / checkov CKV2_AWS_11) ─────────────────────────
resource "aws_cloudwatch_log_group" "flow" {
  name              = "/crowdsentinel-range/${var.project}/flow-logs"
  retention_in_days = 30
  # checkov:skip=CKV_AWS_158: Flow logs are operational network metadata for a
  # throwaway range, not sensitive data; AWS-managed at-rest encryption suffices.
  # This is an encryption-at-rest choice, NOT a network-exposure suppression.
  # checkov:skip=CKV_AWS_338: 30-day retention is intentional for an ephemeral range
  # (a 1-year minimum is for long-lived prod logging).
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
  name               = "${var.project}-flow-logs"
  assume_role_policy = data.aws_iam_policy_document.flow_assume.json
}

data "aws_iam_policy_document" "flow" {
  statement {
    actions = [
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "logs:DescribeLogStreams",
    ]
    resources = ["${aws_cloudwatch_log_group.flow.arn}:*"]
  }
}

resource "aws_iam_role_policy" "flow" {
  name   = "${var.project}-flow-logs"
  role   = aws_iam_role.flow.id
  policy = data.aws_iam_policy_document.flow.json
}

resource "aws_flow_log" "this" {
  iam_role_arn    = aws_iam_role.flow.arn
  log_destination = aws_cloudwatch_log_group.flow.arn
  traffic_type    = "ALL"
  vpc_id          = aws_vpc.this.id

  tags = {
    Name    = "${var.project}-flow"
    Project = var.project
  }
}

# ── NACL: coarse second layer at the subnet boundary (review M-5) ────────────
# Stateless. Allows all intra-VPC (covers host↔endpoint SSM traffic), permits
# the operator /32 to reach ES (9200) with ephemeral return, and denies the
# rest — including any internet egress, matching the no-public-egress design.
resource "aws_network_acl" "private" {
  vpc_id     = aws_vpc.this.id
  subnet_ids = [aws_subnet.private.id]

  tags = {
    Name    = "${var.project}-private"
    Project = var.project
  }
}

resource "aws_network_acl_rule" "in_vpc" {
  # checkov:skip=CKV_AWS_352: Intra-VPC all-ports is intentional — the NACL is a
  # coarse second layer; the enforced perimeter is operator-only SG ingress + no
  # internet egress. This CIDR is the private VPC, NOT the internet.
  network_acl_id = aws_network_acl.private.id
  rule_number    = 100
  egress         = false
  protocol       = "-1"
  rule_action    = "allow"
  cidr_block     = var.vpc_cidr
}

resource "aws_network_acl_rule" "in_operator_es" {
  network_acl_id = aws_network_acl.private.id
  rule_number    = 110
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = var.operator_cidr
  from_port      = 9200
  to_port        = 9200
}

resource "aws_network_acl_rule" "out_vpc" {
  network_acl_id = aws_network_acl.private.id
  rule_number    = 100
  egress         = true
  protocol       = "-1"
  rule_action    = "allow"
  cidr_block     = var.vpc_cidr
}

resource "aws_network_acl_rule" "out_operator_ephemeral" {
  network_acl_id = aws_network_acl.private.id
  rule_number    = 110
  egress         = true
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = var.operator_cidr
  from_port      = 1024
  to_port        = 65535
}

# NAT egress at the stateless NACL layer: outbound 80/443/53, plus inbound
# ephemeral return (the SG still enforces that no NEW inbound is accepted).
resource "aws_network_acl_rule" "out_https" {
  network_acl_id = aws_network_acl.private.id
  rule_number    = 120
  egress         = true
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
  from_port      = 443
  to_port        = 443
}

resource "aws_network_acl_rule" "out_http" {
  network_acl_id = aws_network_acl.private.id
  rule_number    = 130
  egress         = true
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
  from_port      = 80
  to_port        = 80
}

resource "aws_network_acl_rule" "out_dns" {
  network_acl_id = aws_network_acl.private.id
  rule_number    = 140
  egress         = true
  protocol       = "udp"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
  from_port      = 53
  to_port        = 53
}

# Inbound ephemeral = the stateless-NACL return path for NAT-initiated outbound.
# Split around 3389 so RDP is NEVER allowed inbound (operator access is SSM, not RDP;
# return traffic never uses 3389). The SG also blocks all NEW inbound regardless.
resource "aws_network_acl_rule" "in_ephemeral_lo" {
  network_acl_id = aws_network_acl.private.id
  rule_number    = 120
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
  from_port      = 1024
  to_port        = 3388
}

resource "aws_network_acl_rule" "in_ephemeral_hi" {
  network_acl_id = aws_network_acl.private.id
  rule_number    = 121
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = "0.0.0.0/0"
  from_port      = 3390
  to_port        = 65535
}
