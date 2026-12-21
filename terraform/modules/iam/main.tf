# Least-privilege EC2 instance profile (review H-4). Deliberately NOT the broad
# AmazonSSMManagedInstanceCore managed policy: S3 and ssm:GetParameter are scoped
# to specific ARNs. The SSM/EC2 *messaging* + UpdateInstanceInformation actions
# must use Resource "*" because AWS provides no resource-level scoping for them —
# that single wildcard statement is isolated and documented below.

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  param_arn    = "arn:aws:ssm:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:parameter/crowdsentinel-range/*"
  ca_param_arn = "arn:aws:ssm:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:parameter/crowdsentinel-range/es_ca"
  # The SIEM host also publishes the Velociraptor client config (mirrors es_ca) for the
  # Windows host to read. Scoped to just that name. (The MCP api_client.yaml is NOT a
  # param — it exceeds the SSM Standard-tier limit; vr-config fetches it via RunCommand.)
  vr_param_arns = [
    "arn:aws:ssm:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:parameter/crowdsentinel-range/vr_client_config",
  ]
  logs_arn = "arn:aws:logs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:log-group:/crowdsentinel-range/*"

  # Resources used by the SCOPED statements only (used by the test surface to
  # assert no broad wildcard leaked into the resource-scopable grants).
  scoped_resources = concat([
    var.artifact_bucket_arn,
    "${var.artifact_bucket_arn}/*",
    local.param_arn,
    local.ca_param_arn,
    local.logs_arn,
  ], local.vr_param_arns)
}

data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "instance" {
  name               = "${var.project}-instance"
  assume_role_policy = data.aws_iam_policy_document.assume.json

  tags = {
    Project = var.project
  }
}

data "aws_iam_policy_document" "instance" {
  # The SsmControlChannel statement below MUST use Resource "*": ssmmessages:*,
  # ec2messages:*, and ssm:UpdateInstanceInformation have no resource-level
  # scoping in AWS (the AWS-managed AmazonSSMManagedInstanceCore policy uses "*"
  # for exactly these). Every OTHER statement is ARN-scoped. This is a documented
  # AWS limitation, not broad access (review H-4).
  #checkov:skip=CKV_AWS_356:SSM/EC2 messaging actions do not support resource-level permissions; all scopable grants are ARN-scoped.
  #checkov:skip=CKV_AWS_111:Same — the only Resource:* is the non-scopable SSM control channel; write paths (S3/params/logs) are constrained.

  # (1) SSM control plane — no resource-level scoping exists for these actions.
  statement {
    sid = "SsmControlChannel"
    actions = [
      "ssm:UpdateInstanceInformation",
      "ssmmessages:CreateControlChannel",
      "ssmmessages:CreateDataChannel",
      "ssmmessages:OpenControlChannel",
      "ssmmessages:OpenDataChannel",
      "ec2messages:AcknowledgeMessage",
      "ec2messages:DeleteMessage",
      "ec2messages:FailMessage",
      "ec2messages:GetEndpoint",
      "ec2messages:GetMessages",
      "ec2messages:SendReply",
    ]
    resources = ["*"]
  }

  # (2) Scoped reads — artifact bundle, project SSM params, project log groups.
  statement {
    sid       = "ArtifactRead"
    actions   = ["s3:GetObject", "s3:ListBucket"]
    resources = [var.artifact_bucket_arn, "${var.artifact_bucket_arn}/*"]
  }

  statement {
    sid = "ScopedParameterReads"
    # Both hosts read es_password; Windows also reads es_ca. Read-only on the project tree.
    actions   = ["ssm:GetParameter", "ssm:GetParameters"]
    resources = [local.param_arn]
  }

  statement {
    sid = "PublishSiemConfigsOnly"
    # The SIEM host publishes the ES CA + the Velociraptor client/api configs.
    # PutParameter is scoped to JUST those names so a compromised victim cannot
    # overwrite es_password or other params (review P2).
    actions   = ["ssm:PutParameter"]
    resources = concat([local.ca_param_arn], local.vr_param_arns)
  }

  statement {
    sid       = "ScopedLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = [local.logs_arn]
  }
}

resource "aws_iam_role_policy" "instance" {
  name   = "${var.project}-instance"
  role   = aws_iam_role.instance.id
  policy = data.aws_iam_policy_document.instance.json
}

resource "aws_iam_instance_profile" "instance" {
  name = "${var.project}-instance"
  role = aws_iam_role.instance.name
}
