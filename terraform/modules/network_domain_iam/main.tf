# Posture network domain instance profile: the range IAM module's least-privilege pattern
# (terraform/modules/iam), narrower still. Deliberately NOT AmazonSSMManagedInstanceCore.
# The hosts need the SSM control channel (Run Command for provisioning, Session Manager for
# port forwarding) and to read the network domain's own parameters (the scan account password);
# nothing else: no S3 (nothing is downloaded), no logs, no parameter writes.
data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  param_arn = "arn:aws:ssm:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:parameter${var.parameter_path}/*"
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
  name               = "${var.name}-instance"
  assume_role_policy = data.aws_iam_policy_document.assume.json
  tags               = { Project = var.project }
}

data "aws_iam_policy_document" "instance" {
  # As in the range IAM module: these SSM/EC2 messaging actions have no resource-level
  # scoping in AWS, so the control-channel statement is the only Resource "*".
  #checkov:skip=CKV_AWS_356:SSM/EC2 messaging actions do not support resource-level permissions; the parameter read is ARN-scoped.
  #checkov:skip=CKV_AWS_111:Same: the only Resource:* is the non-scopable SSM control channel; there are no write grants.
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

  statement {
    sid       = "NetworkDomainParameterReads"
    actions   = ["ssm:GetParameter", "ssm:GetParameters"]
    resources = [local.param_arn]
  }
}

resource "aws_iam_role_policy" "instance" {
  name   = "${var.name}-instance"
  role   = aws_iam_role.instance.id
  policy = data.aws_iam_policy_document.instance.json
}

# Untagged: the scoped operator role may not tag instance profiles.
resource "aws_iam_instance_profile" "instance" {
  name = "${var.name}-instance"
  role = aws_iam_role.instance.name
}
