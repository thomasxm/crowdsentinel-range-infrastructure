provider "aws" {
  region = var.region

  # If operator_role_arn is set, EVERY operation assumes the scoped operator role —
  # so the range is always deployed AS that role, never as ambient admin creds
  # (the ambient creds are used only to assume it). Empty = ambient creds (CI OIDC).
  dynamic "assume_role" {
    for_each = var.operator_role_arn != "" ? [1] : []
    content {
      role_arn     = var.operator_role_arn
      session_name = "crowdsentinel-range-deploy"
    }
  }
}

data "aws_caller_identity" "current" {}

# Dedicated-account guard (review M-3): warn loudly if applied into the wrong account.
# Off unless range_account_id is set (TF_VAR_range_account_id); nothing else enforces it.
check "dedicated_account" {
  assert {
    condition     = var.range_account_id == "" || data.aws_caller_identity.current.account_id == var.range_account_id
    error_message = "Refusing range deploy: current account != range_account_id (${var.range_account_id})."
  }
}

# ── AMIs (no hardcoded IDs — resolved per region) ────────────────────────────
data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"] # Canonical

  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd/ubuntu-jammy-22.04-amd64-server-*"]
  }
  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

# Amazon deregisters Windows images after about three months, so a Windows pin goes stale.
# The pin is used while Amazon still has it; once it is gone (or the var is cleared) the range
# takes the second-newest Server 2022 image. The `windows_ami` check below warns in the plan and
# apply output when a pin is gone (a cleared var is a choice, so no warning).
data "aws_ami_ids" "windows_pin" {
  count              = var.windows_ami_id != "" ? 1 : 0
  owners             = ["amazon"]
  include_deprecated = true

  filter {
    name   = "image-id"
    values = [var.windows_ami_id]
  }
}

data "aws_ami_ids" "windows" {
  owners = ["amazon"]

  filter {
    name   = "name"
    values = ["Windows_Server-2022-English-Full-Base-*"]
  }
}

locals {
  # Pinned AMIs by default (reproducible). A cleared Linux var falls back to the latest lookup;
  # Windows falls back to the second-newest image (see data.aws_ami_ids.windows_pin).
  # The pins are eu-west-2-specific — change them (or clear the vars) for another region.
  linux_ami        = var.linux_ami_id != "" ? var.linux_ami_id : data.aws_ami.ubuntu.id
  windows_pin_live = length(flatten(data.aws_ami_ids.windows_pin[*].ids)) > 0
  # ids are newest first; a family of one image falls back to that image
  windows_fallback = try(data.aws_ami_ids.windows.ids[1], data.aws_ami_ids.windows.ids[0], "")
  windows_ami      = local.windows_pin_live ? var.windows_ami_id : local.windows_fallback
}

check "windows_ami" {
  assert {
    condition     = !var.enable_windows || var.windows_ami_id == "" || local.windows_pin_live
    error_message = "The pinned Windows AMI ${var.windows_ami_id} is gone (Amazon deregistered it): using the second-newest Server 2022 image ${local.windows_fallback} instead. Update windows_ami_id in terraform/variables.tf."
  }
}

# ── Network spine ────────────────────────────────────────────────────────────
module "network" {
  source = "./modules/network"

  project       = var.project
  vpc_cidr      = var.vpc_cidr
  operator_cidr = var.operator_cidr
}

# ── Artifact bucket + least-privilege instance profile ───────────────────────
module "artifacts" {
  source  = "./modules/artifacts"
  project = var.project
}

module "iam" {
  source              = "./modules/iam"
  project             = var.project
  artifact_bucket_arn = module.artifacts.bucket_arn
}

# ES credential (SSM SecureString) + in-guest install bundle uploaded to S3.
module "provisioning" {
  source             = "./modules/provisioning"
  project            = var.project
  artifact_bucket_id = module.artifacts.bucket_id
  source_dir         = "${path.module}/../provisioning"

  # Upload the bundle only AFTER the bucket is FULLY configured (versioning, ownership,
  # encryption, public-access-block, policy). Without this, the ~29 aws_s3_object uploads
  # run in parallel with those bucket settings, and terraform's read-back of a just-PUT
  # object intermittently 404s ("reading S3 Object: couldn't find resource") on a random
  # file each apply. Serialising bucket-config -> uploads removes the race.
  depends_on = [module.artifacts]
}

# ── Hosts (bare in Phase 1; instrumented in Phases 2-4) ──────────────────────
module "siem_linux" {
  source = "./modules/ec2_host"

  project               = var.project
  name                  = "siem-linux"
  ami_id                = local.linux_ami
  instance_type         = var.linux_instance_type
  subnet_id             = module.network.private_subnet_id
  security_group_ids    = [module.network.operator_sg_id]
  instance_profile_name = module.iam.instance_profile_name
  root_volume_gb        = var.linux_root_volume_gb
}

module "windows_host" {
  source = "./modules/ec2_host"
  count  = var.enable_windows ? 1 : 0

  project               = var.project
  name                  = "windows"
  ami_id                = local.windows_ami
  instance_type         = var.windows_instance_type
  subnet_id             = module.network.private_subnet_id
  security_group_ids    = [module.network.operator_sg_id]
  instance_profile_name = module.iam.instance_profile_name
  root_volume_gb        = var.windows_root_volume_gb
}
