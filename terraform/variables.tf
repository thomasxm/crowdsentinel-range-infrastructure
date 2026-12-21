variable "region" {
  type        = string
  description = "AWS region for the range."
  default     = "eu-west-2"
}

variable "linux_ami_id" {
  type        = string
  description = "Pinned Ubuntu 22.04 LTS AMI ID (region-specific). Empty string falls back to the latest-Canonical lookup."
  default     = "ami-0067591671617d74c" # ubuntu-jammy-22.04-amd64-server-20260602 — eu-west-2, Canonical (099720109477)
}

variable "windows_ami_id" {
  type        = string
  description = "Pinned Windows Server 2022 Base AMI ID (region-specific). Once Amazon deregisters it, or when empty, the range uses the second-newest Server 2022 image (with a warning)."
  default     = "ami-0088e1d67a9d0e647" # Windows_Server-2022-English-Full-Base-2026.11.11 — eu-west-2, Amazon
}

variable "project" {
  type        = string
  description = "Name prefix / tag applied to all range resources."
  default     = "crowdsentinel-range"
}

variable "operator_cidr" {
  type        = string
  description = <<-EOT
    Operator public IP in CIDR notation (e.g. 203.0.113.5/32). NO DEFAULT — must be set
    explicitly. IP detection runs in scripts/range.sh before apply; if detection
    fails it MUST fail closed. This variable rejects empty values and 0.0.0.0/0 so a failed
    or empty detection can never open the perimeter (plan review C-1).
  EOT

  validation {
    condition = (
      can(cidrhost(var.operator_cidr, 0)) &&
      var.operator_cidr != "0.0.0.0/0" &&
      !startswith(var.operator_cidr, "0.0.0.0/") &&
      var.operator_cidr != "::/0"
    )
    error_message = "operator_cidr must be a valid IPv4 CIDR and must not be 0.0.0.0/0, 0.0.0.0/<any>, or ::/0. Empty or failed detection fails closed."
  }
}

variable "vpc_cidr" {
  type        = string
  description = "CIDR block for the isolated range VPC (make up: RANGE_VPC_CIDR). A private /16 to /20 that does not overlap posture_vpc_cidr."
  default     = "10.50.0.0/16"
  validation {
    condition     = can(cidrnetmask(var.vpc_cidr)) && try(cidrsubnet(var.vpc_cidr, 0, 0) == var.vpc_cidr, false)
    error_message = "vpc_cidr must be an IPv4 network with no host bits set, for example 10.50.0.0/16."
  }
  validation {
    condition     = try(tonumber(split("/", var.vpc_cidr)[1]) >= 16 && tonumber(split("/", var.vpc_cidr)[1]) <= 20, false)
    error_message = "vpc_cidr must be a /16 to /20: a VPC is at most a /16 in AWS, and the subnets are 8 bits smaller (a /16 gives /24 subnets) while AWS subnets are at least a /28."
  }
  validation {
    condition     = can(regex("^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)", var.vpc_cidr))
    error_message = "vpc_cidr must be a private range (RFC 1918): inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16."
  }
  # Two networks overlap when they agree on every bit of the shorter of their two prefixes. A value
  # that cannot be read passes here: its own rules above (or posture_vpc_cidr's) refuse it, with the right
  # message.
  validation {
    condition = try(
      cidrhost("${split("/", var.vpc_cidr)[0]}/${min(split("/", var.vpc_cidr)[1], split("/", var.posture_vpc_cidr)[1])}", 0)
      != cidrhost("${split("/", var.posture_vpc_cidr)[0]}/${min(split("/", var.vpc_cidr)[1], split("/", var.posture_vpc_cidr)[1])}", 0),
      true
    )
    error_message = "vpc_cidr must not overlap the posture network domain (posture_vpc_cidr). The two VPCs are never connected, but overlapping ranges could never be linked later and are easy to mix up."
  }
}

variable "posture_vpc_cidr" {
  type        = string
  description = "CIDR block of the posture network domain VPC (POSTURE_VPC_CIDR), so the range never overlaps it. Not deployed by this root."
  default     = "10.60.0.0/16"
  validation {
    condition     = can(cidrnetmask(var.posture_vpc_cidr)) && try(cidrsubnet(var.posture_vpc_cidr, 0, 0) == var.posture_vpc_cidr, false)
    error_message = "posture_vpc_cidr must be an IPv4 network with no host bits set, for example 10.60.0.0/16."
  }
  validation {
    condition     = try(tonumber(split("/", var.posture_vpc_cidr)[1]) >= 16 && tonumber(split("/", var.posture_vpc_cidr)[1]) <= 20, false)
    error_message = "posture_vpc_cidr must be a /16 to /20: a VPC is at most a /16 in AWS, and the subnets are 8 bits smaller (a /16 gives /24 subnets) while AWS subnets are at least a /28."
  }
  validation {
    condition     = can(regex("^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)", var.posture_vpc_cidr))
    error_message = "posture_vpc_cidr must be a private range (RFC 1918): inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16."
  }
}

variable "enable_windows" {
  type        = bool
  description = "Deploy the Windows victim host. Set false for a cheaper Linux-only range (current phase)."
  default     = true
}

variable "operator_role_arn" {
  type        = string
  description = "If set, the AWS provider ASSUMES this role for all operations, so deploys run as the scoped operator role (not ambient admin). Empty = ambient creds (e.g. CI OIDC)."
  default     = ""
}

variable "range_account_id" {
  type        = string
  description = "AWS account ID this range is allowed to deploy into (dedicated-account guard, review M-3). Empty string disables the check."
  default     = ""
}

variable "linux_instance_type" {
  type        = string
  description = "Instance type for the Linux SIEM host (ES + Beats + Sysmon + ART/human headroom)."
  default     = "t3.large"
}

variable "windows_instance_type" {
  type        = string
  description = "Instance type for the Windows victim host."
  default     = "t3.medium"
}

variable "linux_root_volume_gb" {
  type        = number
  description = "Root volume size (GiB) for the Linux host."
  default     = 40
}

variable "windows_root_volume_gb" {
  type        = number
  description = "Root volume size (GiB) for the Windows host."
  default     = 60
}
