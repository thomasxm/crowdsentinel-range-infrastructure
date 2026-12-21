variable "region" {
  type        = string
  description = "AWS region (the operator role is scoped to eu-west-2)."
  default     = "eu-west-2"
}

variable "operator_role_arn" {
  type        = string
  description = "If set, every operation assumes this scoped operator role (as the range root)."
  default     = ""
}

variable "range_account_id" {
  type        = string
  description = "Dedicated range account; the plan refuses any other (empty disables the check)."
  default     = ""
}

variable "project" {
  type        = string
  description = "Project tag shared with the range (the operator role only reaches instances carrying it)."
  default     = "crowdsentinel-range"
}

variable "vpc_cidr" {
  type        = string
  description = "CIDR block for the network domain VPC (make posture-up: POSTURE_VPC_CIDR). A private /16 to /20 that does not overlap range_vpc_cidr."
  default     = "10.60.0.0/16"
  validation {
    condition     = can(cidrnetmask(var.vpc_cidr)) && try(cidrsubnet(var.vpc_cidr, 0, 0) == var.vpc_cidr, false)
    error_message = "vpc_cidr must be an IPv4 network with no host bits set, for example 10.60.0.0/16."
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
  # that cannot be read passes here: its own rules above (or range_vpc_cidr's) refuse it, with the right
  # message.
  validation {
    condition = try(
      cidrhost("${split("/", var.vpc_cidr)[0]}/${min(split("/", var.vpc_cidr)[1], split("/", var.range_vpc_cidr)[1])}", 0)
      != cidrhost("${split("/", var.range_vpc_cidr)[0]}/${min(split("/", var.vpc_cidr)[1], split("/", var.range_vpc_cidr)[1])}", 0),
      true
    )
    error_message = "vpc_cidr must not overlap the range VPC (range_vpc_cidr). The two VPCs are never connected, but overlapping ranges could never be linked later and are easy to mix up."
  }
}

variable "range_vpc_cidr" {
  type        = string
  description = "CIDR block of the range VPC (RANGE_VPC_CIDR), so the network domain never overlaps it. Not deployed by this root."
  default     = "10.50.0.0/16"
  validation {
    condition     = can(cidrnetmask(var.range_vpc_cidr)) && try(cidrsubnet(var.range_vpc_cidr, 0, 0) == var.range_vpc_cidr, false)
    error_message = "range_vpc_cidr must be an IPv4 network with no host bits set, for example 10.50.0.0/16."
  }
  validation {
    condition     = try(tonumber(split("/", var.range_vpc_cidr)[1]) >= 16 && tonumber(split("/", var.range_vpc_cidr)[1]) <= 20, false)
    error_message = "range_vpc_cidr must be a /16 to /20: a VPC is at most a /16 in AWS, and the subnets are 8 bits smaller (a /16 gives /24 subnets) while AWS subnets are at least a /28."
  }
  validation {
    condition     = can(regex("^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)", var.range_vpc_cidr))
    error_message = "range_vpc_cidr must be a private range (RFC 1918): inside 10.0.0.0/8, 172.16.0.0/12 or 192.168.0.0/16."
  }
}

variable "instance_type" {
  type        = string
  description = "Instance type for a target that does not set its own (Windows needs 4 GiB)."
  default     = "t3.medium"
}

variable "root_volume_gb" {
  type        = number
  description = "Root EBS volume size in GiB for a target that does not set its own."
  default     = 50
}

variable "targets" {
  description = <<-EOT
    Targets: OS family (windows: Amazon AMIs, ubuntu: Canonical AMIs), AMI name (pattern or
    exact), optional instance type and root volume, and for Windows whether OpenSSH is enabled
    (Linux targets are always reached over SSH) and its role: `member` (a standalone server, the
    default) or `dc` (promoted to the domain controller of the lab forest `domain_name`, with a
    domain scan account). win2022 and the Ubuntu targets are pinned to OLDER
    images on purpose: with no internet they stay unpatched, so the posture vulnerability scan
    has real missing updates to find. Old AMIs are deregistered eventually: when a lookup fails,
    pick the oldest still listed (aws ec2 describe-images --include-deprecated --owners amazon,
    or 099720109477 for Canonical).
  EOT
  type = map(object({
    os             = string
    ami_name       = string
    openssh        = optional(bool, false)
    role           = optional(string, "member")
    adcs           = optional(bool, false)
    instance_type  = optional(string)
    root_volume_gb = optional(number)
  }))
  default = {
    # Server 2025 ships OpenSSH Server: PSRP and OpenSSH are both tested on it.
    win2025 = { os = "windows", ami_name = "Windows_Server-2025-English-Full-Base-*", openssh = true }
    # Server 2022 needs OpenSSH from Windows Update, which the network domain cannot reach: PSRP only.
    win2022 = { os = "windows", ami_name = "Windows_Server-2022-English-Full-Base-2026.08.12" }
    # A domain controller (P4 roles, P6 Active Directory): Server 2022 promoted to the forest root
    # of `domain_name` by the bootstrap (AD DS, DNS; one reboot). PSRP only, as win2022. `adcs`: also
    # a lab Enterprise CA with two default templates made deliberately weak (ESC1/ESC15, ESC4).
    dc2022 = { os = "windows", ami_name = "Windows_Server-2022-English-Full-Base-2026.08.12", role = "dc", adcs = true }
    # Ubuntu LTS images from 2025-09: about a year of missing updates. SSM agent preinstalled (snap).
    ubuntu2204 = {
      os             = "ubuntu"
      ami_name       = "ubuntu/images/hvm-ssd/ubuntu-jammy-22.04-amd64-server-20250925"
      instance_type  = "t3.small"
      root_volume_gb = 16
    }
    ubuntu2404 = {
      os             = "ubuntu"
      ami_name       = "ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-20250921"
      instance_type  = "t3.small"
      root_volume_gb = 16
    }
  }
  validation {
    condition     = alltrue([for t in values(var.targets) : contains(["windows", "ubuntu"], t.os)])
    error_message = "Each target's os must be windows or ubuntu."
  }
  validation {
    condition     = alltrue([for t in values(var.targets) : contains(["member", "dc"], t.role) && (t.role == "member" || t.os == "windows")])
    error_message = "Each target's role must be member or dc, and only a Windows target can be a domain controller."
  }
  validation {
    condition     = alltrue([for t in values(var.targets) : !t.adcs || t.role == "dc"])
    error_message = "Only a domain controller target can carry the lab certificate authority (adcs)."
  }
  validation {
    condition     = alltrue([for k in keys(var.targets) : can(regex("^[a-z][a-z0-9-]{1,30}$", k))])
    error_message = "Target names: 2-31 lower-case letters, digits or hyphens, starting with a letter."
  }
}

variable "enabled_targets" {
  type        = list(string)
  description = <<-EOT
    Deploy only these targets; null: all (POSTURE_TARGETS in scripts/posture_network_domain.sh sets it).
    [] : none, which posture-down uses: a destroy removes everything in state anyway, and with no
    targets selected it looks up no AMI, so a pinned image deregistered since cannot stop it.
  EOT
  default     = null
  nullable    = true
  validation {
    condition     = var.enabled_targets == null || alltrue([for name in coalesce(var.enabled_targets, []) : contains(keys(var.targets), name)])
    error_message = "enabled_targets names a target that var.targets does not define."
  }
}

variable "scan_user" {
  type        = string
  description = "Local, non-administrator account posture scans as."
  default     = "posture-scan"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,19}$", var.scan_user)) && !contains(local.built_in_accounts, var.scan_user)
    error_message = "scan_user must be 3-20 lower-case letters, digits or hyphens, and not a built-in account."
  }
}

variable "patch_user" {
  type        = string
  description = "Patch account name: on Linux targets a key-only account with NOPASSWD sudo (only when a patch key is given); on a dc target a domain account in the built-in Administrators group (effectively a domain administrator), made on every dc deploy."
  default     = "posture-patch"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,19}$", var.patch_user)) && var.patch_user != var.scan_user && !contains(local.built_in_accounts, var.patch_user)
    error_message = "patch_user must be 3-20 lower-case letters, digits or hyphens, differ from scan_user, and not be a built-in account."
  }
}

variable "enable_dns_firewall" {
  type        = bool
  description = <<-EOT
    Limit the hosts' DNS to AWS names (Route 53 Resolver DNS Firewall). Leave on: off allows a
    compromised host to tunnel through DNS. Needs the operator role's DeployNetworkDomainDnsFirewall
    statement: AWS_REGION=eu-west-2 bootstrap/operator-role/create-operator-role.sh (admin, once).
  EOT
  default     = true
}

variable "audit_user" {
  description = "The domain controller's audit account: an administrator CrowdSentinel reads administrator-only settings with (read-only), never the scan account."
  type        = string
  default     = "posture-audit"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,19}$", var.audit_user)) && !contains(local.built_in_accounts, var.audit_user) && !contains([var.scan_user, var.patch_user], var.audit_user)
    error_message = "audit_user: 3-20 lower-case letters, digits or hyphens, starting with a letter; not a built-in account, the scan or the patch account."
  }
}

variable "domain_name" {
  description = "The lab forest a `dc` target creates (never a real domain: ICANN reserves .internal for private use)."
  type        = string
  default     = "posture.internal"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{0,13}[a-z0-9]\\.internal$", var.domain_name))
    error_message = "domain_name: <name>.internal, the name 2-15 lower-case letters, digits or hyphens, not ending in a hyphen (it is also the NetBIOS name)."
  }
}
