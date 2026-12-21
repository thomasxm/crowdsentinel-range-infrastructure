variable "project" {
  type        = string
  description = "Project tag."
}

variable "name" {
  type        = string
  description = "Name prefix for the network domain's IAM resources (must start crowdsentinel-range-: the operator role's scope)."
}

variable "parameter_path" {
  type        = string
  description = "SSM parameter path (no trailing slash) the hosts may read, e.g. /crowdsentinel-range/posture-network-domain."
  validation {
    condition     = can(regex("^/crowdsentinel-range/[a-z0-9-]+$", var.parameter_path))
    error_message = "parameter_path must be a single level under /crowdsentinel-range/."
  }
}
