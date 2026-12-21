variable "project" {
  type        = string
  description = "Name prefix / tag for resources in this module."
}

variable "vpc_cidr" {
  type        = string
  description = "CIDR block for the range VPC."
}

variable "operator_cidr" {
  type        = string
  description = "Operator /32 — the only CIDR permitted ingress."
}
