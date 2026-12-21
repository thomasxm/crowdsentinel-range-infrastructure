variable "project" {
  type        = string
  description = "Project tag (crowdsentinel-range: the operator role only reaches instances carrying it)."
}

variable "name" {
  type        = string
  description = "Name prefix for this network domain's resources."
}

variable "vpc_cidr" {
  type        = string
  description = "CIDR block for the network domain VPC (distinct from the range VPC)."
}

variable "dns_firewall" {
  type        = bool
  description = "Limit the hosts' DNS to AWS names with Route 53 Resolver DNS Firewall (needs the operator role's DeployNetworkDomainDnsFirewall statement)."
  default     = true
}
