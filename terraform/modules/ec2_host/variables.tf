variable "project" {
  type        = string
  description = "Name prefix / tag."
}

variable "name" {
  type        = string
  description = "Logical host name (e.g. siem-linux, windows)."
}

variable "ami_id" {
  type        = string
  description = "AMI ID to launch."
}

variable "instance_type" {
  type        = string
  description = "EC2 instance type."
}

variable "subnet_id" {
  type        = string
  description = "Private subnet ID."
}

variable "security_group_ids" {
  type        = list(string)
  description = "Security groups to attach."
}

variable "instance_profile_name" {
  type        = string
  description = "IAM instance profile name (SSM + scoped reads)."
}

variable "root_volume_gb" {
  type        = number
  description = "Root EBS volume size in GiB."
}
