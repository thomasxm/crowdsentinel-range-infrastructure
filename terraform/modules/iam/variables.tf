variable "project" {
  type        = string
  description = "Name prefix for IAM resources."
}

variable "artifact_bucket_arn" {
  type        = string
  description = "ARN of the S3 artifact bucket the instances may read."
}
