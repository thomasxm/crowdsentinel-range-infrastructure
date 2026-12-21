variable "project" {
  type        = string
  description = "Name prefix."
}

variable "artifact_bucket_id" {
  type        = string
  description = "S3 artifact bucket to upload the install bundle into."
}

variable "source_dir" {
  type        = string
  description = "Local path to the provisioning/ directory."
}
