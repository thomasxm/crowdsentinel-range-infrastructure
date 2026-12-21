output "es_password_parameter" {
  description = "SSM parameter name holding the ES password."
  value       = aws_ssm_parameter.es_password.name
}

output "es_password_is_securestring" {
  description = "True when the ES password parameter is a SecureString."
  value       = aws_ssm_parameter.es_password.type == "SecureString"
}

output "bundle_object_count" {
  description = "Number of provisioning files uploaded to S3."
  value       = length(aws_s3_object.bundle)
}
