output "instance_profile_name" {
  description = "Instance profile for network domain hosts."
  value       = aws_iam_instance_profile.instance.name
}

output "parameter_arn_pattern" {
  description = "The only parameter ARN pattern the hosts may read (contract-test surface)."
  value       = local.param_arn
}
