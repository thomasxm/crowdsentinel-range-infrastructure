output "instance_profile_name" {
  description = "Name of the EC2 instance profile."
  value       = aws_iam_instance_profile.instance.name
}

output "role_arn" {
  description = "ARN of the instance role."
  value       = aws_iam_role.instance.arn
}

output "scoped_resources_have_no_wildcard" {
  description = "True when the resource-scopable statements contain no '*' resource (review H-4)."
  value       = !contains(local.scoped_resources, "*")
}
