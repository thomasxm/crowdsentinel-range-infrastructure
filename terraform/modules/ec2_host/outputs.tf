output "instance_id" {
  description = "EC2 instance ID."
  value       = aws_instance.this.id
}

output "private_ip" {
  description = "Private IP address."
  value       = aws_instance.this.private_ip
}

output "imdsv2_required" {
  description = "True when IMDSv2 is required (http_tokens=required)."
  value       = aws_instance.this.metadata_options[0].http_tokens == "required"
}

output "ebs_encrypted" {
  description = "True when the root volume is encrypted."
  value       = aws_instance.this.root_block_device[0].encrypted
}

output "public_ip_disabled" {
  description = "True when no public IP is associated."
  value       = aws_instance.this.associate_public_ip_address == false
}
