output "bucket_id" {
  description = "Name of the artifact bucket."
  value       = aws_s3_bucket.this.id
}

output "bucket_arn" {
  description = "ARN of the artifact bucket."
  value       = aws_s3_bucket.this.arn
}

output "block_public_access_all" {
  description = "True when all four Block-Public-Access flags are enabled."
  value = (
    aws_s3_bucket_public_access_block.this.block_public_acls &&
    aws_s3_bucket_public_access_block.this.block_public_policy &&
    aws_s3_bucket_public_access_block.this.ignore_public_acls &&
    aws_s3_bucket_public_access_block.this.restrict_public_buckets
  )
}
