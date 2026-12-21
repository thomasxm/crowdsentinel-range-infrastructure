# S3 artifact bucket for in-guest install bundles (Sysmon, Beats, ART, etc.).
# Holds offensive tooling, so leakage controls are strict (review H-2 / M-2):
# randomized name, all four Block-Public-Access flags, SSE, versioning, TLS-only.

resource "random_id" "suffix" {
  byte_length = 4
}

resource "aws_s3_bucket" "this" {
  bucket = "${var.project}-artifacts-${random_id.suffix.hex}"

  # Disposable range: `make destroy` must always tear the bucket down. It is VERSIONED
  # (below) and every `make attack` re-uploads the profile kill-chains, so it is never
  # empty at destroy time — without force_destroy, terraform fails with BucketNotEmpty and
  # leaves a billable artifact. force_destroy lets terraform purge all versions + delete
  # markers on destroy. (scripts/range.sh also empties it pre-destroy, to rescue ranges
  # whose state predates this flag.)
  force_destroy = true

  # Skips below are non-exposure: public access is fully blocked (BPA, below),
  # transport is TLS-only (bucket policy), and the bucket is encrypted. These
  # are availability/audit features not warranted for a throwaway artifact bucket
  # that holds versioned, re-uploadable tool bundles. See plan §9/§4.1.
  #checkov:skip=CKV_AWS_144:Cross-region replication is unnecessary for a disposable, re-uploadable artifact bucket.
  #checkov:skip=CKV2_AWS_62:S3 event notifications are not used by this range.
  #checkov:skip=CKV_AWS_18:Access logging is deferred to the dedicated logging-bucket/CloudTrail work (plan §4.1 auditability).
  tags = {
    Name        = "${var.project}-artifacts"
    Project     = var.project
    Sensitivity = "offensive-tooling"
  }
}

# Expire old object versions so versioning does not grow unbounded (CKV2_AWS_61).
resource "aws_s3_bucket_lifecycle_configuration" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    id     = "expire-noncurrent"
    status = "Enabled"

    filter {}

    noncurrent_version_expiration {
      noncurrent_days = 30
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

resource "aws_s3_bucket_public_access_block" "this" {
  bucket                  = aws_s3_bucket.this.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "this" {
  bucket = aws_s3_bucket.this.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "this" {
  bucket = aws_s3_bucket.this.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  bucket = aws_s3_bucket.this.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
    bucket_key_enabled = true
  }
}

# Deny any non-TLS access. The instance role's own policy grants read access,
# so there is no role↔bucket policy cycle here.
data "aws_iam_policy_document" "bucket" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.this.arn, "${aws_s3_bucket.this.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "this" {
  bucket = aws_s3_bucket.this.id
  policy = data.aws_iam_policy_document.bucket.json
}
