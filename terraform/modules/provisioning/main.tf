# ES credential (generated) stored in SSM Parameter Store (SecureString), and the
# in-guest install bundle uploaded to the artifact bucket. The instance role is
# scoped to read /crowdsentinel-range/* params and this bucket (see modules/iam).

resource "random_password" "es" {
  length  = 24
  special = false # alnum keeps it safe in URLs / curl -u
}

resource "aws_ssm_parameter" "es_password" {
  # checkov:skip=CKV_AWS_337: SecureString with the AWS-managed KMS key is sufficient
  # for a throwaway range whose ES password is regenerated every deploy; a customer CMK
  # adds key-management overhead not warranted here. At-rest-key preference, not exposure.
  name        = "/crowdsentinel-range/es_password"
  description = "Elasticsearch 'elastic' user password for the range."
  type        = "SecureString"
  value       = random_password.es.result

  tags = {
    Project = var.project
  }
}

# Upload every provisioning file under its relative path so the host can pull the
# whole bundle (install.sh + templates + compose + auditd rules) from S3.
#
# Exclude transient Python bytecode (__pycache__/*.pyc): it is generated whenever a
# provisioning .py runs locally, so it makes the fileset non-deterministic between plan
# and apply and triggers "reading S3 Object: couldn't find resource" failures.
resource "aws_s3_object" "bundle" {
  for_each = toset([
    for f in fileset(var.source_dir, "**") :
    f if !strcontains(f, "__pycache__") && !endswith(f, ".pyc")
  ])

  bucket      = var.artifact_bucket_id
  key         = "provisioning/${each.value}"
  source      = "${var.source_dir}/${each.value}"
  source_hash = filemd5("${var.source_dir}/${each.value}")
}
