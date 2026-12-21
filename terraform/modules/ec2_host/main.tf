# A range victim host. The host is intentionally exploitable (provisioned later);
# the INFRA controls here are the non-negotiable network/blast-radius guards:
# IMDSv2 required (stops SSRF credential theft), encrypted EBS, no public IP.

resource "aws_instance" "this" {
  ami           = var.ami_id
  instance_type = var.instance_type
  subnet_id     = var.subnet_id

  vpc_security_group_ids = var.security_group_ids
  iam_instance_profile   = var.instance_profile_name

  # No public IP — operator reaches the host via SSM Session Manager (review C-2).
  associate_public_ip_address = false

  # IMDSv2 required (review H-4): blocks SSRF-based theft of the instance role.
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_size = var.root_volume_gb
    volume_type = "gp3"
    encrypted   = true
  }

  monitoring    = true
  ebs_optimized = true

  tags = {
    Name    = "${var.project}-${var.name}"
    Project = var.project
    Role    = var.name
  }

  # The image only matters at launch. The range and the posture network domain fall back to a
  # newer image once a pin is deregistered, and that fallback moves with every Amazon release:
  # without this, a re-apply (say after the operator's IP changed) would silently rebuild a
  # running host. A deliberate rebuild is `make destroy` / `make up`.
  lifecycle {
    ignore_changes = [ami]
  }
}
