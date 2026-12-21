# Tier-2 plan-time contract tests for the Phase-1 infra — FREE, mocked provider.
# Encodes the security-review fixes (C-2 endpoints, H-2 S3, H-4 IMDSv2, M-4 flow logs)
# as regression guards. IAM least-privilege (review H-4) and the default-SG lockdown
# (review M-5) are enforced by checkov, which parses the real policy/SG — their values
# are computed/unknown under a mocked plan and cannot be asserted here.

mock_provider "aws" {
  # aws_iam_policy_document data sources must return valid JSON or aws_iam_role's
  # assume_role_policy validation rejects the mock.
  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
  # newest first, as the provider returns them
  mock_data "aws_ami_ids" {
    defaults = {
      ids = ["ami-0aaaaaaaaaaaaaaa1", "ami-0bbbbbbbbbbbbbbb2"]
    }
  }
}
mock_provider "random" {}

variables {
  region        = "us-east-1"
  operator_cidr = "203.0.113.5/32"
}

run "two_hosts_imdsv2_encrypted_private" {
  command = plan

  assert {
    condition     = output.hosts_imdsv2_required
    error_message = "Both hosts must require IMDSv2 (http_tokens=required)."
  }
  assert {
    condition     = output.hosts_ebs_encrypted
    error_message = "Both hosts must have encrypted root volumes."
  }
  assert {
    condition     = output.hosts_no_public_ip
    error_message = "Neither host may have a public IP (operator access via SSM)."
  }
}

run "ssm_vpc_endpoints_present" {
  command = plan

  assert {
    condition     = alltrue([for s in ["ssm", "ssmmessages", "ec2messages"] : contains(output.interface_endpoint_services, s)])
    error_message = "Private-subnet SSM requires ssm, ssmmessages, and ec2messages interface endpoints (review C-2)."
  }
}

run "flow_logs_enabled" {
  command = plan

  assert {
    condition     = output.flow_logs_enabled
    error_message = "VPC flow logs must be enabled (review M-4)."
  }
}

run "s3_block_public_access" {
  command = plan

  assert {
    condition     = output.block_public_access_all
    error_message = "Artifact bucket must enable all four Block-Public-Access flags (review H-2)."
  }
}

run "es_password_securestring_and_bundle_uploaded" {
  command = plan

  assert {
    condition     = output.es_password_is_securestring
    error_message = "ES password must be stored as an SSM SecureString, never plaintext."
  }
  assert {
    condition     = output.provisioning_bundle_count > 0
    error_message = "The provisioning bundle must be uploaded to S3."
  }
}

run "a_live_windows_pin_is_launched" {
  command = plan

  assert {
    condition     = output.windows_ami_id == var.windows_ami_id
    error_message = "While Amazon still has the pinned Windows image, the range must launch exactly that image."
  }
}

run "a_gone_windows_pin_falls_back_to_the_second_newest_image" {
  command = plan

  override_data {
    target = data.aws_ami_ids.windows_pin[0]
    values = { ids = [] }
  }
  expect_failures = [check.windows_ami]

  assert {
    condition     = output.windows_ami_id == "ami-0bbbbbbbbbbbbbbb2"
    error_message = "A deregistered Windows pin must fall back to the second-newest Server 2022 image, with the windows_ami warning."
  }
}

run "a_gone_windows_pin_with_one_image_left_takes_that_image" {
  command = plan

  override_data {
    target = data.aws_ami_ids.windows_pin[0]
    values = { ids = [] }
  }
  override_data {
    target = data.aws_ami_ids.windows
    values = { ids = ["ami-0ccccccccccccccc3"] }
  }
  expect_failures = [check.windows_ami]

  assert {
    condition     = output.windows_ami_id == "ami-0ccccccccccccccc3"
    error_message = "With a single Server 2022 image left, the fallback must take that image."
  }
}

run "a_gone_windows_pin_does_not_warn_when_windows_is_off" {
  command = plan

  variables {
    enable_windows = false
  }
  override_data {
    target = data.aws_ami_ids.windows_pin[0]
    values = { ids = [] }
  }

  assert {
    condition     = output.windows_instance_id == null
    error_message = "With enable_windows=false no Windows host is planned, and the gone pin must not warn about it."
  }
}
