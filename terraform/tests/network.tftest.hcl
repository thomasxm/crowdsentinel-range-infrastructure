# Tier-2 plan-time contract tests — FREE, no AWS spend (mocked provider).
# Encodes the security-review regression guards (C-1 fail-closed, C-3 no open egress).

mock_provider "aws" {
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

run "ingress_locked_to_operator" {
  command = plan

  assert {
    condition     = output.operator_ingress_cidr == var.operator_cidr
    error_message = "SG ingress must be locked to operator_cidr, got ${output.operator_ingress_cidr}"
  }
}

run "egress_not_open_to_world" {
  command = plan

  assert {
    condition     = output.operator_egress_cidr != "0.0.0.0/0"
    error_message = "Egress must not be open to 0.0.0.0/0"
  }
}

run "rejects_open_cidr_fails_closed" {
  command = plan

  variables {
    operator_cidr = "0.0.0.0/0"
  }

  expect_failures = [var.operator_cidr]
}

run "rejects_empty_cidr_fails_closed" {
  command = plan

  variables {
    operator_cidr = ""
  }

  expect_failures = [var.operator_cidr]
}

# Address ranges (README "Address ranges"): any private /16-/20 the operator chooses, never one
# AWS or the subnets cannot take, and never overlapping the posture network domain.
run "a_chosen_private_range_is_used" {
  command = plan

  variables {
    vpc_cidr = "172.20.0.0/16"
  }

  assert {
    condition     = output.vpc_cidr == "172.20.0.0/16"
    error_message = "The range VPC must use the chosen vpc_cidr, got ${output.vpc_cidr}"
  }

  assert {
    condition     = output.subnet_cidrs.public == "172.20.0.0/24" && output.subnet_cidrs.private == "172.20.1.0/24"
    error_message = "The subnets must be cut from the chosen vpc_cidr."
  }
}

run "neighbouring_ranges_in_one_16_are_accepted" {
  command = plan

  variables {
    vpc_cidr         = "10.70.0.0/20"
    posture_vpc_cidr = "10.70.16.0/20"
  }

  assert {
    condition     = output.subnet_cidrs.public == "10.70.0.0/28" && output.subnet_cidrs.private == "10.70.0.16/28"
    error_message = "A /20 range must get /28 subnets, got ${jsonencode(output.subnet_cidrs)}"
  }
}

run "a_public_range_is_refused" {
  command = plan

  variables {
    vpc_cidr = "8.8.0.0/16"
  }

  expect_failures = [var.vpc_cidr]
}

run "a_range_smaller_than_a_20_is_refused" {
  command = plan

  variables {
    vpc_cidr = "10.50.0.0/24"
  }

  expect_failures = [var.vpc_cidr]
}

run "a_range_larger_than_a_16_is_refused" {
  command = plan

  variables {
    vpc_cidr = "172.16.0.0/12" # private, canonical and clear of the posture network domain: only the size rule refuses it
  }

  expect_failures = [var.vpc_cidr]
}

run "a_range_with_host_bits_set_is_refused" {
  command = plan

  variables {
    vpc_cidr = "10.50.1.0/16"
  }

  expect_failures = [var.vpc_cidr]
}

run "the_posture_network_domain_range_is_refused" {
  command = plan

  variables {
    vpc_cidr = "10.60.0.0/16"
  }

  expect_failures = [var.vpc_cidr]
}

run "a_range_inside_the_posture_network_domain_is_refused" {
  command = plan

  variables {
    vpc_cidr         = "10.70.16.0/20"
    posture_vpc_cidr = "10.70.0.0/16"
  }

  expect_failures = [var.vpc_cidr]
}

run "a_public_posture_range_is_refused" {
  command = plan

  variables {
    posture_vpc_cidr = "8.8.0.0/16"
  }

  expect_failures = [var.posture_vpc_cidr]
}

run "a_range_just_below_172_16_is_refused" {
  command = plan

  variables {
    vpc_cidr = "172.15.0.0/16"
  }

  expect_failures = [var.vpc_cidr]
}

run "a_range_just_above_172_31_is_refused" {
  command = plan

  variables {
    vpc_cidr = "172.32.0.0/16"
  }

  expect_failures = [var.vpc_cidr]
}

run "a_shared_address_space_range_is_refused" {
  command = plan

  variables {
    vpc_cidr = "100.64.0.0/16"
  }

  expect_failures = [var.vpc_cidr]
}

run "a_posture_range_with_host_bits_set_is_refused" {
  command = plan

  variables {
    posture_vpc_cidr = "10.60.1.0/16"
  }

  expect_failures = [var.posture_vpc_cidr]
}

run "a_posture_range_smaller_than_a_20_is_refused" {
  command = plan

  variables {
    posture_vpc_cidr = "10.60.0.0/24"
  }

  expect_failures = [var.posture_vpc_cidr]
}

run "a_posture_range_larger_than_a_16_is_refused" {
  command = plan

  variables {
    posture_vpc_cidr = "172.16.0.0/12"
  }

  expect_failures = [var.posture_vpc_cidr]
}
