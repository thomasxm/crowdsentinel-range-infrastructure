# Plan-time contract tests for the posture network domain: FREE, no AWS spend (mocked provider).
# The network domain's whole point is its boundary; these assert it (design doc §Security model).

mock_provider "aws" {
  mock_data "aws_iam_policy_document" {
    defaults = {
      json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}"
    }
  }
  mock_data "aws_region" {
    defaults = {
      name = "eu-west-2"
    }
  }
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "123456789012"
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

run "no_route_off_the_vpc" {
  command = plan

  assert {
    condition     = length(output.route_destinations) == 0
    error_message = "The network domain route table must hold only the local route (no IGW, NAT or peering)."
  }
}

run "hosts_reach_only_the_ssm_endpoints" {
  command = plan

  assert {
    condition     = output.host_egress.protocol == "tcp" && output.host_egress.port == 443 && output.host_egress.cidr == null
    error_message = "Host egress must be TCP 443 to the endpoint security group, never to a CIDR."
  }
}

run "nacl_admits_only_the_vpc" {
  command = plan

  assert {
    condition     = length(output.nacl_cidrs) == 1 && output.nacl_cidrs[0] == var.vpc_cidr
    error_message = "The NACL must admit only the network domain's own CIDR."
  }
}

run "ssm_endpoints_flow_logs_locked_default_sg" {
  command = plan

  assert {
    condition     = toset(output.interface_endpoint_services) == toset(["ssm", "ssmmessages", "ec2messages"])
    error_message = "The network domain needs exactly the SSM interface endpoints."
  }
  assert {
    condition     = output.flow_logs_enabled
    error_message = "Flow logs must capture ALL traffic."
  }
  assert {
    condition     = output.default_sg_locked
    error_message = "The default SG must have no rules."
  }
}

run "hosts_are_hardened_infrastructure" {
  command = plan

  assert {
    condition     = output.all_hosts_imdsv2_required && output.all_hosts_ebs_encrypted && output.all_hosts_public_ip_disabled
    error_message = "Every host needs IMDSv2, an encrypted root volume and no public IP."
  }
}

run "secret_is_a_securestring_readable_only_in_the_network_domain_path" {
  command = plan

  assert {
    condition     = aws_ssm_parameter.scan_password.type == "SecureString"
    error_message = "The scan password must be a SecureString."
  }
  assert {
    condition     = endswith(output.parameter_arn_pattern, ":parameter/crowdsentinel-range/posture-network-domain/*")
    error_message = "Hosts may read only the network domain's own parameters."
  }
}

run "range_vpc_cidr_is_refused" {
  command = plan

  variables {
    vpc_cidr = "10.50.0.0/16"
  }

  expect_failures = [var.vpc_cidr]
}

run "a_moved_range_frees_its_old_default" {
  command = plan

  variables {
    range_vpc_cidr = "10.70.0.0/16"
    vpc_cidr       = "10.50.0.0/16"
  }

  assert {
    condition     = contains(output.nacl_cidrs, "10.50.0.0/16")
    error_message = "The network domain must use the chosen vpc_cidr."
  }
}

run "a_range_inside_a_moved_range_is_refused" {
  command = plan

  variables {
    range_vpc_cidr = "10.70.0.0/16"
    vpc_cidr       = "10.70.128.0/20"
  }

  expect_failures = [var.vpc_cidr]
}

run "a_range_around_the_range_is_refused" {
  command = plan

  variables {
    range_vpc_cidr = "10.70.16.0/20"
    vpc_cidr       = "10.70.0.0/16"
  }

  expect_failures = [var.vpc_cidr]
}

run "a_public_network_domain_range_is_refused" {
  command = plan

  variables {
    vpc_cidr = "8.8.0.0/16"
  }

  expect_failures = [var.vpc_cidr]
}

run "a_network_domain_range_smaller_than_a_20_is_refused" {
  command = plan

  variables {
    vpc_cidr = "10.60.0.0/24"
  }

  expect_failures = [var.vpc_cidr]
}

run "a_public_range_vpc_cidr_is_refused" {
  command = plan

  variables {
    range_vpc_cidr = "8.8.0.0/16"
  }

  expect_failures = [var.range_vpc_cidr]
}

run "dns_is_limited_to_aws_names_and_fails_closed" {
  command = plan

  assert {
    condition     = output.dns_firewall.enabled && output.dns_firewall.fail_open == "DISABLED"
    error_message = "DNS Firewall must be on and fail closed."
  }
  assert {
    condition     = contains(output.dns_firewall.allowed, "*.amazonaws.com.") && contains(output.dns_firewall.allowed, "*.60.10.in-addr.arpa.") && !contains(output.dns_firewall.allowed, "*.")
    error_message = "Only AWS names, the VPC's names and reverse zone may resolve."
  }
}

run "ssm_endpoint_admits_only_this_account" {
  command = plan

  assert {
    condition     = output.ssm_endpoint_policy_account_locked
    error_message = "The SSM endpoint policy must require aws:PrincipalAccount."
  }
}

run "images_come_from_their_publishers" {
  command = plan

  assert {
    condition     = one(output.target_ami_owners["ubuntu2404"]) == "099720109477" && one(output.target_ami_owners["win2022"]) == "amazon"
    error_message = "Ubuntu images must come from Canonical (099720109477), Windows from Amazon."
  }
  assert {
    condition     = output.targets["ubuntu2404"].os == "ubuntu" && output.targets["ubuntu2404"].openssh && output.targets["ubuntu2204"].openssh && !output.targets["win2022"].openssh
    error_message = "Linux targets are always reached over SSH; win2022 is PSRP only."
  }
  assert {
    condition     = output.targets["ubuntu2404"].instance_type == "t3.small" && output.targets["win2025"].instance_type == var.instance_type
    error_message = "A target's own instance type wins; the others use var.instance_type."
  }
}

run "enabled_targets_deploys_a_subset" {
  command = plan

  variables {
    enabled_targets = ["ubuntu2404"]
  }

  assert {
    condition     = keys(output.target_ami_owners) == ["ubuntu2404"]
    error_message = "enabled_targets must limit the deploy to the named targets."
  }
}

run "no_targets_selected_looks_up_no_image" {
  command = plan

  variables {
    enabled_targets = []
  }

  assert {
    condition     = length(output.target_ami_owners) == 0 && length(output.targets) == 0
    error_message = "enabled_targets = [] (posture-down) must select no target and look up no AMI."
  }
}

run "unknown_enabled_target_is_refused" {
  command = plan

  variables {
    enabled_targets = ["nope"]
  }

  expect_failures = [var.enabled_targets]
}

run "unknown_os_is_refused" {
  command = plan

  variables {
    targets = { rhel9 = { os = "rhel", ami_name = "RHEL-9*" } }
  }

  expect_failures = [var.targets]
}

run "a_dsrm_secret_exists_only_with_a_domain_controller" {
  command = plan

  variables {
    enabled_targets = ["win2022"]
  }

  assert {
    condition     = length(aws_ssm_parameter.dsrm_password) == 0 && output.dsrm_password_parameter == null
    error_message = "No dc target: no DSRM password is made or stored."
  }

  assert {
    condition     = length(aws_ssm_parameter.audit_password) == 0 && output.audit_password_parameter == null
    error_message = "No dc target: no audit account password is made or stored."
  }

  assert {
    condition     = length(aws_ssm_parameter.windows_patch_password) == 0 && output.windows_patch_password_parameter == null
    error_message = "No dc target: no Windows patch account password is made or stored."
  }
}

run "the_domain_controller_has_its_dsrm_secret_in_the_network_domain_path" {
  command = plan

  variables {
    enabled_targets = ["dc2022"]
  }

  assert {
    condition = (length(aws_ssm_parameter.dsrm_password) == 1
      && aws_ssm_parameter.dsrm_password[0].type == "SecureString"
    && startswith(aws_ssm_parameter.dsrm_password[0].name, "/crowdsentinel-range/posture-network-domain/"))
    error_message = "A dc target gets a SecureString DSRM password under the network domain's parameter path."
  }

  assert {
    condition = (length(aws_ssm_parameter.audit_password) == 1
      && aws_ssm_parameter.audit_password[0].type == "SecureString"
    && startswith(aws_ssm_parameter.audit_password[0].name, "/crowdsentinel-range/posture-network-domain/"))
    error_message = "A dc target gets its audit account's password as a SecureString under the network domain's path."
  }

  assert {
    condition = (length(aws_ssm_parameter.windows_patch_password) == 1
      && aws_ssm_parameter.windows_patch_password[0].type == "SecureString"
    && startswith(aws_ssm_parameter.windows_patch_password[0].name, "/crowdsentinel-range/posture-network-domain/"))
    error_message = "A dc target gets its Windows patch account's password as a SecureString under the network domain's path."
  }
}

run "only_windows_can_be_a_domain_controller" {
  command = plan

  variables {
    targets = { lin = { os = "ubuntu", ami_name = "ubuntu/images/*", role = "dc" } }
  }

  expect_failures = [var.targets]
}

run "unknown_role_is_refused" {
  command = plan

  variables {
    targets = { w = { os = "windows", ami_name = "Windows*", role = "rodc" } }
  }

  expect_failures = [var.targets]
}

run "the_lab_domain_is_never_a_real_one" {
  command = plan

  variables {
    domain_name = "corp.example.com"
  }

  expect_failures = [var.domain_name]
}

run "the_lab_domain_is_a_reserved_name_and_never_ends_in_a_hyphen" {
  command = plan

  variables {
    domain_name = "posture-.internal"
  }

  expect_failures = [var.domain_name]
}

run "the_retired_lab_tld_is_refused" {
  command = plan

  variables {
    domain_name = "posture.lab"
  }

  expect_failures = [var.domain_name]
}

run "the_audit_account_is_never_the_scan_account" {
  command = plan

  variables {
    audit_user = "posture-scan"
  }

  expect_failures = [var.audit_user]
}

run "the_audit_account_is_never_a_built_in_account" {
  command = plan

  variables {
    audit_user = "administrator"
  }

  expect_failures = [var.audit_user]
}

run "the_scan_account_is_never_a_built_in_account" {
  command = plan

  variables {
    scan_user = "krbtgt"
  }

  expect_failures = [var.scan_user]
}

run "the_patch_account_is_never_a_built_in_account" {
  command = plan

  variables {
    patch_user = "guest"
  }

  expect_failures = [var.patch_user]
}

run "the_lab_ca_setup_account_is_never_a_posture_account" {
  command = plan

  variables {
    patch_user = "posture-ca-setup"
  }

  expect_failures = [var.patch_user]
}

run "the_targets_output_carries_each_role" {
  command = plan

  variables {
    enabled_targets = ["dc2022", "win2022"]
  }

  assert {
    condition     = local.targets["dc2022"].role == "dc" && local.targets["win2022"].role == "member"
    error_message = "scripts/posture_network_domain.sh reads each target's role: dc2022 is a dc, win2022 a member."
  }
}

run "no_targets_leaves_no_secret_of_a_domain_controller" {
  command = plan

  variables {
    enabled_targets = []
  }

  assert {
    condition = (length(aws_ssm_parameter.dsrm_password) == 0 && length(aws_ssm_parameter.audit_password) == 0
      && length(random_password.dsrm) == 0 && length(random_password.audit) == 0
    && length(aws_ssm_parameter.windows_patch_password) == 0 && length(random_password.windows_patch) == 0)
    error_message = "posture-down (enabled_targets = []) keeps no DSRM, audit or Windows patch password."
  }
}

run "only_a_domain_controller_carries_the_lab_ca" {
  command = plan

  variables {
    targets = { win = { os = "windows", ami_name = "Windows_Server-2022-*", adcs = true } }
  }

  expect_failures = [var.targets]
}

run "the_default_domain_controller_has_the_lab_ca" {
  command = plan

  variables {
    enabled_targets = ["dc2022", "win2022"]
  }

  assert {
    condition     = local.targets["dc2022"].adcs && !local.targets["win2022"].adcs
    error_message = "dc2022 carries the lab CA by default; a member server never does."
  }
}

run "a_network_domain_range_with_host_bits_set_is_refused" {
  command = plan

  variables {
    vpc_cidr = "10.60.1.0/16"
  }

  expect_failures = [var.vpc_cidr]
}

run "a_network_domain_range_larger_than_a_16_is_refused" {
  command = plan

  variables {
    vpc_cidr = "172.16.0.0/12"
  }

  expect_failures = [var.vpc_cidr]
}

run "a_network_domain_range_just_below_172_16_is_refused" {
  command = plan

  variables {
    vpc_cidr = "172.15.0.0/16"
  }

  expect_failures = [var.vpc_cidr]
}

run "a_network_domain_range_just_above_172_31_is_refused" {
  command = plan

  variables {
    vpc_cidr = "172.32.0.0/16"
  }

  expect_failures = [var.vpc_cidr]
}

run "a_shared_address_space_network_domain_range_is_refused" {
  command = plan

  variables {
    vpc_cidr = "100.64.0.0/16"
  }

  expect_failures = [var.vpc_cidr]
}

run "a_range_vpc_cidr_with_host_bits_set_is_refused" {
  command = plan

  variables {
    range_vpc_cidr = "10.50.1.0/16"
  }

  expect_failures = [var.range_vpc_cidr]
}

run "a_range_vpc_cidr_smaller_than_a_20_is_refused" {
  command = plan

  variables {
    range_vpc_cidr = "10.50.0.0/24"
  }

  expect_failures = [var.range_vpc_cidr]
}

run "the_vpc_cidr_output_is_the_chosen_range" {
  command = plan

  variables {
    vpc_cidr = "10.80.0.0/16"
  }

  assert {
    condition     = output.vpc_cidr == "10.80.0.0/16"
    error_message = "make up reads the network domain's vpc_cidr output to refuse an overlap."
  }
}

run "a_live_image_pin_is_launched" {
  command = plan

  override_data {
    target = data.aws_ami_ids.pinned["dc2022"]
    values = { ids = ["ami-0ddddddddddddddd4"] }
  }

  assert {
    condition     = output.target_ami_ids["dc2022"] == "ami-0ddddddddddddddd4"
    error_message = "While the publisher still has a target's pinned image, the target must launch exactly that image."
  }
}

run "a_gone_image_pin_falls_back_to_the_second_newest_of_its_family" {
  command = plan

  override_data {
    target = data.aws_ami_ids.pinned["dc2022"]
    values = { ids = [] }
  }
  expect_failures = [check.target_amis]

  assert {
    condition     = output.target_ami_ids["dc2022"] == "ami-0bbbbbbbbbbbbbbb2"
    error_message = "A deregistered pin must fall back to the second-newest image of its family, with the target_amis warning."
  }
  assert {
    condition     = output.target_ami_ids["win2022"] == "ami-0aaaaaaaaaaaaaaa1"
    error_message = "Only the target whose pin is gone falls back; a live pin stays as it is."
  }
}

run "a_gone_pin_with_no_family_stops_the_plan_with_a_clear_reason" {
  command = plan

  override_data {
    target = data.aws_ami_ids.pinned["ubuntu2204"]
    values = { ids = [] }
  }
  override_data {
    target = data.aws_ami_ids.family["ubuntu2204"]
    values = { ids = [] }
  }
  expect_failures = [check.target_amis, data.aws_ami.target["ubuntu2204"]]
}
