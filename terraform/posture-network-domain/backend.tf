# Remote state in the range's state bucket under its OWN key (posture-network-domain/terraform.tfstate),
# never the range's: a posture deploy can never alter or destroy the range, and the reverse.
# Partial configuration injected by scripts/range.sh `network_domain_init`, as the range's backend.tf.
terraform {
  backend "s3" {}
}
