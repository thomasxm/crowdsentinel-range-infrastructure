# Bundled Terraform ruleset (no plugin download required → runs offline locally).
# CI additionally enables the AWS ruleset via `tflint --init`.
plugin "terraform" {
  enabled = true
  preset  = "recommended"
}
