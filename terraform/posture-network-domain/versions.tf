terraform {
  # >= 1.10 for native S3 state locking (use_lockfile) — see backend.tf. CI pins 1.14.9.
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.5"
    }
  }
}
