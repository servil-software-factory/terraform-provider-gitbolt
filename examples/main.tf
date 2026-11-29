terraform {
  required_version = ">= 1.8.0"

  required_providers {
    gitbolt = {
      source = "registry.terraform.io/servil-software-factory/gitbolt"
    }
  }
}

provider "gitbolt" {
  # Fail-closed defaults for Infrastructure as Code:
  default_missing_policy = "error"
  default_allow_shallow  = false
}

variable "repo_path" {
  type        = string
  description = "Local path or remote URL to a git-bolt-enabled repository."
}

variable "release_ref" {
  type        = string
  description = "Digest-bound release tag, e.g. refs/tags/v1.0.0+blake3-<64-hex>."

  validation {
    condition     = provider::gitbolt::parse_ref(var.release_ref).is_bound
    error_message = "release_ref must carry a +blake3-<64-hex> digest-bound pin."
  }
}

# 1. Fail-closed commit verification (enforces +blake3-<64-hex> pin and full ancestry)
data "gitbolt_commit" "release" {
  repository = var.repo_path
  ref        = var.release_ref
}

# 2. Extract a config file directly from the verified commit tree (never working tree)
data "gitbolt_file" "config" {
  repository    = var.repo_path
  ref           = data.gitbolt_commit.release.digest_bound_ref
  expect_blake3 = data.gitbolt_commit.release.blake3
  path          = "README.md"
}

# 3. Mint and continuously drift-check a digest-bound deployment tag
resource "gitbolt_digest_bound_tag" "deployed" {
  repository    = var.repo_path
  base_name     = "deploy/prod"
  target_ref    = var.release_ref
  expect_blake3 = data.gitbolt_commit.release.blake3
}

output "verified_commit_blake3" {
  value = data.gitbolt_commit.release.blake3
}

output "deployed_tag" {
  value = gitbolt_digest_bound_tag.deployed.tag_name
}

output "config_blake3" {
  value = data.gitbolt_file.config.content_blake3
}
