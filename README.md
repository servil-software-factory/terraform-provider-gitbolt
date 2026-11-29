# terraform-provider-gitbolt

A Terraform and OpenTofu Protocol v6 provider implementing the **[git-bolt](https://github.com/servil-software-factory/git-bolt)** (`git-bolt-blake3-v1`) integrity strategy and **digest-bound identifiers (`<ref>+blake3-<64-hex>`)** for Infrastructure as Code.

- **Works with both Terraform (1.8+) and OpenTofu (1.8+):** one static binary, zero external runtime dependencies beyond standard `git` (any modern Git version; does not require `git-bolt` or Git 2.56+ installed on Terraform/OpenTofu runners).
- **Independent pure-Go `git-bolt-blake3-v1` implementation:** implements the normative canonicalization and verification specification ([`git-bolt/SPEC.md`](https://github.com/servil-software-factory/git-bolt/blob/main/SPEC.md)) with zero third-party cryptographic or Git libraries, verified bit-for-bit against [`git-bolt/vectors/v1.json`](https://github.com/servil-software-factory/git-bolt/blob/main/vectors/v1.json).
- **Supports both incremental (`-bolt`) adoption and fail-closed IaC pinning:** default `missing_policy = "error"` gates infrastructure deployments fail-closed; opt into `missing_policy = "ignore"` or `"warn"` for transparent Maya/Sam/Dana adoption while still catching any tampered carrying commit or mismatched digest-bound tag.

Status: experimental, pre-1.0. Written under Servil Software Factory quality standards with conformance vectors, real OpenTofu end-to-end tests, and planted-fault controls (`tools/controls.py`).

## What this provider gives you

### 1. Data sources (`-bolt` verification gates)

- **`data "gitbolt_commit"`** — verifies a commit in a local repository or remote Git URL (fetched into a private mode-`0700` ephemeral bare repo) under `git-bolt-blake3-v1`. Automatically parses and enforces `+blake3-<64-hex>` digest-bound refs and optional `expect_blake3` pins, reports `status` (`verified`, `absent`, `stale`, `unsupported`, `malformed`, `digest_mismatch`), exact `ancestry_kind` (`complete_to_roots` vs `shallow_boundary` + `shallow_grafts`), 3-tier submodule coverage (`legacy_sha1_gitlinks`, `asserted_blake3_gitlinks`, `verified_submodules`), and ready-to-use `digest_bound_ref`.
- **`data "gitbolt_file"`** — verifies the commit chain and reads a file directly from that **verified commit's Git tree objects** (never from an unverified working tree; rejects `..`, absolute paths, and symlinks). Ideal for pulling `genesis.json`, validator configs, Kubernetes/Helm values, or cloud-init scripts safely into Terraform/OpenTofu resources.
- **`data "gitbolt_fsck"`** — verifies every commit-reaching ref in a local Git repository with a shared `VerifySession`, enforcing every digest-bound tag (`<ref>+blake3-<64-hex>`) unconditionally.

### 2. Resource (declarative digest-bound identifiers)

- **`resource "gitbolt_digest_bound_tag"`** — verifies a target commit under `git-bolt-blake3-v1`, creates an immutable digest-bound Git tag `<base_name>+blake3-<64-hex>`, optionally pushes it to a remote, and **re-verifies the tag and commit on every `plan`/`refresh`** — failing loudly if the tag was moved or the commit was tampered with.

### 3. Provider-defined functions (Terraform 1.8+ / OpenTofu 1.8+)

- `provider::gitbolt::bind_ref(ref, blake3_digest)` → `"<ref>+blake3-<64-hex>"`
- `provider::gitbolt::parse_ref(ref)` → `{ base_ref, blake3, is_bound }`
- `provider::gitbolt::verify_ref(ref, expected_blake3)` → returns `ref` or fails the plan
- `provider::gitbolt::blake3(input)` → 64-hex plain BLAKE3 digest of a UTF-8 string
- `provider::gitbolt::blake3_file(path)` → 64-hex plain BLAKE3 digest of a local file

## Quick example

See [`examples/main.tf`](examples/main.tf) for a full runnable configuration:

```hcl
terraform {
  required_providers {
    gitbolt = {
      source = "registry.terraform.io/servil-software-factory/gitbolt"
    }
  }
}

provider "gitbolt" {}

# Gate an infrastructure deploy on a digest-bound tag (+blake3-<64-hex>)
data "gitbolt_commit" "release" {
  repository = "https://github.com/org/validator-configs.git"
  ref        = "refs/tags/v1.2.3+blake3-8b7d2c9ccb92ee62a3ce9c4bc781c0792987a41a8f6cf3b31e3e3b7561aab84d"
}

# Read genesis.json directly from the verified commit tree (never an unverified working tree)
data "gitbolt_file" "genesis" {
  repository = "https://github.com/org/validator-configs.git"
  ref        = data.gitbolt_commit.release.digest_bound_ref
  path       = "mainnet/genesis.json"
}

# Declaratively mint and drift-check a digest-bound deployment tag
resource "gitbolt_digest_bound_tag" "prod_pin" {
  repository  = "/srv/repos/infra"
  base_name   = "deploy/prod-2026-11-29"
  target_ref  = "refs/heads/main"
  push_remote = "origin"
}
```

## Build and local dev-override setup

```sh
go build -o ./bin/terraform-provider-gitbolt .
```

Create a CLI config file (e.g., `~/.terraformrc` or `TF_CLI_CONFIG_FILE=./dev.tfrc`):

```hcl
provider_installation {
  dev_overrides {
    "registry.terraform.io/servil-software-factory/gitbolt" = "/absolute/path/to/bin"
  }
  direct {}
}
```

Then run `tofu plan` / `tofu apply` (or `terraform plan` / `terraform apply`) directly — no `init` download required with `dev_overrides`.

## Testing & verification

```sh
go vet ./...
go test -v -race ./...     # includes 13/13 git-bolt-blake3-v1 conformance vectors + real OpenTofu E2E
python3 tools/controls.py  # planted-fault controls proving tests catch real verification bugs
```

## Reliance boundaries & scope

Read [DESIGN.md](DESIGN.md) and [SECURITY.md](SECURITY.md) before relying on this provider in production:

- **Terraform/OpenTofu `module { source = "git::..." }` boundary:** Terraform and OpenTofu core download `module` blocks directly without consulting provider plugins. This provider verifies Git commits, files, tags, and repositories through `data` sources, `resource` blocks, `check`/`precondition` blocks, and `provider::gitbolt::*` functions.
- **Content integrity vs. repository/signer/branch identity:** Just as in [`git-bolt/SPEC.md §5`](https://github.com/servil-software-factory/git-bolt/blob/main/SPEC.md#5-what-a-git-bolt-commitment-binds-and-reliance-boundaries), a verified `b3_commit` binds canonical tree/file/parent content under 256-bit BLAKE3 — not signer identity, branch names, tag names, or what a remote host serves to other clients. Reliance on the mapping from `(repository, release)` to a digest-bound tag string `<tag>+blake3-<64-hex>` comes from whichever authenticated channel delivered that pin.
