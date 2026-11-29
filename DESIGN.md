# Design & Reliance Boundaries

`terraform-provider-gitbolt` brings two core strategies from [`servil-software-factory/git-bolt`](https://github.com/servil-software-factory/git-bolt) into Terraform and OpenTofu workflows:

1. **The `-bolt` strategy (incremental 256-bit BLAKE3 integrity over stock Git):**
   Teams keep stock Git repositories, GitHub/GitLab hosting, and ordinary branches/tags while gaining 256-bit BLAKE3 verification over commit trees, blobs, and parent chains (`git-bolt-blake3-v1`).
   - For Infrastructure as Code, `default_missing_policy` defaults to `"error"` (fail-closed) and `default_allow_shallow` defaults to `false` (require complete ancestry to root commits).
   - Teams migrating incrementally (Maya/Sam/Dana adoption) can set `missing_policy = "ignore"` or `"warn"` on specific data sources while still rejecting tampered carrying commits, malformed headers, and mismatched digest pins unconditionally.

2. **The digest-bound-identifiers strategy (`<ref>+blake3-<64-hex>`):**
   Tag and reference strings carry their own 256-bit BLAKE3 commit commitment in SemVer build metadata syntax (`v1.2.3+blake3-<64-hex>`).
   - Valid Git tag names and SemVer strings on every existing Git host with zero server changes.
   - Enforced automatically by `data "gitbolt_commit"`, `data "gitbolt_file"`, `data "gitbolt_fsck"`, `resource "gitbolt_digest_bound_tag"`, and the HCL functions `provider::gitbolt::{bind_ref, parse_ref, verify_ref}`.

## Architecture choices

- **Independent pure-Go `git-bolt-blake3-v1` implementation (zero external crypto or Git libraries):**
  - `internal/blake3/` implements BLAKE3 (`Sum256`, `KeyedSum256`, `DeriveKey`, streaming `Hasher`) directly from the BLAKE3 specification.
  - `internal/gitbolt/` implements `git-bolt-blake3-v1` directly from `git-bolt/SPEC.md` and verifies all 9 positive + 4 negative conformance vectors from `git-bolt/vectors/v1.json`.
  - Git objects are streamed via `git cat-file --batch` with `GIT_NO_REPLACE_OBJECTS=1`, `GIT_NO_LAZY_FETCH=1`, `GIT_TERMINAL_PROMPT=0`, and `GIT_CONFIG_NOSYSTEM=1`.
  - Result: Terraform/OpenTofu CI runners only need standard `git` on `PATH` — they do **not** need `git-bolt` installed or Git 2.56+.
- **Zero-TOCTOU file reading:** `data "gitbolt_file"` reads blobs directly from the exact verified commit OID's tree objects in the Git object store rather than from any working-tree directory. Path traversal (`..`), absolute paths, and symlinks are rejected.
- **Private ephemeral remote fetching:** When `repository` is a remote URL, `OpenOrFetch` clones into a private `0700` temporary bare repository, resolves and verifies the exact fetched commit object, extracts any requested file directly from that object store, and deletes the temporary directory on return.

## Honest boundaries

1. **Terraform/OpenTofu core `module { source = "git::..." }` cannot be intercepted by a provider plugin.**
   Module download happens inside Terraform/OpenTofu core before provider plugins run. Use `terraform-provider-gitbolt` to gate `plan`/`apply`, verify release pins, extract verified configs/manifests/scripts via `data "gitbolt_file"`, manage digest-bound tags via `resource "gitbolt_digest_bound_tag"`, and validate digest-bound pins via `provider::gitbolt::*` functions and `check {}` blocks.
2. **What `b3_commit` binds — and does not bind (`git-bolt/SPEC.md §5`):**
   - Binds: every blob (`CTX_FILE`), sorted directory hierarchy (`CTX_DIR`), ordered parent chain up to roots (or explicitly reported `.git/shallow` grafts when `allow_shallow = true`), non-stripped commit headers, and commit body bytes verbatim.
   - Does not bind: raw SHA-1 `tree`/`parent` OIDs, `bolt-*`/`signet-*`/`gpgsig*` headers, annotated tag metadata, repository URL/identity, branch/tag names, or remote-host equivocation.
   - Reliance on the mapping from a repository and release name to `<tag>+blake3-<64-hex>` comes from the authenticated channel that supplied the pin (e.g., signed release manifest, code-reviewed IaC commit, or attestation).
3. **Submodule coverage distinction:**
   - `legacy_sha1_gitlinks`: `mode 160000` entries bound only by legacy 160-bit SHA-1 (`0x01 || sha1[20]`).
   - `asserted_blake3_gitlinks`: entries bound by `0x02 || sub_b3` via superproject `bolt-gitlink` headers without inspecting the submodule's own raw objects.
   - `verified_submodules`: submodules whose own raw objects were independently verified locally when `verify_submodules = true`.
