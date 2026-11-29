# Security Policy

## Scope and reporting

`terraform-provider-gitbolt` is experimental, pre-1.0 software implementing `git-bolt-blake3-v1` verification and digest-bound identifier handling for Terraform and OpenTofu.

If you discover a verification bypass, canonicalization discrepancy against [`servil-software-factory/git-bolt`](https://github.com/servil-software-factory/git-bolt) `SPEC.md`, command-injection flaw, or path-traversal bug, please report it via GitHub Security Advisories on `servil-software-factory/terraform-provider-gitbolt`.

## Security invariants enforced

- **Fail-closed verification:** malformed `bolt-*` headers, `bolt-tree`/`bolt-parent` digest mismatches, uppercase hex, truncated/conflicting `+blake3-*` pins, revision walks (`~`, `^`, `..`) combined with pins, and `expect_blake3` disagreements always return a hard error regardless of `missing_policy`.
- **Hardened Git invocation:** all `git` subprocesses run with `GIT_NO_REPLACE_OBJECTS=1`, `GIT_NO_LAZY_FETCH=1`, `GIT_TERMINAL_PROMPT=0`, `GIT_CONFIG_NOSYSTEM=1`, and `--end-of-options` on `rev-parse`.
- **No unverified working-tree reads:** `data "gitbolt_file"` reads strictly from the verified commit's Git tree objects and refuses `..`, absolute paths, directories, gitlinks, and symlinks.
- **No external cryptographic dependencies:** BLAKE3 and `git-bolt-blake3-v1` canonicalization are implemented locally with zero third-party crypto/Git packages and checked against `vectors/v1.json` and planted-fault controls (`tools/controls.py`).
