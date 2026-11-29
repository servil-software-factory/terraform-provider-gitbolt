package provider_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/servil-software-factory/terraform-provider-gitbolt/internal/gitbolt"
)

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Maya",
		"GIT_AUTHOR_EMAIL=maya@example.com",
		"GIT_COMMITTER_NAME=Maya",
		"GIT_COMMITTER_EMAIL=maya@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed in %s: %v\n%s", args, dir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func stampCommit(t *testing.T, repo *gitbolt.GitRepo, commitOID gitbolt.OID) (gitbolt.OID, gitbolt.Digest) {
	t.Helper()
	ck := gitbolt.NewContextKeys()
	sess := gitbolt.NewVerifySession(false)
	_, raw, err := repo.ReadObject(commitOID)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := gitbolt.ParseCommit(raw)
	if err != nil {
		t.Fatal(err)
	}
	treeDig, _, _, err := gitbolt.ComputeTreeDigestWithCoverage(repo, ck, pc.Tree, nil, sess)
	if err != nil {
		t.Fatal(err)
	}
	var parentDigs []gitbolt.Digest
	for _, p := range pc.Parents {
		pd, _, err := gitbolt.ComputeCommitDigest(repo, ck, p, sess)
		if err != nil {
			t.Fatal(err)
		}
		parentDigs = append(parentDigs, pd)
	}
	idx := bytes.Index(raw, []byte("\n\n"))
	var b bytes.Buffer
	if idx >= 0 {
		b.Write(raw[:idx])
	} else {
		b.Write(raw)
	}
	b.WriteString("\nbolt-tree blake3 " + pc.Tree.Hex() + " " + treeDig.Hex())
	for _, pd := range parentDigs {
		b.WriteString("\nbolt-parent blake3 " + pd.Hex())
	}
	if idx >= 0 {
		b.Write(raw[idx:])
	}
	cmd := exec.Command("git", "--git-dir", repo.GitDir, "hash-object", "-t", "commit", "-w", "--stdin")
	cmd.Stdin = bytes.NewReader(b.Bytes())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hash-object: %v\n%s", err, string(out))
	}
	newOID, err := gitbolt.ParseOID(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := gitbolt.InspectCommitChain(repo, ck, newOID, nil, false, true)
	if err != nil || rep.Status != gitbolt.StatusVerified || rep.Digest == nil {
		t.Fatalf("stamped commit did not verify: rep=%+v err=%v", rep, err)
	}
	return newOID, *rep.Digest
}

func runTofu(t *testing.T, workDir, cliCfg string, args ...string) (string, error) {
	t.Helper()
	bin, err := exec.LookPath("tofu")
	if err != nil {
		bin, err = exec.LookPath("terraform")
		if err != nil {
			t.Skip("neither tofu nor terraform found on PATH")
		}
	}
	cmd := exec.Command(bin, args...)
	cmd.Dir = workDir
	cmd.Env = append(os.Environ(),
		"TF_CLI_CONFIG_FILE="+cliCfg,
		"TF_IN_AUTOMATION=1",
	)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestEndToEndOpenTofuProvider(t *testing.T) {
	if _, err := exec.LookPath("tofu"); err != nil {
		if _, err2 := exec.LookPath("terraform"); err2 != nil {
			t.Skip("neither tofu nor terraform found on PATH")
		}
	}

	ctx := context.Background()
	root := t.TempDir()

	// 1. Build the real terraform-provider-gitbolt plugin binary!
	pluginDir := filepath.Join(root, "plugins")
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	providerBin := filepath.Join(pluginDir, "terraform-provider-gitbolt")
	moduleRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	buildCmd := exec.Command("go", "build", "-o", providerBin, ".")
	buildCmd.Dir = moduleRoot
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build provider failed: %v\n%s", err, string(out))
	}

	cliCfg := filepath.Join(root, "dev.tfrc")
	tfrc := `provider_installation {
  dev_overrides {
    "registry.terraform.io/servil-software-factory/gitbolt" = "` + pluginDir + `"
  }
  direct {}
}
`
	if err := os.WriteFile(cliCfg, []byte(tfrc), 0o600); err != nil {
		t.Fatal(err)
	}

	// 2. Create real Git repository with plain Sam commit -> carrying Maya commit + bare remote!
	repoDir := filepath.Join(root, "repo")
	remoteBare := filepath.Join(root, "remote.git")
	if err := os.MkdirAll(filepath.Join(repoDir, "deploy"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(remoteBare, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, remoteBare, "init", "--bare", "-b", "main")
	runGit(t, repoDir, "init", "-b", "main")

	// Commit 1 (Sam - plain)
	if err := os.WriteFile(filepath.Join(repoDir, "deploy", "genesis.json"), []byte(`{"chain_id":"sam-plain"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repoDir, "add", ".")
	runGit(t, repoDir, "commit", "-m", "sam plain commit")
	samPlainHex := runGit(t, repoDir, "rev-parse", "HEAD")

	// Commit 2 (Maya - carrying git-bolt headers)
	if err := os.WriteFile(filepath.Join(repoDir, "deploy", "genesis.json"), []byte(`{"chain_id":"maya-bolt-1"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repoDir, "add", ".")
	runGit(t, repoDir, "commit", "-m", "maya bolt commit")

	repo, err := gitbolt.OpenLocal(ctx, "git", repoDir)
	if err != nil {
		t.Fatal(err)
	}
	defer repo.Close()

	headOID, err := repo.RevParse(ctx, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	carryingOID, carryingB3 := stampCommit(t, repo, headOID)
	if err := repo.UpdateRef(ctx, "refs/heads/main", carryingOID); err != nil {
		t.Fatal(err)
	}
	if err := repo.UpdateRef(ctx, "refs/heads/sam-plain", func() gitbolt.OID { o, _ := gitbolt.ParseOID(samPlainHex); return o }()); err != nil {
		t.Fatal(err)
	}
	boundTag, err := gitbolt.BindDigestRef("v1.0.0", carryingB3.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.UpdateRef(ctx, "refs/tags/"+boundTag, carryingOID); err != nil {
		t.Fatal(err)
	}
	runGit(t, repoDir, "remote", "add", "origin", remoteBare)
	runGit(t, repoDir, "push", "-q", "origin", "main", "refs/tags/"+boundTag)

	// Write a local file to test provider::gitbolt::blake3_file()!
	localArtifact := filepath.Join(root, "artifact.txt")
	if err := os.WriteFile(localArtifact, []byte("hello git-bolt\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Positive E2E: commit (remote file:// + digest-bound tag), file, fsck,
	//    resource digest_bound_tag (with push_remote), transparent ignore mode on Sam's plain commit,
	//    and all 5 provider::gitbolt::* functions!
	tfDir := filepath.Join(root, "tf-positive")
	if err := os.MkdirAll(tfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mainTF := `terraform {
  required_providers {
    gitbolt = {
      source = "registry.terraform.io/servil-software-factory/gitbolt"
    }
  }
}

provider "gitbolt" {}

data "gitbolt_commit" "remote_bound" {
  repository = "file://` + remoteBare + `"
  ref        = "refs/tags/` + boundTag + `"
}

data "gitbolt_commit" "remote_client_pinned_branch" {
  repository = "file://` + remoteBare + `"
  ref        = "refs/heads/main+blake3-` + carryingB3.Hex() + `"
}

data "gitbolt_commit" "sam_transparent" {
  repository     = "` + repoDir + `"
  ref            = "refs/heads/sam-plain"
  missing_policy = "ignore"
}

data "gitbolt_file" "genesis" {
  repository = "file://` + remoteBare + `"
  ref        = "refs/tags/` + boundTag + `"
  path       = "deploy/genesis.json"
}

data "gitbolt_fsck" "remote_bare" {
  repository     = "` + remoteBare + `"
  missing_policy = "error"
  depends_on     = [gitbolt_digest_bound_tag.prod]
}

resource "gitbolt_digest_bound_tag" "prod" {
  repository    = "` + repoDir + `"
  base_name     = "deploy/prod"
  target_ref    = "refs/heads/main"
  expect_blake3 = "` + carryingB3.Hex() + `"
  push_remote   = "origin"
}

locals {
  bound_fn  = provider::gitbolt::bind_ref("v2.0.0", data.gitbolt_commit.remote_bound.blake3)
  parsed_fn = provider::gitbolt::parse_ref(local.bound_fn)
  verify_fn = provider::gitbolt::verify_ref(local.bound_fn, data.gitbolt_commit.remote_bound.blake3)
  b3_str    = provider::gitbolt::blake3("hello git-bolt\n")
  b3_file   = provider::gitbolt::blake3_file("` + localArtifact + `")
}

output "remote_verified"         { value = data.gitbolt_commit.remote_bound.verified }
output "remote_branch_pin_ok"    { value = data.gitbolt_commit.remote_client_pinned_branch.verified }
output "remote_blake3"   { value = data.gitbolt_commit.remote_bound.blake3 }
output "remote_ancestry" { value = data.gitbolt_commit.remote_bound.ancestry_kind }
output "sam_status"      { value = data.gitbolt_commit.sam_transparent.status }
output "sam_verified"    { value = data.gitbolt_commit.sam_transparent.verified }
output "genesis_content" { value = data.gitbolt_file.genesis.content }
output "fsck_bound"      { value = data.gitbolt_fsck.remote_bare.bound_refs }
output "prod_tag_name"   { value = resource.gitbolt_digest_bound_tag.prod.tag_name }
output "fn_bound"        { value = local.bound_fn }
output "fn_parsed_base"  { value = local.parsed_fn.base_ref }
output "fn_parsed_flag"  { value = local.parsed_fn.is_bound }
output "fn_verified"     { value = local.verify_fn }
output "fn_b3_match"     { value = local.b3_str == local.b3_file }
`
	if err := os.WriteFile(filepath.Join(tfDir, "main.tf"), []byte(mainTF), 0o644); err != nil {
		t.Fatal(err)
	}

	out, err := runTofu(t, tfDir, cliCfg, "apply", "-auto-approve", "-no-color")
	if err != nil {
		t.Fatalf("tofu apply failed:\n%s", out)
	}

	outJSON, err := runTofu(t, tfDir, cliCfg, "output", "-json")
	if err != nil {
		t.Fatalf("tofu output -json failed:\n%s", outJSON)
	}
	var outputs map[string]struct {
		Value any `json:"value"`
	}
	if err := json.Unmarshal([]byte(outJSON), &outputs); err != nil {
		t.Fatalf("unmarshal outputs: %v\n%s", err, outJSON)
	}

	if outputs["remote_verified"].Value != true || outputs["remote_branch_pin_ok"].Value != true {
		t.Fatalf("expected remote_verified & remote_branch_pin_ok=true, got %v / %v", outputs["remote_verified"].Value, outputs["remote_branch_pin_ok"].Value)
	}
	if outputs["remote_blake3"].Value != carryingB3.Hex() {
		t.Fatalf("remote_blake3 mismatch: %v != %s", outputs["remote_blake3"].Value, carryingB3.Hex())
	}
	if outputs["remote_ancestry"].Value != "complete_to_roots" {
		t.Fatalf("remote_ancestry=%v", outputs["remote_ancestry"].Value)
	}
	if outputs["sam_status"].Value != "absent" || outputs["sam_verified"].Value != false {
		t.Fatalf("sam transparent mismatch: status=%v verified=%v", outputs["sam_status"].Value, outputs["sam_verified"].Value)
	}
	if outputs["genesis_content"].Value != "{\"chain_id\":\"maya-bolt-1\"}\n" {
		t.Fatalf("genesis_content=%q", outputs["genesis_content"].Value)
	}
	if outputs["prod_tag_name"].Value != "deploy/prod+blake3-"+carryingB3.Hex() {
		t.Fatalf("prod_tag_name=%v", outputs["prod_tag_name"].Value)
	}
	if outputs["fn_parsed_base"].Value != "v2.0.0" || outputs["fn_parsed_flag"].Value != true || outputs["fn_b3_match"].Value != true {
		t.Fatalf("function outputs unexpected: %+v", outputs)
	}

	// Verify the digest-bound tag was pushed to remoteBare!
	pushedRef := runGit(t, remoteBare, "rev-parse", "refs/tags/deploy/prod+blake3-"+carryingB3.Hex())
	if pushedRef != carryingOID.Hex() {
		t.Fatalf("remote pushed tag mismatch: %s != %s", pushedRef, carryingOID.Hex())
	}

	// Second plan must have zero drift!
	if planOut, err := runTofu(t, tfDir, cliCfg, "plan", "-detailed-exitcode", "-no-color"); err != nil {
		t.Fatalf("expected clean zero-drift second plan, got err=%v:\n%s", err, planOut)
	}

	// TAMPER TEST ON MANAGED RESOURCE: move the digest-bound tag to Sam's plain commit -> refresh/plan MUST FAIL!
	runGit(t, repoDir, "update-ref", "refs/tags/deploy/prod+blake3-"+carryingB3.Hex(), samPlainHex)
	if tamperOut, err := runTofu(t, tfDir, cliCfg, "plan", "-no-color"); err == nil {
		t.Fatalf("expected tofu plan to FAIL when digest-bound tag was moved to a different commit!\n%s", tamperOut)
	}
	// Restore honest tag, test in-place Update (retain_on_destroy toggle preserves computed state),
	// and verify tofu destroy removes both local & remote tag!
	runGit(t, repoDir, "update-ref", "refs/tags/deploy/prod+blake3-"+carryingB3.Hex(), carryingOID.Hex())
	updatedTF := strings.Replace(mainTF, `push_remote   = "origin"`, "push_remote       = \"origin\"\n  retain_on_destroy = true", 1)
	if err := os.WriteFile(filepath.Join(tfDir, "main.tf"), []byte(updatedTF), 0o644); err != nil {
		t.Fatal(err)
	}
	if upOut, err := runTofu(t, tfDir, cliCfg, "apply", "-auto-approve", "-no-color"); err != nil {
		t.Fatalf("in-place update apply failed:\n%s", upOut)
	}
	if err := os.WriteFile(filepath.Join(tfDir, "main.tf"), []byte(mainTF), 0o644); err != nil {
		t.Fatal(err)
	}
	if upOut2, err := runTofu(t, tfDir, cliCfg, "apply", "-auto-approve", "-no-color"); err != nil {
		t.Fatalf("in-place restore apply failed:\n%s", upOut2)
	}
	if destOut, err := runTofu(t, tfDir, cliCfg, "destroy", "-auto-approve", "-no-color"); err != nil {
		t.Fatalf("tofu destroy failed:\n%s", destOut)
	}
	if cmd := exec.Command("git", "--git-dir", remoteBare, "rev-parse", "--verify", "refs/tags/deploy/prod+blake3-"+carryingB3.Hex()); cmd.Run() == nil {
		t.Fatalf("expected remote digest-bound tag to be deleted on destroy")
	}

	// 4. Negative E2E: strict mode rejects Sam's plain commit!
	tfNegPlain := filepath.Join(root, "tf-neg-plain")
	if err := os.MkdirAll(tfNegPlain, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tfNegPlain, "main.tf"), []byte(`terraform {
  required_providers {
    gitbolt = { source = "registry.terraform.io/servil-software-factory/gitbolt" }
  }
}
provider "gitbolt" {}
data "gitbolt_commit" "strict_fail" {
  repository = "`+repoDir+`"
  ref        = "refs/heads/sam-plain"
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if negOut, err := runTofu(t, tfNegPlain, cliCfg, "plan", "-no-color"); err == nil {
		t.Fatalf("expected strict mode to reject plain commit!\n%s", negOut)
	} else if !strings.Contains(negOut, "missing_policy") {
		t.Fatalf("unexpected strict error message:\n%s", negOut)
	}

	// 5. Negative E2E: tampered carrying commit (tree swapped under old bolt-tree digest) MUST FAIL even under missing_policy="ignore"!
	if err := os.WriteFile(filepath.Join(repoDir, "deploy", "genesis.json"), []byte(`{"chain_id":"EVIL-FORGERY"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repoDir, "add", ".")
	evilTreeHex := runGit(t, repoDir, "write-tree")
	_, goodRaw, _ := repo.ReadObject(carryingOID)
	pc, _ := gitbolt.ParseCommit(goodRaw)
	forgedRaw := strings.ReplaceAll(string(goodRaw), pc.Tree.Hex(), evilTreeHex)
	hCmd := exec.Command("git", "--git-dir", repo.GitDir, "hash-object", "-t", "commit", "-w", "--stdin")
	hCmd.Stdin = strings.NewReader(forgedRaw)
	forgedOut, err := hCmd.CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	forgedOIDHex := strings.TrimSpace(string(forgedOut))
	runGit(t, repoDir, "update-ref", "refs/heads/forged", forgedOIDHex)

	tfNegTamper := filepath.Join(root, "tf-neg-tamper")
	if err := os.MkdirAll(tfNegTamper, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tfNegTamper, "main.tf"), []byte(`terraform {
  required_providers {
    gitbolt = { source = "registry.terraform.io/servil-software-factory/gitbolt" }
  }
}
provider "gitbolt" {}
data "gitbolt_commit" "tampered" {
  repository     = "`+repoDir+`"
  ref            = "refs/heads/forged"
  missing_policy = "ignore"
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if tamOut, err := runTofu(t, tfNegTamper, cliCfg, "plan", "-no-color"); err == nil {
		t.Fatalf("expected tampered carrying commit to FAIL even under ignore policy!\n%s", tamOut)
	} else if !strings.Contains(tamOut, "bolt-tree mismatch") {
		t.Fatalf("expected bolt-tree mismatch error, got:\n%s", tamOut)
	}

	// 6. Shallow boundary E2E: depth=1 clone fails under default allow_shallow=false and passes under allow_shallow=true!
	shallowDir := filepath.Join(root, "shallow")
	if err := os.MkdirAll(shallowDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, shallowDir, "clone", "--quiet", "--depth=1", "file://"+remoteBare, ".")

	tfShallowStrict := filepath.Join(root, "tf-shallow-strict")
	if err := os.MkdirAll(tfShallowStrict, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tfShallowStrict, "main.tf"), []byte(`terraform {
  required_providers {
    gitbolt = { source = "registry.terraform.io/servil-software-factory/gitbolt" }
  }
}
provider "gitbolt" {}
data "gitbolt_commit" "sh" {
  repository = "`+shallowDir+`"
  ref        = "HEAD"
}
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if shOut, err := runTofu(t, tfShallowStrict, cliCfg, "plan", "-no-color"); err == nil {
		t.Fatalf("expected shallow clone to FAIL under allow_shallow=false!\n%s", shOut)
	}

	tfShallowOk := filepath.Join(root, "tf-shallow-ok")
	if err := os.MkdirAll(tfShallowOk, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tfShallowOk, "main.tf"), []byte(`terraform {
  required_providers {
    gitbolt = { source = "registry.terraform.io/servil-software-factory/gitbolt" }
  }
}
provider "gitbolt" {}
data "gitbolt_commit" "sh" {
  repository    = "`+shallowDir+`"
  ref           = "HEAD"
  allow_shallow = true
}
output "ancestry" { value = data.gitbolt_commit.sh.ancestry_kind }
output "grafts"   { value = data.gitbolt_commit.sh.shallow_grafts }
`), 0o644); err != nil {
		t.Fatal(err)
	}
	if shOkOut, err := runTofu(t, tfShallowOk, cliCfg, "apply", "-auto-approve", "-no-color"); err != nil {
		t.Fatalf("expected shallow clone to succeed under allow_shallow=true:\n%s", shOkOut)
	}
	shJSON, err := runTofu(t, tfShallowOk, cliCfg, "output", "-json")
	if err != nil {
		t.Fatalf("tofu output failed: %s", shJSON)
	}
	if !strings.Contains(shJSON, "shallow_boundary") || !strings.Contains(shJSON, carryingOID.Hex()) {
		t.Fatalf("expected shallow_boundary + graft OID in output:\n%s", shJSON)
	}
}
