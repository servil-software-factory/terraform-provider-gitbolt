package gitbolt

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type vecFile struct {
	Profile         string      `json:"profile"`
	HeaderAlgoToken string      `json:"header_algorithm_token"`
	ContextStrings  vecCtx      `json:"context_strings"`
	Vectors         []posVector `json:"vectors"`
	NegativeVectors []negVector `json:"reject_vectors"`
}

type vecCtx struct {
	File      string `json:"file"`
	Directory string `json:"directory"`
	Commit    string `json:"commit"`
}

type vecObj struct {
	Kind   string `json:"kind"`
	SHA1   string `json:"sha1"`
	RawHex string `json:"raw_hex"`
}

type posVector struct {
	ID                   string            `json:"id"`
	Description          string            `json:"description"`
	TargetKind           string            `json:"target_kind"`
	TargetSHA1           string            `json:"target_sha1"`
	Gitlinks             map[string]string `json:"gitlinks"`
	ExpectedCanonicalHex string            `json:"expected_canonical_hex"`
	ExpectedDigest       string            `json:"expected_digest"`
	ExpectedTreeDigest   string            `json:"expected_tree_digest"`
	Objects              []vecObj          `json:"objects"`
}

type negVector struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Kind        string `json:"kind"`
	RawHex      string `json:"raw_hex"`
}

type memStore struct {
	objs map[OID]struct {
		kind string
		raw  []byte
	}
}

func newMemStore(t *testing.T, objs []vecObj) *memStore {
	t.Helper()
	m := &memStore{
		objs: make(map[OID]struct {
			kind string
			raw  []byte
		}, len(objs)),
	}
	for _, o := range objs {
		oid, err := ParseOID(o.SHA1)
		if err != nil {
			t.Fatalf("bad sha1 %q: %v", o.SHA1, err)
		}
		raw, err := hex.DecodeString(o.RawHex)
		if err != nil {
			t.Fatalf("bad raw_hex for %s: %v", o.SHA1, err)
		}
		m.objs[oid] = struct {
			kind string
			raw  []byte
		}{kind: o.Kind, raw: raw}
	}
	return m
}

func (m *memStore) ReadObject(oid OID) (string, []byte, error) {
	v, ok := m.objs[oid]
	if !ok {
		return "", nil, &StoreError{Missing: true, Message: "missing " + oid.Hex()}
	}
	return v.kind, v.raw, nil
}

func (m *memStore) IsShallow(OID) bool { return false }
func (m *memStore) HasShallow() bool   { return false }

func TestConformanceVectorsV1(t *testing.T) {
	rawJSON, err := os.ReadFile(filepath.Join("testdata", "v1.json"))
	if err != nil {
		t.Fatalf("read testdata/v1.json: %v", err)
	}
	var vf vecFile
	if err := json.Unmarshal(rawJSON, &vf); err != nil {
		t.Fatalf("unmarshal v1.json: %v", err)
	}
	if vf.Profile != CanonicalProfileID {
		t.Fatalf("profile mismatch: %q != %q", vf.Profile, CanonicalProfileID)
	}
	if vf.HeaderAlgoToken != HeaderAlgoToken {
		t.Fatalf("header token mismatch: %q != %q", vf.HeaderAlgoToken, HeaderAlgoToken)
	}
	if vf.ContextStrings.File != CtxFile || vf.ContextStrings.Directory != CtxDir || vf.ContextStrings.Commit != CtxCommit {
		t.Fatalf("context strings mismatch: %+v", vf.ContextStrings)
	}
	if len(vf.Vectors) < 9 || len(vf.NegativeVectors) < 4 {
		t.Fatalf("unexpected vector counts: pos=%d neg=%d", len(vf.Vectors), len(vf.NegativeVectors))
	}

	ck := NewContextKeys()

	for _, v := range vf.Vectors {
		t.Run("pos/"+v.ID, func(t *testing.T) {
			store := newMemStore(t, v.Objects)
			targetOID, err := ParseOID(v.TargetSHA1)
			if err != nil {
				t.Fatalf("parse target_sha1: %v", err)
			}
			var gotDig Digest
			var gotCanon []byte

			switch v.TargetKind {
			case ObjKindBlob:
				kind, raw, err := store.ReadObject(targetOID)
				if err != nil || kind != ObjKindBlob {
					t.Fatalf("read blob: kind=%s err=%v", kind, err)
				}
				gotCanon = raw
				gotDig = ck.HashBlob(raw)

			case ObjKindTree:
				gl := make(map[OID]Digest, len(v.Gitlinks))
				for k, val := range v.Gitlinks {
					kOID, err := ParseOID(k)
					if err != nil {
						t.Fatalf("parse gitlink oid: %v", err)
					}
					vDig, err := ParseDigest(val)
					if err != nil {
						t.Fatalf("parse gitlink digest: %v", err)
					}
					gl[kOID] = vDig
				}
				gotDig, gotCanon, _, err = ComputeTreeDigestWithCoverage(store, ck, targetOID, gl, nil)
				if err != nil {
					t.Fatalf("ComputeTreeDigestWithCoverage: %v", err)
				}

			case ObjKindCommit:
				sess := NewVerifySession(false)
				gotDig, gotCanon, err = ComputeCommitDigest(store, ck, targetOID, sess)
				if err != nil {
					t.Fatalf("ComputeCommitDigest: %v", err)
				}
				if v.ExpectedTreeDigest != "" {
					_, raw, _ := store.ReadObject(targetOID)
					pc, err := ParseCommit(raw)
					if err != nil {
						t.Fatalf("ParseCommit: %v", err)
					}
					treeDig, _, _, err := ComputeTreeDigestWithCoverage(store, ck, pc.Tree, pc.Gitlinks, nil)
					if err != nil {
						t.Fatalf("tree digest: %v", err)
					}
					if treeDig.Hex() != v.ExpectedTreeDigest {
						t.Fatalf("tree digest mismatch: got %s want %s", treeDig.Hex(), v.ExpectedTreeDigest)
					}
				}

			default:
				t.Fatalf("unknown target_kind %q", v.TargetKind)
			}

			if gotDig.Hex() != v.ExpectedDigest {
				t.Fatalf("digest mismatch:\n got:  %s\n want: %s", gotDig.Hex(), v.ExpectedDigest)
			}
			if v.ExpectedCanonicalHex != "" {
				wantCanon, err := hex.DecodeString(v.ExpectedCanonicalHex)
				if err != nil {
					t.Fatalf("decode expected_canonical_hex: %v", err)
				}
				if !bytes.Equal(gotCanon, wantCanon) {
					t.Fatalf("canonical bytes mismatch:\n got:  %x\n want: %x", gotCanon, wantCanon)
				}
			}
		})
	}

	for _, nv := range vf.NegativeVectors {
		t.Run("neg/"+nv.ID, func(t *testing.T) {
			raw, err := hex.DecodeString(nv.RawHex)
			if err != nil {
				t.Fatalf("decode raw_hex: %v", err)
			}
			switch nv.Kind {
			case ObjKindTree:
				if _, err := ParseTree(raw); err == nil {
					t.Fatalf("negative tree vector %s unexpectedly succeeded", nv.ID)
				}
			case ObjKindCommit:
				if _, err := ParseCommit(raw); err == nil {
					t.Fatalf("negative commit vector %s unexpectedly succeeded", nv.ID)
				}
			default:
				t.Fatalf("unknown negative kind %q", nv.Kind)
			}
		})
	}
}

func TestDigestBoundIdentifiers(t *testing.T) {
	dig := "8b7d2c9ccb92ee62a3ce9c4bc781c0792987a41a8f6cf3b31e3e3b7561aab84d"
	bound, err := BindDigestRef("v1.2.3", dig)
	if err != nil {
		t.Fatalf("BindDigestRef: %v", err)
	}
	want := "v1.2.3+blake3-" + dig
	if bound != want {
		t.Fatalf("got %q want %q", bound, want)
	}

	// Idempotent bind with matching digest succeeds; conflicting fails!
	if again, err := BindDigestRef(bound, dig); err != nil || again != bound {
		t.Fatalf("idempotent bind failed: %q err=%v", again, err)
	}
	other := "81f34333a7747aaab28a578737bae3d6b90dbfae61d02e4a2f445e85476188da"
	if _, err := BindDigestRef(bound, other); err == nil {
		t.Fatalf("expected error on conflicting digest bind")
	}

	parsed, err := ParseDigestBoundRef("refs/tags/" + bound)
	if err != nil || !parsed.IsBound || parsed.Digest.Hex() != dig || parsed.BaseRef != "refs/tags/v1.2.3" {
		t.Fatalf("unexpected parse: %+v err=%v", parsed, err)
	}

	if _, err := VerifyDigestBoundRef(bound, dig); err != nil {
		t.Fatalf("VerifyDigestBoundRef failed: %v", err)
	}
	if _, err := VerifyDigestBoundRef(bound, other); err == nil {
		t.Fatalf("VerifyDigestBoundRef should reject mismatched digest")
	}
	if _, err := VerifyDigestBoundRef("v1.2.3", dig); err == nil {
		t.Fatalf("VerifyDigestBoundRef should reject unbound ref")
	}

	// Uppercase hex, truncated 40-char pin, and revision walks MUST fail (SPEC §4).
	badRefs := []string{
		"v1.2.3+blake3-" + strings.ToUpper(dig),
		"v1.2.3+blake3-" + dig[:40],
		"v1.2.3+blake3-" + dig + "~1",
		"v1.2.3+blake3-" + dig + "^0",
		"v1.2.3+blake3-" + dig + "+blake3-" + other,
	}
	for _, r := range badRefs {
		if _, err := ExtractBlake3PinFromRefname(r); err == nil {
			t.Errorf("expected error for malformed ref %q", r)
		}
	}
}

func runTestGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed in %s: %v\n%s", args, dir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

// stampCarrying writes bolt-tree and bolt-parent headers onto commitOID (test helper).
func stampCarrying(t *testing.T, repo *GitRepo, commitOID OID) OID {
	t.Helper()
	ck := NewContextKeys()
	sess := NewVerifySession(false)
	_, raw, err := repo.ReadObject(commitOID)
	if err != nil {
		t.Fatalf("read commit: %v", err)
	}
	pc, err := ParseCommit(raw)
	if err != nil {
		t.Fatalf("parse commit: %v", err)
	}
	treeDig, _, _, err := ComputeTreeDigestWithCoverage(repo, ck, pc.Tree, nil, sess)
	if err != nil {
		t.Fatalf("tree digest: %v", err)
	}
	var parentDigs []Digest
	for _, p := range pc.Parents {
		pd, _, err := ComputeCommitDigest(repo, ck, p, sess)
		if err != nil {
			t.Fatalf("parent digest: %v", err)
		}
		parentDigs = append(parentDigs, pd)
	}
	header, body, hasBody := splitHeaderBody(raw)
	var b bytes.Buffer
	b.Write(header)
	b.WriteString("\nbolt-tree blake3 " + pc.Tree.Hex() + " " + treeDig.Hex())
	for _, pd := range parentDigs {
		b.WriteString("\nbolt-parent blake3 " + pd.Hex())
	}
	if hasBody {
		b.WriteString("\n\n")
		b.Write(body)
	}
	cmd := exec.Command("git", "--git-dir", repo.GitDir, "hash-object", "-t", "commit", "-w", "--stdin")
	cmd.Stdin = bytes.NewReader(b.Bytes())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hash-object failed: %v\n%s", err, string(out))
	}
	newOID, err := ParseOID(strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatalf("parse new oid: %v", err)
	}
	return newOID
}

func TestRealGitRepoVerifyTamperFileAndRemoteFetch(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	repoDir := filepath.Join(root, "repo")
	if err := os.MkdirAll(filepath.Join(repoDir, "cfg"), 0o755); err != nil {
		t.Fatal(err)
	}

	runTestGit(t, repoDir, "init", "-b", "main")
	if err := os.WriteFile(filepath.Join(repoDir, "cfg", "genesis.json"), []byte(`{"chain_id":"bolt-1"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, repoDir, "add", "cfg/genesis.json")
	runTestGit(t, repoDir, "commit", "-m", "initial genesis")

	repo, err := OpenLocal(ctx, "git", repoDir)
	if err != nil {
		t.Fatalf("OpenLocal: %v", err)
	}
	defer repo.Close()

	plainHead, err := repo.RevParse(ctx, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	carryingOID := stampCarrying(t, repo, plainHead)
	if err := repo.UpdateRef(ctx, "refs/heads/main", carryingOID); err != nil {
		t.Fatal(err)
	}

	ck := NewContextKeys()
	rep, err := InspectCommitChain(repo, ck, carryingOID, nil, false, true)
	if err != nil {
		t.Fatalf("InspectCommitChain: %v", err)
	}
	if rep.Status != StatusVerified || rep.Digest == nil {
		t.Fatalf("expected verified commit, got status=%s detail=%s", rep.Status, rep.StatusDetail)
	}

	// Create digest-bound tag and verify via remote file:// fetch!
	tagName, err := BindDigestRef("v1.0.0", rep.Digest.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if err := repo.UpdateRef(ctx, "refs/tags/"+tagName, carryingOID); err != nil {
		t.Fatal(err)
	}

	fetched, resolvedRef, err := OpenOrFetch(ctx, "git", "file://"+repoDir, "refs/tags/"+tagName, "refs/tags/v1.0.0", false)
	if err != nil {
		t.Fatalf("OpenOrFetch: %v", err)
	}
	defer fetched.Close()

	fOID, err := fetched.RevParse(ctx, resolvedRef)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := ExtractBlake3PinFromRefname("refs/tags/" + tagName)
	if err != nil || pin == nil {
		t.Fatalf("extract pin: %v", err)
	}
	fRep, err := InspectCommitChain(fetched, ck, fOID, pin, false, true)
	if err != nil || fRep.Status != StatusVerified {
		t.Fatalf("remote verify failed: rep=%+v err=%v", fRep, err)
	}

	// Extract verified file directly from commit tree (and reject path traversal!).
	data, mode, err := ReadFileFromCommit(fetched, fOID, "cfg/genesis.json")
	if err != nil {
		t.Fatalf("ReadFileFromCommit: %v", err)
	}
	if string(data) != "{\"chain_id\":\"bolt-1\"}\n" || mode != "100644" {
		t.Fatalf("unexpected file: mode=%s data=%q", mode, string(data))
	}
	if _, _, err := ReadFileFromCommit(fetched, fOID, "../escape"); err == nil || !strings.Contains(err.Error(), "forbidden segment") {
		t.Fatalf("expected forbidden-segment rejection for ../escape, got %v", err)
	}
	if _, _, err := ReadFileFromCommit(fetched, fOID, "cfg/../cfg/genesis.json"); err == nil || !strings.Contains(err.Error(), "forbidden segment") {
		t.Fatalf("expected forbidden-segment rejection for cfg/../cfg/genesis.json, got %v", err)
	}

	// Tamper the tree inside a carrying commit (preserving bolt-tree digest, swapping tree SHA-1):
	// MUST return StatusDigestMismatch!
	if err := os.WriteFile(filepath.Join(repoDir, "cfg", "genesis.json"), []byte(`{"chain_id":"EVIL"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, repoDir, "add", "cfg/genesis.json")
	evilTreeHex := runTestGit(t, repoDir, "write-tree")
	_, goodRaw, _ := repo.ReadObject(carryingOID)
	pc, _ := ParseCommit(goodRaw)
	forgedRaw := strings.ReplaceAll(string(goodRaw), pc.Tree.Hex(), evilTreeHex)
	cmd := exec.Command("git", "--git-dir", repo.GitDir, "hash-object", "-t", "commit", "-w", "--stdin")
	cmd.Stdin = strings.NewReader(forgedRaw)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("write forged commit: %v", err)
	}
	forgedOID, _ := ParseOID(strings.TrimSpace(string(out)))
	badRep, err := InspectCommitChain(repo, ck, forgedOID, nil, false, true)
	if err != nil {
		t.Fatalf("unexpected store err on forged commit: %v", err)
	}
	if badRep.Status != StatusDigestMismatch {
		t.Fatalf("expected digest_mismatch on forged tree, got %s", badRep.Status)
	}

	// Tamper bolt-parent on a child carrying commit -> MUST return StatusDigestMismatch!
	if err := os.WriteFile(filepath.Join(repoDir, "cfg", "genesis.json"), []byte(`{"chain_id":"bolt-2"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runTestGit(t, repoDir, "add", "cfg/genesis.json")
	runTestGit(t, repoDir, "commit", "-m", "second commit")
	c2Plain, err := repo.RevParse(ctx, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	c2Carrying := stampCarrying(t, repo, c2Plain)
	_, c2Raw, _ := repo.ReadObject(c2Carrying)
	c2PC, _ := ParseCommit(c2Raw)
	if len(c2PC.ExpectedParents) != 1 {
		t.Fatalf("expected 1 parent, got %d", len(c2PC.ExpectedParents))
	}
	badParentHex := strings.Repeat("0", 64)
	c2BadParentRaw := strings.Replace(string(c2Raw), "bolt-parent blake3 "+c2PC.ExpectedParents[0].Hex(), "bolt-parent blake3 "+badParentHex, 1)
	pCmd := exec.Command("git", "--git-dir", repo.GitDir, "hash-object", "-t", "commit", "-w", "--stdin")
	pCmd.Stdin = strings.NewReader(c2BadParentRaw)
	pOut, err := pCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("write bad-parent commit: %v", err)
	}
	c2BadParentOID, _ := ParseOID(strings.TrimSpace(string(pOut)))
	badPRep, err := InspectCommitChain(repo, ck, c2BadParentOID, nil, false, true)
	if err != nil {
		t.Fatalf("unexpected store err on bad parent: %v", err)
	}
	if badPRep.Status != StatusDigestMismatch {
		t.Fatalf("expected digest_mismatch on tampered bolt-parent, got %s", badPRep.Status)
	}
	// Reset refs/heads/main back to clean carryingOID before FsckRepo.
	if err := repo.UpdateRef(ctx, "refs/heads/main", carryingOID); err != nil {
		t.Fatal(err)
	}

	// FsckRepo succeeds when all refs are carrying & valid!
	sum, err := FsckRepo(ctx, repo, "error", false)
	if err != nil {
		t.Fatalf("FsckRepo failed: %v", err)
	}
	if sum.RefsChecked < 2 || sum.BoundRefs != 1 || sum.CarryingRefs != sum.RefsChecked {
		t.Fatalf("unexpected FsckSummary: %+v", sum)
	}

	// Pin mismatch on a valid carrying commit must NOT populate sess.verified!
	wrongPin, _ := ParseDigest(strings.Repeat("a", 64))
	freshSess := NewVerifySession(false)
	mmRep, err := InspectCommitChainInSession(repo, ck, carryingOID, &wrongPin, true, freshSess)
	if err != nil {
		t.Fatalf("unexpected store err on pin mismatch: %v", err)
	}
	if mmRep.Status != StatusDigestMismatch {
		t.Fatalf("expected digest_mismatch on wrong pin, got %s", mmRep.Status)
	}
	if _, leaked := freshSess.verified[carryingOID]; leaked {
		t.Fatalf("failed pin mismatch must not populate sess.verified")
	}
}
