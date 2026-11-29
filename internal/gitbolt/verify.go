package gitbolt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// AncestryKind reports whether verification reached root commits or stopped at shallow grafts.
type AncestryKind string

const (
	AncestryCompleteToRoots AncestryKind = "complete_to_roots"
	AncestryShallowBoundary AncestryKind = "shallow_boundary"
)

// SubmoduleCoverage reports the 3-tier submodule coverage counters (SPEC.md §3.2).
type SubmoduleCoverage struct {
	LegacySHA1Gitlinks     int64
	AssertedBlake3Gitlinks int64
	VerifiedSubmodules     int64
}

// VerifyReport holds the full structured result of inspecting a commit chain.
type VerifyReport struct {
	CommitOID                  OID
	Digest                     *Digest
	Status                     CommitmentKind
	StatusDetail               string
	UnknownCompanionAlgorithms []string
	AncestryKind               AncestryKind
	ShallowGrafts              []OID
	Submodules                 SubmoduleCoverage
	CarryingCommits            int64
	PlainCommits               int64
	TipCarriesLines            bool
	ShallowBoundaryHit         bool
}

// RequireVerified returns the verified b3_commit digest or an actionable rejection.
func (r *VerifyReport) RequireVerified() (Digest, error) {
	if r.Status == StatusVerified {
		if r.Digest == nil {
			return Digest{}, errors.New("commit verified without computed tip digest")
		}
		return *r.Digest, nil
	}
	if r.StatusDetail != "" {
		return Digest{}, fmt.Errorf("commit %s failed verification (status: %s): %s", r.CommitOID.Hex(), r.Status, r.StatusDetail)
	}
	return Digest{}, fmt.Errorf("commit %s is not verified (status: %s)", r.CommitOID.Hex(), r.Status)
}

type verifiedCommitInfo struct {
	status                     CommitmentKind
	unknownCompanionAlgorithms []string
	reachableGrafts            map[OID]struct{}
	tipSubmodules              SubmoduleCoverage
}

// VerifySession memoizes digests and verified commit metadata across multiple refs
// in a single allow_shallow mode (O(refs + unique_commits) while preserving exact
// per-tip AncestryCoverage and SubmoduleCoverage on cache hits).
type VerifySession struct {
	allowShallow bool
	blobs        map[OID]Digest
	plainTrees   map[OID]Digest
	commits      map[OID]Digest
	verified     map[OID]*verifiedCommitInfo
}

// NewVerifySession creates a fresh memory-only verification session.
func NewVerifySession(allowShallow bool) *VerifySession {
	return &VerifySession{
		allowShallow: allowShallow,
		blobs:        make(map[OID]Digest),
		plainTrees:   make(map[OID]Digest),
		commits:      make(map[OID]Digest),
		verified:     make(map[OID]*verifiedCommitInfo),
	}
}

func isStoreErr(err error) (*StoreError, bool) {
	var se *StoreError
	if errors.As(err, &se) {
		return se, true
	}
	return nil, false
}

// ComputeTreeDigestWithCoverage computes b3_tree and gitlink coverage for treeOID.
func ComputeTreeDigestWithCoverage(
	store ObjectStore,
	ctx *ContextKeys,
	treeOID OID,
	gitlinks map[OID]Digest,
	sess *VerifySession,
) (Digest, []byte, SubmoduleCoverage, error) {
	return computeTreeRec(store, ctx, treeOID, gitlinks, sess, 0)
}

func computeTreeRec(
	store ObjectStore,
	ctx *ContextKeys,
	treeOID OID,
	gitlinks map[OID]Digest,
	sess *VerifySession,
	depth int,
) (Digest, []byte, SubmoduleCoverage, error) {
	if depth > MaxTreeDepth {
		return Digest{}, nil, SubmoduleCoverage{}, fmt.Errorf("tree recursion depth exceeded %d", MaxTreeDepth)
	}
	if len(gitlinks) == 0 && sess != nil {
		if d, ok := sess.plainTrees[treeOID]; ok {
			// Recompute gitlink count only if needed on top-level call; plainTrees only caches trees with 0 gitlinks!
			return d, nil, SubmoduleCoverage{}, nil
		}
	}

	kind, raw, err := store.ReadObject(treeOID)
	if err != nil {
		return Digest{}, nil, SubmoduleCoverage{}, err
	}
	if kind != ObjKindTree {
		return Digest{}, nil, SubmoduleCoverage{}, fmt.Errorf("expected tree for %s, got %s", treeOID.Hex(), kind)
	}
	entries, err := ParseTree(raw)
	if err != nil {
		return Digest{}, nil, SubmoduleCoverage{}, err
	}

	var canon bytes.Buffer
	var cov SubmoduleCoverage
	for _, e := range entries {
		canon.WriteString(e.Mode)
		canon.WriteByte(' ')
		canon.Write(e.Name)
		canon.WriteByte(0)

		switch {
		case e.IsDir:
			subDig, _, subCov, err := computeTreeRec(store, ctx, e.OID, gitlinks, sess, depth+1)
			if err != nil {
				return Digest{}, nil, SubmoduleCoverage{}, err
			}
			cov.LegacySHA1Gitlinks += subCov.LegacySHA1Gitlinks
			cov.AssertedBlake3Gitlinks += subCov.AssertedBlake3Gitlinks
			canon.Write(subDig[:])

		case e.IsGitlink:
			if subB3, ok := gitlinks[e.OID]; ok {
				cov.AssertedBlake3Gitlinks++
				canon.WriteByte(0x02)
				canon.Write(subB3[:])
			} else {
				cov.LegacySHA1Gitlinks++
				canon.WriteByte(0x01)
				canon.Write(e.OID[:])
			}

		default:
			var blobDig Digest
			if sess != nil {
				if d, ok := sess.blobs[e.OID]; ok {
					blobDig = d
					canon.Write(blobDig[:])
					continue
				}
			}
			bKind, bRaw, err := store.ReadObject(e.OID)
			if err != nil {
				return Digest{}, nil, SubmoduleCoverage{}, err
			}
			if bKind != ObjKindBlob {
				return Digest{}, nil, SubmoduleCoverage{}, fmt.Errorf("expected blob for %s, got %s", e.OID.Hex(), bKind)
			}
			blobDig = ctx.HashBlob(bRaw)
			if sess != nil {
				sess.blobs[e.OID] = blobDig
			}
			canon.Write(blobDig[:])
		}
	}

	canonBytes := canon.Bytes()
	dig := ctx.HashTree(canonBytes)
	if len(gitlinks) == 0 && cov.LegacySHA1Gitlinks == 0 && cov.AssertedBlake3Gitlinks == 0 && sess != nil {
		sess.plainTrees[treeOID] = dig
	}
	return dig, canonBytes, cov, nil
}

func countPlainTreeGitlinks(store ObjectStore, treeOID OID, depth int) (int64, error) {
	if depth > MaxTreeDepth {
		return 0, fmt.Errorf("tree recursion depth exceeded %d", MaxTreeDepth)
	}
	kind, raw, err := store.ReadObject(treeOID)
	if err != nil {
		return 0, err
	}
	if kind != ObjKindTree {
		return 0, fmt.Errorf("expected tree for %s, got %s", treeOID.Hex(), kind)
	}
	entries, err := ParseTree(raw)
	if err != nil {
		return 0, err
	}
	var count int64
	for _, e := range entries {
		if e.IsGitlink {
			count++
		} else if e.IsDir {
			sub, err := countPlainTreeGitlinks(store, e.OID, depth+1)
			if err != nil {
				return 0, err
			}
			count += sub
		}
	}
	return count, nil
}

// ComputeCommitDigest iteratively computes b3_commit for commitOID (returning both
// digest and canonical bytes for the target commit).
func ComputeCommitDigest(store ObjectStore, ctx *ContextKeys, tip OID, sess *VerifySession) (Digest, []byte, error) {
	if sess != nil {
		if d, ok := sess.commits[tip]; ok {
			return d, nil, nil
		}
	}

	type frame struct {
		oid    OID
		parsed *ParsedCommit
	}
	stack := []frame{{oid: tip}}
	active := make(map[OID]struct{})
	localDigests := make(map[OID]Digest)
	var tipCanon []byte

	for len(stack) > 0 {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		if top.parsed != nil {
			delete(active, top.oid)
			pc := top.parsed
			var treeDig Digest
			var parentDigs []Digest
			if pc.Class == ClassCarrying {
				treeDig = pc.ExpectedTree
				parentDigs = pc.ExpectedParents
			} else {
				var err error
				treeDig, _, _, err = ComputeTreeDigestWithCoverage(store, ctx, pc.Tree, nil, sess)
				if err != nil {
					return Digest{}, nil, err
				}
				parentDigs = make([]Digest, len(pc.Parents))
				for i, pOID := range pc.Parents {
					if d, ok := localDigests[pOID]; ok {
						parentDigs[i] = d
					} else if sess != nil {
						if d, ok := sess.commits[pOID]; ok {
							parentDigs[i] = d
						} else {
							return Digest{}, nil, fmt.Errorf("internal error: missing parent digest for %s", pOID.Hex())
						}
					} else {
						return Digest{}, nil, fmt.Errorf("internal error: missing parent digest for %s", pOID.Hex())
					}
				}
			}
			canon := BuildCanonicalCommit(treeDig, parentDigs, pc.Raw)
			d := ctx.HashCommit(canon)
			localDigests[top.oid] = d
			if sess != nil {
				sess.commits[top.oid] = d
			}
			if top.oid == tip {
				tipCanon = canon
			}
			continue
		}

		if _, ok := localDigests[top.oid]; ok {
			continue
		}
		if sess != nil {
			if _, ok := sess.commits[top.oid]; ok {
				continue
			}
		}
		if _, inActive := active[top.oid]; inActive {
			return Digest{}, nil, fmt.Errorf("commit graph cycle at %s", top.oid.Hex())
		}
		active[top.oid] = struct{}{}

		kind, raw, err := store.ReadObject(top.oid)
		if err != nil {
			return Digest{}, nil, err
		}
		if kind != ObjKindCommit {
			return Digest{}, nil, fmt.Errorf("expected commit for %s, got %s", top.oid.Hex(), kind)
		}
		pc, err := ParseCommit(raw)
		if err != nil {
			return Digest{}, nil, err
		}
		stack = append(stack, frame{oid: top.oid, parsed: pc})
		if pc.Class != ClassCarrying {
			for i := len(pc.Parents) - 1; i >= 0; i-- {
				pOID := pc.Parents[i]
				if _, ok := localDigests[pOID]; ok {
					continue
				}
				if sess != nil {
					if _, ok := sess.commits[pOID]; ok {
						continue
					}
				}
				stack = append(stack, frame{oid: pOID})
			}
		}
	}

	if d, ok := localDigests[tip]; ok {
		return d, tipCanon, nil
	}
	return sess.commits[tip], tipCanon, nil
}

// plainShallowGrafts checks whether walking plain ancestors from startOID terminates
// strictly at .git/shallow grafts whose parent objects are absent (M6 mixed shallow clones).
func plainShallowGrafts(store ObjectStore, startOID OID) ([]OID, error) {
	if !store.HasShallow() {
		return nil, nil
	}
	grafts := make(map[OID]struct{})
	stack := []OID{startOID}
	seen := make(map[OID]struct{})
	for len(stack) > 0 {
		oid := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if _, ok := seen[oid]; ok {
			continue
		}
		seen[oid] = struct{}{}
		kind, raw, err := store.ReadObject(oid)
		if err != nil {
			return nil, err
		}
		if kind != ObjKindCommit {
			continue
		}
		pc, err := ParseCommit(raw)
		if err != nil || pc.Class == ClassCarrying {
			continue
		}
		if store.IsShallow(oid) {
			grafts[oid] = struct{}{}
			continue
		}
		stack = append(stack, pc.Parents...)
	}
	out := make([]OID, 0, len(grafts))
	for g := range grafts {
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i][:], out[j][:]) < 0 })
	return out, nil
}

func sortedOIDsFromSet(m map[OID]struct{}) []OID {
	out := make([]OID, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i][:], out[j][:]) < 0 })
	return out
}

// InspectCommitChain verifies tip and its reachable carrying ancestry in a fresh session.
func InspectCommitChain(
	store ObjectStore,
	ctx *ContextKeys,
	tip OID,
	expectedDigest *Digest,
	allowShallow bool,
	needTipDigest bool,
) (*VerifyReport, error) {
	sess := NewVerifySession(allowShallow)
	return InspectCommitChainInSession(store, ctx, tip, expectedDigest, needTipDigest, sess)
}

// InspectCommitChainInSession verifies tip using shared memoization across refs while
// computing exact per-tip AncestryCoverage and SubmoduleCoverage.
func InspectCommitChainInSession(
	store ObjectStore,
	ctx *ContextKeys,
	tip OID,
	expectedDigest *Digest,
	needTipDigest bool,
	sess *VerifySession,
) (*VerifyReport, error) {
	allowShallow := sess.allowShallow
	var carryingCommits, plainCommits int64

	failReport := func(status CommitmentKind, detail string, unknowns []string) *VerifyReport {
		return &VerifyReport{
			CommitOID:                  tip,
			Status:                     status,
			StatusDetail:               detail,
			UnknownCompanionAlgorithms: unknowns,
			AncestryKind:               AncestryCompleteToRoots,
			CarryingCommits:            carryingCommits,
			PlainCommits:               plainCommits,
		}
	}

	// Fast path on cache hit: tip already verified in this session!
	if info, ok := sess.verified[tip]; ok {
		var tipDig *Digest
		if d, ok := sess.commits[tip]; ok {
			copyD := d
			tipDig = &copyD
		} else if needTipDigest || expectedDigest != nil {
			d, _, err := ComputeCommitDigest(store, ctx, tip, sess)
			if err != nil {
				if se, ok := isStoreErr(err); ok {
					if allowShallow && expectedDigest == nil && se.Missing {
						if grafts, gerr := plainShallowGrafts(store, tip); gerr == nil && len(grafts) > 0 {
							tipDig = nil
						} else {
							return nil, se
						}
					} else {
						return nil, se
					}
				} else {
					return failReport(StatusMalformed, err.Error(), info.unknownCompanionAlgorithms), nil
				}
			} else {
				copyD := d
				tipDig = &copyD
			}
		}

		grafts := sortedOIDsFromSet(info.reachableGrafts)
		ancestryKind := AncestryCompleteToRoots
		if len(grafts) > 0 {
			ancestryKind = AncestryShallowBoundary
		}
		if expectedDigest != nil && tipDig != nil && *tipDig != *expectedDigest {
			return &VerifyReport{
				CommitOID:                  tip,
				Digest:                     tipDig,
				Status:                     StatusDigestMismatch,
				StatusDetail:               fmt.Sprintf("commit %s BLAKE3 digest mismatch: expected %s, got %s", tip.Hex(), expectedDigest.Hex(), tipDig.Hex()),
				UnknownCompanionAlgorithms: info.unknownCompanionAlgorithms,
				AncestryKind:               ancestryKind,
				ShallowGrafts:              grafts,
				Submodules:                 info.tipSubmodules,
				ShallowBoundaryHit:         len(grafts) > 0,
			}, nil
		}
		return &VerifyReport{
			CommitOID:                  tip,
			Digest:                     tipDig,
			Status:                     info.status,
			UnknownCompanionAlgorithms: info.unknownCompanionAlgorithms,
			AncestryKind:               ancestryKind,
			ShallowGrafts:              grafts,
			Submodules:                 info.tipSubmodules,
			TipCarriesLines:            info.status == StatusVerified,
			ShallowBoundaryHit:         len(grafts) > 0,
		}, nil
	}

	type pending struct {
		status             CommitmentKind
		unknowns           []string
		parents            []OID
		isGraft            bool
		extraShallowGrafts []OID
		tipSubmodules      SubmoduleCoverage
	}
	type frame struct {
		oid  OID
		pend *pending
	}

	stack := []frame{{oid: tip}}
	active := make(map[OID]struct{})
	localVerified := make(map[OID]*verifiedCommitInfo)
	var tipUnknownCache []string

	for len(stack) > 0 {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		if top.pend != nil {
			delete(active, top.oid)
			reachable := make(map[OID]struct{})
			for _, g := range top.pend.extraShallowGrafts {
				reachable[g] = struct{}{}
			}
			if top.pend.isGraft {
				reachable[top.oid] = struct{}{}
			} else {
				for _, p := range top.pend.parents {
					pinfo := sess.verified[p]
					if pinfo == nil {
						pinfo = localVerified[p]
					}
					if pinfo != nil {
						for g := range pinfo.reachableGrafts {
							reachable[g] = struct{}{}
						}
					}
				}
			}
			localVerified[top.oid] = &verifiedCommitInfo{
				status:                     top.pend.status,
				unknownCompanionAlgorithms: top.pend.unknowns,
				reachableGrafts:            reachable,
				tipSubmodules:              top.pend.tipSubmodules,
			}
			continue
		}

		if _, ok := sess.verified[top.oid]; ok {
			continue
		}
		if _, ok := localVerified[top.oid]; ok {
			continue
		}
		if _, inActive := active[top.oid]; inActive {
			return failReport(StatusDigestMismatch, fmt.Sprintf("commit graph cycle at %s", top.oid.Hex()), tipUnknownCache), nil
		}
		active[top.oid] = struct{}{}

		kind, raw, err := store.ReadObject(top.oid)
		if err != nil {
			if se, ok := isStoreErr(err); ok {
				return nil, se
			}
			return failReport(StatusMalformed, err.Error(), tipUnknownCache), nil
		}
		if kind != ObjKindCommit {
			return failReport(StatusMalformed, fmt.Sprintf("expected commit for %s, got %s", top.oid.Hex(), kind), tipUnknownCache), nil
		}
		if top.oid == tip {
			tipUnknownCache = ScanUnknownBoltAlgorithms(raw)
		}

		pc, err := ParseCommit(raw)
		if err != nil {
			return failReport(StatusMalformed, err.Error(), tipUnknownCache), nil
		}

		isGraft := allowShallow && store.IsShallow(top.oid)
		var extraGrafts []OID
		var commitStatus CommitmentKind
		var unknowns []string
		var subCov SubmoduleCoverage

		switch pc.Class {
		case ClassCarrying:
			carryingCommits++
			actualTree, _, cov, err := ComputeTreeDigestWithCoverage(store, ctx, pc.Tree, pc.Gitlinks, sess)
			if err != nil {
				if se, ok := isStoreErr(err); ok {
					return nil, se
				}
				return failReport(StatusMalformed, err.Error(), tipUnknownCache), nil
			}
			if actualTree != pc.ExpectedTree {
				return failReport(
					StatusDigestMismatch,
					fmt.Sprintf("bolt-tree mismatch at commit %s: header %s, computed %s", top.oid.Hex(), pc.ExpectedTree.Hex(), actualTree.Hex()),
					tipUnknownCache,
				), nil
			}
			canon := BuildCanonicalCommit(pc.ExpectedTree, pc.ExpectedParents, pc.Raw)
			sess.commits[top.oid] = ctx.HashCommit(canon)

			if !isGraft {
				for idx, pOID := range pc.Parents {
					expP := pc.ExpectedParents[idx]
					actualP, _, err := ComputeCommitDigest(store, ctx, pOID, sess)
					if err != nil {
						if se, ok := isStoreErr(err); ok {
							if allowShallow && se.Missing {
								grafts, gerr := plainShallowGrafts(store, pOID)
								if gerr == nil && len(grafts) > 0 {
									extraGrafts = append(extraGrafts, grafts...)
									continue
								}
							}
							return nil, se
						}
						return failReport(StatusMalformed, err.Error(), tipUnknownCache), nil
					}
					if actualP != expP {
						return failReport(
							StatusDigestMismatch,
							fmt.Sprintf("bolt-parent #%d mismatch at commit %s: header %s, computed %s", idx, top.oid.Hex(), expP.Hex(), actualP.Hex()),
							tipUnknownCache,
						), nil
					}
				}
			}
			commitStatus = StatusVerified
			unknowns = pc.UnknownAlgorithms
			subCov = cov

		case ClassPlain, ClassStale, ClassUnsupported:
			plainCommits++
			legacyGL, err := countPlainTreeGitlinks(store, pc.Tree, 0)
			if err != nil {
				if se, ok := isStoreErr(err); ok {
					return nil, se
				}
				return failReport(StatusMalformed, err.Error(), tipUnknownCache), nil
			}
			subCov = SubmoduleCoverage{LegacySHA1Gitlinks: legacyGL}
			switch pc.Class {
			case ClassPlain:
				commitStatus = StatusAbsent
			case ClassStale:
				commitStatus = StatusStale
				unknowns = pc.UnknownAlgorithms
			case ClassUnsupported:
				commitStatus = StatusUnsupported
				unknowns = pc.UnknownAlgorithms
			}
		}

		stack = append(stack, frame{
			oid: top.oid,
			pend: &pending{
				status:             commitStatus,
				unknowns:           unknowns,
				parents:            pc.Parents,
				isGraft:            isGraft,
				extraShallowGrafts: extraGrafts,
				tipSubmodules:      subCov,
			},
		})
		if !isGraft {
			for i := len(pc.Parents) - 1; i >= 0; i-- {
				pOID := pc.Parents[i]
				if _, ok := sess.verified[pOID]; ok {
					continue
				}
				if _, ok := localVerified[pOID]; ok {
					continue
				}
				stack = append(stack, frame{oid: pOID})
			}
		}
	}

	tipInfo := localVerified[tip]
	for k, v := range localVerified {
		sess.verified[k] = v
	}

	var tipDig *Digest
	if d, ok := sess.commits[tip]; ok {
		copyD := d
		tipDig = &copyD
	} else if needTipDigest || expectedDigest != nil {
		d, _, err := ComputeCommitDigest(store, ctx, tip, sess)
		if err != nil {
			if se, ok := isStoreErr(err); ok {
				if allowShallow && expectedDigest == nil && se.Missing {
					if grafts, gerr := plainShallowGrafts(store, tip); gerr == nil && len(grafts) > 0 {
						tipDig = nil
					} else {
						return nil, se
					}
				} else {
					return nil, se
				}
			} else {
				return failReport(StatusMalformed, err.Error(), tipInfo.unknownCompanionAlgorithms), nil
			}
		} else {
			copyD := d
			tipDig = &copyD
		}
	}

	grafts := sortedOIDsFromSet(tipInfo.reachableGrafts)
	ancestryKind := AncestryCompleteToRoots
	if len(grafts) > 0 {
		ancestryKind = AncestryShallowBoundary
	}

	if expectedDigest != nil && tipDig != nil && *tipDig != *expectedDigest {
		return &VerifyReport{
			CommitOID:                  tip,
			Digest:                     tipDig,
			Status:                     StatusDigestMismatch,
			StatusDetail:               fmt.Sprintf("commit %s BLAKE3 digest mismatch: expected %s, got %s", tip.Hex(), expectedDigest.Hex(), tipDig.Hex()),
			UnknownCompanionAlgorithms: tipInfo.unknownCompanionAlgorithms,
			AncestryKind:               ancestryKind,
			ShallowGrafts:              grafts,
			Submodules:                 tipInfo.tipSubmodules,
			CarryingCommits:            carryingCommits,
			PlainCommits:               plainCommits,
			ShallowBoundaryHit:         len(grafts) > 0,
		}, nil
	}

	return &VerifyReport{
		CommitOID:                  tip,
		Digest:                     tipDig,
		Status:                     tipInfo.status,
		UnknownCompanionAlgorithms: tipInfo.unknownCompanionAlgorithms,
		AncestryKind:               ancestryKind,
		ShallowGrafts:              grafts,
		Submodules:                 tipInfo.tipSubmodules,
		CarryingCommits:            carryingCommits,
		PlainCommits:               plainCommits,
		TipCarriesLines:            tipInfo.status == StatusVerified,
		ShallowBoundaryHit:         len(grafts) > 0,
	}, nil
}

// VerifyCheckedOutSubmodules independently verifies checked-out submodule repositories
// against bolt-gitlink digests in report.CommitOID (SPEC.md §3.2 / git-bolt#13).
func VerifyCheckedOutSubmodules(ctx context.Context, repo *GitRepo, ck *ContextKeys, report *VerifyReport, allowShallow bool) error {
	if repo.WorkTree == "" {
		return nil
	}
	kind, raw, err := repo.ReadObject(report.CommitOID)
	if err != nil || kind != ObjKindCommit {
		return err
	}
	pc, err := ParseCommit(raw)
	if err != nil || pc.Class != ClassCarrying || len(pc.Gitlinks) == 0 {
		return err
	}

	type glEntry struct {
		relPath string
		oid     OID
	}
	var links []glEntry
	var walk func(treeOID OID, prefix string, depth int) error
	walk = func(treeOID OID, prefix string, depth int) error {
		if depth > MaxTreeDepth {
			return fmt.Errorf("tree depth exceeded %d", MaxTreeDepth)
		}
		tk, tr, err := repo.ReadObject(treeOID)
		if err != nil {
			return err
		}
		if tk != ObjKindTree {
			return fmt.Errorf("expected tree %s, got %s", treeOID.Hex(), tk)
		}
		entries, err := ParseTree(tr)
		if err != nil {
			return err
		}
		for _, e := range entries {
			p := string(e.Name)
			if prefix != "" {
				p = prefix + "/" + p
			}
			if e.IsDir {
				if err := walk(e.OID, p, depth+1); err != nil {
					return err
				}
			} else if e.IsGitlink {
				links = append(links, glEntry{relPath: p, oid: e.OID})
			}
		}
		return nil
	}
	if err := walk(pc.Tree, "", 0); err != nil {
		return err
	}

	var verified int64
	for _, gl := range links {
		expB3, ok := pc.Gitlinks[gl.oid]
		if !ok {
			continue
		}
		subDir := filepath.Join(repo.WorkTree, filepath.FromSlash(gl.relPath))
		if _, err := os.Stat(filepath.Join(subDir, ".git")); err != nil {
			return fmt.Errorf("submodule %q is not checked out at %s (required for verify_submodules=true)", gl.relPath, subDir)
		}
		subRepo, err := OpenLocal(ctx, repo.GitBin, subDir)
		if err != nil {
			return fmt.Errorf("open submodule %q: %w", gl.relPath, err)
		}
		subRep, verr := InspectCommitChain(subRepo, ck, gl.oid, &expB3, allowShallow, true)
		subRepo.Close()
		if verr != nil {
			return fmt.Errorf("verify submodule %q (%s): %w", gl.relPath, gl.oid.Hex(), verr)
		}
		if subRep.Status == StatusDigestMismatch || subRep.Status == StatusMalformed {
			return fmt.Errorf("submodule %q failed verification (%s): %s", gl.relPath, subRep.Status, subRep.StatusDetail)
		}
		if subRep.Digest == nil || *subRep.Digest != expB3 {
			return fmt.Errorf("submodule %q digest mismatch: superproject asserts %s", gl.relPath, expB3.Hex())
		}
		verified++
	}
	report.Submodules.VerifiedSubmodules = verified
	return nil
}

// FsckSummary summarizes a full-repository verification pass across all refs.
type FsckSummary struct {
	RefsChecked  int64
	CarryingRefs int64
	PlainRefs    int64
	BoundRefs    int64
	ShallowRefs  int64
	Warnings     []string
}

// FsckRepo verifies every ref in repo using a shared VerifySession, enforcing all
// digest-bound refs (<ref>+blake3-<64-hex>) unconditionally and applying missingPolicy
// ("ignore", "warn", "error") to plain/stale/unsupported refs.
func FsckRepo(ctx context.Context, repo *GitRepo, missingPolicy string, allowShallow bool) (*FsckSummary, error) {
	if missingPolicy != "ignore" && missingPolicy != "warn" && missingPolicy != "error" {
		return nil, fmt.Errorf("invalid missing_policy %q (expected ignore, warn, or error)", missingPolicy)
	}
	refs, err := repo.ListRefs(ctx)
	if err != nil {
		return nil, err
	}
	ck := NewContextKeys()
	sess := NewVerifySession(allowShallow)
	summary := &FsckSummary{}

	for _, ref := range refs {
		pin, err := ExtractBlake3PinFromRefname(ref.Refname)
		if err != nil {
			return nil, fmt.Errorf("ref %s: %w", ref.Refname, err)
		}
		commitOID, isCommit, err := PeelToCommit(repo, ref.OID)
		if err != nil {
			return nil, fmt.Errorf("ref %s: %w", ref.Refname, err)
		}
		if !isCommit {
			if pin != nil {
				return nil, fmt.Errorf("ref %s carries a BLAKE3 pin but does not peel to a commit", ref.Refname)
			}
			continue
		}
		summary.RefsChecked++
		if pin != nil {
			summary.BoundRefs++
		}
		rep, err := InspectCommitChainInSession(repo, ck, commitOID, pin, pin != nil, sess)
		if err != nil {
			return nil, fmt.Errorf("ref %s: %w", ref.Refname, err)
		}
		if rep.ShallowBoundaryHit {
			summary.ShallowRefs++
		}
		if rep.Status == StatusMalformed || rep.Status == StatusDigestMismatch {
			return nil, fmt.Errorf("ref %s failed verification (%s): %s", ref.Refname, rep.Status, rep.StatusDetail)
		}
		if rep.Status == StatusVerified {
			summary.CarryingRefs++
			continue
		}
		summary.PlainRefs++
		if strings.HasPrefix(ref.Refname, "refs/") {
			switch missingPolicy {
			case "error":
				return nil, fmt.Errorf("ref %s points to commit %s with status %s (missing_policy=error)", ref.Refname, commitOID.Hex(), rep.Status)
			case "warn":
				summary.Warnings = append(summary.Warnings, fmt.Sprintf("ref %s: commit %s has status %s", ref.Refname, commitOID.Hex(), rep.Status))
			}
		}
	}
	return summary, nil
}
