package gitbolt

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/servil-software-factory/terraform-provider-gitbolt/internal/blake3"
)

const MaxTreeDepth = 4096

// ContextKeys caches the three derived domain-separation keys for git-bolt-blake3-v1.
type ContextKeys struct {
	fileKey   [8]uint32
	dirKey    [8]uint32
	commitKey [8]uint32
}

// NewContextKeys derives the three normative context keys once.
func NewContextKeys() *ContextKeys {
	return &ContextKeys{
		fileKey:   blake3.DeriveContextKey(CtxFile),
		dirKey:    blake3.DeriveContextKey(CtxDir),
		commitKey: blake3.DeriveContextKey(CtxCommit),
	}
}

func (c *ContextKeys) HashBlob(raw []byte) Digest {
	return Digest(blake3.DeriveKeyWithContextKey(c.fileKey, raw))
}

func (c *ContextKeys) HashTree(canon []byte) Digest {
	return Digest(blake3.DeriveKeyWithContextKey(c.dirKey, canon))
}

func (c *ContextKeys) HashCommit(canon []byte) Digest {
	return Digest(blake3.DeriveKeyWithContextKey(c.commitKey, canon))
}

// TreeEntry is one parsed entry from a stock Git tree object.
type TreeEntry struct {
	Mode      string // normalized octal without leading zeros (e.g. "40000", "100644")
	Name      []byte
	OID       OID
	IsDir     bool
	IsGitlink bool
}

// gitTreeSortLess implements Git's raw byte tree sort order where directories
// (mode 40000) compare as if suffixed with '/'.
func gitTreeSortCompare(aName []byte, aIsDir bool, bName []byte, bIsDir bool) int {
	minLen := len(aName)
	if len(bName) < minLen {
		minLen = len(bName)
	}
	for i := 0; i < minLen; i++ {
		if aName[i] != bName[i] {
			if aName[i] < bName[i] {
				return -1
			}
			return 1
		}
	}
	var aNext, bNext int
	if len(aName) > minLen {
		aNext = int(aName[minLen])
	} else if aIsDir {
		aNext = '/'
	} else {
		aNext = -1
	}
	if len(bName) > minLen {
		bNext = int(bName[minLen])
	} else if bIsDir {
		bNext = '/'
	} else {
		bNext = -1
	}
	if aNext < bNext {
		return -1
	}
	if aNext > bNext {
		return 1
	}
	return 0
}

// ParseTree parses and strictly validates a raw Git tree object per SPEC.md §2.2.
func ParseTree(raw []byte) ([]TreeEntry, error) {
	var entries []TreeEntry
	seenNames := make(map[string]struct{})
	pos := 0
	for pos < len(raw) {
		sp := bytes.IndexByte(raw[pos:], ' ')
		if sp <= 0 {
			return nil, errors.New("malformed tree entry: missing or empty mode")
		}
		modeRaw := raw[pos : pos+sp]
		for _, b := range modeRaw {
			if b < '0' || b > '7' {
				return nil, fmt.Errorf("malformed tree entry: non-octal mode %q", string(modeRaw))
			}
		}
		modeVal, err := strconv.ParseUint(string(modeRaw), 8, 32)
		if err != nil {
			return nil, fmt.Errorf("malformed tree entry: invalid 32-bit octal mode %q: %w", string(modeRaw), err)
		}
		modeNorm := strconv.FormatUint(modeVal, 8)
		pos += sp + 1

		nul := bytes.IndexByte(raw[pos:], 0)
		if nul < 0 {
			return nil, errors.New("malformed tree entry: missing NUL after name")
		}
		name := raw[pos : pos+nul]
		if len(name) == 0 || bytes.Equal(name, []byte(".")) || bytes.Equal(name, []byte("..")) {
			return nil, fmt.Errorf("malformed tree entry: invalid name %q", string(name))
		}
		if bytes.IndexByte(name, '/') >= 0 || bytes.IndexByte(name, 0) >= 0 {
			return nil, fmt.Errorf("malformed tree entry: forbidden path separator in name %q", string(name))
		}
		pos += nul + 1
		if pos+20 > len(raw) {
			return nil, errors.New("malformed tree entry: truncated 20-byte OID")
		}
		var oid OID
		copy(oid[:], raw[pos:pos+20])
		pos += 20

		isDir := modeNorm == "40000"
		isGitlink := modeNorm == "160000"

		nameKey := string(name)
		if _, dup := seenNames[nameKey]; dup {
			return nil, fmt.Errorf("malformed tree: duplicate entry name %q", nameKey)
		}
		seenNames[nameKey] = struct{}{}

		if len(entries) > 0 {
			prev := entries[len(entries)-1]
			if gitTreeSortCompare(prev.Name, prev.IsDir, name, isDir) >= 0 {
				return nil, fmt.Errorf("malformed tree: entries out of Git sort order (%q >= %q)", string(prev.Name), string(name))
			}
		}

		nameCopy := append([]byte(nil), name...)
		entries = append(entries, TreeEntry{
			Mode:      modeNorm,
			Name:      nameCopy,
			OID:       oid,
			IsDir:     isDir,
			IsGitlink: isGitlink,
		})
	}
	return entries, nil
}

// CommitmentKind enumerates SPEC.md §3.1 commit commitment states.
type CommitmentKind string

const (
	StatusVerified       CommitmentKind = "verified"
	StatusAbsent         CommitmentKind = "absent"
	StatusStale          CommitmentKind = "stale"
	StatusUnsupported    CommitmentKind = "unsupported"
	StatusMalformed      CommitmentKind = "malformed"
	StatusDigestMismatch CommitmentKind = "digest_mismatch"
)

// CommitClassKind classifies raw parsed commit bolt-* headers before digest verification.
type CommitClassKind int

const (
	ClassPlain CommitClassKind = iota
	ClassCarrying
	ClassStale
	ClassUnsupported
)

// ParsedCommit holds the parsed fields of a raw Git commit object.
type ParsedCommit struct {
	Raw               []byte
	Tree              OID
	Parents           []OID
	Class             CommitClassKind
	ExpectedTree      Digest
	ExpectedParents   []Digest
	Gitlinks          map[OID]Digest
	UnknownAlgorithms []string
}

func splitHeaderBody(raw []byte) (header []byte, body []byte, hasBody bool) {
	idx := bytes.Index(raw, []byte("\n\n"))
	if idx < 0 {
		return raw, nil, false
	}
	return raw[:idx], raw[idx+2:], true
}

func isValidAlgoToken(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

// ScanUnknownBoltAlgorithms extracts sorted unique unrecognized bolt-* algorithm tokens
// directly from raw commit headers (even if parse fails).
func ScanUnknownBoltAlgorithms(raw []byte) []string {
	header, _, _ := splitHeaderBody(raw)
	seen := make(map[string]struct{})
	for _, line := range bytes.Split(header, []byte{'\n'}) {
		if len(line) == 0 || line[0] == ' ' {
			continue
		}
		var rest []byte
		switch {
		case bytes.HasPrefix(line, []byte("bolt-tree ")):
			rest = line[len("bolt-tree "):]
		case bytes.HasPrefix(line, []byte("bolt-parent ")):
			rest = line[len("bolt-parent "):]
		case bytes.HasPrefix(line, []byte("bolt-gitlink ")):
			rest = line[len("bolt-gitlink "):]
		default:
			continue
		}
		tok := rest
		if sp := bytes.IndexByte(rest, ' '); sp >= 0 {
			tok = rest[:sp]
		}
		if isValidAlgoToken(tok) && string(tok) != HeaderAlgoToken {
			seen[string(tok)] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ParseCommit parses a raw Git commit object and classifies its bolt-* headers
// strictly per SPEC.md §3.1.
func ParseCommit(raw []byte) (*ParsedCommit, error) {
	header, _, _ := splitHeaderBody(raw)
	lines := bytes.Split(header, []byte{'\n'})

	var (
		hasTree       bool
		treeOID       OID
		parents       []OID
		hasBoltTree   bool
		boltTreeOID   OID
		boltTreeDig   Digest
		boltParents   []Digest
		gitlinks      = make(map[OID]Digest)
		unknownSet    = make(map[string]struct{})
		skipCont      bool
		lastWasBoltB3 bool
	)

	for _, line := range lines {
		if bytes.HasPrefix(line, []byte{' '}) {
			if lastWasBoltB3 {
				return nil, errors.New("malformed bolt header: unexpected continuation line on blake3 header")
			}
			if skipCont {
				continue
			}
			continue
		}
		skipCont = false
		lastWasBoltB3 = false

		switch {
		case bytes.HasPrefix(line, []byte("tree ")):
			if hasTree {
				return nil, errors.New("malformed commit: duplicate tree header")
			}
			oid, err := ParseOID(string(line[len("tree "):]))
			if err != nil {
				return nil, fmt.Errorf("malformed commit tree header: %w", err)
			}
			treeOID = oid
			hasTree = true

		case bytes.HasPrefix(line, []byte("parent ")):
			oid, err := ParseOID(string(line[len("parent "):]))
			if err != nil {
				return nil, fmt.Errorf("malformed commit parent header: %w", err)
			}
			parents = append(parents, oid)

		case bytes.HasPrefix(line, []byte("bolt-tree ")):
			rest := line[len("bolt-tree "):]
			sp := bytes.IndexByte(rest, ' ')
			if sp <= 0 {
				return nil, errors.New("malformed bolt-tree header: missing algorithm token")
			}
			algo := rest[:sp]
			if !isValidAlgoToken(algo) {
				return nil, errors.New("malformed bolt-tree header: invalid algorithm token")
			}
			if string(algo) != HeaderAlgoToken {
				unknownSet[string(algo)] = struct{}{}
				skipCont = true
				continue
			}
			lastWasBoltB3 = true
			if hasBoltTree {
				return nil, errors.New("malformed commit: duplicate bolt-tree blake3 header")
			}
			payload := string(rest[sp+1:])
			parts := strings.Split(payload, " ")
			if len(parts) != 2 {
				return nil, fmt.Errorf("malformed bolt-tree blake3 header: expected <sha1> <blake3>, got %d fields", len(parts))
			}
			tOID, err := ParseOID(parts[0])
			if err != nil {
				return nil, fmt.Errorf("malformed bolt-tree tree SHA-1: %w", err)
			}
			tDig, err := ParseDigest(parts[1])
			if err != nil {
				return nil, fmt.Errorf("malformed bolt-tree BLAKE3 digest: %w", err)
			}
			hasBoltTree = true
			boltTreeOID = tOID
			boltTreeDig = tDig

		case bytes.HasPrefix(line, []byte("bolt-parent ")):
			rest := line[len("bolt-parent "):]
			sp := bytes.IndexByte(rest, ' ')
			if sp <= 0 {
				return nil, errors.New("malformed bolt-parent header: missing algorithm token")
			}
			algo := rest[:sp]
			if !isValidAlgoToken(algo) {
				return nil, errors.New("malformed bolt-parent header: invalid algorithm token")
			}
			if string(algo) != HeaderAlgoToken {
				unknownSet[string(algo)] = struct{}{}
				skipCont = true
				continue
			}
			lastWasBoltB3 = true
			pDig, err := ParseDigest(string(rest[sp+1:]))
			if err != nil {
				return nil, fmt.Errorf("malformed bolt-parent BLAKE3 digest: %w", err)
			}
			boltParents = append(boltParents, pDig)

		case bytes.HasPrefix(line, []byte("bolt-gitlink ")):
			rest := line[len("bolt-gitlink "):]
			sp := bytes.IndexByte(rest, ' ')
			if sp <= 0 {
				return nil, errors.New("malformed bolt-gitlink header: missing algorithm token")
			}
			algo := rest[:sp]
			if !isValidAlgoToken(algo) {
				return nil, errors.New("malformed bolt-gitlink header: invalid algorithm token")
			}
			if string(algo) != HeaderAlgoToken {
				unknownSet[string(algo)] = struct{}{}
				skipCont = true
				continue
			}
			lastWasBoltB3 = true
			parts := strings.Split(string(rest[sp+1:]), " ")
			if len(parts) != 2 {
				return nil, fmt.Errorf("malformed bolt-gitlink blake3 header: expected <sha1> <blake3>, got %d fields", len(parts))
			}
			subOID, err := ParseOID(parts[0])
			if err != nil {
				return nil, fmt.Errorf("malformed bolt-gitlink submodule SHA-1: %w", err)
			}
			subDig, err := ParseDigest(parts[1])
			if err != nil {
				return nil, fmt.Errorf("malformed bolt-gitlink submodule BLAKE3 digest: %w", err)
			}
			if prev, exists := gitlinks[subOID]; exists && prev != subDig {
				return nil, fmt.Errorf("malformed commit: conflicting duplicate bolt-gitlink for %s", subOID.Hex())
			}
			gitlinks[subOID] = subDig
		}
	}

	if !hasTree {
		return nil, errors.New("malformed commit: missing tree header")
	}

	unknowns := make([]string, 0, len(unknownSet))
	for k := range unknownSet {
		unknowns = append(unknowns, k)
	}
	sort.Strings(unknowns)

	pc := &ParsedCommit{
		Raw:               raw,
		Tree:              treeOID,
		Parents:           parents,
		UnknownAlgorithms: unknowns,
	}

	if !hasBoltTree {
		if len(boltParents) > 0 || len(gitlinks) > 0 {
			return nil, errors.New("malformed commit: bolt-parent or bolt-gitlink header present without bolt-tree")
		}
		if len(unknowns) > 0 {
			pc.Class = ClassUnsupported
		} else {
			pc.Class = ClassPlain
		}
		return pc, nil
	}

	if len(boltParents) != len(parents) {
		return nil, fmt.Errorf("malformed commit: %d bolt-parent header(s) for %d parent(s)", len(boltParents), len(parents))
	}

	if boltTreeOID != treeOID {
		pc.Class = ClassStale
		return pc, nil
	}

	pc.Class = ClassCarrying
	pc.ExpectedTree = boltTreeDig
	pc.ExpectedParents = boltParents
	pc.Gitlinks = gitlinks
	return pc, nil
}

var strippedCommitHeaderPrefixes = [][]byte{
	[]byte("tree "),
	[]byte("parent "),
	[]byte("bolt-tree "),
	[]byte("bolt-parent "),
	[]byte("bolt-gitlink "),
	[]byte("signet-tree "),
	[]byte("signet-parent "),
	[]byte("gpgsig "),
	[]byte("gpgsig-sha256 "),
}

func isStrippedCommitHeader(line []byte) bool {
	for _, p := range strippedCommitHeaderPrefixes {
		if bytes.HasPrefix(line, p) {
			return true
		}
	}
	return false
}

// BuildCanonicalCommit constructs the normative CanonicalCommit bytes per SPEC.md §2.3.
func BuildCanonicalCommit(treeDigest Digest, parentDigests []Digest, rawCommit []byte) []byte {
	header, body, hasBody := splitHeaderBody(rawCommit)
	var out bytes.Buffer
	out.Grow(len(rawCommit) + 128)

	out.WriteString("tree ")
	out.WriteString(treeDigest.Hex())
	out.WriteByte('\n')
	for _, pd := range parentDigests {
		out.WriteString("parent ")
		out.WriteString(pd.Hex())
		out.WriteByte('\n')
	}

	skipCont := false
	for _, line := range bytes.Split(header, []byte{'\n'}) {
		if bytes.HasPrefix(line, []byte{' '}) {
			if skipCont {
				continue
			}
			out.Write(line)
			out.WriteByte('\n')
			continue
		}
		if isStrippedCommitHeader(line) {
			skipCont = true
			continue
		}
		skipCont = false
		if len(line) == 0 && len(header) == 0 {
			continue
		}
		out.Write(line)
		out.WriteByte('\n')
	}

	if hasBody {
		out.WriteByte('\n')
		out.Write(body)
	} else {
		b := out.Bytes()
		if len(b) > 0 && b[len(b)-1] == '\n' {
			return b[:len(b)-1]
		}
	}
	return out.Bytes()
}
