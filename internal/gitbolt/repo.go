package gitbolt

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	MaxObjectBytes  = 256 * 1024 * 1024 // 256 MiB safety cap on individual objects
	MaxTagPeelDepth = 64
	ObjKindBlob     = "blob"
	ObjKindTree     = "tree"
	ObjKindCommit   = "commit"
	ObjKindTag      = "tag"
)

// StoreError distinguishes missing/unreadable Git object store failures from
// cryptographic or structural verification statuses (SPEC.md §3.1).
type StoreError struct {
	Missing bool
	Message string
}

func (e *StoreError) Error() string { return e.Message }

// ObjectStore abstracts Git object lookup so conformance tests can run in-memory
// against vectors/v1.json while production runs against real Git repositories.
type ObjectStore interface {
	ReadObject(oid OID) (kind string, raw []byte, err error)
	IsShallow(oid OID) bool
	HasShallow() bool
}

// GitRepo provides hardened, streaming access to a local (or ephemerally fetched)
// Git repository using `git cat-file --batch`.
type GitRepo struct {
	GitBin    string
	GitDir    string
	WorkTree  string
	IsBare    bool
	shallow   map[OID]struct{}
	cleanupFn func()

	mu       sync.Mutex
	batchCmd *exec.Cmd
	batchIn  io.WriteCloser
	batchOut *bufio.Reader
}

// IsRemoteURL returns true if repoSpec looks like a remote Git URL rather than a local directory.
func IsRemoteURL(repoSpec string) bool {
	if strings.HasPrefix(repoSpec, "https://") ||
		strings.HasPrefix(repoSpec, "http://") ||
		strings.HasPrefix(repoSpec, "ssh://") ||
		strings.HasPrefix(repoSpec, "git://") ||
		strings.HasPrefix(repoSpec, "file://") {
		return true
	}
	// SCP-style git@host:org/repo.git (no leading slash/dot and colon before slash)
	if !strings.HasPrefix(repoSpec, "/") && !strings.HasPrefix(repoSpec, ".") {
		if colon := strings.IndexByte(repoSpec, ':'); colon > 0 {
			slash := strings.IndexByte(repoSpec, '/')
			if slash < 0 || colon < slash {
				return true
			}
		}
	}
	return false
}

func hardenedGitEnv() []string {
	env := os.Environ()
	env = append(env,
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
	)
	return env
}

func runGitCmd(ctx context.Context, gitBin, dir string, args ...string) ([]byte, []byte, error) {
	if gitBin == "" {
		gitBin = "git"
	}
	cmd := exec.CommandContext(ctx, gitBin, args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = hardenedGitEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

// OpenLocal opens an existing local Git repository (working tree or bare).
func OpenLocal(ctx context.Context, gitBin, dir string) (*GitRepo, error) {
	if gitBin == "" {
		gitBin = "git"
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve repository path %q: %w", dir, err)
	}
	fmtOut, fmtErr, err := runGitCmd(ctx, gitBin, absDir, "rev-parse", "--show-object-format")
	if err != nil {
		return nil, fmt.Errorf("open git repository %q: %s (%w)", absDir, strings.TrimSpace(string(fmtErr)), err)
	}
	if objFmt := strings.TrimSpace(string(fmtOut)); objFmt != "sha1" {
		return nil, fmt.Errorf("git-bolt-blake3-v1 requires a SHA-1 Git repository (got object format %q)", objFmt)
	}
	gdOut, gdErr, err := runGitCmd(ctx, gitBin, absDir, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return nil, fmt.Errorf("locate git-dir for %q: %s (%w)", absDir, strings.TrimSpace(string(gdErr)), err)
	}
	gitDir := strings.TrimSpace(string(gdOut))

	bareOut, _, err := runGitCmd(ctx, gitBin, absDir, "rev-parse", "--is-bare-repository")
	if err != nil {
		return nil, fmt.Errorf("check bare status for %q: %w", absDir, err)
	}
	isBare := strings.TrimSpace(string(bareOut)) == "true"

	var workTree string
	if !isBare {
		wtOut, _, err := runGitCmd(ctx, gitBin, absDir, "rev-parse", "--show-toplevel")
		if err == nil {
			workTree = strings.TrimSpace(string(wtOut))
		}
	}

	shallow, err := loadShallowOIDs(filepath.Join(gitDir, "shallow"))
	if err != nil {
		return nil, err
	}

	return &GitRepo{
		GitBin:   gitBin,
		GitDir:   gitDir,
		WorkTree: workTree,
		IsBare:   isBare,
		shallow:  shallow,
	}, nil
}

// OpenOrFetch opens a local repository directly, or fetches a remote repository
// into a private mode-0700 ephemeral bare repository for verification.
// If ref carries a client-side +blake3-<64-hex> suffix that does not exist as a
// literal ref on the repository (e.g. refs/heads/main+blake3-<64-hex>), baseRef
// is tried as fallback while the caller still enforces the extracted pin unconditionally.
// Always call Close() on the returned GitRepo.
func OpenOrFetch(ctx context.Context, gitBin, repoSpec, ref, baseRef string, allowShallow bool) (*GitRepo, string, error) {
	if gitBin == "" {
		gitBin = "git"
	}
	if strings.HasPrefix(repoSpec, "-") {
		return nil, "", fmt.Errorf("invalid repository specification %q (must not start with '-')", repoSpec)
	}
	if !IsRemoteURL(repoSpec) {
		r, err := OpenLocal(ctx, gitBin, repoSpec)
		if err != nil {
			return nil, "", err
		}
		if baseRef != "" && baseRef != ref {
			if _, revErr := r.RevParse(ctx, ref); revErr != nil {
				return r, baseRef, nil
			}
		}
		return r, ref, nil
	}

	tmpDir, err := os.MkdirTemp("", "tf-gitbolt-*")
	if err != nil {
		return nil, "", fmt.Errorf("create temp dir for remote fetch: %w", err)
	}
	if err := os.Chmod(tmpDir, 0o700); err != nil {
		_ = os.RemoveAll(tmpDir)
		return nil, "", err
	}
	cleanup := func() { _ = os.RemoveAll(tmpDir) }

	if _, stderr, err := runGitCmd(ctx, gitBin, tmpDir, "init", "--bare", "--quiet"); err != nil {
		cleanup()
		return nil, "", fmt.Errorf("init ephemeral bare repo: %s (%w)", strings.TrimSpace(string(stderr)), err)
	}

	tryFetch := func(targetRef string) ([]byte, error) {
		if targetRef == "" || strings.HasPrefix(targetRef, "-") {
			return nil, fmt.Errorf("invalid ref %q", targetRef)
		}
		fetchArgs := []string{"fetch", "--quiet", "--no-tags"}
		if allowShallow {
			fetchArgs = append(fetchArgs, "--depth=1")
		}
		fetchArgs = append(fetchArgs, "--", repoSpec, targetRef)
		_, stderr, err := runGitCmd(ctx, gitBin, tmpDir, fetchArgs...)
		return stderr, err
	}

	// 1. Try literal ref first (e.g. a real digest-bound tag refs/tags/v1.0.0+blake3-<64-hex>).
	stderr, err := tryFetch(ref)
	if err == nil {
		repo, oerr := OpenLocal(ctx, gitBin, tmpDir)
		if oerr != nil {
			cleanup()
			return nil, "", oerr
		}
		repo.cleanupFn = cleanup
		return repo, "FETCH_HEAD", nil
	}

	// 2. If ref carried a client-side +blake3-<64-hex> suffix on a plain remote ref (e.g. refs/heads/main+blake3-...),
	// try fetching baseRef directly!
	if baseRef != "" && baseRef != ref {
		if _, errBase := tryFetch(baseRef); errBase == nil {
			repo, oerr := OpenLocal(ctx, gitBin, tmpDir)
			if oerr != nil {
				cleanup()
				return nil, "", oerr
			}
			repo.cleanupFn = cleanup
			return repo, "FETCH_HEAD", nil
		}
	}

	// 3. Fallback: fetch all heads/tags (for commit SHA or short tag name), always using `--`.
	fallbackArgs := []string{"fetch", "--quiet", "--", repoSpec, "+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*"}
	if _, stderr2, err2 := runGitCmd(ctx, gitBin, tmpDir, fallbackArgs...); err2 != nil {
		cleanup()
		return nil, "", fmt.Errorf("fetch %q ref %q failed: %s / %s", repoSpec, ref, strings.TrimSpace(string(stderr)), strings.TrimSpace(string(stderr2)))
	}
	repo, err := OpenLocal(ctx, gitBin, tmpDir)
	if err != nil {
		cleanup()
		return nil, "", err
	}
	repo.cleanupFn = cleanup
	if baseRef != "" && baseRef != ref {
		if _, revErr := repo.RevParse(ctx, ref); revErr != nil {
			return repo, baseRef, nil
		}
	}
	return repo, ref, nil
}

func loadShallowOIDs(shallowPath string) (map[OID]struct{}, error) {
	out := make(map[OID]struct{})
	data, err := os.ReadFile(shallowPath)
	if err != nil {
		if os.IsNotExist(err) {
			return out, nil
		}
		return nil, fmt.Errorf("read %s: %w", shallowPath, err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		oid, err := ParseOID(line)
		if err != nil {
			return nil, fmt.Errorf("malformed OID in %s: %w", shallowPath, err)
		}
		out[oid] = struct{}{}
	}
	return out, nil
}

func (r *GitRepo) IsShallow(oid OID) bool {
	_, ok := r.shallow[oid]
	return ok
}

func (r *GitRepo) HasShallow() bool {
	return len(r.shallow) > 0
}

// Close shuts down the streaming cat-file process (killing it if it fails to
// exit promptly after stdin EOF) and cleans up any ephemeral clone.
func (r *GitRepo) Close() {
	r.mu.Lock()
	if r.batchIn != nil {
		_ = r.batchIn.Close()
		r.batchIn = nil
	}
	cmd := r.batchCmd
	r.batchCmd = nil
	r.batchOut = nil
	r.mu.Unlock()

	if cmd != nil {
		done := make(chan struct{})
		go func() {
			_ = cmd.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			<-done
		}
	}
	if r.cleanupFn != nil {
		r.cleanupFn()
		r.cleanupFn = nil
	}
}

func (r *GitRepo) ensureBatchLocked() error {
	if r.batchCmd != nil {
		return nil
	}
	cmd := exec.Command(r.GitBin, "--git-dir", r.GitDir, "cat-file", "--batch")
	cmd.Env = hardenedGitEnv()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return &StoreError{Message: fmt.Sprintf("cat-file stdin pipe: %v", err)}
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return &StoreError{Message: fmt.Sprintf("cat-file stdout pipe: %v", err)}
	}
	if err := cmd.Start(); err != nil {
		return &StoreError{Message: fmt.Sprintf("start git cat-file --batch: %v", err)}
	}
	r.batchCmd = cmd
	r.batchIn = stdin
	r.batchOut = bufio.NewReaderSize(stdout, 64*1024)
	return nil
}

// ReadObject reads a raw Git object by exact 20-byte OID via streaming `cat-file --batch`.
func (r *GitRepo) ReadObject(oid OID) (string, []byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if err := r.ensureBatchLocked(); err != nil {
		return "", nil, err
	}
	hexID := oid.Hex()
	if _, err := io.WriteString(r.batchIn, hexID+"\n"); err != nil {
		return "", nil, &StoreError{Message: fmt.Sprintf("write to cat-file for %s: %v", hexID, err)}
	}
	line, err := r.batchOut.ReadString('\n')
	if err != nil {
		return "", nil, &StoreError{Message: fmt.Sprintf("read cat-file header for %s: %v", hexID, err)}
	}
	line = strings.TrimSuffix(line, "\n")
	if strings.HasSuffix(line, " missing") {
		return "", nil, &StoreError{Missing: true, Message: fmt.Sprintf("missing git object %s", hexID)}
	}
	fields := strings.Split(line, " ")
	if len(fields) != 3 || fields[0] != hexID {
		return "", nil, &StoreError{Message: fmt.Sprintf("unexpected cat-file header %q for %s", line, hexID)}
	}
	kind := fields[1]
	size, err := strconv.ParseInt(fields[2], 10, 64)
	if err != nil || size < 0 || size > MaxObjectBytes {
		return "", nil, &StoreError{Message: fmt.Sprintf("invalid object size %q for %s", fields[2], hexID)}
	}
	payload := make([]byte, size)
	if _, err := io.ReadFull(r.batchOut, payload); err != nil {
		return "", nil, &StoreError{Message: fmt.Sprintf("read %d bytes for %s: %v", size, hexID, err)}
	}
	// Consume trailing LF written by cat-file --batch.
	lf, err := r.batchOut.ReadByte()
	if err != nil || lf != '\n' {
		return "", nil, &StoreError{Message: fmt.Sprintf("missing trailing newline after object %s", hexID)}
	}
	return kind, payload, nil
}

// RevParse resolves a revision string in r to a 20-byte OID.
func (r *GitRepo) RevParse(ctx context.Context, rev string) (OID, error) {
	out, stderr, err := runGitCmd(ctx, r.GitBin, "", "--git-dir", r.GitDir, "rev-parse", "--verify", "--end-of-options", rev)
	if err != nil {
		return OID{}, &StoreError{Missing: true, Message: fmt.Sprintf("cannot resolve revision %q: %s", rev, strings.TrimSpace(string(stderr)))}
	}
	return ParseOID(strings.TrimSpace(string(out)))
}

// ListRefs returns all refs in the repository as (fullRefname, oid) pairs.
func (r *GitRepo) ListRefs(ctx context.Context) ([]struct {
	Refname string
	OID     OID
}, error) {
	out, stderr, err := runGitCmd(ctx, r.GitBin, "", "--git-dir", r.GitDir, "for-each-ref", "--format=%(objectname) %(refname)")
	if err != nil {
		return nil, fmt.Errorf("for-each-ref failed: %s (%w)", strings.TrimSpace(string(stderr)), err)
	}
	var refs []struct {
		Refname string
		OID     OID
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		sp := strings.IndexByte(line, ' ')
		if sp <= 0 {
			continue
		}
		oid, err := ParseOID(line[:sp])
		if err != nil {
			continue
		}
		refs = append(refs, struct {
			Refname string
			OID     OID
		}{Refname: line[sp+1:], OID: oid})
	}
	return refs, nil
}

// PeelToCommit peels up to 64 annotated tag layers to reach a commit OID,
// validating each tag's declared target type against the target object's actual type
// and rejecting tag cycles (SPEC.md §3.2).
func PeelToCommit(store ObjectStore, start OID) (OID, bool, error) {
	cur := start
	seen := make(map[OID]struct{})
	for depth := 0; depth <= MaxTagPeelDepth; depth++ {
		if _, dup := seen[cur]; dup {
			return OID{}, false, fmt.Errorf("annotated tag cycle at %s", cur.Hex())
		}
		seen[cur] = struct{}{}
		kind, raw, err := store.ReadObject(cur)
		if err != nil {
			return OID{}, false, err
		}
		if kind == ObjKindCommit {
			return cur, true, nil
		}
		if kind != ObjKindTag {
			return OID{}, false, nil
		}
		if depth == MaxTagPeelDepth {
			return OID{}, false, fmt.Errorf("annotated tag peeling exceeded %d layers", MaxTagPeelDepth)
		}
		targetOID, declaredType, err := parseTagHeader(raw)
		if err != nil {
			return OID{}, false, err
		}
		actualKind, _, err := store.ReadObject(targetOID)
		if err != nil {
			return OID{}, false, err
		}
		if actualKind != declaredType {
			return OID{}, false, fmt.Errorf("annotated tag %s declares type %q for %s, actual type is %q", cur.Hex(), declaredType, targetOID.Hex(), actualKind)
		}
		cur = targetOID
	}
	return OID{}, false, fmt.Errorf("annotated tag peeling exceeded %d layers", MaxTagPeelDepth)
}

func parseTagHeader(raw []byte) (OID, string, error) {
	header, _, _ := splitHeaderBody(raw)
	var (
		hasObj  bool
		objOID  OID
		objType string
	)
	for _, line := range bytes.Split(header, []byte{'\n'}) {
		if bytes.HasPrefix(line, []byte("object ")) {
			oid, err := ParseOID(string(line[len("object "):]))
			if err != nil {
				return OID{}, "", fmt.Errorf("malformed tag object line: %w", err)
			}
			objOID = oid
			hasObj = true
		} else if bytes.HasPrefix(line, []byte("type ")) {
			objType = string(line[len("type "):])
		}
	}
	if !hasObj || objType == "" {
		return OID{}, "", errors.New("malformed annotated tag: missing object or type header")
	}
	return objOID, objType, nil
}

// ReadFileFromCommit extracts a file directly from a verified commit's tree objects
// (never reading from an unverified working tree). Rejects absolute paths, `.`, `..`,
// empty segments, symlinks, and directory targets.
func ReadFileFromCommit(store ObjectStore, commitOID OID, relPath string) ([]byte, string, error) {
	if relPath == "" || strings.HasPrefix(relPath, "/") || strings.Contains(relPath, "\\") {
		return nil, "", fmt.Errorf("invalid repository-relative path %q", relPath)
	}
	segments := strings.Split(relPath, "/")
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." {
			return nil, "", fmt.Errorf("path %q contains forbidden segment %q", relPath, seg)
		}
	}

	kind, raw, err := store.ReadObject(commitOID)
	if err != nil {
		return nil, "", err
	}
	if kind != ObjKindCommit {
		return nil, "", fmt.Errorf("object %s is %s, not commit", commitOID.Hex(), kind)
	}
	pc, err := ParseCommit(raw)
	if err != nil {
		return nil, "", err
	}

	curTree := pc.Tree
	for i, seg := range segments {
		tKind, tRaw, err := store.ReadObject(curTree)
		if err != nil {
			return nil, "", err
		}
		if tKind != ObjKindTree {
			return nil, "", fmt.Errorf("expected tree for %s, got %s", curTree.Hex(), tKind)
		}
		entries, err := ParseTree(tRaw)
		if err != nil {
			return nil, "", err
		}
		var matched *TreeEntry
		for idx := range entries {
			if string(entries[idx].Name) == seg {
				matched = &entries[idx]
				break
			}
		}
		if matched == nil {
			return nil, "", fmt.Errorf("path %q not found in commit %s tree", relPath, commitOID.Hex())
		}
		last := i == len(segments)-1
		if last {
			if matched.IsDir {
				return nil, "", fmt.Errorf("path %q is a directory, not a file", relPath)
			}
			if matched.IsGitlink {
				return nil, "", fmt.Errorf("path %q is a submodule gitlink, not a file", relPath)
			}
			if matched.Mode == "120000" {
				return nil, "", fmt.Errorf("path %q is a symlink (refusing to follow unverified symlink target)", relPath)
			}
			bKind, bRaw, err := store.ReadObject(matched.OID)
			if err != nil {
				return nil, "", err
			}
			if bKind != ObjKindBlob {
				return nil, "", fmt.Errorf("expected blob for %q, got %s", relPath, bKind)
			}
			return bRaw, matched.Mode, nil
		}
		if !matched.IsDir {
			return nil, "", fmt.Errorf("path component %q in %q is not a directory", seg, relPath)
		}
		curTree = matched.OID
	}
	return nil, "", fmt.Errorf("path %q not found", relPath)
}

// UpdateRef writes or creates a Git ref atomically pointing to targetOID.
func (r *GitRepo) UpdateRef(ctx context.Context, fullRef string, targetOID OID) error {
	_, stderr, err := runGitCmd(ctx, r.GitBin, "", "--git-dir", r.GitDir, "update-ref", fullRef, targetOID.Hex())
	if err != nil {
		return fmt.Errorf("git update-ref %s: %s (%w)", fullRef, strings.TrimSpace(string(stderr)), err)
	}
	return nil
}

// DeleteRef removes a Git ref if it exists.
func (r *GitRepo) DeleteRef(ctx context.Context, fullRef string) error {
	_, stderr, err := runGitCmd(ctx, r.GitBin, "", "--git-dir", r.GitDir, "update-ref", "-d", fullRef)
	if err != nil {
		return fmt.Errorf("git update-ref -d %s: %s (%w)", fullRef, strings.TrimSpace(string(stderr)), err)
	}
	return nil
}

// PushRef pushes a single ref to remote.
func (r *GitRepo) PushRef(ctx context.Context, remote, fullRef string) error {
	if strings.HasPrefix(remote, "-") || strings.HasPrefix(fullRef, "-") {
		return fmt.Errorf("invalid push target remote=%q ref=%q", remote, fullRef)
	}
	_, stderr, err := runGitCmd(ctx, r.GitBin, "", "--git-dir", r.GitDir, "push", "--quiet", "--", remote, fullRef+":"+fullRef)
	if err != nil {
		return fmt.Errorf("git push %s %s: %s (%w)", remote, fullRef, strings.TrimSpace(string(stderr)), err)
	}
	return nil
}

// DeleteRemoteRef deletes a single ref on remote.
func (r *GitRepo) DeleteRemoteRef(ctx context.Context, remote, fullRef string) error {
	if strings.HasPrefix(remote, "-") || strings.HasPrefix(fullRef, "-") {
		return fmt.Errorf("invalid push delete target remote=%q ref=%q", remote, fullRef)
	}
	_, stderr, err := runGitCmd(ctx, r.GitBin, "", "--git-dir", r.GitDir, "push", "--quiet", "--", remote, ":"+fullRef)
	if err != nil {
		return fmt.Errorf("git push %s :%s: %s (%w)", remote, fullRef, strings.TrimSpace(string(stderr)), err)
	}
	return nil
}
