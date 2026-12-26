package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const journalName = ".onyx-update-journal.json"

// Controller owns only explicitly declared services; it must not modify
// persistent configuration as a side effect of a binary release. Validation
// runs before the active pointer changes. Activation/health checks run after.
type Controller interface {
	Validate(context.Context, string, []string) error
	Activate(context.Context, string, []string) error
	Health(context.Context, string, []string) error
	Deactivate(context.Context, []string) error
}

// QualifiedController adds pre-switch quiescence and a separate runtime
// readiness gate. Legacy fixture controllers retain the original behavior.
type QualifiedController interface {
	Controller
	Quiesce(context.Context, string, []string) error
	FinalHealth(context.Context, string, []string) error
}
type Event struct {
	Phase string `json:"phase"`
	Path  string `json:"path,omitempty"`
	Bytes int64  `json:"bytes,omitempty"`
}
type Plan struct {
	From          string     `json:"from"`
	To            string     `json:"to"`
	ReleaseID     string     `json:"release_id"`
	Download      []Artifact `json:"download"`
	Reuse         []Artifact `json:"reuse"`
	Remove        []string   `json:"remove"`
	Services      []string   `json:"services"`
	DownloadBytes int64      `json:"download_bytes"`
	NoOp          bool       `json:"noop"`
}
type Engine struct {
	Root       string
	PublicKey  ed25519.PublicKey
	Fetcher    Fetcher
	Controller Controller
	Progress   func(Event)
}
type installed struct {
	id       string
	signed   SignedManifest
	manifest Manifest
}
type transaction struct {
	Previous string   `json:"previous,omitempty"`
	Next     string   `json:"next"`
	Services []string `json:"services"`
	Phase    string   `json:"phase,omitempty"`
}

func (e Engine) emit(phase, path string, n int64) {
	if e.Progress != nil {
		e.Progress(Event{phase, path, n})
	}
}
func (e Engine) rootCheck(create bool) error {
	if e.Root == "" || !filepath.IsAbs(e.Root) || filepath.Clean(e.Root) != e.Root || e.Root == "/" {
		return errors.New("absolute non-root update directory required")
	}
	if create {
		if err := os.MkdirAll(e.Root, 0755); err != nil {
			return err
		}
	}
	fi, err := os.Lstat(e.Root)
	if errors.Is(err, os.ErrNotExist) && !create {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
		return errors.New("update root must be a non-symlink directory, not group/world writable")
	}
	base := filepath.Join(e.Root, "releases")
	if create {
		if err := os.Mkdir(base, 0755); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	fi, err = os.Lstat(base)
	if errors.Is(err, os.ErrNotExist) && !create {
		return nil
	}
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
		return errors.New("unsafe releases directory")
	}
	return nil
}
func (e Engine) dir(id string) string { return filepath.Join(e.Root, "releases", id) }
func (e Engine) currentID() (string, error) {
	target, err := os.Readlink(filepath.Join(e.Root, "current"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(target, "releases/") {
		return "", errors.New("invalid active release link")
	}
	id := strings.TrimPrefix(target, "releases/")
	if !validHash(id) {
		return "", errors.New("invalid active release ID")
	}
	return id, nil
}
func readLimitedFile(name string, max int64) ([]byte, error) {
	fi, err := os.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, errors.New("unsafe or oversized metadata")
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, errors.New("metadata too large")
	}
	return raw, nil
}
func (e Engine) load(id string) (installed, error) {
	var out installed
	if id == "" {
		return out, nil
	}
	if !validHash(id) {
		return out, errors.New("invalid release ID")
	}
	dir := e.dir(id)
	fi, err := os.Lstat(dir)
	if err != nil {
		return out, err
	}
	if !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
		return out, errors.New("unsafe release directory")
	}
	raw, err := readLimitedFile(filepath.Join(dir, manifestFile), maxManifestBytes)
	if err != nil {
		return out, err
	}
	sig, err := readLimitedFile(filepath.Join(dir, signatureFile), ed25519.SignatureSize)
	if err != nil {
		return out, err
	}
	s := SignedManifest{raw, sig}
	m, actual, err := s.Verify(e.PublicKey)
	if err != nil {
		return out, err
	}
	if actual != id {
		return out, errors.New("stored release ID mismatch")
	}
	return installed{id, s, m}, nil
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
}
func verifyFile(ctx context.Context, dir string, a Artifact, requireMode bool) error {
	f, err := openRegular(dir, a.Path)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if fi.Size() != a.Size || (requireMode && fi.Mode().Perm() != os.FileMode(a.Mode)) {
		return errors.New("artifact size or mode mismatch")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(contextReader{ctx, f}, a.Size+1))
	if err != nil {
		return err
	}
	if n != a.Size || hex.EncodeToString(hash.Sum(nil)) != a.SHA256 {
		return errors.New("artifact SHA256 mismatch")
	}
	return nil
}
func (e Engine) verifiedTree(ctx context.Context, id string) (installed, error) {
	s, err := e.load(id)
	if err != nil {
		return s, err
	}
	if id == "" {
		return s, nil
	}
	expected := map[string]bool{manifestFile: true, signatureFile: true}
	expectedDirs := map[string]bool{".": true}
	for _, a := range s.manifest.Files {
		if err := verifyFile(ctx, e.dir(id), a, true); err != nil {
			return s, fmt.Errorf("%s: %w", a.Path, err)
		}
		expected[a.Path] = true
		for d := filepath.Dir(a.Path); d != "."; d = filepath.Dir(d) {
			expectedDirs[d] = true
		}
	}
	err = filepath.WalkDir(e.dir(id), func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(e.dir(id), p)
		if err != nil {
			return err
		}
		if d.IsDir() {
			if !expectedDirs[rel] {
				return fmt.Errorf("unlisted directory %q", rel)
			}
			return nil
		}
		if !d.Type().IsRegular() || !expected[rel] {
			return fmt.Errorf("unlisted or nonregular artifact %q", rel)
		}
		return nil
	})
	return s, err
}

// Current returns the signature-verified installed manifest, without
// performing any network request or mutating state.
func (e Engine) Current() (Manifest, bool, error) {
	if err := e.rootCheck(false); err != nil {
		return Manifest{}, false, err
	}
	id, err := e.currentID()
	if err != nil {
		return Manifest{}, false, err
	}
	s, err := e.load(id)
	return s.manifest, id != "", err
}

func (e Engine) compute(ctx context.Context, current installed, next Manifest, id string) (Plan, error) {
	p := Plan{From: current.manifest.Version, To: next.Version, ReleaseID: id, Download: []Artifact{}, Reuse: []Artifact{}, Remove: []string{}, Services: []string{}}
	if current.id == id {
		if _, err := e.verifiedTree(ctx, id); err != nil {
			return p, fmt.Errorf("active release corrupt: %w", err)
		}
		p.NoOp = true
		return p, nil
	}
	if current.id != "" && next.Sequence <= current.manifest.Sequence {
		return p, errors.New("stale or conflicting release sequence")
	}
	old := map[string]Artifact{}
	for _, a := range current.manifest.Files {
		old[a.Path] = a
	}
	svc := map[string]bool{}
	add := func(s string) {
		if s != "" {
			svc[s] = true
		}
	}
	for _, a := range next.Files {
		prev, exists := old[a.Path]
		delete(old, a.Path)
		unchanged := exists && prev.SHA256 == a.SHA256 && prev.Size == a.Size
		reusable := unchanged && verifyFile(ctx, e.dir(current.id), prev, true) == nil
		if err := ctx.Err(); err != nil {
			return p, err
		}
		if reusable {
			p.Reuse = append(p.Reuse, a)
		} else {
			p.Download = append(p.Download, a)
			p.DownloadBytes += a.Size
		}
		// The native panel reports and authorizes against its signed release
		// identity, not just executable bytes. Even a docs-only release must
		// restart it when the immutable current pointer changes. Reuse its
		// existing bytes; do not download them again or restart any core.
		if current.id != "" && a.Path == "bin/onyx-panel" && (a.Service == "onyx-panel" || a.Service == "onyx-panel.service") {
			add(a.Service)
		}
		if !reusable || prev.Mode != a.Mode || prev.Service != a.Service {
			add(a.Service)
			if exists {
				add(prev.Service)
			}
		}
	}
	for name, a := range old {
		p.Remove = append(p.Remove, name)
		add(a.Service)
	}
	for s := range svc {
		p.Services = append(p.Services, s)
	}
	sort.Strings(p.Services)
	sort.Strings(p.Remove)
	return p, nil
}

// Plan verifies the signature and installed metadata, checks the local hashes
// for reuse, and reports the exact work. It downloads nothing, writes nothing
// and runs no service commands.
func (e Engine) Plan(ctx context.Context, s SignedManifest) (Plan, error) {
	next, id, err := s.Verify(e.PublicKey)
	if err != nil {
		return Plan{}, err
	}
	if err := e.rootCheck(false); err != nil {
		return Plan{}, err
	}
	if _, err := os.Lstat(filepath.Join(e.Root, journalName)); err == nil {
		return Plan{}, errors.New("interrupted update: recovery required")
	} else if !errors.Is(err, os.ErrNotExist) {
		return Plan{}, err
	}
	cur, err := e.currentID()
	if err != nil {
		return Plan{}, err
	}
	inst, err := e.load(cur)
	if err != nil {
		return Plan{}, err
	}
	return e.compute(ctx, inst, next, id)
}

func syncDir(p string) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
func atomicWrite(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(mode); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}
func removeDurable(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(filepath.Dir(path))
}
func (e Engine) setCurrent(id string) error {
	path := filepath.Join(e.Root, "current")
	if id == "" {
		return removeDurable(path)
	}
	if !validHash(id) {
		return errors.New("invalid activated release ID")
	}
	tmp, err := os.MkdirTemp(e.Root, ".switch-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	link := filepath.Join(tmp, "current")
	if err = os.Symlink("releases/"+id, link); err != nil {
		return err
	}
	if err = os.Rename(link, path); err != nil {
		return err
	}
	return syncDir(e.Root)
}

func (e Engine) lock() (*os.File, error) {
	if err := e.rootCheck(true); err != nil {
		return nil, err
	}
	// O_NOFOLLOW prevents a symlink lock file from redirecting writes.
	path := filepath.Join(e.Root, ".onyx-update.lock")
	fd, err := syscall.Open(path, syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_CREAT|syscall.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, errors.New("invalid update lock")
	}
	if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("another update is running")
	}
	return f, nil
}

func copyArtifact(ctx context.Context, stage string, a Artifact, r io.ReadCloser) error {
	defer r.Close()
	target := filepath.Join(stage, filepath.FromSlash(a.Path))
	if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
		return err
	}
	dst, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, os.FileMode(a.Mode))
	if err != nil {
		return err
	}
	defer dst.Close()
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, hash), io.LimitReader(contextReader{ctx, r}, a.Size+1))
	if err != nil {
		return err
	}
	if n != a.Size || hex.EncodeToString(hash.Sum(nil)) != a.SHA256 {
		return fmt.Errorf("integrity check failed for %q", a.Path)
	}
	if err = dst.Chmod(os.FileMode(a.Mode)); err != nil {
		return err
	}
	if err = dst.Sync(); err != nil {
		return err
	}
	return dst.Close()
}
func (e Engine) stage(ctx context.Context, plan Plan, s SignedManifest, cur string) (string, error) {
	dir := e.dir(plan.ReleaseID)
	if _, err := os.Lstat(dir); err == nil {
		// A prior interrupted stage may have completed. Reuse it only if
		// every byte and executable mode is verified again.
		if _, err := e.verifiedTree(ctx, plan.ReleaseID); err != nil {
			return "", err
		}
		return dir, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	tmp, err := os.MkdirTemp(filepath.Join(e.Root, "releases"), ".stage-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmp)
	for _, a := range plan.Reuse {
		f, err := openRegular(e.dir(cur), a.Path)
		if err != nil {
			return "", err
		}
		if err = copyArtifact(ctx, tmp, a, f); err != nil {
			return "", err
		}
		e.emit("reuse", a.Path, a.Size)
	}
	for _, a := range plan.Download {
		if e.Fetcher == nil {
			return "", errors.New("changed artifacts require a fetcher")
		}
		e.emit("download", a.Path, a.Size)
		r, err := e.Fetcher.Open(ctx, a)
		if err != nil {
			return "", fmt.Errorf("fetch %q: %w", a.Path, err)
		}
		if r == nil {
			return "", errors.New("fetcher returned nil reader")
		}
		if err = copyArtifact(ctx, tmp, a, r); err != nil {
			return "", err
		}
		e.emit("verified", a.Path, a.Size)
	}
	if err = atomicWrite(filepath.Join(tmp, manifestFile), s.Manifest, 0644); err != nil {
		return "", err
	}
	if err = atomicWrite(filepath.Join(tmp, signatureFile), s.Signature, 0644); err != nil {
		return "", err
	}
	// Flush nested directory entries bottom-up before atomic publication.
	var dirs []string
	if err = filepath.WalkDir(tmp, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			dirs = append(dirs, p)
		}
		return nil
	}); err != nil {
		return "", err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err = syncDir(dirs[i]); err != nil {
			return "", err
		}
	}
	if err = os.Chmod(tmp, 0755); err != nil {
		return "", err
	}
	if err = os.Rename(tmp, dir); err != nil {
		return "", err
	}
	if err = syncDir(filepath.Dir(dir)); err != nil {
		return "", err
	}
	if _, err = e.verifiedTree(ctx, plan.ReleaseID); err != nil {
		return "", err
	}
	return dir, nil
}
func (e Engine) storeTransaction(t transaction) error {
	raw, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(e.Root, journalName), raw, 0600)
}
func (e Engine) removeTransaction() error { return removeDurable(filepath.Join(e.Root, journalName)) }
func (e Engine) readTransaction() (transaction, bool, error) {
	var t transaction
	raw, err := readLimitedFile(filepath.Join(e.Root, journalName), maxManifestBytes)
	if errors.Is(err, os.ErrNotExist) {
		return t, false, nil
	}
	if err != nil {
		return t, false, err
	}
	if err = decodeStrict(raw, &t); err != nil {
		return t, false, err
	}
	if !validHash(t.Next) || (t.Previous != "" && !validHash(t.Previous)) || t.Next == t.Previous {
		return t, false, errors.New("invalid recovery journal release IDs")
	}
	switch t.Phase {
	case "", "switching", "finalizing", "rollback", "rollback-finalizing":
	default:
		return t, false, errors.New("invalid recovery journal phase")
	}
	seen := map[string]bool{}
	for _, s := range t.Services {
		if !serviceRE.MatchString(s) || seen[s] {
			return t, false, errors.New("invalid journal service")
		}
		seen[s] = true
	}
	return t, true, nil
}

func (e Engine) restore(ctx context.Context, t transaction) error {
	if len(t.Services) > 0 && e.Controller == nil {
		return errors.New("recovery requires service controller")
	}
	if t.Previous != "" {
		if _, err := e.verifiedTree(ctx, t.Previous); err != nil {
			return fmt.Errorf("cannot verify rollback release: %w", err)
		}
	}
	if q, qualified := e.Controller.(QualifiedController); qualified {
		t.Phase = "rollback"
		if err := e.storeTransaction(t); err != nil {
			return err
		}
		if len(t.Services) > 0 {
			cur, err := e.currentID()
			if err != nil {
				return err
			}
			if cur != "" {
				if err = q.Quiesce(ctx, e.dir(cur), t.Services); err != nil {
					return err
				}
			}
		}
	}
	if err := e.setCurrent(t.Previous); err != nil {
		return err
	}
	if len(t.Services) > 0 {
		if t.Previous == "" {
			if err := e.Controller.Deactivate(ctx, t.Services); err != nil {
				return err
			}
		} else {
			if err := e.Controller.Activate(ctx, e.dir(t.Previous), t.Services); err != nil {
				return err
			}
			if err := e.Controller.Health(ctx, e.dir(t.Previous), t.Services); err != nil {
				return err
			}
			if q, ok := e.Controller.(QualifiedController); ok {
				t.Phase = "rollback-finalizing"
				if err := e.storeTransaction(t); err != nil {
					return err
				}
				if err := q.FinalHealth(ctx, e.dir(t.Previous), t.Services); err != nil {
					return err
				}
			}
		}
	}
	return e.removeTransaction()
}

// Recover rolls an unfinished activation back to its verified previous
// release, including a crash between pointer swap and health-check commit.
func (e Engine) Recover(ctx context.Context) error {
	l, err := e.lock()
	if err != nil {
		return err
	}
	defer l.Close()
	return e.recoverLocked(ctx)
}
func (e Engine) recoverLocked(ctx context.Context) error {
	t, ok, err := e.readTransaction()
	if err != nil || !ok {
		return err
	}
	cur, err := e.currentID()
	if err != nil {
		return err
	}
	if cur != t.Next && cur != t.Previous {
		return errors.New("active release not covered by recovery journal")
	}
	// If power was lost after rollback set the pointer, services may still
	// run the failed release. Always restore/restart them for both states.
	e.emit("recover", "", 0)
	return e.restore(ctx, t)
}

// Prepare verifies and stages an immutable release without changing the
// current pointer or invoking activation/health/deactivation. An unfinished
// activation must be explicitly recovered before staging. Controller.Validate
// must be side-effect-free with respect to live services.
func (e Engine) Prepare(ctx context.Context, s SignedManifest) (Plan, error) {
	next, id, err := s.Verify(e.PublicKey)
	if err != nil {
		return Plan{}, err
	}
	l, err := e.lock()
	if err != nil {
		return Plan{}, err
	}
	defer l.Close()
	if _, pending, err := e.readTransaction(); err != nil {
		return Plan{}, err
	} else if pending {
		return Plan{}, errors.New("interrupted update: recovery required before staging")
	}
	cur, err := e.currentID()
	if err != nil {
		return Plan{}, err
	}
	inst, err := e.load(cur)
	if err != nil {
		return Plan{}, err
	}
	p, err := e.compute(ctx, inst, next, id)
	if err != nil || p.NoOp {
		return p, err
	}
	if cur != "" {
		if _, err = e.verifiedTree(ctx, cur); err != nil {
			return p, fmt.Errorf("active release must be repaired before staging: %w", err)
		}
	}
	staged, err := e.stage(ctx, p, s, cur)
	if err != nil {
		return p, err
	}
	if e.Controller != nil {
		if err = e.Controller.Validate(ctx, staged, p.Services); err != nil {
			return p, fmt.Errorf("staged release preflight failed: %w", err)
		}
	}
	if err = ctx.Err(); err != nil {
		return p, err
	}
	e.emit("prepared", "", 0)
	return p, nil
}

func (e Engine) Apply(ctx context.Context, s SignedManifest) (Plan, error) {
	next, id, err := s.Verify(e.PublicKey)
	if err != nil {
		return Plan{}, err
	}
	l, err := e.lock()
	if err != nil {
		return Plan{}, err
	}
	defer l.Close()
	if err = e.recoverLocked(ctx); err != nil {
		return Plan{}, err
	}
	cur, err := e.currentID()
	if err != nil {
		return Plan{}, err
	}
	inst, err := e.load(cur)
	if err != nil {
		return Plan{}, err
	}
	p, err := e.compute(ctx, inst, next, id)
	if err != nil || p.NoOp {
		return p, err
	}
	if len(p.Services) > 0 && e.Controller == nil {
		return p, errors.New("changed services require a controller")
	}
	// Rollback is only meaningful with a verified previous release. Never
	// switch away from a damaged installation without explicit repair.
	if cur != "" {
		if _, err := e.verifiedTree(ctx, cur); err != nil {
			return p, fmt.Errorf("active release must be repaired before update: %w", err)
		}
	}
	staged, err := e.stage(ctx, p, s, cur)
	if err != nil {
		return p, err
	}
	if e.Controller != nil {
		if err = e.Controller.Validate(ctx, staged, p.Services); err != nil {
			return p, fmt.Errorf("preflight failed: %w", err)
		}
	}
	if err = ctx.Err(); err != nil {
		return p, err
	}
	t := transaction{Previous: cur, Next: id, Services: p.Services, Phase: "switching"}
	if err = e.storeTransaction(t); err != nil {
		return p, err
	}
	fail := func(cause error) (Plan, error) {
		// Rollback must still run after the request context was cancelled.
		rctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		e.emit("rollback", "", 0)
		if er := e.restore(rctx, t); er != nil {
			return p, fmt.Errorf("activation failed: %v; rollback pending: %w", cause, er)
		}
		return p, fmt.Errorf("activation failed, previous release restored: %w", cause)
	}
	if q, ok := e.Controller.(QualifiedController); ok && len(p.Services) > 0 {
		if cur == "" {
			return fail(errors.New("qualified updates require previous release"))
		}
		if err = q.Quiesce(ctx, e.dir(cur), p.Services); err != nil {
			return fail(err)
		}
	}
	e.emit("activate", "", 0)
	if err = e.setCurrent(id); err != nil {
		return fail(err)
	}
	if len(p.Services) > 0 {
		if err = e.Controller.Activate(ctx, staged, p.Services); err != nil {
			return fail(err)
		}
		if err = e.Controller.Health(ctx, staged, p.Services); err != nil {
			return fail(err)
		}
		if q, ok := e.Controller.(QualifiedController); ok {
			t.Phase = "finalizing"
			if err = e.storeTransaction(t); err != nil {
				return fail(err)
			}
			if err = q.FinalHealth(ctx, staged, p.Services); err != nil {
				return fail(err)
			}
		}
	}
	if err = ctx.Err(); err != nil {
		return fail(err)
	}
	if err = e.removeTransaction(); err != nil {
		return fail(err)
	}
	e.emit("committed", "", 0)
	return p, nil
}

// EqualSigned is useful for offline release verification tools.
func EqualSigned(a, b SignedManifest) bool {
	return bytes.Equal(a.Manifest, b.Manifest) && bytes.Equal(a.Signature, b.Signature)
}
