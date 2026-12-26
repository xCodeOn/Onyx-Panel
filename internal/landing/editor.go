package landing

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type Config struct {
	StateDir, PublicDir string
	// Public files are 0640 by default. Production must pass the relay's actual
	// group ID (resolved by the installer/admin), never an HTTP parameter.
	PublicGID *int
	// Activate must reload the actual service and validate page plus assets.
	// It is also called for the previous publication during rollback.
	Activate func(context.Context, Publication) error
	// VerifyPublicHeaders probes the actual public HTTP response at the trusted
	// configured origin (not HTML meta tags or Report-Only). Mandatory before
	// publication and after activation. It must not be a fabricated header.
	VerifyPublicHeaders func(context.Context) (http.Header, error)
}
type Editor struct{ config Config }

func canonicalPath(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	absolute = filepath.Clean(absolute)
	if resolved, err := filepath.EvalSymlinks(absolute); err == nil {
		return resolved, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	parent := filepath.Dir(absolute)
	if parent == absolute {
		return "", os.ErrNotExist
	}
	resolved, err := canonicalPath(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(resolved, filepath.Base(absolute)), nil
}
func New(c Config) (*Editor, error) {
	if c.StateDir == "" || c.PublicDir == "" {
		return nil, errors.New("state and public paths required")
	}
	state, e := canonicalPath(c.StateDir)
	if e != nil {
		return nil, e
	}
	pub, e := canonicalPath(c.PublicDir)
	if e != nil {
		return nil, e
	}
	if state == string(os.PathSeparator) || pub == string(os.PathSeparator) || state == pub || strings.HasPrefix(state, pub+string(os.PathSeparator)) || strings.HasPrefix(pub, state+string(os.PathSeparator)) {
		return nil, errors.New("private state and public root must be separate")
	}
	c.StateDir, c.PublicDir = state, pub
	return &Editor{c}, nil
}
func LegacyConfig() Config {
	return Config{StateDir: "/var/lib/onyx-panel", PublicDir: "/srv/tproxy-site"}
}
func (e *Editor) state(name string) string   { return filepath.Join(e.config.StateDir, name) }
func (e *Editor) public(name string) string  { return filepath.Join(e.config.PublicDir, name) }
func (e *Editor) lock(fn func() error) error { return store.WithLock(e.state("landing.lock"), fn) }

const maxFileBytes = 8 * MaxHTMLBytes

type snapshot struct {
	Exists bool   `json:"exists"`
	Body   []byte `json:"body"`
}
type journal struct {
	Version      int      `json:"version"`
	Index        snapshot `json:"index"`
	Source       snapshot `json:"source"`
	Draft        snapshot `json:"draft"`
	RestoreDraft bool     `json:"restore_draft"`
}

func read(path string) (snapshot, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return snapshot{}, nil
	}
	if err != nil {
		return snapshot{}, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return snapshot{}, err
	}
	if !info.Mode().IsRegular() || info.Size() > maxFileBytes {
		return snapshot{}, errors.New("invalid or oversized landing file")
	}
	b, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return snapshot{}, err
	}
	if len(b) > maxFileBytes {
		return snapshot{}, errors.New("oversized landing file")
	}
	return snapshot{true, b}, nil
}
func syncDir(path string) error {
	d, e := os.Open(path)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func checkTarget(path string) error {
	info, e := os.Lstat(path)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	if !info.Mode().IsRegular() {
		return errors.New("refusing non-regular landing path")
	}
	return nil
}
func write(path string, body []byte, mode os.FileMode, gid *int, dirMode os.FileMode) error {
	dir := filepath.Dir(path)
	if e := os.MkdirAll(dir, dirMode); e != nil {
		return e
	}
	if e := checkTarget(path); e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".onyx-landing-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if gid != nil {
		if e = f.Chown(-1, *gid); e != nil {
			return e
		}
	}
	if e = f.Chmod(mode); e != nil {
		return e
	}
	if _, e = f.Write(body); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	return syncDir(dir)
}
func del(path string) error {
	if e := checkTarget(path); e != nil {
		return e
	}
	e := os.Remove(path)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	return syncDir(filepath.Dir(path))
}
func (e *Editor) writePrivate(name string, body []byte) error {
	return write(e.state(name), body, 0600, nil, 0700)
}
func (e *Editor) writePublic(name string, body []byte) error {
	// Generated/service names only: never concatenate an author-controlled URL.
	if name != "index.html" && !generatedRE.MatchString(name) {
		return errors.New("invalid public asset name")
	}
	return write(e.public(name), body, 0640, e.config.PublicGID, 0750)
}
func (e *Editor) restoreSnapshot(name string, value snapshot, isPublic bool) error {
	path := e.state(name)
	if isPublic {
		path = e.public(name)
	}
	if !value.Exists {
		return del(path)
	}
	if isPublic {
		return e.writePublic(name, value.Body)
	}
	return e.writePrivate(name, value.Body)
}

// Read returns original private author source or an older published page with
// known legacy CSS/JS rehydrated; missing index is not silently replaced.
func (e *Editor) Read() (string, error) {
	var source string
	err := e.lock(func() error {
		if pending, err := e.pending(); err != nil {
			return err
		} else if pending {
			return errors.New("landing rollback pending; recover before reading")
		}
		s, err := read(e.state("site-source.html"))
		if err != nil {
			return err
		}
		if s.Exists {
			source = string(s.Body)
			return nil
		}
		idx, err := read(e.public("index.html"))
		if err != nil {
			return err
		}
		if !idx.Exists {
			return os.ErrNotExist
		}
		source = string(idx.Body)
		p, err := e.fromIndex(idx)
		if err != nil {
			return err
		}
		source = HydrateLegacy(source, p.CSS, p.JS)
		return nil
	})
	return source, err
}
func (e *Editor) Draft() (string, bool, error) {
	var s snapshot
	err := e.lock(func() error { var err error; s, err = read(e.state("site-draft.html")); return err })
	return string(s.Body), s.Exists, err
}
func (e *Editor) SaveDraft(source string) error {
	if err := ValidateHTML(source); err != nil {
		return err
	}
	return e.lock(func() error { return e.writePrivate("site-draft.html", []byte(source)) })
}
func (e *Editor) ClearDraft() error {
	return e.lock(func() error { return del(e.state("site-draft.html")) })
}
func (e *Editor) fromIndex(idx snapshot) (Publication, error) {
	p := Publication{Exists: idx.Exists, HTML: string(idx.Body)}
	if !idx.Exists {
		return p, nil
	}
	p.CSSName = reference(cssRefRE, p.HTML)
	p.JSName = reference(jsRefRE, p.HTML)
	// Old author pages without references may still have the legacy CSS/JS
	// siblings. Hydrate only actual exact references, not arbitrary paths.
	if p.CSSName != "" {
		s, err := read(e.public(p.CSSName))
		if err != nil {
			return p, err
		}
		if s.Exists {
			p.CSS = string(s.Body)
		}
	}
	if p.JSName != "" {
		s, err := read(e.public(p.JSName))
		if err != nil {
			return p, err
		}
		if s.Exists {
			p.JS = string(s.Body)
		}
	}
	return p, nil
}
func (e *Editor) pending() (bool, error) {
	s, err := read(e.state("landing-journal.json"))
	return s.Exists, err
}

// ValidatePublicHeaders requires the enforced shared-origin sandbox policy.
// Report-Only or a meta tag is insufficient; an allow-same-origin sandbox is
// unsafe because authored script could reach a same-origin admin window.
func ValidatePublicHeaders(h http.Header) error {
	for _, value := range h.Values("Content-Security-Policy") {
		if strings.TrimSuffix(strings.TrimSpace(value), ";") == PublicCSP {
			return nil
		}
	}
	return errors.New("public landing sandbox CSP not verified")
}
func (e *Editor) verifyPublicHeaders(ctx context.Context) error {
	if e.config.VerifyPublicHeaders == nil {
		return errors.New("public landing header verification not configured")
	}
	h, err := e.config.VerifyPublicHeaders(ctx)
	if err != nil {
		return errors.New("public landing header probe failed")
	}
	return ValidatePublicHeaders(h)
}
func (e *Editor) activation(ctx context.Context, p Publication) error {
	if e.config.Activate == nil {
		return errors.New("public service activation/validation not configured")
	}
	if err := e.config.Activate(ctx, p); err != nil {
		return err
	}
	if p.Exists {
		return e.verifyPublicHeaders(ctx)
	}
	return nil
}
func (e *Editor) restore(ctx context.Context, j journal) error {
	if err := e.restoreSnapshot("index.html", j.Index, true); err != nil {
		return err
	}
	if err := e.restoreSnapshot("site-source.html", j.Source, false); err != nil {
		return err
	}
	if j.RestoreDraft {
		if err := e.restoreSnapshot("site-draft.html", j.Draft, false); err != nil {
			return err
		}
	}
	p, err := e.fromIndex(j.Index)
	if err != nil {
		return err
	}
	// A canceled request must not prevent restoring the previous service.
	rollbackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 45*time.Second)
	defer cancel()
	if err = e.activation(rollbackCtx, p); err != nil {
		return err
	}
	return del(e.state("landing-journal.json"))
}
func (e *Editor) recoverLocked(ctx context.Context) error {
	s, err := read(e.state("landing-journal.json"))
	if err != nil || !s.Exists {
		return err
	}
	var j journal
	if err = json.Unmarshal(s.Body, &j); err != nil {
		return fmt.Errorf("invalid landing rollback journal: %w", err)
	}
	if j.Version != 1 || (!j.Index.Exists && len(j.Index.Body) != 0) || (!j.Source.Exists && len(j.Source.Body) != 0) || (!j.Draft.Exists && len(j.Draft.Body) != 0) {
		return errors.New("invalid landing rollback journal")
	}
	return e.restore(ctx, j)
}
func (e *Editor) Recover(ctx context.Context) error {
	return e.lock(func() error { return e.recoverLocked(ctx) })
}

// immutable refuses replacement when a generated filename exists with
// different bytes, including a hash collision. Reusing exact bytes is safe.
func (e *Editor) immutable(name, body string) error {
	if name == "" || body == "" {
		return nil
	}
	if !generatedRE.MatchString(name) {
		return errors.New("invalid generated asset")
	}
	old, err := read(e.public(name))
	if err != nil {
		return err
	}
	if old.Exists {
		if string(old.Body) != body {
			return errors.New("immutable landing asset mismatch")
		}
		return nil
	}
	return e.writePublic(name, []byte(body))
}
func (e *Editor) prune(current Publication, previous snapshot) {
	protect := map[string]bool{current.CSSName: true, current.JSName: true}
	for _, re := range []*regexp.Regexp{cssRefRE, jsRefRE} {
		for _, m := range re.FindAllStringSubmatch(string(previous.Body), -1) {
			protect[m[1]] = true
		}
	}
	entries, err := os.ReadDir(e.config.PublicDir)
	if err != nil {
		return
	}
	type gen struct {
		name string
		time time.Time
	}
	assets := []gen{}
	for _, ent := range entries {
		if !generatedRE.MatchString(ent.Name()) || ent.Type()&os.ModeSymlink != 0 {
			continue
		}
		info, err := ent.Info()
		if err == nil && info.Mode().IsRegular() {
			assets = append(assets, gen{ent.Name(), info.ModTime()})
		}
	}
	sort.Slice(assets, func(i, j int) bool {
		if assets[i].time.Equal(assets[j].time) {
			return assets[i].name > assets[j].name
		}
		return assets[i].time.After(assets[j].time)
	})
	for i, a := range assets {
		if i >= 12 && !protect[a.name] {
			_ = del(e.public(a.name))
		}
	}
}

// publishLocked writes immutable assets first, atomically switches index,
// activates and validates, then commits private source. A durable private
// journal protects against process failure before commit.
func (e *Editor) publishLocked(ctx context.Context, source string, clearDraft bool) (Publication, error) {
	p, err := Externalize(source)
	if err != nil {
		return Publication{}, err
	}
	if e.config.Activate == nil {
		return Publication{}, errors.New("public service activation/validation not configured")
	}
	// Validate the existing relay policy before candidate HTML is made public.
	// Revalidate after activation; failure rolls back the content.
	if err = e.verifyPublicHeaders(ctx); err != nil {
		return Publication{}, err
	}
	if err = e.recoverLocked(ctx); err != nil {
		return Publication{}, err
	}
	oldIndex, err := read(e.public("index.html"))
	if err != nil {
		return Publication{}, err
	}
	oldSource, err := read(e.state("site-source.html"))
	if err != nil {
		return Publication{}, err
	}
	// Assets are immutable and may remain unreferenced after failed publish.
	if err = e.immutable(p.CSSName, p.CSS); err != nil {
		return Publication{}, err
	}
	if err = e.immutable(p.JSName, p.JS); err != nil {
		return Publication{}, err
	}
	j := journal{Version: 1, Index: oldIndex, Source: oldSource, RestoreDraft: clearDraft}
	if clearDraft {
		j.Draft, err = read(e.state("site-draft.html"))
		if err != nil {
			return Publication{}, err
		}
	}
	raw, err := json.Marshal(j)
	if err != nil {
		return Publication{}, err
	}
	// Existing legacy backup filenames preserved for operators.
	if oldIndex.Exists {
		if err = e.writePrivate("index.html.bak", oldIndex.Body); err != nil {
			return Publication{}, err
		}
	}
	if oldSource.Exists {
		if err = e.writePrivate("site-source.html.bak", oldSource.Body); err != nil {
			return Publication{}, err
		}
	}
	if len(raw) > maxFileBytes {
		return Publication{}, errors.New("landing rollback journal too large")
	}
	if err = e.writePrivate("landing-journal.json", raw); err != nil {
		return Publication{}, err
	}
	rollback := func(cause error) (Publication, error) {
		if restoreErr := e.restore(ctx, j); restoreErr != nil {
			return Publication{}, fmt.Errorf("publication failed: %w; rollback requires recovery: %v", cause, restoreErr)
		}
		return Publication{}, fmt.Errorf("publication failed, previous page restored: %w", cause)
	}
	if err = e.writePublic("index.html", []byte(p.HTML)); err != nil {
		return rollback(err)
	}
	if err = e.activation(ctx, p); err != nil {
		return rollback(err)
	}
	if err = e.writePrivate("site-source.html", []byte(source)); err != nil {
		return rollback(err)
	}
	if clearDraft {
		if err = del(e.state("site-draft.html")); err != nil {
			return rollback(err)
		}
	}
	if err = del(e.state("landing-journal.json")); err != nil {
		// A parent-sync failure after unlink leaves no recovery marker. Restore
		// it before attempting rollback, so a failed rollback can be retried.
		_ = e.writePrivate("landing-journal.json", raw)
		return rollback(err)
	}
	e.prune(p, oldIndex)
	return p, nil
}
func (e *Editor) Publish(ctx context.Context, source string) (Publication, error) {
	var p Publication
	err := e.lock(func() error { var err error; p, err = e.publishLocked(ctx, source, false); return err })
	return p, err
}

// PublishHTML is the /site-html workflow: always preserve the validated draft
// before publication; only clear it after a committed publication.
func (e *Editor) PublishHTML(ctx context.Context, source string) (Publication, error) {
	if err := ValidateHTML(source); err != nil {
		return Publication{}, err
	}
	var p Publication
	err := e.lock(func() error {
		if err := e.writePrivate("site-draft.html", []byte(source)); err != nil {
			return err
		}
		var err error
		p, err = e.publishLocked(ctx, source, true)
		if err != nil {
			return err
		}
		return nil
	})
	return p, err
}

// ApplyPreset publishes the immutable standard preset or a validated custom
// preset obtained from the server-side registry. Caller must resolve the ID
// against the registry, not trust HTML posted alongside preset ID.
func (e *Editor) ApplyPreset(ctx context.Context, preset Preset) (Publication, error) {
	if preset.ID == "standard" {
		preset = StandardPreset()
	} else if !strings.HasPrefix(preset.ID, "custom-") {
		return Publication{}, errors.New("Пресет не найден")
	}
	var p Publication
	err := e.lock(func() error {
		var err error
		p, err = e.publishLocked(ctx, preset.HTML, true)
		if err != nil {
			return err
		}
		return nil
	})
	return p, err
}
