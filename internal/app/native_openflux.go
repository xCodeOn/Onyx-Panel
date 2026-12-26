package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/openflux"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// FixtureFluxRuntime creates/updates/stops the actual profile service and
// verifies start/stop health. The controller does not guess service success.
type FixtureFluxRuntime interface {
	ValidateOpenFlux(context.Context, OpenFluxState, OpenFluxState) error
	SnapshotOpenFlux(context.Context, OpenFluxState, OpenFluxState) ([]byte, error)
	ApplyOpenFluxRuntime(context.Context, OpenFluxState, OpenFluxState) error
	RestoreOpenFluxRuntime(context.Context, []byte, OpenFluxState, OpenFluxState) error
}
type FixtureOpenFlux struct {
	Permit       *migrate.RuntimePermit
	Root         string
	Runtime      FixtureFluxRuntime
	Ownership    TrustedFilePolicy
	ServiceGroup FluxServiceGroup
	mu           sync.Mutex
}

var _ OpenFluxController = (*FixtureOpenFlux)(nil)

type fluxFile struct {
	Path                      string
	Before, After             []byte
	BeforeMode, AfterMode     uint32
	BeforeExists, AfterExists bool
	BeforeOwner, AfterOwner   *fileOwner
}
type fluxJournal struct {
	Version       int
	Phase         string
	Before, After OpenFluxState
	Files         []fluxFile
	Runtime       []byte
}

func (f *FixtureOpenFlux) journal() string {
	return filepath.Join(f.Root, ".onyx-flux-transaction.json")
}
func (f *FixtureOpenFlux) lockPath() string { return filepath.Join(f.Root, ".onyx-flux.lock") }
func (f *FixtureOpenFlux) read() (OpenFluxState, error) {
	var s OpenFluxState
	p, _ := openflux.ProfilePaths(f.Root, "main")
	if e := fixturePath(f.Root, "/etc/onyx-panel/openflux"); e != nil {
		return s, e
	}
	var e error
	s.Main, e = store.ReadOrEmpty(p.State)
	if e != nil {
		return s, e
	}
	dir := filepath.Join(p.Dir, "profiles")
	if e = fixturePath(f.Root, "/etc/onyx-panel/openflux/profiles"); e != nil {
		return s, e
	}
	entries, e := os.ReadDir(dir)
	if e != nil && !os.IsNotExist(e) {
		return s, e
	}
	for _, entry := range entries {
		id := entry.Name()
		if !openflux.ProfileID(id) || id == "main" {
			continue
		}
		if !entry.IsDir() {
			return s, errors.New("invalid OpenFlux profile directory")
		}
		paths, _ := openflux.ProfilePaths(f.Root, id)
		v, e := store.ReadOrEmpty(paths.State)
		if e != nil {
			return s, e
		}
		if len(v) == 0 {
			continue
		}
		if store.String(v["id"]) != id {
			return s, errors.New("invalid OpenFlux profile identity")
		}
		s.Profiles = append(s.Profiles, v)
	}
	sort.Slice(s.Profiles, func(i, j int) bool { return store.String(s.Profiles[i]["id"]) < store.String(s.Profiles[j]["id"]) })
	return s, nil
}
func (f *FixtureOpenFlux) ReadOpenFlux(ctx context.Context) (OpenFluxState, error) {
	if e := runtimeControllerRoot(f.Root, f.Permit); e != nil {
		return OpenFluxState{}, e
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var out OpenFluxState
	e := store.WithLock(f.lockPath(), func() error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, e := os.Lstat(f.journal()); !os.IsNotExist(e) {
			return errors.New("OpenFlux recovery required")
		}
		var e error
		out, e = f.read()
		return e
	})
	return out, e
}

var fluxKeyRE = regexp.MustCompile("^[A-Za-z0-9_-]{24,256}$")

func fluxMap(s OpenFluxState) (map[string]store.Document, error) {
	out := map[string]store.Document{}
	urls := map[string]bool{}
	add := func(id string, d store.Document) error {
		if !openflux.ProfileID(id) || !openflux.Configured(d) || len(store.String(d["key"])) < 24 || len(store.String(d["key"])) > 256 {
			return errors.New("invalid OpenFlux profile")
		}
		key := store.String(d["key"])
		if !fluxKeyRE.MatchString(key) {
			return errors.New("invalid OpenFlux key")
		}
		t := store.String(d["transport"])
		if t == "" {
			t = "yandex"
		}
		v, e := openflux.ValidateURL(store.String(d["url"]), t)
		if e != nil || urls[v] {
			return errors.New("invalid or duplicate OpenFlux document")
		}
		urls[v] = true
		if fb := store.String(d["fallback_url"]); fb != "" {
			ft := store.String(d["fallback_transport"])
			if ft == "" || ft == t {
				return errors.New("invalid fallback provider")
			}
			u, e := openflux.ValidateURL(fb, ft)
			if e != nil || urls[u] {
				return errors.New("invalid or duplicate fallback")
			}
			urls[u] = true
		}
		if id != "main" {
			if _, e = openflux.CleanPlatform(store.String(d["platform"])); e != nil {
				return e
			}
			if _, e = openflux.CleanName(store.String(d["name"])); e != nil {
				return e
			}
		}
		if _, ok := out[id]; ok {
			return errors.New("duplicate OpenFlux profile")
		}
		out[id] = d
		return nil
	}
	if len(s.Main) > 0 {
		if e := add("main", s.Main); e != nil {
			return nil, e
		}
	}
	if len(s.Profiles) > openflux.MaxProfiles {
		return nil, errors.New("too many OpenFlux profiles")
	}
	for _, p := range s.Profiles {
		id := store.String(p["id"])
		if id == "main" {
			return nil, errors.New("invalid extra OpenFlux profile")
		}
		if e := add(id, p); e != nil {
			return nil, e
		}
	}
	return out, nil
}
func fluxFilePath(root, id, kind string) (string, error) {
	p, e := openflux.ProfilePaths(root, id)
	if e != nil {
		return "", e
	}
	switch kind {
	case "config":
		return p.State, nil
	case "url":
		return p.URL, nil
	case "key":
		return p.Key, nil
	case "enabled":
		return p.Enabled, nil
	}
	return "", errors.New("invalid OpenFlux file kind")
}
func fluxContent(d store.Document, kind string) ([]byte, uint32, bool, error) {
	if d == nil {
		return nil, 0, false, nil
	}
	switch kind {
	case "config":
		b, e := json.MarshalIndent(d, "", "  ")
		return append(b, '\n'), 0600, true, e
	case "url":
		return []byte(store.String(d["url"]) + "\n"), 0640, true, nil
	case "key":
		return []byte(store.String(d["key"]) + "\n"), 0640, true, nil
	case "enabled":
		if openflux.Enabled(d) {
			return []byte("enabled\n"), 0600, true, nil
		}
		return nil, 0, false, nil
	}
	return nil, 0, false, errors.New("invalid file kind")
}
func readFluxFile(root, path string) ([]byte, uint32, bool, error) {
	b, m, ex, _, e := readFluxOwned(root, path)
	return b, m, ex, e
}
func readFluxOwned(root, path string) ([]byte, uint32, bool, *fileOwner, error) {
	return readAppOwned(root, path, 1<<20, 0027)
}
func syncFluxDir(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func (f *FixtureOpenFlux) prepare(before, next OpenFluxState, gid int) ([]fluxFile, error) {
	bm, e := fluxMap(before)
	if e != nil {
		return nil, e
	}
	nm, e := fluxMap(next)
	if e != nil {
		return nil, e
	}
	ids := map[string]bool{}
	for id := range bm {
		ids[id] = true
	}
	for id := range nm {
		ids[id] = true
	}
	keys := []string{}
	for id := range ids {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	files := []fluxFile{}
	for _, id := range keys {
		if jsonEqual(bm[id], nm[id]) {
			continue
		}
		for _, kind := range []string{"config", "url", "key", "enabled"} {
			p, e := fluxFilePath(f.Root, id, kind)
			if e != nil {
				return nil, e
			}
			old, om, oe, oo, e := readFluxOwned(f.Root, p)
			if e != nil {
				return nil, e
			}
			new, nm, ne, e := fluxContent(nm[id], kind)
			if e != nil {
				return nil, e
			}
			if len(new) > 1<<20 {
				return nil, errors.New("OpenFlux config too large")
			}
			rel, _ := filepath.Rel(f.Root, p)
			nm, no, e := f.Ownership.selectFile("/"+rel, om, nm, oo, ne, 0027)
			if e != nil {
				return nil, e
			}
			if ne && gid >= 0 && (kind == "url" || kind == "key") {
				if oe && (oo.UID != os.Geteuid() || oo.GID != gid || om&0040 == 0) {
					return nil, errors.New("existing OpenFlux service file ownership mismatch")
				}
				if !oe {
					nm = 0640
					no = &fileOwner{os.Geteuid(), gid}
				}
			}
			files = append(files, fluxFile{rel, old, new, om, nm, oe, ne, oo, no})
		}
	}
	return files, nil
}
func (f *FixtureOpenFlux) verifyJournal(j fluxJournal) error {
	if j.Version != 2 || (j.Phase != "prepared" && j.Phase != "committed") || len(j.Runtime) > 1<<20 || len(j.Files) > 4*(openflux.MaxProfiles*2+1) {
		return errors.New("invalid OpenFlux journal")
	}
	bm, e := fluxMap(j.Before)
	if e != nil {
		return e
	}
	nm, e := fluxMap(j.After)
	if e != nil {
		return e
	}
	allowed := map[string]fluxFile{}
	ids := map[string]bool{}
	for id := range bm {
		ids[id] = true
	}
	for id := range nm {
		ids[id] = true
	}
	for id := range ids {
		if jsonEqual(bm[id], nm[id]) {
			continue
		}
		for _, kind := range []string{"config", "url", "key", "enabled"} {
			p, _ := fluxFilePath(f.Root, id, kind)
			rel, _ := filepath.Rel(f.Root, p)
			b, m, exists, e := fluxContent(nm[id], kind)
			if e != nil {
				return e
			}
			allowed[rel] = fluxFile{After: b, AfterMode: m, AfterExists: exists}
		}
	}
	for _, x := range j.Files {
		want, ok := allowed[x.Path]
		if !ok || x.BeforeMode > 0777 || x.BeforeMode&0027 != 0 || (!x.BeforeExists && (x.BeforeMode != 0 || len(x.Before) > 0)) || x.AfterExists != want.AfterExists || !validMetadataPair(x.BeforeOwner, x.AfterOwner, x.BeforeExists, x.AfterExists, x.BeforeMode, x.AfterMode, 0027) || string(x.After) != string(want.After) || len(x.Before) > 1<<20 || len(x.After) > 1<<20 {
			return errors.New("invalid OpenFlux rollback record")
		}
		delete(allowed, x.Path)
	}
	if len(allowed) != 0 {
		return errors.New("incomplete OpenFlux rollback record")
	}
	return nil
}
func (f *FixtureOpenFlux) clear() error {
	if e := os.Remove(f.journal()); e != nil && !os.IsNotExist(e) {
		return e
	}
	return syncFluxDir(f.Root)
}
func (f *FixtureOpenFlux) recover(ctx context.Context) error {
	var j fluxJournal
	if e := readOwnedJournal(f.Root, f.journal(), 64<<20, &j); os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return e
	}
	if e := f.verifyJournal(j); e != nil {
		return e
	}
	if j.Phase == "committed" {
		return f.clear()
	}
	if f.Runtime == nil {
		return errors.New("OpenFlux runtime recovery unavailable")
	}
	for _, x := range j.Files {
		p := filepath.Join(f.Root, x.Path)
		b, m, exists, o, e := readFluxOwned(f.Root, p)
		if e != nil {
			return e
		}
		old := exists == x.BeforeExists && (!exists || m == x.BeforeMode && sameFileOwner(o, x.BeforeOwner) && string(b) == string(x.Before))
		new := exists == x.AfterExists && (!exists || m == x.AfterMode && sameFileOwner(o, x.AfterOwner) && string(b) == string(x.After))
		if !old && !new {
			return errors.New("OpenFlux recovery conflict")
		}
	}
	for _, x := range j.Files {
		b, m, ex, o, e := readFluxOwned(f.Root, filepath.Join(f.Root, x.Path))
		if e != nil {
			return e
		}
		if ex == x.BeforeExists && (!ex || m == x.BeforeMode && sameFileOwner(o, x.BeforeOwner) && string(b) == string(x.Before)) {
			continue
		}
		if ex != x.AfterExists || ex && (m != x.AfterMode || !sameFileOwner(o, x.AfterOwner) || string(b) != string(x.After)) {
			return errors.New("OpenFlux recovery conflict")
		}
		if e := fluxWriteOwned(f.Root, filepath.Join(f.Root, x.Path), x.Before, x.BeforeMode, x.BeforeExists, x.BeforeOwner); e != nil {
			return e
		}
	}
	if e := f.Runtime.RestoreOpenFluxRuntime(ctx, j.Runtime, j.Before, j.After); e != nil {
		return errors.New("OpenFlux runtime rollback pending")
	}
	return f.clear()
}
func (f *FixtureOpenFlux) Recover(ctx context.Context) error {
	if e := runtimeControllerRoot(f.Root, f.Permit); e != nil {
		return e
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return store.WithLock(f.lockPath(), func() error { return f.recover(ctx) })
}
func (f *FixtureOpenFlux) ApplyOpenFlux(ctx context.Context, transition func(OpenFluxState) (OpenFluxState, error)) error {
	if e := runtimeControllerRoot(f.Root, f.Permit); e != nil {
		return e
	}
	if f.Runtime == nil || transition == nil {
		return errors.New("OpenFlux fixture runtime unavailable")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return store.WithLock(f.lockPath(), func() error {
		if e := f.recover(ctx); e != nil {
			return e
		}
		before, e := f.read()
		if e != nil {
			return e
		}
		input, e := cloneFlux(before)
		if e != nil {
			return e
		}
		next, e := transition(input)
		if e != nil {
			return e
		}
		gid, e := f.serviceGroup(ctx)
		if e != nil {
			return e
		}
		files, e := f.prepare(before, next, gid)
		if e != nil {
			return e
		}
		if len(files) == 0 {
			return nil
		}
		if e = f.Runtime.ValidateOpenFlux(ctx, before, next); e != nil {
			return errors.New("OpenFlux validation failed")
		}
		snapshot, e := f.Runtime.SnapshotOpenFlux(ctx, before, next)
		if e != nil || len(snapshot) > 1<<20 {
			return errors.New("OpenFlux snapshot failed")
		}
		for _, x := range files {
			b, m, exists, o, e := readFluxOwned(f.Root, filepath.Join(f.Root, x.Path))
			if e != nil || exists != x.BeforeExists || (exists && (m != x.BeforeMode || !sameFileOwner(o, x.BeforeOwner) || string(b) != string(x.Before))) {
				return errors.New("OpenFlux state changed during preparation")
			}
		}
		j := fluxJournal{2, "prepared", before, next, files, snapshot}
		if e = writeOwnedJournal(f.Root, f.journal(), j, 64<<20); e != nil {
			return e
		}
		rollback := func() error {
			rb, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if e = f.recover(rb); e != nil {
				return fmt.Errorf("OpenFlux apply failed; recovery pending")
			}
			return errors.New("OpenFlux apply failed; rolled back")
		}
		if e = f.provisionFluxDirs(next, gid); e != nil {
			return rollback()
		}
		for _, x := range files {
			if ctx.Err() != nil {
				return rollback()
			}
			b, m, exists, o, e := readFluxOwned(f.Root, filepath.Join(f.Root, x.Path))
			if e != nil || exists != x.BeforeExists || (exists && (m != x.BeforeMode || !sameFileOwner(o, x.BeforeOwner) || string(b) != string(x.Before))) {
				return rollback()
			}
			if e = fluxWriteOwned(f.Root, filepath.Join(f.Root, x.Path), x.After, x.AfterMode, x.AfterExists, x.AfterOwner); e != nil {
				return rollback()
			}
		}
		if e = f.Runtime.ApplyOpenFluxRuntime(ctx, before, next); e != nil {
			return rollback()
		}
		for _, x := range files {
			b, m, ex, o, e := readFluxOwned(f.Root, filepath.Join(f.Root, x.Path))
			if e != nil || ex != x.AfterExists || ex && (m != x.AfterMode || !sameFileOwner(o, x.AfterOwner) || string(b) != string(x.After)) {
				return rollback()
			}
		}
		j.Phase = "committed"
		if e = writeOwnedJournal(f.Root, f.journal(), j, 64<<20); e != nil {
			return errors.New("OpenFlux commit receipt uncertain; recovery required")
		}
		return f.clear()
	})
}
