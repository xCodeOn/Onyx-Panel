// Package host stages protocol configuration transactions against isolated
// Linux fixtures. It deliberately has no real host or systemd implementation.
package host

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	XrayConfig     = "/etc/onyx-panel-xray/config.json"
	TUICConfig     = "/etc/onyx-panel-tuic/config.json"
	RelayProfiles  = "/etc/tproxy-server/profiles.json"
	PanelData      = "/var/lib/onyx-panel/data.json"
	Users          = "/etc/onyx-panel/users.json"
	Reality        = "/var/lib/onyx-panel/reality.json"
	Routing        = "/var/lib/onyx-panel/routing.json"
	Warp           = "/var/lib/onyx-panel/warp.json"
	Cascades       = "/var/lib/onyx-panel/cascades.json"
	XrayUnit       = "onyx-panel-xray.service"
	TUICUnit       = "onyx-panel-tuic.service"
	RelayUnit      = "tproxy-server.service"
	MaxConfigBytes = 16 << 20
)

var whitelist = map[string]string{
	XrayConfig: XrayUnit, TUICConfig: TUICUnit, RelayProfiles: RelayUnit, PanelData: "", Users: "",
	Reality: "", Routing: "", Warp: "", Cascades: "",
}

// Config bytes may contain secrets; error and report fields never include them.
type Config struct {
	Path string
	Data []byte
}
type StagedConfig struct{ Path, File string }

// Runner must only inspect staged files in Validate. Restart and Health are
// called only after all rendered files are installed, in deterministic order.
type Runner interface {
	Validate(context.Context, []StagedConfig) error
	Restart(context.Context, string) error
	Health(context.Context, string) error
}
type Report struct {
	Changed             []string `json:"changed"`
	Units               []string `json:"units"`
	NoOp                bool     `json:"noop"`
	RolledBack          bool     `json:"rolled_back"`
	Committed           bool     `json:"committed"`
	AwaitingCoordinator bool     `json:"awaiting_coordinator,omitempty"`
}
type Engine struct {
	Root      string
	Runner    Runner
	Ownership OwnershipPolicy
	Permit    *migrate.RuntimePermit
}
type record struct {
	Path      string   `json:"path"`
	OldExists bool     `json:"old_exists"`
	OldMode   uint32   `json:"old_mode"`
	OldOwner  *ownerID `json:"old_owner,omitempty"`
	NewMode   uint32   `json:"new_mode"`
	NewOwner  *ownerID `json:"new_owner"`
	OldHash   string   `json:"old_hash,omitempty"`
	NewHash   string   `json:"new_hash"`
	Changed   bool     `json:"changed"`
}
type journal struct {
	Version int      `json:"version"`
	Phase   string   `json:"phase"`
	Records []record `json:"records"`
}

func digest(b []byte) string  { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func validHash(s string) bool { b, e := hex.DecodeString(s); return e == nil && len(b) == 32 }
func syncDir(path string) error {
	f, e := os.Open(path)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}

func (e Engine) checkRoot() error {
	// A live root requires opaque exact-release authority. A local operator
	// trial is not a production receipt; typed runtime and ownership checks
	// are equally mandatory for either live admission path.
	if e.Root == "/" {
		if _, ok := e.Permit.AuthorityIdentity(); !ok || !migrate.LiveExecutionAllowed() {
			return errors.New("live transaction authority unavailable")
		}
		if os.Geteuid() != 0 {
			return errors.New("qualified production transaction requires root")
		}
		if _, typed := e.Runner.(runnerBridge); !typed {
			return errors.New("production requires typed deployment runtime")
		}
		if err := e.Ownership.validate(); err != nil {
			return err
		}
		for _, p := range []string{XrayConfig, TUICConfig, RelayProfiles} {
			if _, ok := e.Ownership[p]; !ok {
				return errors.New("trusted production core ownership policy required")
			}
		}
		for _, p := range []string{"/", "/var", "/var/lib", "/var/lib/onyx-panel"} {
			fi, err := os.Lstat(p)
			if err != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
				return errors.New("unsafe production transaction parent")
			}
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok || st.Uid != 0 {
				return errors.New("production parent not root-owned")
			}
		}
		return nil
	}
	// Fixture root only until independently signed production approval.
	if e.Root == "" || !filepath.IsAbs(e.Root) || filepath.Clean(e.Root) != e.Root {
		return errors.New("absolute fixture root required")
	}
	tmp, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		return err
	}
	real, err := filepath.EvalSymlinks(e.Root)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(tmp, real)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || real != e.Root {
		return errors.New("fixture root must be a non-symlink private subdirectory of temporary storage")
	}
	fi, err := os.Lstat(e.Root)
	if err != nil {
		return err
	}
	if !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return errors.New("fixture root must be private")
	}
	if err := e.Ownership.validate(); err != nil {
		return err
	}
	if e.Runner == nil {
		return errors.New("explicit fixture runner required")
	}
	return nil
}

// TransactionStateDir is also used by typed command adapters to validate staged paths.
func TransactionStateDir(root string) string {
	if root == "/" {
		return "/var/lib/onyx-panel/host-transactions"
	}
	return filepath.Join(root, ".onyx-host")
}
func (e Engine) stateDir() string { return TransactionStateDir(e.Root) }
func (e Engine) txDir() string    { return filepath.Join(e.stateDir(), "transaction") }
func privateTransactionDirectory(fi os.FileInfo) bool {
	if fi == nil || !fi.IsDir() || fi.Mode().Perm() != 0700 || fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}
func (e Engine) lock() (func(), error) {
	if err := e.checkRoot(); err != nil {
		return nil, err
	}
	state := e.stateDir()
	if err := os.Mkdir(state, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	if err := syncDir(filepath.Dir(state)); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(state)
	if err != nil {
		return nil, err
	}
	if err = privateTransactionPath(state, fi); err != nil {
		return nil, err
	}
	fd, err := syscall.Open(filepath.Join(state, "lock"), syscall.O_CREAT|syscall.O_RDWR|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if err != nil {
		return nil, fmt.Errorf("open host lock: %w", err)
	}
	f := os.NewFile(uintptr(fd), "host lock")
	fi, err = f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 {
		f.Close()
		return nil, errors.New("invalid transaction lock")
	}
	if o, err := ownerFromInfo(fi); err != nil || !stageOwner(o) || plainFileMetadata(fd) != nil {
		f.Close()
		return nil, errors.New("unsafe lock metadata")
	}
	if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("host transaction already running")
	}
	return func() { _ = syscall.Flock(fd, syscall.LOCK_UN); _ = f.Close() }, nil
}
func (e Engine) path(p string) (string, error) {
	if _, ok := whitelist[p]; !ok {
		return "", errors.New("configuration path not allowed")
	}
	dest := filepath.Join(e.Root, strings.TrimPrefix(p, "/"))
	// Directory paths must already exist and cannot contain symlinks.
	dir := e.Root
	for _, part := range strings.Split(strings.TrimPrefix(filepath.Dir(p), "/"), "/") {
		dir = filepath.Join(dir, part)
		fi, err := os.Lstat(dir)
		if err != nil {
			return "", err
		}
		if !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
			return "", errors.New("unsafe configuration directory")
		}
		if e.Root == "/" {
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok || st.Uid != 0 {
				return "", errors.New("production configuration directory not root-owned")
			}
		}
	}
	return dest, nil
}
func readRegular(path string, max int) ([]byte, os.FileMode, error) {
	b, m, _, err := readOwned(path, max)
	return b, m, err
}
func readOwned(path string, max int) ([]byte, os.FileMode, *ownerID, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, 0, nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, 0, nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > int64(max) || fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return nil, 0, nil, errors.New("invalid configuration file")
	}
	o, err := ownerFromInfo(fi)
	if err != nil {
		return nil, 0, nil, err
	}
	if err = plainFileMetadata(fd); err != nil {
		return nil, 0, nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if err != nil {
		return nil, 0, nil, err
	}
	if len(b) > max {
		return nil, 0, nil, errors.New("configuration exceeds size limit")
	}
	after, err := f.Stat()
	if err != nil {
		return nil, 0, nil, err
	}
	oa, err := ownerFromInfo(after)
	if err != nil || !equalOwner(o, oa) || fi.Mode() != after.Mode() || fi.Size() != after.Size() || !fi.ModTime().Equal(after.ModTime()) || plainFileMetadata(fd) != nil {
		return nil, 0, nil, errors.New("configuration changed during read")
	}
	return b, fi.Mode().Perm(), o, nil
}
func atomicWrite(dest string, b []byte, mode os.FileMode) error {
	return atomicWriteOwned(dest, b, mode, &ownerID{os.Geteuid(), os.Getegid()})
}
func atomicWriteOwned(dest string, b []byte, mode os.FileMode, owner *ownerID) error {
	if !validOwner(owner) {
		return errors.New("invalid file owner")
	}
	dir := filepath.Dir(dest)
	f, err := os.CreateTemp(dir, ".onyx-host-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = plainFileMetadata(int(f.Fd())); err == nil {
		fi, e := f.Stat()
		if e != nil {
			err = e
		} else if o, e := ownerFromInfo(fi); e != nil {
			err = e
		} else if !equalOwner(o, owner) {
			err = f.Chown(owner.UID, owner.GID)
		}
	}
	if err == nil {
		_, err = f.Write(b)
	}
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		fi, e := f.Stat()
		if e != nil {
			err = e
		} else if o, e := ownerFromInfo(fi); e != nil || !equalOwner(o, owner) || fi.Mode().Perm() != mode || plainFileMetadata(int(f.Fd())) != nil {
			err = errors.New("cannot establish target ownership")
		}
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
	if err = os.Rename(tmp, dest); err != nil {
		return err
	}
	return syncDir(dir)
}
func stagedName(dir string, i int, kind string) string {
	return filepath.Join(dir, fmt.Sprintf("%02d.%s", i, kind))
}
func (e Engine) saveJournal(j journal) error {
	b, err := json.Marshal(j)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(e.txDir(), "journal.json"), b, 0600)
}
func (e Engine) removeTx() error {
	if err := checkPrivateTransactionPath(e.txDir()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.RemoveAll(e.txDir()); err != nil {
		return err
	}
	return syncDir(e.stateDir())
}
func safeJSON(b []byte) bool {
	if len(b) == 0 || len(b) > MaxConfigBytes || !json.Valid(b) {
		return false
	}
	b = bytes.TrimSpace(b)
	if b[0] != '{' && b[0] != '[' {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var walk func(int) bool
	walk = func(depth int) bool {
		if depth > 64 {
			return false
		}
		t, err := dec.Token()
		if err != nil {
			return false
		}
		d, ok := t.(json.Delim)
		if !ok {
			return true
		}
		switch d {
		case '{':
			keys := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return false
				}
				key, ok := k.(string)
				if !ok || keys[key] {
					return false
				}
				keys[key] = true
				if !walk(depth + 1) {
					return false
				}
			}
			t, err = dec.Token()
			return err == nil && t == json.Delim('}')
		case '[':
			for dec.More() {
				if !walk(depth + 1) {
					return false
				}
			}
			t, err = dec.Token()
			return err == nil && t == json.Delim(']')
		}
		return false
	}
	if !walk(0) {
		return false
	}
	_, err := dec.Token()
	return err == io.EOF
}
func (e Engine) prepare(configs []Config) (journal, []StagedConfig, error) {
	j := journal{Version: 2, Phase: "prepared"}
	if len(configs) == 0 || len(configs) > len(whitelist) {
		return j, nil, errors.New("invalid configuration count")
	}
	if err := os.Mkdir(e.txDir(), 0700); err != nil {
		return j, nil, err
	}
	if err := checkPrivateTransactionPath(e.txDir()); err != nil {
		return j, nil, err
	}
	if err := syncDir(e.stateDir()); err != nil {
		return j, nil, err
	}
	seen := map[string]bool{}
	staged := make([]StagedConfig, 0, len(configs))
	for i, c := range configs {
		if seen[c.Path] || !safeJSON(c.Data) {
			return j, nil, errors.New("duplicate, oversized or malformed configuration")
		}
		seen[c.Path] = true
		p, err := e.path(c.Path)
		if err != nil {
			return j, nil, err
		}
		old, mode, owner, err := readOwned(p, MaxConfigBytes)
		exists := err == nil
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return j, nil, err
		}
		nm, no, err := e.Ownership.choose(c.Path, mode, owner, 0600)
		if err != nil {
			return j, nil, err
		}
		r := record{Path: c.Path, OldExists: exists, OldMode: uint32(mode), OldOwner: owner, NewMode: uint32(nm), NewOwner: no, NewHash: digest(c.Data), Changed: !exists || !bytes.Equal(old, c.Data) || mode != nm || !equalOwner(owner, no)}
		if exists {
			r.OldHash = digest(old)
			if r.Changed {
				if err = atomicWrite(stagedName(e.txDir(), i, "old"), old, 0600); err != nil {
					return j, nil, err
				}
			}
		}
		file := stagedName(e.txDir(), i, "new")
		if err = atomicWrite(file, c.Data, 0600); err != nil {
			return j, nil, err
		}
		j.Records = append(j.Records, r)
		staged = append(staged, StagedConfig{Path: c.Path, File: file})
	}
	return j, staged, nil
}
func (e Engine) loadJournal() (journal, error) {
	var j journal
	fi, err := os.Lstat(e.txDir())
	if err != nil {
		return j, err
	}
	if err = privateTransactionPath(e.txDir(), fi); err != nil {
		return j, err
	}
	b, mode, owner, err := readOwned(filepath.Join(e.txDir(), "journal.json"), 64<<10)
	if err != nil {
		return j, err
	}
	if mode != 0600 || !stageOwner(owner) {
		return j, errors.New("insecure journal mode")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err = d.Decode(&j); err != nil {
		return j, err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return j, errors.New("trailing journal data")
	}
	if j.Version != 2 || (j.Phase != "prepared" && j.Phase != "committed" && j.Phase != "rolledback") || len(j.Records) == 0 || len(j.Records) > len(whitelist) {
		return j, errors.New("invalid journal")
	}
	seen := map[string]bool{}
	for _, r := range j.Records {
		if _, ok := whitelist[r.Path]; !ok || seen[r.Path] || !validHash(r.NewHash) || r.OldMode > 0777 || !validOwner(r.NewOwner) || (r.OldExists != validOwner(r.OldOwner)) || (!r.OldExists && r.OldOwner != nil) || !validArtifactMode(r.Path, r.NewMode) || (r.OldExists && !validHash(r.OldHash)) || (!r.OldExists && (r.OldHash != "" || r.OldMode != 0)) {
			return j, errors.New("invalid journal record")
		}
		if r.OldExists && (!equalOwner(r.OldOwner, r.NewOwner) || (corePath(r.Path) && r.OldMode != r.NewMode)) {
			return j, errors.New("inconsistent old/new ownership journal")
		}
		seen[r.Path] = true
	}
	return j, nil
}
func summarize(j journal) Report {
	r := Report{Changed: []string{}, Units: []string{}}
	units := map[string]bool{}
	for _, rec := range j.Records {
		if rec.Changed {
			r.Changed = append(r.Changed, rec.Path)
			if u := whitelist[rec.Path]; u != "" {
				units[u] = true
			}
		}
	}
	for u := range units {
		r.Units = append(r.Units, u)
	}
	sort.Strings(r.Changed)
	sort.Strings(r.Units)
	r.NoOp = len(r.Changed) == 0
	return r
}
func (e Engine) checkStage(j journal) error {
	for i, r := range j.Records {
		b, mode, err := readStage(stagedName(e.txDir(), i, "new"), MaxConfigBytes)
		if err != nil || mode != 0600 || digest(b) != r.NewHash || !safeJSON(b) {
			return errors.New("staged candidate changed or damaged")
		}
		if r.Changed && r.OldExists {
			b, mode, err = readStage(stagedName(e.txDir(), i, "old"), MaxConfigBytes)
			if err != nil || mode != 0600 || digest(b) != r.OldHash {
				return errors.New("rollback snapshot changed or damaged")
			}
		}
	}
	return nil
}
func (e Engine) checkOriginal(j journal) error {
	for _, r := range j.Records {
		p, err := e.path(r.Path)
		if err != nil {
			return err
		}
		b, mode, owner, err := readOwned(p, MaxConfigBytes)
		if r.OldExists {
			if err != nil || digest(b) != r.OldHash || uint32(mode) != r.OldMode || !equalOwner(owner, r.OldOwner) {
				return errors.New("original configuration changed during validation")
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return errors.New("configuration appeared during validation")
		}
	}
	return nil
}
func (e Engine) commit(ctx context.Context, j journal) error {
	for i, r := range j.Records {
		if !r.Changed {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		b, mode, err := readStage(stagedName(e.txDir(), i, "new"), MaxConfigBytes)
		if err != nil || mode != 0600 || digest(b) != r.NewHash {
			return errors.New("candidate changed before commit")
		}
		p, err := e.path(r.Path)
		if err != nil {
			return err
		}
		if !matchOwned(p, r.OldExists, r.OldHash, r.OldMode, r.OldOwner) {
			return errors.New("configuration changed before commit")
		}
		if err = atomicWriteOwned(p, b, os.FileMode(r.NewMode), r.NewOwner); err != nil {
			return err
		}
	}
	if err := e.restart(ctx, summarize(j).Units); err != nil {
		return err
	}
	for _, r := range j.Records {
		p, err := e.path(r.Path)
		if err != nil {
			return err
		}
		if !matchOwned(p, true, r.NewHash, r.NewMode, r.NewOwner) {
			return errors.New("published configuration changed during activation")
		}
	}
	return nil
}
func (e Engine) restart(ctx context.Context, units []string) error {
	for _, u := range units {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.Runner.Restart(ctx, u) != nil {
			return fmt.Errorf("restart failed: %s", u)
		}
	}
	for _, u := range units {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.Runner.Health(ctx, u) != nil {
			return fmt.Errorf("health check failed: %s", u)
		}
	}
	return nil
}

// Only restore original or candidate bytes. Third party edits are never
// silently overwritten. Missing original files are conflicts.
func (e Engine) checkRollbackConflict(p string, r record) error {
	live, mode, owner, err := readOwned(p, MaxConfigBytes)
	if errors.Is(err, os.ErrNotExist) && !r.OldExists {
		return nil
	}
	if err != nil {
		return err
	}
	h := digest(live)
	if h == r.NewHash && uint32(mode) == r.NewMode && equalOwner(owner, r.NewOwner) {
		return nil
	}
	if r.OldExists && h == r.OldHash && uint32(mode) == r.OldMode && equalOwner(owner, r.OldOwner) {
		return nil
	}
	return errors.New("external configuration edit conflicts with rollback")
}
func (e Engine) rollback(j journal) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// Verify every rollback source before changing any configuration.
	for i, r := range j.Records {
		if r.Changed && r.OldExists {
			b, mode, err := readStage(stagedName(e.txDir(), i, "old"), MaxConfigBytes)
			if err != nil || mode != 0600 || digest(b) != r.OldHash {
				return errors.New("rollback snapshot invalid; journal preserved")
			}
		}
		p, err := e.path(r.Path)
		if err != nil {
			return err
		}
		if r.Changed {
			if err = e.checkRollbackConflict(p, r); err != nil {
				return err
			}
		}
	}
	for i, r := range j.Records {
		if !r.Changed {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		p, err := e.path(r.Path)
		if err != nil {
			return err
		}
		if err = e.checkRollbackConflict(p, r); err != nil {
			return err
		}
		if r.OldExists {
			b, _, err := readStage(stagedName(e.txDir(), i, "old"), MaxConfigBytes)
			if err != nil {
				return err
			}
			if err = atomicWriteOwned(p, b, os.FileMode(r.OldMode), r.OldOwner); err != nil {
				return err
			}
		} else {
			if err = os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err = syncDir(filepath.Dir(p)); err != nil {
				return err
			}
		}
	}
	if err := e.restart(ctx, summarize(j).Units); err != nil {
		return err
	}
	j.Phase = "rolledback"
	if err := e.saveJournal(j); err != nil {
		return err
	}
	return e.removeTx()
}
func (e Engine) recoverLocked() error {
	if _, err := os.Lstat(filepath.Join(e.stateDir(), deploymentName)); !errors.Is(err, os.ErrNotExist) {
		return errors.New("typed deployment journal must be recovered first")
	}
	j, err := e.loadJournal()
	if errors.Is(err, os.ErrNotExist) {
		// A crash before publishing a journal means no target files changed.
		fi, statErr := os.Lstat(e.txDir())
		if errors.Is(statErr, os.ErrNotExist) {
			return nil
		}
		if statErr != nil {
			return statErr
		}
		if err = privateTransactionPath(e.txDir(), fi); err != nil {
			return err
		}
		return e.removeTx()
	}
	if err != nil {
		return err
	}
	if j.Phase == "committed" || j.Phase == "rolledback" {
		return e.removeTx()
	}
	return e.rollback(j)
}

// Recover rolls back an uncommitted transaction, or cleans up a committed one.
func (e Engine) Recover(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	unlock, err := e.lock()
	if err != nil {
		return err
	}
	defer unlock()
	return e.recoverLocked()
}

// Apply validates all supplied candidate files, then changes only differing
// files. Multi-file changes are recoverable transactions (not a single rename).
func (e Engine) Apply(ctx context.Context, configs []Config) (Report, error) {
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	unlock, err := e.lock()
	if err != nil {
		return Report{}, err
	}
	defer unlock()
	if err = e.recoverLocked(); err != nil {
		return Report{}, fmt.Errorf("unfinished transaction: %w", err)
	}
	j, staged, err := e.prepare(configs)
	if err != nil {
		_ = e.removeTx()
		return Report{}, err
	}
	r := summarize(j)
	if err = e.Runner.Validate(ctx, staged); err != nil {
		_ = e.removeTx()
		return r, errors.New("rendered configuration validation failed")
	}
	if err = e.checkStage(j); err != nil {
		_ = e.removeTx()
		return r, err
	}
	if err = e.checkOriginal(j); err != nil {
		_ = e.removeTx()
		return r, err
	}
	if err = ctx.Err(); err != nil {
		_ = e.removeTx()
		return r, err
	}
	if r.NoOp {
		return r, e.removeTx()
	}
	if err = e.saveJournal(j); err != nil {
		return r, err
	}
	if err = e.commit(ctx, j); err != nil {
		if rb := e.rollback(j); rb != nil {
			return r, fmt.Errorf("configuration activation failed: %v; rollback pending: %w", err, rb)
		}
		r.RolledBack = true
		return r, err
	}
	j.Phase = "committed"
	if err = e.saveJournal(j); err != nil {
		// The failed write may have renamed the receipt but failed directory fsync.
		// Re-establish a durable prepared state before rolling back.
		j.Phase = "prepared"
		if resetErr := e.saveJournal(j); resetErr != nil {
			return r, fmt.Errorf("commit receipt uncertain; preserve transaction: %w", resetErr)
		}
		if rb := e.rollback(j); rb != nil {
			return r, fmt.Errorf("commit receipt failed; rollback pending: %w", rb)
		}
		r.RolledBack = true
		return r, err
	}
	r.Committed = true
	return r, e.removeTx()
}
