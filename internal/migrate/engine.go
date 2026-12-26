package migrate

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
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

const unitRel = "etc/systemd/system/onyx-panel.service"
const binaryRel = "opt/onyx-next/bin/onyx-panel"
const maxBinary = 128 << 20
const maxUnit = 1 << 20

// Candidate references fixture files only. Runner implementations must not
// mutate application state in preflight/health or restart core VPN services.
type Candidate struct{ Root, Binary, Unit, Generation string }
type Runner interface {
	Preflight(context.Context, Candidate) error
	StopPanel(context.Context) error
	ReloadPanelUnit(context.Context) error
	StartPanel(context.Context) error
	Health(context.Context, Candidate) error
}
type Request struct {
	BinaryPath    string
	Qualification SignedManifest
}
type Engine struct {
	Root, WorkDir string
	PublicKey     ed25519.PublicKey
	Runner        Runner
}
type Report struct {
	Source           string `json:"source"`
	Target           string `json:"target"`
	Preflight        bool   `json:"preflight"`
	SnapshotVerified bool   `json:"snapshot_verified"`
	Committed        bool   `json:"committed"`
	RolledBack       bool   `json:"rolled_back"`
	Fixture          bool   `json:"fixture"`
}
type receipt struct {
	Format      int    `json:"format"`
	Phase       string `json:"phase"`
	Target      string `json:"target"`
	OldUnitHash string `json:"old_unit_hash"`
	OldUnitMode uint32 `json:"old_unit_mode"`
	NewUnitHash string `json:"new_unit_hash"`
	BinaryHash  string `json:"binary_hash"`
}

func hash(b []byte) string    { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func hashValid(s string) bool { b, e := hex.DecodeString(s); return e == nil && len(b) == 32 }
func fsyncDir(p string) error {
	f, e := os.Open(p)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func contained(parent, child string) bool {
	r, e := filepath.Rel(parent, child)
	return e == nil && r != ".." && !strings.HasPrefix(r, ".."+string(os.PathSeparator))
}
func privateTemp(p string) error {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p {
		return errors.New("absolute fixture directory required")
	}
	tmp, e := filepath.EvalSymlinks(os.TempDir())
	if e != nil {
		return e
	}
	real, e := filepath.EvalSymlinks(p)
	if e != nil {
		return e
	}
	if real != p || p == tmp || !contained(tmp, p) {
		return errors.New("only private temporary fixture roots allowed")
	}
	fi, e := os.Lstat(p)
	if e != nil {
		return e
	}
	if !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return errors.New("fixture directory must be private")
	}
	return nil
}
func (e Engine) lock() (func(), error) {
	if e.Runner == nil {
		return nil, errors.New("explicit fixture runner required")
	}
	if err := privateTemp(e.Root); err != nil {
		return nil, err
	}
	if err := privateTemp(e.WorkDir); err != nil {
		return nil, err
	}
	if contained(e.Root, e.WorkDir) || contained(e.WorkDir, e.Root) {
		return nil, errors.New("migration backup must be outside legacy state tree")
	}
	// Root lock covers attempts with different backup/work directories.
	rootUnlock, err := acquire(filepath.Join(e.Root, ".onyx-panel-migration.lock"))
	if err != nil {
		return nil, err
	}
	workUnlock, err := acquire(filepath.Join(e.WorkDir, "lock"))
	if err != nil {
		rootUnlock()
		return nil, err
	}
	return func() { workUnlock(); rootUnlock() }, nil
}
func acquire(path string) (func(), error) {
	fd, err := syscall.Open(path, syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_CREAT|syscall.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "migration lock")
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
		f.Close()
		return nil, errors.New("invalid migration lock")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		f.Close()
		return nil, errors.New("invalid migration lock links")
	}
	if err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("migration already locked")
	}
	return func() { _ = syscall.Flock(fd, syscall.LOCK_UN); _ = f.Close() }, nil
}
func child(root, rel string) (string, error) {
	dir := root
	for _, part := range strings.Split(filepath.Dir(rel), string(os.PathSeparator)) {
		dir = filepath.Join(dir, part)
		fi, e := os.Lstat(dir)
		if e != nil {
			return "", e
		}
		if !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
			return "", errors.New("invalid fixture path directory")
		}
	}
	return filepath.Join(root, rel), nil
}
func read(p string, max int) ([]byte, os.FileMode, error) {
	fd, e := syscall.Open(p, syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_RDONLY, 0)
	if e != nil {
		return nil, 0, e
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	fi, e := f.Stat()
	if e != nil {
		return nil, 0, e
	}
	if !fi.Mode().IsRegular() || fi.Size() > int64(max) || fi.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return nil, 0, errors.New("invalid migration file")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		return nil, 0, errors.New("unsafe migration hardlink")
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if len(b) > max {
		return nil, 0, errors.New("migration file exceeds limit")
	}
	return b, fi.Mode().Perm(), e
}
func write(p string, b []byte, mode os.FileMode) error {
	f, e := os.CreateTemp(filepath.Dir(p), ".onyx-migration-")
	if e != nil {
		return e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if e = f.Chmod(mode); e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	c := f.Close()
	if e == nil {
		e = c
	}
	if e != nil {
		return e
	}
	if e = os.Rename(tmp, p); e != nil {
		return e
	}
	return fsyncDir(filepath.Dir(p))
}
func (e Engine) journalPath() string      { return filepath.Join(e.WorkDir, "migration.json") }
func (e Engine) stage(name string) string { return filepath.Join(e.WorkDir, name) }
func (e Engine) save(j receipt) error {
	b, err := json.Marshal(j)
	if err != nil {
		return err
	}
	return write(e.journalPath(), b, 0600)
}
func (e Engine) load() (receipt, error) {
	var j receipt
	b, m, err := read(e.journalPath(), 64<<10)
	if err != nil {
		return j, err
	}
	if m != 0600 {
		return j, errors.New("unsafe migration receipt")
	}
	if err = json.Unmarshal(b, &j); err != nil {
		return j, errors.New("invalid receipt")
	}
	canonical, err := json.Marshal(j)
	if err != nil || !bytes.Equal(b, canonical) || j.Format != 1 || !versionPattern.MatchString(j.Target) || !hashValid(j.OldUnitHash) || !hashValid(j.NewUnitHash) || !hashValid(j.BinaryHash) || j.OldUnitMode > 0777 || (j.Phase != "prepared" && j.Phase != "committed" && j.Phase != "rolledback") {
		return j, errors.New("invalid migration receipt")
	}
	return j, nil
}

// replace the single legacy ExecStart, preserving every other service option.
// Only the exact stock 3.1.5 unit pattern is accepted.
func renderUnit(old []byte, root string) ([]byte, error) {
	if strings.ContainsAny(root, "\r\n\x00 \"'\\$%") {
		return nil, errors.New("fixture root cannot be represented safely in service unit")
	}
	lines := strings.Split(string(old), "\n")
	section := ""
	count := 0
	for i, l := range lines {
		if strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]") {
			section = l
		}
		if section == "[Service]" && strings.HasPrefix(strings.TrimSpace(l), "ExecStart=") {
			if l != "ExecStart=/usr/bin/python3 /opt/onyx-panel/panel.py" {
				return nil, errors.New("custom legacy ExecStart requires manual qualification")
			}
			count++
			lines[i] = "ExecStart=/opt/onyx-next/bin/onyx-panel --root " + root + " --listen 127.0.0.1:8090 --panel-path ${ONYX_PANEL_PATH} --domain ${ONYX_DOMAIN}"
		}
	}
	if count != 1 {
		return nil, errors.New("expected exactly one stock panel ExecStart")
	}
	return []byte(strings.Join(lines, "\n")), nil
}
func (e Engine) candidate(g string) (Candidate, error) {
	unit, err := child(e.Root, unitRel)
	if err != nil {
		return Candidate{}, err
	}
	binary := filepath.Join(e.Root, binaryRel)
	if g == "legacy" {
		binary = filepath.Join(e.Root, "opt/onyx-panel/panel.py")
	}
	return Candidate{Root: e.Root, Unit: unit, Binary: binary, Generation: g}, nil
}

// Apply simulates a panel-only migration after all qualification categories
// have been explicitly signed for this exact synthetic fixture binary.
func (e Engine) Apply(ctx context.Context, request Request) (Report, error) {
	r := Report{Source: LegacyVersion, Fixture: true}
	if err := ctx.Err(); err != nil {
		return r, err
	}
	qualification, err := request.Qualification.Verify(e.PublicKey)
	if err != nil {
		return r, err
	}
	r.Target = qualification.Target
	if qualification.Scope != ScopeFixture || qualification.Source != LegacyVersion {
		return r, errors.New("production migration remains disabled even with signed receipt")
	}
	unlock, err := e.lock()
	if err != nil {
		return r, err
	}
	defer unlock()
	if _, err = e.load(); err == nil {
		return r, errors.New("migration receipt exists; recover pending transaction or retain previous backup before next attempt")
	} else if !errors.Is(err, os.ErrNotExist) {
		return r, err
	}
	old, err := update.InspectLegacy(e.Root)
	if err != nil || !old.Installed || old.Version != LegacyVersion || len(old.Issues) > 0 || old.FilesPresent != old.FilesRequired {
		return r, errors.New("legacy preflight failed")
	}
	bin, err := child(e.Root, binaryRel)
	if err != nil {
		return r, err
	}
	if _, err = os.Lstat(bin); !errors.Is(err, os.ErrNotExist) {
		return r, errors.New("candidate binary target already exists")
	}
	unit, err := child(e.Root, unitRel)
	if err != nil {
		return r, err
	}
	oldBytes, oldMode, err := read(unit, maxUnit)
	if err != nil {
		return r, err
	}
	newBytes, err := renderUnit(oldBytes, e.Root)
	if err != nil {
		return r, err
	}
	binary, _, err := read(request.BinaryPath, maxBinary)
	if err != nil || len(binary) == 0 || hash(binary) != qualification.BinarySHA256 {
		return r, errors.New("candidate binary does not match signed qualification")
	}
	for _, p := range []string{"old.unit", "new.unit", "candidate.bin", "backup", "verified"} {
		if _, err = os.Lstat(e.stage(p)); !errors.Is(err, os.ErrNotExist) {
			return r, errors.New("work directory is not empty; previous private data retained")
		}
	}
	if err = write(e.stage("old.unit"), oldBytes, 0600); err != nil {
		return r, err
	}
	if err = write(e.stage("new.unit"), newBytes, 0600); err != nil {
		return r, err
	}
	if err = write(e.stage("candidate.bin"), binary, 0700); err != nil {
		return r, err
	}
	staged := Candidate{Root: e.Root, Binary: e.stage("candidate.bin"), Unit: e.stage("new.unit"), Generation: "next"}
	if e.Runner.Preflight(ctx, staged) != nil {
		return r, errors.New("candidate preflight failed")
	}
	// Validate original and staged files again, after preflight.
	for _, check := range []struct {
		p   string
		h   string
		max int
	}{{unit, hash(oldBytes), maxUnit}, {e.stage("old.unit"), hash(oldBytes), maxUnit}, {e.stage("new.unit"), hash(newBytes), maxUnit}, {e.stage("candidate.bin"), qualification.BinarySHA256, maxBinary}} {
		b, _, err := read(check.p, check.max)
		if err != nil || hash(b) != check.h {
			return r, errors.New("migration file changed during preflight")
		}
	}
	r.Preflight = true
	j := receipt{Format: 1, Phase: "prepared", Target: qualification.Target, OldUnitHash: hash(oldBytes), OldUnitMode: uint32(oldMode), NewUnitHash: hash(newBytes), BinaryHash: qualification.BinarySHA256}
	if err = e.save(j); err != nil {
		return r, err
	}
	if err = e.activate(ctx, j, &r); err != nil {
		if rb := e.rollback(j); rb != nil {
			return r, fmt.Errorf("activation failed; rollback pending: %w", rb)
		}
		r.RolledBack = true
		return r, err
	}
	j.Phase = "committed"
	if err = e.save(j); err != nil {
		j.Phase = "prepared"
		if reset := e.save(j); reset != nil {
			return r, errors.New("migration receipt uncertain; preserve private backup")
		}
		if rb := e.rollback(j); rb != nil {
			return r, fmt.Errorf("receipt failed; rollback pending: %w", rb)
		}
		r.RolledBack = true
		return r, err
	}
	r.Committed = true
	return r, nil
}
func (e Engine) activate(ctx context.Context, j receipt, r *Report) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if e.Runner.StopPanel(ctx) != nil {
		return errors.New("existing panel failed to stop")
	}
	// The fixture is quiescent; a production controller must quiesce additional
	// writers/timers while keeping active VPN core connections untouched.
	if err := update.SnapshotLegacyFixture(ctx, e.Root, e.stage("backup")); err != nil {
		return errors.New("private legacy snapshot failed")
	}
	if err := update.RestoreLegacyFixture(ctx, e.stage("backup"), e.stage("verified")); err != nil {
		return errors.New("private legacy snapshot verification failed")
	}
	oldUnit, _, err := read(filepath.Join(e.stage("verified"), unitRel), maxUnit)
	if err != nil || hash(oldUnit) != j.OldUnitHash {
		return errors.New("service snapshot mismatch")
	}
	if err = os.RemoveAll(e.stage("verified")); err != nil {
		return err
	}
	r.SnapshotVerified = true
	unit, err := child(e.Root, unitRel)
	if err != nil {
		return err
	}
	live, _, err := read(unit, maxUnit)
	if err != nil || hash(live) != j.OldUnitHash {
		return errors.New("legacy service changed before switch")
	}
	nextUnit, _, err := read(e.stage("new.unit"), maxUnit)
	if err != nil || hash(nextUnit) != j.NewUnitHash {
		return errors.New("staged service changed")
	}
	binary, _, err := read(e.stage("candidate.bin"), maxBinary)
	if err != nil || hash(binary) != j.BinaryHash {
		return errors.New("staged binary changed")
	}
	bin, err := child(e.Root, binaryRel)
	if err != nil {
		return err
	}
	if _, err = os.Lstat(bin); !errors.Is(err, os.ErrNotExist) {
		return errors.New("candidate target collision")
	}
	if err = write(bin, binary, 0755); err != nil {
		return err
	}
	if err = write(unit, nextUnit, os.FileMode(j.OldUnitMode)); err != nil {
		return err
	}
	if e.Runner.ReloadPanelUnit(ctx) != nil {
		return errors.New("fixture panel unit reload failed")
	}
	if e.Runner.StartPanel(ctx) != nil {
		return errors.New("candidate failed to start")
	}
	c, err := e.candidate("next")
	if err != nil {
		return err
	}
	if e.Runner.Health(ctx, c) != nil {
		return errors.New("candidate health failed")
	}
	return ctx.Err()
}
func (e Engine) rollback(j receipt) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	old, mode, err := read(e.stage("old.unit"), maxUnit)
	if err != nil || mode != 0600 || hash(old) != j.OldUnitHash {
		return errors.New("old unit backup invalid")
	}
	unit, err := child(e.Root, unitRel)
	if err != nil {
		return err
	}
	live, _, err := read(unit, maxUnit)
	if err != nil || (hash(live) != j.OldUnitHash && hash(live) != j.NewUnitHash) {
		return errors.New("external unit edit conflicts with rollback")
	}
	bin, err := child(e.Root, binaryRel)
	if err != nil {
		return err
	}
	data, _, err := read(bin, maxBinary)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err == nil && hash(data) != j.BinaryHash {
		return errors.New("external candidate binary conflicts with rollback")
	}
	if e.Runner.StopPanel(ctx) != nil {
		return errors.New("panel failed to stop for rollback")
	}
	if err = write(unit, old, os.FileMode(j.OldUnitMode)); err != nil {
		return err
	}
	if err = os.Remove(bin); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err = fsyncDir(filepath.Dir(bin)); err != nil {
		return err
	}
	if e.Runner.ReloadPanelUnit(ctx) != nil {
		return errors.New("old panel reload failed")
	}
	if e.Runner.StartPanel(ctx) != nil {
		return errors.New("old panel start failed")
	}
	legacy, err := e.candidate("legacy")
	if err != nil {
		return err
	}
	if e.Runner.Health(ctx, legacy) != nil {
		return errors.New("old panel health failed")
	}
	j.Phase = "rolledback"
	return e.save(j)
}

// Recover rolls back an unfinished fixture transaction. A committed migration
// and its private snapshot are retained; they are not destroyed by recovery.
func (e Engine) Recover(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	unlock, err := e.lock()
	if err != nil {
		return err
	}
	defer unlock()
	j, err := e.load()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if j.Phase != "prepared" {
		return nil
	}
	return e.rollback(j)
}
