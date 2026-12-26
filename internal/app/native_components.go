package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/components"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const componentDir = "/var/lib/onyx-panel-components"
const componentJobPath = componentDir + "/native-job.json"
const componentReceiptPath = componentDir + "/native-receipt.json"
const componentJournalPath = componentDir + "/native-journal.json"
const componentMaintenancePath = componentDir + "/native-maintenance.json"
const componentPackages = componentDir + "/packages"
const componentMaxBinary int64 = 512 << 20

var componentTagRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{1,60}$`)
var componentVersionRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{1,60}$`)

type ComponentManifest struct {
	Format     int    `json:"format"`
	Component  string `json:"component"`
	Tag        string `json:"tag"`
	Version    string `json:"version"`
	SHA256     string `json:"sha256"`
	Size       int64  `json:"size"`
	Prerelease bool   `json:"prerelease"`
}
type signedComponentPackage struct {
	Manifest       ComponentManifest
	Digest         string
	Binary         string
	Raw, Signature []byte
}
type componentJob struct {
	ID        string `json:"id"`
	Component string `json:"component"`
	Tag       string `json:"tag"`
	PackageID string `json:"package_id"`
	Created   int64  `json:"created"`
}
type componentReceipt struct {
	ID        string `json:"id"`
	Component string `json:"component"`
	Tag       string `json:"tag"`
	PackageID string `json:"package_id"`
	Phase     string `json:"phase"`
}
type componentJournal struct {
	Job            componentJob
	OldSHA         string
	OldMode        uint32
	OldUID, OldGID uint32
	Snapshot       []byte
	CorePin        *componentPinSnapshot
	Phase          string
}
type ComponentRuntime interface {
	// ValidateCandidate must actually validate compatibility with current
	// component settings without making service changes.
	ValidateCandidate(context.Context, components.Spec, string) error
	SnapshotComponent(context.Context, components.Spec) ([]byte, error)
	// Activation must verify every affected running unit (including all OpenFlux
	// profiles or AWG tunnels) and not restart the panel.
	ActivateComponent(context.Context, components.Spec) error
	RestoreComponent(context.Context, components.Spec, []byte) error
}
type NativeComponentController struct {
	Root     string
	Commands platform.CommandExecutor
	Permit   *migrate.RuntimePermit
	Runtime  ComponentRuntime // injected only into the independent worker
	Clock    func() time.Time
}

var _ components.Controller = (*NativeComponentController)(nil)

func (c *NativeComponentController) now() time.Time {
	if c.Clock != nil {
		return c.Clock()
	}
	return time.Now()
}
func (c *NativeComponentController) scheduler() *ExternalUpdateScheduler {
	return &ExternalUpdateScheduler{Root: c.Root, Commands: c.Commands, Permit: c.Permit, Clock: c.Clock}
}
func (c *NativeComponentController) path(p string) string {
	return filepath.Join(c.Root, strings.TrimPrefix(p, "/"))
}
func (c *NativeComponentController) guard() error { return controllerRoot(c.Root, c.Permit) }
func validComponentTag(s string) bool {
	return componentTagRE.MatchString(s) && !strings.Contains(s, "..")
}
func (c *NativeComponentController) secureDir(p string, private bool) error {
	if e := c.guard(); e != nil {
		return e
	}
	if !updateChild(c.Root, p) {
		return errors.New("component path rejected")
	}
	for x := p; x != c.Root; x = filepath.Dir(x) {
		st, e := os.Lstat(x)
		if e != nil {
			return e
		}
		if !st.IsDir() || st.Mode().Perm()&0022 != 0 {
			return errors.New("unsafe component directory")
		}
		if v, ok := st.Sys().(*syscall.Stat_t); !ok || v.Uid != uint32(os.Geteuid()) {
			return errors.New("component directory ownership rejected")
		}
	}
	if private {
		st, e := os.Lstat(p)
		if e != nil || st.Mode().Perm()&0077 != 0 {
			return errors.New("component state directory is not private")
		}
	}
	return nil
}
func (c *NativeComponentController) openFile(path string, cap int64, private bool) (*os.File, os.FileInfo, error) {
	if e := c.secureDir(filepath.Dir(path), private); e != nil {
		return nil, nil, e
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, nil, e
	}
	f := os.NewFile(uintptr(fd), "component file")
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || private && st.Mode().Perm() != 0600 || st.Size() > cap {
		f.Close()
		return nil, nil, errors.New("unsafe component file")
	}
	if v, ok := st.Sys().(*syscall.Stat_t); !ok || v.Uid != uint32(os.Geteuid()) || v.Nlink != 1 {
		f.Close()
		return nil, nil, errors.New("component file ownership rejected")
	}
	return f, st, nil
}
func (c *NativeComponentController) read(path string, max int64, private bool) ([]byte, error) {
	f, _, e := c.openFile(path, max, private)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, errors.New("component file read failed")
	}
	return b, nil
}
func (c *NativeComponentController) hash(ctx context.Context, path string) (string, int64, error) {
	f, st, e := c.openFile(path, componentMaxBinary, false)
	if e != nil {
		return "", 0, e
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(&updateContextReader{ctx: ctx, r: f}, componentMaxBinary+1))
	if e != nil || n != st.Size() {
		return "", 0, errors.New("component binary read failed")
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// A signed candidate must still be a bounded native Linux amd64 ELF, not a
// script or archive presented as a binary. Runtime validation checks it again.
func (c *NativeComponentController) checkComponentELF(path string) error {
	f, st, e := c.openFile(path, componentMaxBinary, false)
	if e != nil {
		return e
	}
	defer f.Close()
	var h [64]byte
	if _, e = io.ReadFull(f, h[:]); e != nil {
		return errors.New("component ELF header missing")
	}
	if !bytes.Equal(h[:4], []byte{0x7f, 'E', 'L', 'F'}) || h[4] != 2 || h[5] != 1 || h[6] != 1 || binary.LittleEndian.Uint16(h[18:20]) != 62 || binary.LittleEndian.Uint32(h[20:24]) != 1 || binary.LittleEndian.Uint16(h[52:54]) != 64 {
		return errors.New("component is not Linux amd64 ELF")
	}
	typ := binary.LittleEndian.Uint16(h[16:18])
	if typ != 2 && typ != 3 {
		return errors.New("component ELF is not executable")
	}
	off := binary.LittleEndian.Uint64(h[32:40])
	size := binary.LittleEndian.Uint16(h[54:56])
	count := binary.LittleEndian.Uint16(h[56:58])
	if off < 64 || size != 56 || count == 0 || count > 128 || off > uint64(st.Size()) || uint64(size)*uint64(count) > uint64(st.Size())-off {
		return errors.New("component ELF program table invalid")
	}
	load := false
	for i := uint16(0); i < count; i++ {
		var ph [56]byte
		if _, e = f.ReadAt(ph[:], int64(off)+int64(i)*56); e != nil {
			return errors.New("component ELF program invalid")
		}
		if binary.LittleEndian.Uint32(ph[:4]) == 1 {
			pos := binary.LittleEndian.Uint64(ph[8:16])
			n := binary.LittleEndian.Uint64(ph[32:40])
			m := binary.LittleEndian.Uint64(ph[40:48])
			if pos > uint64(st.Size()) || n > uint64(st.Size())-pos || m < n {
				return errors.New("component ELF load segment invalid")
			}
			if n > 0 && binary.LittleEndian.Uint32(ph[4:8])&1 != 0 {
				load = true
			}
		}
	}
	if !load {
		return errors.New("component ELF has no executable segment")
	}
	return nil
}
func (c *NativeComponentController) packageAt(ctx context.Context, component, tag string) (signedComponentPackage, error) {
	var p signedComponentPackage
	if _, ok := components.Specs()[component]; !ok || !validComponentTag(tag) {
		return p, errors.New("component package identity rejected")
	}
	dir := filepath.Join(c.path(componentPackages), component, tag)
	raw, e := c.read(filepath.Join(dir, "manifest.json"), 64<<10, false)
	if e != nil {
		return p, e
	}
	sig, e := c.read(filepath.Join(dir, "manifest.sig"), ed25519.SignatureSize, false)
	if e != nil {
		return p, e
	}
	pub, e := c.read(c.path(migrate.ReleasePublicKeyPath), ed25519.PublicKeySize, false)
	if e != nil {
		return p, e
	}
	if len(pub) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(pub), raw, sig) {
		return p, errors.New("component signature rejected")
	}
	var m ComponentManifest
	if e = json.Unmarshal(raw, &m); e != nil {
		return p, errors.New("component manifest invalid")
	}
	canon, e := json.Marshal(m)
	if e != nil || !bytes.Equal(raw, canon) || m.Format != 1 || m.Component != component || m.Tag != tag || !componentVersionRE.MatchString(m.Version) || !updateHex(m.SHA256, 32) || m.Size <= 0 || m.Size > componentMaxBinary {
		return p, errors.New("component manifest identity rejected")
	}
	if component == "mtproto" && tag != "refresh" || component != "mtproto" && tag == "refresh" || m.Prerelease && component != "openflux" {
		return p, errors.New("component release type rejected")
	}
	if component != "mtproto" && safeVersion(m.Version) != safeVersion(tag) {
		return p, errors.New("component version mismatch")
	}
	binary := filepath.Join(dir, "binary")
	h, n, e := c.hash(ctx, binary)
	if e != nil || h != m.SHA256 || n != m.Size {
		return p, errors.New("component artifact digest mismatch")
	}
	if e = c.checkComponentELF(binary); e != nil {
		return p, e
	}
	id := sha256.Sum256(raw)
	return signedComponentPackage{Manifest: m, Digest: hex.EncodeToString(id[:]), Binary: binary, Raw: raw, Signature: sig}, nil
}
func (c *NativeComponentController) catalog(ctx context.Context, component string) ([]signedComponentPackage, error) {
	if e := c.guard(); e != nil {
		return nil, e
	}
	dir := filepath.Join(c.path(componentPackages), component)
	if e := c.secureDir(dir, false); os.IsNotExist(e) {
		return nil, nil
	} else if e != nil {
		return nil, e
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return nil, e
	}
	if len(entries) > 64 {
		return nil, errors.New("component package count exceeds limit")
	}
	out := []signedComponentPackage{}
	for _, ent := range entries {
		if !ent.IsDir() || !validComponentTag(ent.Name()) {
			continue
		}
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		p, e := c.packageAt(ctx, component, ent.Name())
		if e != nil {
			return nil, e
		}
		out = append(out, p)
	}
	return out, nil
}
func componentBySpec(spec components.Spec) (string, error) {
	for id, s := range components.Specs() {
		if s == spec {
			return id, nil
		}
	}
	return "", errors.New("component spec rejected")
}
func (c *NativeComponentController) Current(ctx context.Context, spec components.Spec) (string, error) {
	id, e := componentBySpec(spec)
	if e != nil {
		return "", e
	}
	h, n, e := c.hash(ctx, c.path(spec.Binary))
	if os.IsNotExist(e) {
		return "не установлен", nil
	}
	if e != nil {
		return "", e
	}
	packages, e := c.catalog(ctx, id)
	if e != nil {
		return "", e
	}
	known := ""
	for _, p := range packages {
		if p.Manifest.SHA256 == h && p.Manifest.Size == n {
			version := safeVersion(p.Manifest.Version)
			if known != "" && known != version {
				return "установлен", nil
			}
			known = version
		}
	}
	if known != "" {
		return known, nil
	}
	// Unknown legacy installed binary: never execute unverified code or trust a
	// version stamp alone. No false version assertion.
	if id == "mtproto" {
		return "неизвестно", nil
	}
	return "установлен", nil
}
func (c *NativeComponentController) Tags(ctx context.Context, spec components.Spec) ([]string, error) {
	id, e := componentBySpec(spec)
	if e != nil {
		return nil, e
	}
	pack, e := c.catalog(ctx, id)
	if e != nil {
		return nil, e
	}
	out := []string{}
	for _, p := range pack {
		if !p.Manifest.Prerelease {
			out = append(out, p.Manifest.Tag)
		}
	}
	return out, nil
}
func (c *NativeComponentController) Releases(ctx context.Context, repo string) ([]components.Release, error) {
	spec := components.Specs()["openflux"]
	if repo != spec.Repo && repo != spec.Upstream {
		return nil, errors.New("component repository rejected")
	}
	pack, e := c.catalog(ctx, "openflux")
	if e != nil {
		return nil, e
	}
	out := []components.Release{}
	for _, p := range pack {
		if p.Manifest.Prerelease == (repo == spec.Upstream) {
			out = append(out, components.Release{Tag: p.Manifest.Tag, Prerelease: p.Manifest.Prerelease, Assets: []string{components.OpenFluxAsset}})
		}
	}
	return out, nil
}
func (c *NativeComponentController) Verify(ctx context.Context, t components.Target) (bool, error) {
	spec, ok := components.Specs()[t.Component]
	if !ok || spec.Mode != t.Mode {
		return false, errors.New("component target rejected")
	}
	p, e := c.packageAt(ctx, t.Component, t.Tag)
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	return p.Digest != "", nil
}
func (c *NativeComponentController) loadJob() (componentJob, error) {
	var j componentJob
	b, e := c.read(c.path(componentJobPath), 64<<10, true)
	if e != nil {
		return j, e
	}
	if json.Unmarshal(b, &j) != nil || !updateHex(j.ID, 16) || !updateHex(j.PackageID, 32) || !validComponentTag(j.Tag) || j.Created <= 0 || j.Created > c.now().Add(5*time.Minute).Unix() {
		return j, errors.New("invalid component job")
	}
	canon, _ := json.Marshal(j)
	if !bytes.Equal(bytes.TrimSpace(b), canon) {
		return j, errors.New("noncanonical component job")
	}
	if _, ok := components.Specs()[j.Component]; !ok {
		return j, errors.New("invalid component job")
	}
	return j, nil
}
func (c *NativeComponentController) receipt() (componentReceipt, error) {
	var r componentReceipt
	b, e := c.read(c.path(componentReceiptPath), 64<<10, true)
	if e != nil {
		return r, e
	}
	if json.Unmarshal(b, &r) != nil || !updateHex(r.ID, 16) || !updateHex(r.PackageID, 32) || !validComponentTag(r.Tag) {
		return r, errors.New("invalid component receipt")
	}
	canon, _ := json.Marshal(r)
	if !bytes.Equal(bytes.TrimSpace(b), canon) {
		return r, errors.New("noncanonical component receipt")
	}
	switch r.Phase {
	case "running", "done", "failed", "interrupted":
	default:
		return r, errors.New("invalid component receipt phase")
	}
	return r, nil
}
func matchComponentReceipt(j componentJob, r componentReceipt) bool {
	return r.ID == j.ID && r.Component == j.Component && r.Tag == j.Tag && r.PackageID == j.PackageID
}
func (c *NativeComponentController) saveReceipt(j componentJob, phase string) error {
	return store.AtomicJSON(c.path(componentReceiptPath), componentReceipt{j.ID, j.Component, j.Tag, j.PackageID, phase})
}
func (c *NativeComponentController) lock(fn func() error) error {
	if e := c.secureDir(c.path(componentDir), true); e != nil {
		return e
	}
	return store.WithLock(c.path(componentDir+"/native-component.lock"), fn)
}
func (c *NativeComponentController) Start(ctx context.Context, t components.Target) (components.Job, error) {
	if !updateHex(t.JobID, 16) {
		return components.Job{}, errors.New("invalid component job ID")
	}
	ok, e := c.Verify(ctx, t)
	if e != nil || !ok {
		return components.Job{}, errors.New("component package unavailable")
	}
	p, e := c.packageAt(ctx, t.Component, t.Tag)
	if e != nil {
		return components.Job{}, e
	}
	// No update is started from the panel unless the separate approved systemd
	// component worker is present and idle.
	if c.Commands == nil {
		return components.Job{}, errors.New("component scheduler unavailable")
	}
	j := componentJob{t.JobID, t.Component, t.Tag, p.Digest, c.now().Unix()}
	e = c.lock(func() error {
		if _, e := os.Lstat(c.path(componentMaintenancePath)); e == nil || !os.IsNotExist(e) {
			return errors.New("component maintenance pending")
		}
		if _, e := os.Lstat(c.path(componentJournalPath)); e == nil || !os.IsNotExist(e) {
			return errors.New("component recovery pending")
		}
		if prior, e := c.receipt(); e == nil && (prior.Phase == "running" || prior.Phase == "interrupted") {
			return errors.New("component worker busy or interrupted")
		} else if e != nil && !os.IsNotExist(e) {
			return e
		}
		st, e := c.componentUnit(ctx)
		if e != nil {
			return e
		}
		if st.job != 0 || (st.active != "inactive" && st.active != "failed") {
			return errors.New("component worker busy")
		}
		if e = store.AtomicJSON(c.path(componentJobPath), j); e != nil {
			return e
		}
		return nil
	})
	if e != nil {
		return components.Job{}, e
	}
	res, e := c.Commands.Run(ctx, platform.Command{Executable: platform.Systemctl, Args: []string{"start", "--no-block", migrate.NativeComponentUnitName}})
	if e != nil || res.Code != 0 {
		return components.Job{}, &components.PendingError{Message: "Запуск обновления не подтверждён; требуется проверка службы."}
	}
	if r, e := c.receipt(); e == nil && matchComponentReceipt(j, r) {
		return c.statusReceipt(ctx, j, r)
	}
	st, e := c.componentUnit(ctx)
	if e == nil && (st.job != 0 || st.active == "activating" || st.active == "active") {
		return components.Job{Phase: "running", Message: "Подписанный пакет передан внешней службе."}, nil
	}
	if r, e := c.receipt(); e == nil && matchComponentReceipt(j, r) {
		return c.statusReceipt(ctx, j, r)
	}
	return components.Job{}, &components.PendingError{Message: "Запуск обновления не подтверждён; требуется проверка службы."}
}
func (c *NativeComponentController) Status(ctx context.Context, t components.Target) (components.Job, error) {
	j, e := c.loadJob()
	if e != nil {
		return components.Job{}, e
	}
	if j.ID != t.JobID || j.Component != t.Component || j.Tag != t.Tag {
		return components.Job{}, errors.New("stale component job")
	}
	r, e := c.receipt()
	if os.IsNotExist(e) || e == nil && !matchComponentReceipt(j, r) {
		return components.Job{Phase: "queued", Message: "Ожидается подтверждение внешней службы."}, nil
	}
	if e != nil {
		return components.Job{}, e
	}
	return c.statusReceipt(ctx, j, r)
}
func (c *NativeComponentController) statusReceipt(ctx context.Context, j componentJob, r componentReceipt) (components.Job, error) {
	if !matchComponentReceipt(j, r) {
		return components.Job{}, errors.New("stale component receipt")
	}
	if r.Phase == "done" || r.Phase == "failed" {
		if _, e := os.Lstat(c.path(componentMaintenancePath)); e == nil {
			return components.Job{Phase: "running", Message: "Проверяется завершение обслуживания."}, nil
		} else if !os.IsNotExist(e) {
			return components.Job{}, e
		}
		if _, e := os.Lstat(c.path(componentJournalPath)); e == nil || !os.IsNotExist(e) {
			return components.Job{}, errors.New("component terminal journal pending")
		}
	}
	switch r.Phase {
	case "done":
		p, e := c.packageAt(ctx, j.Component, j.Tag)
		if e != nil || p.Digest != j.PackageID {
			return components.Job{}, errors.New("completed component package unverified")
		}
		h, n, e := c.hash(ctx, c.path(components.Specs()[j.Component].Binary))
		if e != nil || h != p.Manifest.SHA256 || n != p.Manifest.Size {
			return components.Job{}, errors.New("installed component digest unverified")
		}
		if hasManagedCorePin(j.Component) {
			if got, e := c.readQualifiedCoreDigest(j.Component, strings.Repeat("0", 64)); e != nil || got != p.Manifest.SHA256 {
				return components.Job{}, errors.New("installed component committed proof unavailable")
			}
		}
		return components.Job{Phase: "done", Message: "Подписанный компонент установлен; проверка службы пройдена."}, nil
	case "failed":
		return components.Job{Phase: "failed", Message: "Изменение отменено; прежний компонент сохранён."}, nil
	case "interrupted":
		return components.Job{Phase: "running", Message: "Обновление прервано; требуется восстановление."}, nil
	default:
		return components.Job{Phase: "running", Message: "Внешняя служба обновляет компонент."}, nil
	}
}
func (c *NativeComponentController) componentUnit(ctx context.Context) (externalUnitState, error) {
	return c.scheduler().approvedUnit(ctx, migrate.NativeComponentUnitName, migrate.NativeComponentUnitContent(), "run-component-job")
}

// copyComponent writes the verified exact file into an atomic sibling, then
// syncs the containing directory. Only fixed worker-derived paths call it.
func (c *NativeComponentController) copyComponent(ctx context.Context, source, target, expected string, mode os.FileMode, uid, gid int) error {
	f, st, e := c.openFile(source, componentMaxBinary, false)
	if e != nil {
		return e
	}
	defer f.Close()
	if e = c.secureDir(filepath.Dir(target), false); e != nil {
		return e
	}
	tmp, e := os.CreateTemp(filepath.Dir(target), ".onyx-component-")
	if e != nil {
		return e
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	h := sha256.New()
	n, e := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(&updateContextReader{ctx: ctx, r: f}, componentMaxBinary+1))
	if e != nil || n != st.Size() || hex.EncodeToString(h.Sum(nil)) != expected {
		return errors.New("component copy digest mismatch")
	}
	if e = tmp.Chown(uid, gid); e != nil {
		return e
	}
	if e = tmp.Chmod(mode); e != nil {
		return e
	}
	if e = tmp.Sync(); e != nil {
		return e
	}
	if e = tmp.Close(); e != nil {
		return e
	}
	if e = os.Rename(tmp.Name(), target); e != nil {
		return e
	}
	return syncFluxDir(filepath.Dir(target))
}
func (c *NativeComponentController) backupPath() string {
	return c.path(componentDir + "/native-prior.bin")
}
func (c *NativeComponentController) clearComponentJournal() error {
	if e := os.Remove(c.path(componentJournalPath)); e != nil && !os.IsNotExist(e) {
		return e
	}
	if e := syncFluxDir(c.path(componentDir)); e != nil {
		return e
	}
	if e := os.Remove(c.backupPath()); e != nil && !os.IsNotExist(e) {
		return e
	}
	if e := syncFluxDir(c.path(componentDir)); e != nil {
		return e
	}
	return c.clearComponentMaintenance()
}
func (c *NativeComponentController) clearComponentMaintenance() error {
	if e := os.Remove(c.path(componentMaintenancePath)); e != nil && !os.IsNotExist(e) {
		return e
	}
	return syncFluxDir(c.path(componentDir))
}
func (c *NativeComponentController) maintenance(j componentJob) (bool, error) {
	b, e := c.read(c.path(componentMaintenancePath), 64<<10, true)
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	var mark componentJob
	if json.Unmarshal(b, &mark) != nil || mark != j {
		return false, errors.New("component maintenance marker conflict")
	}
	canonical, _ := json.Marshal(mark)
	if !bytes.Equal(bytes.TrimSpace(b), canonical) {
		return false, errors.New("invalid component maintenance marker")
	}
	return true, nil
}
func (c *NativeComponentController) recoverComponent(ctx context.Context, j componentJob, spec components.Spec, p signedComponentPackage) error {
	raw, e := c.read(c.path(componentJournalPath), 2<<20, true)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	var old componentJournal
	if json.Unmarshal(raw, &old) != nil || old.Job != j || !updateHex(old.OldSHA, 32) || old.OldMode != 0755 || old.OldUID != uint32(os.Geteuid()) || len(old.Snapshot) > 1<<20 {
		return errors.New("component rollback journal invalid")
	}
	if hasManagedCorePin(j.Component) != (old.CorePin != nil) {
		return errors.New("component rollback core pin snapshot missing")
	}
	if old.CorePin != nil && strings.TrimSpace(string(old.CorePin.Raw)) != old.OldSHA {
		return errors.New("component rollback pin snapshot mismatch")
	}
	if old.Phase == "committed" {
		h, n, e := c.hash(ctx, c.path(spec.Binary))
		if e != nil || h != p.Manifest.SHA256 || n != p.Manifest.Size {
			return errors.New("committed component hash mismatch")
		}
		if hasManagedCorePin(j.Component) {
			if e = c.publishCoreProof(j, p); e != nil {
				return e
			}
		}
		if e = c.saveReceipt(j, "done"); e != nil {
			return e
		}
		return c.clearComponentJournal()
	}
	if old.Phase != "prepared" {
		return errors.New("component rollback journal invalid")
	}
	target := c.path(spec.Binary)
	h, _, e := c.hash(ctx, target)
	if e != nil || h != old.OldSHA && h != p.Manifest.SHA256 {
		return errors.New("component rollback conflict")
	}
	if old.CorePin != nil {
		current, e := c.readCorePin(j.Component)
		if e != nil || (!bytes.Equal(current.Raw, old.CorePin.Raw) && string(current.Raw) != p.Manifest.SHA256+"\n") || current.UID != old.CorePin.UID || current.GID != old.CorePin.GID || current.Mode != old.CorePin.Mode {
			return errors.New("component pin rollback conflict")
		}
	}
	if e = c.copyComponent(ctx, c.backupPath(), target, old.OldSHA, os.FileMode(old.OldMode), int(old.OldUID), int(old.OldGID)); e != nil {
		return e
	}
	if old.CorePin != nil {
		if e = c.writeCorePin(j.Component, old.CorePin.Raw, *old.CorePin); e != nil {
			return e
		}
		if j.Component == "xray" {
			transition, ok := c.Runtime.(xrayTransitionRuntime)
			if !ok {
				return errors.New("Xray runtime rebind unavailable")
			}
			if e = transition.RebindXrayDigest(ctx, old.OldSHA); e != nil {
				return e
			}
		}
	}
	if e = c.Runtime.RestoreComponent(ctx, spec, old.Snapshot); e != nil {
		return e
	}
	if e = c.saveReceipt(j, "failed"); e != nil {
		return e
	}
	return c.clearComponentJournal()
}

func (c *NativeComponentController) quiesce(ctx context.Context, id string) error {
	if drain, ok := c.Runtime.(interface {
		QuiesceComponent(context.Context, string) error
	}); ok {
		return drain.QuiesceComponent(ctx, id)
	}
	if c.Root == "/" {
		return errors.New("component maintenance drain unavailable")
	}
	return nil
}

// RunComponentJob is invoked by a separately supervised worker, never HTTP.
// It preserves the former installed binary and ownership in a durable journal.
func (c *NativeComponentController) RunComponentJob(ctx context.Context) error {
	if c.Runtime == nil {
		return errors.New("component runtime unavailable")
	}
	lock, e := migrate.AcquireInstallerLock(ctx, c.Root, c.Permit)
	if e != nil {
		return e
	}
	defer lock.Close()
	return c.lock(func() error {
		j, e := c.loadJob()
		if e != nil {
			return e
		}
		p, e := c.packageAt(ctx, j.Component, j.Tag)
		if e != nil || p.Digest != j.PackageID {
			return errors.New("component job package mismatch")
		}
		spec := components.Specs()[j.Component]
		// A released installer lock does not mean an interrupted transaction
		// is safe to overlap. Reject all other persisted maintenance markers.
		for _, marker := range []string{"/opt/onyx-next/.onyx-update-journal.json", "/var/lib/onyx-panel-migration/release-migration.json", "/var/lib/onyx-panel/system-maintenance.json"} {
			if _, e := os.Lstat(c.path(marker)); e == nil || !os.IsNotExist(e) {
				return errors.New("another maintenance transaction pending")
			}
		}
		marked, e := c.maintenance(j)
		if e != nil {
			return e
		}
		if _, e = os.Lstat(c.path(componentJournalPath)); e == nil {
			if !marked {
				if e = store.AtomicJSON(c.path(componentMaintenancePath), j); e != nil {
					return e
				}
			}
			if e = c.quiesce(ctx, j.ID); e != nil {
				return e
			}
			return c.recoverComponent(ctx, j, spec, p)
		} else if !os.IsNotExist(e) {
			return e
		}
		if prior, e := c.receipt(); e == nil && matchComponentReceipt(j, prior) {
			if prior.Phase == "done" {
				h, n, e := c.hash(ctx, c.path(spec.Binary))
				if e != nil || h != p.Manifest.SHA256 || n != p.Manifest.Size {
					return errors.New("component installed digest mismatch")
				}
				if hasManagedCorePin(j.Component) {
					if e = c.verifyCorePin(j.Component, p.Manifest.SHA256); e != nil {
						return e
					}
				}
				if marked {
					return c.clearComponentMaintenance()
				}
				return nil
			}
			if marked && (prior.Phase == "failed" || prior.Phase == "running") {
				// No journal means binary publication never began, or completed
				// rollback already removed its journal before marker cleanup.
				if e = c.saveReceipt(j, "failed"); e != nil {
					return e
				}
				return c.clearComponentJournal()
			}
			return errors.New("component job already attempted")
		} else if e != nil && !os.IsNotExist(e) {
			return e
		}
		// Marker blocks new requests and cancels worker groups before binary
		// snapshot or replacement. Production must separately drain active work.
		if !marked {
			if e = store.AtomicJSON(c.path(componentMaintenancePath), j); e != nil {
				return e
			}
		}
		if e = c.saveReceipt(j, "running"); e != nil {
			return e
		}
		fail := func(err error) error {
			if e := c.saveReceipt(j, "failed"); e != nil {
				return errors.Join(err, e)
			}
			if e := c.clearComponentJournal(); e != nil {
				return errors.Join(err, e)
			}
			return err
		}
		if e = c.quiesce(ctx, j.ID); e != nil {
			return fail(e)
		}
		target := c.path(spec.Binary)
		// Existing binary is required for an in-place update with guaranteed
		// rollback; first installation belongs to qualified bootstrap.
		old, st, e := c.openFile(target, componentMaxBinary, false)
		if e != nil {
			return fail(e)
		}
		old.Close()
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || st.Mode().Perm() != 0755 {
			return fail(errors.New("prior component binary metadata rejected"))
		}
		oldSHA, _, e := c.hash(ctx, target)
		if e != nil {
			return fail(e)
		}
		var corePin *componentPinSnapshot
		var transition xrayTransitionRuntime
		if hasManagedCorePin(j.Component) {
			pin, e := c.readCorePin(j.Component)
			if e != nil || strings.TrimSpace(string(pin.Raw)) != oldSHA {
				return fail(errors.New("prior component pin differs from binary"))
			}
			corePin = &pin
			if j.Component == "xray" {
				var ok bool
				transition, ok = c.Runtime.(xrayTransitionRuntime)
				if !ok {
					return fail(errors.New("Xray digest transition runtime unavailable"))
				}
			}
		}
		if e = c.Runtime.ValidateCandidate(ctx, spec, p.Binary); e != nil {
			return fail(errors.New("component candidate validation failed"))
		}
		snapshot, e := c.Runtime.SnapshotComponent(ctx, spec)
		if e != nil || len(snapshot) > 1<<20 {
			return fail(errors.New("component runtime snapshot failed"))
		}
		if e = c.copyComponent(ctx, target, c.backupPath(), oldSHA, 0600, os.Geteuid(), os.Getegid()); e != nil {
			return fail(e)
		}
		journal := componentJournal{Job: j, OldSHA: oldSHA, OldMode: uint32(st.Mode().Perm()), OldUID: owner.Uid, OldGID: owner.Gid, Snapshot: snapshot, CorePin: corePin, Phase: "prepared"}
		if e = store.AtomicJSON(c.path(componentJournalPath), journal); e != nil {
			_ = c.saveReceipt(j, "interrupted")
			return errors.New("component journal preparation uncertain")
		}
		rollback := func() error {
			rb, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			if e := c.recoverComponent(rb, j, spec, p); e != nil {
				_ = c.saveReceipt(j, "interrupted")
				return errors.New("component rollback pending")
			}
			return errors.New("component update rolled back")
		}
		h, _, e := c.hash(ctx, target)
		if e != nil || h != oldSHA {
			return rollback()
		}
		if corePin != nil {
			current, e := c.readCorePin(j.Component)
			if e != nil || !bytes.Equal(current.Raw, corePin.Raw) || current.UID != corePin.UID || current.GID != corePin.GID || current.Mode != corePin.Mode {
				return rollback()
			}
			if transition != nil {
				if e = transition.BeforeXraySwitch(ctx, oldSHA); e != nil {
					return fail(e)
				}
			}
		}
		if e = c.copyComponent(ctx, p.Binary, target, p.Manifest.SHA256, 0755, int(owner.Uid), int(owner.Gid)); e != nil {
			return rollback()
		}
		if corePin != nil {
			if e = c.writeCorePin(j.Component, []byte(p.Manifest.SHA256+"\n"), *corePin); e != nil {
				return rollback()
			}
			if transition != nil {
				if e = transition.RebindXrayDigest(ctx, p.Manifest.SHA256); e != nil {
					return rollback()
				}
			}
		}
		if e = c.Runtime.ActivateComponent(ctx, spec); e != nil {
			return rollback()
		}
		h, n, e := c.hash(ctx, target)
		if e != nil || h != p.Manifest.SHA256 || n != p.Manifest.Size {
			return rollback()
		}
		journal.Phase = "committed"
		if e = store.AtomicJSON(c.path(componentJournalPath), journal); e != nil {
			return rollback()
		}
		if hasManagedCorePin(j.Component) {
			if e = c.publishCoreProof(j, p); e != nil {
				return e
			}
		}
		if e = c.saveReceipt(j, "done"); e != nil {
			return e
		}
		return c.clearComponentJournal()
	})
}
