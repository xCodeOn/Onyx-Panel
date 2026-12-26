package update

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// DurableJob matches the existing native panel coordinator's persisted job
// format. The worker always recomputes the signed plan; supplied Plan is only
// an identity/receipt for presentation and must never drive file operations.
type DurableJob struct {
	ID         string `json:"id"`
	Version    string `json:"version"`
	Sequence   uint64 `json:"sequence"`
	ReleaseID  string `json:"release_id"`
	EngineRoot string `json:"engine_root"`
	Release    struct {
		Signed       SignedManifest `json:"signed"`
		ArtifactsDir string         `json:"artifacts_dir"`
	} `json:"release"`
	Plan    Plan  `json:"plan"`
	Created int64 `json:"created"`
}
type WorkerReceipt struct {
	ID      string `json:"id"`
	Phase   string `json:"phase"`
	Message string `json:"message"`
	Durable bool   `json:"durable"`
}
type JobWorker struct {
	Engine                            Engine
	JobFile, ReceiptFile, PackagesDir string
	// FixtureRoot restricts every path and requires a private temporary tree.
	// The actual production command is blocked separately.
	FixtureRoot string
}

func jobID(v string) bool {
	b, e := hex.DecodeString(v)
	return e == nil && len(b) == 16 && strings.ToLower(v) == v
}
func childOf(parent, child string) bool {
	rel, e := filepath.Rel(parent, child)
	return e == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}
func safeWorkerRoot(root string) bool {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return false
	}
	tmp, e := filepath.EvalSymlinks(os.TempDir())
	if e != nil || !childOf(tmp, root) {
		return false
	}
	real, e := filepath.EvalSymlinks(root)
	if e != nil || real != root {
		return false
	}
	fi, e := os.Lstat(root)
	return e == nil && fi.IsDir() && fi.Mode().Perm()&0077 == 0
}

type workerAuthority struct {
	runtime func() error
	release func(context.Context, DurableJob, Plan) error
}

func (w JobWorker) check() error { return w.checkWith(nil) }
func (w JobWorker) checkWith(authority *workerAuthority) error {
	if authority != nil {
		if authority.runtime == nil || authority.release == nil {
			return errors.New("qualified worker authority required")
		}
		if e := authority.runtime(); e != nil {
			return e
		}
		if w.FixtureRoot != "/" || w.Engine.Root != "/opt/onyx-next" || w.JobFile != "/var/lib/onyx-panel-update/native-job.json" || w.ReceiptFile != "/var/lib/onyx-panel-update/native-receipt.json" || w.PackagesDir != "/var/lib/onyx-panel-update/packages" {
			return errors.New("qualified worker fixed paths required")
		}
	} else if !safeWorkerRoot(w.FixtureRoot) {
		return errors.New("job worker requires private temporary fixture root")
	}
	if len(w.Engine.PublicKey) != ed25519.PublicKeySize || w.Engine.Controller == nil {
		return errors.New("explicit fixture worker trust/controller required")
	}
	for _, p := range []string{w.Engine.Root, w.JobFile, w.ReceiptFile, w.PackagesDir} {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || !childOf(w.FixtureRoot, p) {
			return errors.New("worker path outside fixture")
		}
		if p == w.JobFile || p == w.ReceiptFile {
			p = filepath.Dir(p)
		}
		real, e := filepath.EvalSymlinks(p)
		if e != nil || real != p {
			return errors.New("worker path is not a trusted fixture directory")
		}
		fi, e := os.Lstat(p)
		if e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
			return errors.New("unsafe worker directory")
		}
		if authority != nil {
			if e = trustedWorkerPath(p, true); e != nil {
				return e
			}
		}
	}
	if w.JobFile == w.ReceiptFile {
		return errors.New("worker job and receipt paths collide")
	}
	return nil
}
func (w JobWorker) Load() (DurableJob, error) { return w.load(nil) }
func (w JobWorker) load(authority *workerAuthority) (DurableJob, error) {
	var j DurableJob
	if err := w.checkWith(authority); err != nil {
		return j, err
	}
	fi, e := os.Lstat(w.JobFile)
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 {
		return j, errors.New("worker job must be private regular file")
	}
	if authority != nil {
		if e = trustedWorkerPath(w.JobFile, false); e != nil {
			return j, e
		}
	}
	raw, e := readLimitedFile(w.JobFile, 4<<20)
	if e != nil {
		return j, e
	}
	if e = decodeStrict(raw, &j); e != nil {
		return j, errors.New("invalid worker job JSON")
	}
	if !jobID(j.ID) || j.EngineRoot != w.Engine.Root || j.Created <= 0 || j.Created > time.Now().Add(5*time.Minute).Unix() {
		return j, errors.New("worker job identity invalid")
	}
	m, id, e := j.Release.Signed.Verify(w.Engine.PublicKey)
	if e != nil || id != j.ReleaseID || j.Sequence != m.Sequence || strings.TrimPrefix(j.Version, "v") != strings.TrimPrefix(m.Version, "v") || j.Plan.ReleaseID != id {
		return j, errors.New("worker job signature/identity mismatch")
	}
	dir := j.Release.ArtifactsDir
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || !childOf(w.PackagesDir, dir) {
		return j, errors.New("artifact source outside approved package directory")
	}
	real, e := filepath.EvalSymlinks(dir)
	if e != nil || real != dir {
		return j, errors.New("unsafe artifact source")
	}
	fi, e = os.Lstat(dir)
	if e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
		return j, errors.New("unsafe artifact source directory")
	}
	if authority != nil {
		if e = trustedWorkerPath(dir, true); e != nil {
			return j, e
		}
	}
	return j, nil
}
func (w JobWorker) save(id, phase string) error {
	messages := map[string]string{"running": "Внешний установщик проверяет подписанный релиз.", "done": "Подписанный релиз подтверждён.", "failed": "Обновление не завершено.", "interrupted": "Нужна проверка после прерванного обновления."}
	message, ok := messages[phase]
	if !ok {
		return errors.New("invalid worker receipt phase")
	}
	b, e := json.Marshal(WorkerReceipt{ID: id, Phase: phase, Message: message, Durable: true})
	if e != nil {
		return e
	}
	return atomicWrite(w.ReceiptFile, b, 0600)
}
func (w JobWorker) prior() (WorkerReceipt, error) {
	var r WorkerReceipt
	b, e := readLimitedFile(w.ReceiptFile, 64<<10)
	if errors.Is(e, os.ErrNotExist) {
		return r, nil
	}
	if e != nil {
		return r, e
	}
	fi, e := os.Lstat(w.ReceiptFile)
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
		return r, errors.New("unsafe prior worker receipt")
	}
	if e = decodeStrict(b, &r); e != nil || !jobID(r.ID) || !r.Durable {
		return r, errors.New("invalid prior worker receipt")
	}
	switch r.Phase {
	case "running", "done", "failed", "interrupted":
	default:
		return r, errors.New("unknown prior worker phase")
	}
	return r, nil
}

// RunFixture executes a durable signed job only against a private fixture.
// The terminal receipt is written only after independently checking active
// signed release integrity via a no-op Plan.
func (w JobWorker) RunFixture(ctx context.Context) (WorkerReceipt, error) { return w.run(ctx, nil) }

// RunAuthorized is only for the fixed-path production composition in migrate.
// The caller must enforce an opaque runtime permit before accessing host
// paths and independently qualify the candidate signed release before Apply.
func (w JobWorker) RunAuthorized(ctx context.Context, runtime func() error, release func(context.Context, DurableJob, Plan) error) (WorkerReceipt, error) {
	return w.run(ctx, &workerAuthority{runtime: runtime, release: release})
}
func (w JobWorker) run(ctx context.Context, authority *workerAuthority) (WorkerReceipt, error) {
	var out WorkerReceipt
	if e := w.checkWith(authority); e != nil {
		return out, e
	}
	lockPath := w.ReceiptFile + ".lock"
	// Use same advisory no-follow mechanism as release updater; a second
	// worker cannot overwrite another worker's signed job receipt.
	lock, err := workerLock(lockPath)
	if err != nil {
		return out, err
	}
	defer lock.Close()
	j, err := w.load(authority)
	if err != nil {
		return out, err
	}
	if authority != nil {
		if e := trustedWorkerPath(w.ReceiptFile, false); e != nil && !errors.Is(e, os.ErrNotExist) {
			return out, e
		}
	}
	prior, err := w.prior()
	if err != nil {
		return out, err
	}
	if prior.ID != "" && prior.ID != j.ID && (prior.Phase == "running" || (authority != nil && prior.Phase == "interrupted")) {
		return out, errors.New("another interrupted job needs reconciliation")
	}
	engine := w.Engine
	engine.Fetcher = DirectoryFetcher{Directory: j.Release.ArtifactsDir}
	if prior.ID == j.ID && (prior.Phase == "running" || (authority != nil && prior.Phase == "interrupted")) {
		if err = engine.Recover(ctx); err != nil {
			_ = w.save(j.ID, "interrupted")
			return out, err
		}
		if authority != nil && prior.Phase == "interrupted" {
			_ = w.save(j.ID, "failed")
			return out, errors.New("interrupted update recovered; explicit new job required")
		}
	}
	// No unverified completion even if an old receipt claimed done.
	plan, err := engine.Plan(ctx, j.Release.Signed)
	if err != nil {
		_ = w.save(j.ID, "failed")
		return out, err
	}
	if authority != nil {
		if err = authority.release(ctx, j, plan); err != nil {
			_ = w.save(j.ID, "failed")
			return out, err
		}
	}
	if plan.NoOp {
		if err = w.save(j.ID, "done"); err != nil {
			return out, err
		}
		return w.prior()
	}
	if prior.ID == j.ID && (prior.Phase == "failed" || prior.Phase == "interrupted" || prior.Phase == "done") {
		return out, errors.New("terminal job cannot be silently retried")
	}
	if err = w.save(j.ID, "running"); err != nil {
		return out, err
	}
	if _, err = engine.Apply(ctx, j.Release.Signed); err != nil {
		phase := "failed"
		if authority != nil {
			if _, pending, readErr := engine.readTransaction(); pending || readErr != nil {
				phase = "interrupted"
			}
		}
		_ = w.save(j.ID, phase)
		return out, err
	}
	plan, err = engine.Plan(ctx, j.Release.Signed)
	if err != nil || !plan.NoOp || plan.ReleaseID != j.ReleaseID {
		_ = w.save(j.ID, "failed")
		return out, errors.New("active signed release not confirmed")
	}
	if err = w.save(j.ID, "done"); err != nil {
		return out, err
	}
	return w.prior()
}

func workerLock(path string) (*os.File, error) {
	fd, e := syscall.Open(path, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0600)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
		f.Close()
		return nil, errors.New("invalid worker lock")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 || int(st.Uid) != os.Geteuid() {
		f.Close()
		return nil, errors.New("invalid worker lock links")
	}
	if e = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("worker already running")
	}
	return f, nil
}

func trustedWorkerPath(p string, dir bool) error {
	for at := p; ; at = filepath.Dir(at) {
		fi, e := os.Lstat(at)
		if e != nil {
			return e
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || fi.Mode().Perm()&0022 != 0 {
			return errors.New("untrusted worker path")
		}
		if at != p || dir {
			if !fi.IsDir() {
				return errors.New("untrusted worker directory")
			}
		} else if !fi.Mode().IsRegular() || st.Nlink != 1 {
			return errors.New("untrusted worker file")
		}
		if at == "/" {
			break
		}
	}
	return nil
}
