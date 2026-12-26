package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

// ExternalUpdateScheduler only schedules the installed, bootstrap-owned
// systemd oneshot. It neither performs updates nor accepts request-selected
// command/unit/path arguments. Production is protected by RuntimePermit.
type ExternalUpdateScheduler struct {
	Root     string
	Commands platform.CommandExecutor
	Permit   *migrate.RuntimePermit
	Clock    func() time.Time
}

var _ NativeUpdateScheduler = (*ExternalUpdateScheduler)(nil)

func (s *ExternalUpdateScheduler) now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}
	return time.Now()
}
func (s *ExternalUpdateScheduler) path(p string) string {
	return filepath.Join(s.Root, strings.TrimPrefix(p, "/"))
}
func (s *ExternalUpdateScheduler) checkRoot() error {
	if s == nil || s.Commands == nil {
		return errors.New("external update command adapter unavailable")
	}
	if e := controllerRoot(s.Root, s.Permit); e != nil {
		return e
	}
	if s.Root == "/" && os.Geteuid() != 0 {
		return errors.New("external update requires root")
	}
	return nil
}
func (s *ExternalUpdateScheduler) read(path string, max int64, private bool) ([]byte, error) {
	if e := s.checkRoot(); e != nil {
		return nil, e
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("invalid updater path")
	}
	dir := filepath.Dir(path)
	real, e := filepath.EvalSymlinks(dir)
	if e != nil || real != dir {
		return nil, errors.New("unsafe updater state directory")
	}
	// All intermediates below the configured root must be owner-controlled.
	for current := dir; current != s.Root; current = filepath.Dir(current) {
		if current == "/" || current == "." {
			return nil, errors.New("updater path outside root")
		}
		st, e := os.Lstat(current)
		if e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
			return nil, errors.New("unsafe updater parent directory")
		}
		if x, ok := st.Sys().(*syscall.Stat_t); !ok || x.Uid != uint32(os.Geteuid()) {
			return nil, errors.New("updater directory ownership rejected")
		}
	}
	if private {
		st, e := os.Lstat(dir)
		if e != nil || st.Mode().Perm()&0077 != 0 {
			return nil, errors.New("updater state directory is not private")
		}
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), "updater metadata")
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || private && st.Mode().Perm() != 0600 || st.Size() > max {
		return nil, errors.New("unsafe updater metadata")
	}
	if x, ok := st.Sys().(*syscall.Stat_t); !ok || x.Uid != uint32(os.Geteuid()) || x.Nlink != 1 {
		return nil, errors.New("updater metadata ownership rejected")
	}
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, errors.New("updater metadata exceeds limit")
	}
	return b, nil
}
func updateHex(s string, n int) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == n && strings.ToLower(s) == s
}
func updateChild(parent, child string) bool {
	rel, e := filepath.Rel(parent, child)
	return e == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}
func (s *ExternalUpdateScheduler) job(id string) (NativeUpdateJob, []byte, error) {
	var j NativeUpdateJob
	if !updateHex(id, 16) {
		return j, nil, errors.New("invalid updater job ID")
	}
	raw, e := s.read(s.path(migrate.NativeUpdateJobPath), 4<<20, true)
	if e != nil {
		return j, nil, e
	}
	if e = json.Unmarshal(raw, &j); e != nil {
		return j, nil, errors.New("invalid updater job")
	}
	canonical, e := json.Marshal(j)
	if e != nil || (!bytes.Equal(raw, canonical) && !bytes.Equal(raw, append(append([]byte(nil), canonical...), '\n'))) {
		return j, nil, errors.New("updater job not exact canonical JSON")
	}
	if j.ID != id || !updateHex(j.ReleaseID, 32) || j.EngineRoot != s.path("/opt/onyx-next") || j.Plan.ReleaseID != j.ReleaseID || j.Created <= 0 || j.Created > s.now().Add(5*time.Minute).Unix() {
		return j, nil, errors.New("updater job identity mismatch")
	}
	pub, e := s.read(s.path(migrate.ReleasePublicKeyPath), ed25519.PublicKeySize, false)
	if e != nil || len(pub) != ed25519.PublicKeySize {
		return j, nil, errors.New("release trust key unavailable")
	}
	manifest, releaseID, e := j.Release.Signed.Verify(ed25519.PublicKey(pub))
	if e != nil || releaseID != j.ReleaseID || manifest.Sequence != j.Sequence || safeVersion(manifest.Version) != safeVersion(j.Version) {
		return j, nil, errors.New("updater job signature mismatch")
	}
	dir := j.Release.ArtifactsDir
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || !updateChild(s.path(migrate.UpdatePackagesPath), dir) {
		return j, nil, errors.New("updater artifact source rejected")
	}
	real, e := filepath.EvalSymlinks(dir)
	if e != nil || real != dir {
		return j, nil, errors.New("updater artifact directory unsafe")
	}
	for p := dir; p != s.Root; p = filepath.Dir(p) {
		st, e := os.Lstat(p)
		if e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
			return j, nil, errors.New("updater artifact directory unsafe")
		}
		if x, ok := st.Sys().(*syscall.Stat_t); !ok || x.Uid != uint32(os.Geteuid()) {
			return j, nil, errors.New("updater artifact owner rejected")
		}
	}
	return j, canonical, nil
}
func (s *ExternalUpdateScheduler) receipt() (NativeUpdateReceipt, error) {
	var r update.WorkerReceipt
	raw, e := s.read(s.path(migrate.NativeUpdateReceiptPath), 64<<10, true)
	if e != nil {
		return NativeUpdateReceipt{}, e
	}
	if e = json.Unmarshal(raw, &r); e != nil {
		return NativeUpdateReceipt{}, errors.New("invalid updater worker receipt")
	}
	canonical, e := json.Marshal(r)
	if e != nil || !bytes.Equal(raw, canonical) || !updateHex(r.ID, 16) || !r.Durable {
		return NativeUpdateReceipt{}, errors.New("invalid durable worker receipt")
	}
	switch r.Phase {
	case "running", "done", "failed", "interrupted":
	default:
		return NativeUpdateReceipt{}, errors.New("invalid updater worker phase")
	}
	// Message is untrusted worker diagnostics; coordinator provides safe UI copy.
	return NativeUpdateReceipt{ID: r.ID, Phase: r.Phase, Durable: true}, nil
}

type externalUnitState struct {
	active string
	job    uint64
}

func (s *ExternalUpdateScheduler) unit(ctx context.Context) (externalUnitState, error) {
	return s.approvedUnit(ctx, migrate.NativeUpdateUnitName, migrate.NativeUpdateUnitContent(), "run-job")
}
func (s *ExternalUpdateScheduler) approvedUnit(ctx context.Context, unitName, unitContent, action string) (externalUnitState, error) {
	var state externalUnitState
	raw, e := s.read(s.path("/etc/systemd/system/"+unitName), 64<<10, false)
	if e != nil || string(raw) != unitContent {
		return state, errors.New("approved updater unit file not found")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	args := []string{"show", "--all", "--property=LoadState", "--property=ActiveState", "--property=UnitFileState", "--property=FragmentPath", "--property=NeedDaemonReload", "--property=DropInPaths", "--property=ExecStart", "--property=Job", unitName}
	res, e := s.Commands.Run(ctx, platform.Command{Executable: platform.Systemctl, Args: args})
	if e != nil || res.Code != 0 || len(res.Stdout) > 64<<10 {
		return state, errors.New("updater systemd state unavailable")
	}
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return state, errors.New("invalid updater systemd state")
		}
		if _, seen := fields[key]; seen {
			return state, errors.New("ambiguous updater systemd state")
		}
		fields[key] = value
	}
	if len(fields) != 8 || fields["LoadState"] != "loaded" || fields["UnitFileState"] != "static" || fields["NeedDaemonReload"] != "no" || fields["DropInPaths"] != "" || fields["FragmentPath"] != "/etc/systemd/system/"+unitName {
		return state, errors.New("updater systemd unit not approved")
	}
	wantPrefix := "{ path=" + migrate.NativeUpdaterBinary + " ; argv[]=" + migrate.NativeUpdaterBinary + " " + action + " --prefix / ; ignore_errors=no ;"
	if !strings.HasPrefix(fields["ExecStart"], wantPrefix) || !strings.HasSuffix(fields["ExecStart"], " }") || strings.Count(fields["ExecStart"], "{") != 1 || strings.Count(fields["ExecStart"], "}") != 1 {
		return state, errors.New("updater ExecStart mismatch")
	}
	state.active = fields["ActiveState"]
	switch state.active {
	case "inactive", "failed", "activating", "active", "deactivating":
	default:
		return state, errors.New("unexpected updater unit state")
	}
	state.job, e = strconv.ParseUint(fields["Job"], 10, 64)
	if e != nil {
		return state, errors.New("updater systemd job state invalid")
	}
	return state, nil
}
func (s *ExternalUpdateScheduler) Available(ctx context.Context) error {
	if e := s.checkRoot(); e != nil {
		return e
	}
	st, e := s.unit(ctx)
	if e != nil {
		return e
	}
	if st.job != 0 || (st.active != "inactive" && st.active != "failed") {
		return errors.New("external updater busy")
	}
	receipt, e := s.receipt()
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	if e == nil && (receipt.Phase == "running" || receipt.Phase == "interrupted") {
		return errors.New("external updater recovery pending")
	}
	return nil
}
func (s *ExternalUpdateScheduler) Queue(ctx context.Context, path string, want NativeUpdateJob) (NativeUpdateReceipt, error) {
	if e := s.checkRoot(); e != nil {
		return NativeUpdateReceipt{}, e
	}
	if path != s.path(migrate.NativeUpdateJobPath) {
		return NativeUpdateReceipt{}, errors.New("updater job path rejected")
	}
	_, actual, e := s.job(want.ID)
	if e != nil {
		return NativeUpdateReceipt{}, e
	}
	expected, e := json.Marshal(want)
	if e != nil || !bytes.Equal(actual, expected) {
		return NativeUpdateReceipt{}, errors.New("updater durable job differs from request")
	}
	prior, e := s.receipt()
	if e == nil && prior.ID == want.ID {
		return prior, nil
	}
	if e != nil && !os.IsNotExist(e) {
		return NativeUpdateReceipt{}, e
	}
	if e = s.Available(ctx); e != nil {
		return NativeUpdateReceipt{}, e
	}
	// No in-process apply, no detached goroutine: systemd owns execution.
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	res, e := s.Commands.Run(ctx, platform.Command{Executable: platform.Systemctl, Args: []string{"start", "--no-block", migrate.NativeUpdateUnitName}})
	if e != nil || res.Code != 0 {
		return NativeUpdateReceipt{}, errors.New("external updater start not acknowledged")
	}
	// A fast worker may finish before the systemd observation. Use only its
	// exact durable receipt; never infer a done/failed phase from systemctl.
	if r, e := s.receipt(); e == nil && r.ID == want.ID {
		return r, nil
	} else if e != nil && !os.IsNotExist(e) {
		return NativeUpdateReceipt{}, e
	}
	st, e := s.unit(ctx)
	if e != nil {
		return NativeUpdateReceipt{}, e
	}
	if st.job != 0 || st.active == "activating" || st.active == "active" {
		return NativeUpdateReceipt{ID: want.ID, Phase: "queued", Durable: true}, nil
	}
	if r, e := s.receipt(); e == nil && r.ID == want.ID {
		return r, nil
	}
	return NativeUpdateReceipt{}, errors.New("external updater acceptance uncertain")
}
func (s *ExternalUpdateScheduler) Poll(ctx context.Context, id string) (NativeUpdateReceipt, error) {
	if e := ctx.Err(); e != nil {
		return NativeUpdateReceipt{}, e
	}
	if _, _, e := s.job(id); e != nil {
		return NativeUpdateReceipt{}, e
	}
	r, e := s.receipt()
	if e != nil {
		return NativeUpdateReceipt{}, e
	}
	if r.ID != id {
		return NativeUpdateReceipt{}, errors.New("stale updater receipt")
	}
	return r, nil
}
