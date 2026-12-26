package migrate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

const qualifiedReleaseRoot = "/opt/onyx-next"
const qualifiedPanelUnit = "/etc/systemd/system/onyx-panel.service"
const qualificationSidecarJSON = "qualification.json"
const qualificationSidecarSig = "qualification.sig"

func qualifiedUpdateServices(s []string) bool {
	seen := map[string]bool{}
	for _, v := range s {
		if v != "onyx-panel" && v != PanelService || seen[v] {
			return false
		}
		seen[v] = true
	}
	return len(s) <= 1
}
func qualifiedUpdateManifest(m update.Manifest) (update.Artifact, error) {
	var panel update.Artifact
	required := map[string]bool{"bin/onyx-panel": false, "bin/onyx-updater": false, "bin/onyx-helper": false}
	if _, e := exactDashboardFontArtifacts(m, false); e != nil {
		return panel, e
	}
	if !versionPattern.MatchString(m.Version) {
		return panel, errors.New("native version identity not qualified")
	}
	for _, a := range m.Files {
		if legacyRelayArtifact(a) {
			return panel, errors.New("historical WEB relay payload prohibited")
		}
		if a.Path == WebRelayArtifactPath {
			if _, e := exactWebRelayArtifact(update.Manifest{Files: []update.Artifact{a}}); e != nil {
				return panel, e
			}
		}
		// Installation/maintenance of external components is a separate trusted
		// transaction. Ordinary release updater never installs a host unit/core.
		if a.Service != "" && a.Service != "onyx-panel" && a.Service != PanelService {
			return panel, errors.New("unknown release service label")
		}
		if _, ok := required[a.Path]; ok {
			if a.Mode != 0755 || a.Size <= 0 {
				return panel, errors.New("invalid native executable metadata")
			}
			required[a.Path] = true
		}
		if a.Path == "bin/onyx-panel" {
			panel = a
			if a.Service != "onyx-panel" && a.Service != PanelService {
				return panel, errors.New("panel executable must declare panel service")
			}
		}
	}
	for _, ok := range required {
		if !ok {
			return panel, errors.New("signed release lacks native executable")
		}
	}
	return panel, nil
}
func candidateReceipt(s SignedManifest, key ed25519.PublicKey, from, to, digest string) error {
	m, e := s.Verify(key)
	if e != nil {
		return e
	}
	if m.Scope != ScopeProduction || m.Source != from || m.Target != to || m.BinarySHA256 != digest {
		return errors.New("candidate qualification not bound to exact old/new release and panel bytes")
	}
	return nil
}
func publishQualification(s SignedManifest, key ed25519.PublicKey, from, to, digest string) error {
	if !ProductionAllowed() {
		return ErrProductionLocked
	}
	if err := candidateReceipt(s, key, from, to, digest); err != nil {
		return err
	}
	if e := os.Mkdir(QualificationArchive, 0700); e != nil && !errors.Is(e, os.ErrExist) {
		return e
	}
	// Use trusted root-owned directory only, including all ancestors.
	marker := filepath.Join(QualificationArchive, qualificationID(to, digest))
	if old, e := os.Lstat(marker); e == nil {
		if !old.IsDir() {
			return errors.New("invalid scoped qualification directory")
		}
		approved, e := qualificationFor(to, digest)
		if e != nil || !bytes.Equal(approved.Manifest, s.Manifest) || !bytes.Equal(approved.Signature, s.Signature) {
			return errors.New("scoped qualification already differs")
		}
		return nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	// Reject archive symlinks before creating a private staging directory.
	fi, e := os.Lstat(QualificationArchive)
	if e != nil || !fi.IsDir() || fi.Mode().Perm() != 0700 {
		return errors.New("unsafe qualification archive")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 {
		return errors.New("qualification archive owner invalid")
	}
	check, e := trustedRootFile(QualificationKeyPath, ed25519.PublicKeySize)
	if e != nil || !bytes.Equal(check, key) {
		return errors.New("qualification key changed")
	}
	tmp, e := os.MkdirTemp(QualificationArchive, ".candidate-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(tmp)
	if e = write(filepath.Join(tmp, qualificationSidecarJSON), s.Manifest, 0600); e != nil {
		return e
	}
	if e = write(filepath.Join(tmp, qualificationSidecarSig), s.Signature, 0600); e != nil {
		return e
	}
	if e = fsyncDir(tmp); e != nil {
		return e
	}
	// Immutable directory name never replaced: same qualified identity is
	// checked before and after the atomic publish, with signed bytes.
	if _, e = os.Lstat(marker); !errors.Is(e, os.ErrNotExist) {
		return errors.New("qualification archive concurrent change")
	}
	if e = os.Rename(tmp, marker); e != nil {
		return e
	}
	if e = fsyncDir(QualificationArchive); e != nil {
		return e
	}
	approved, e := qualificationFor(to, digest)
	if e != nil || !bytes.Equal(approved.Manifest, s.Manifest) || !bytes.Equal(approved.Signature, s.Signature) {
		return errors.New("published qualification receipt mismatch")
	}
	return nil
}

type verifiedUpdateRelease struct{ Version, Digest string }

func readQualifiedUpdateRelease(dir string, releaseKey, qualificationKey ed25519.PublicKey) (verifiedUpdateRelease, error) {
	if !ProductionAllowed() {
		return verifiedUpdateRelease{}, ErrProductionLocked
	}
	return readUpdateReleaseWithScope(dir, releaseKey, qualificationKey, false)
}
func readLiveQualifiedUpdateRelease(dir string, releaseKey, qualificationKey ed25519.PublicKey) (verifiedUpdateRelease, error) {
	if ProductionAllowed() {
		return readQualifiedUpdateRelease(dir, releaseKey, qualificationKey)
	}
	if !OperatorLiveExecutionAllowed() {
		return verifiedUpdateRelease{}, ErrProductionLocked
	}
	return readUpdateReleaseWithScope(dir, releaseKey, qualificationKey, true)
}
func readUpdateReleaseWithScope(dir string, releaseKey, qualificationKey ed25519.PublicKey, operator bool) (verifiedUpdateRelease, error) {
	var out verifiedUpdateRelease
	if filepath.Dir(dir) != filepath.Join(qualifiedReleaseRoot, "releases") || filepath.Clean(dir) != dir || len(filepath.Base(dir)) != 64 {
		return out, errors.New("invalid immutable release path")
	}
	raw, e := trustedRootFile(filepath.Join(dir, ".onyx-manifest.json"), 1<<20)
	if e != nil {
		return out, e
	}
	sig, e := trustedRootFile(filepath.Join(dir, ".onyx-manifest.sig"), ed25519.SignatureSize)
	if e != nil {
		return out, e
	}
	m, id, e := (update.SignedManifest{Manifest: raw, Signature: sig}).Verify(releaseKey)
	if e != nil || id != filepath.Base(dir) {
		return out, errors.New("release directory signature mismatch")
	}
	panel, e := qualifiedUpdateManifest(m)
	if e != nil {
		return out, e
	}
	for _, a := range m.Files {
		if a.Path != "bin/onyx-panel" && a.Path != "bin/onyx-updater" && a.Path != "bin/onyx-helper" && a.Path != WebRelayArtifactPath {
			continue
		}
		path := filepath.Join(dir, a.Path)
		fi, e := os.Lstat(path)
		if e != nil || fi.Mode().Perm() != 0755 {
			return out, errors.New("release executable mode mismatch")
		}
		b, e := trustedRootFile(path, maxBinary)
		if e != nil || int64(len(b)) != a.Size || hash(b) != a.SHA256 {
			return out, errors.New("release executable digest mismatch")
		}
	}
	if operator {
		v, er := VerifyLocalOperatorRunAcceptance("/", update.SignedManifest{Manifest: raw, Signature: sig}, releaseKey, qualificationKey, time.Now())
		if er != nil {
			return out, er
		}
		authorization, _, ok := v.Identity()
		if !ok || authorization.Operation != OperatorRunInstalled || authorization.Target.ManifestID != id || authorization.PanelSHA256 != panel.SHA256 {
			return out, errors.New("exact durable operator run authorization unavailable")
		}
		return verifiedUpdateRelease{m.Version, panel.SHA256}, nil
	}
	receipt, e := qualificationFor(m.Version, panel.SHA256)
	if e != nil {
		return out, e
	}
	q, e := receipt.Verify(qualificationKey)
	if e != nil || q.Scope != ScopeProduction || q.Target != m.Version || q.BinarySHA256 != panel.SHA256 {
		return out, errors.New("release production qualification unavailable")
	}
	return verifiedUpdateRelease{m.Version, panel.SHA256}, nil
}

type qualifiedUpdateController struct {
	permit                       *RuntimePermit
	releaseKey, qualificationKey ed25519.PublicKey
}

var _ update.QualifiedController = (*qualifiedUpdateController)(nil)

func (q *qualifiedUpdateController) authority() error {
	if !LiveExecutionAllowed() {
		return ErrProductionLocked
	}
	if _, ok := q.permit.AuthorityIdentity(); !ok || os.Geteuid() != 0 {
		return errors.New("qualified external update authority required")
	}
	return nil
}
func (q *qualifiedUpdateController) verify(dir string, s []string) (verifiedUpdateRelease, error) {
	if e := q.authority(); e != nil {
		return verifiedUpdateRelease{}, e
	}
	if !qualifiedUpdateServices(s) {
		return verifiedUpdateRelease{}, errors.New("update may control only panel service")
	}
	return readLiveQualifiedUpdateRelease(dir, q.releaseKey, q.qualificationKey)
}
func (q *qualifiedUpdateController) Validate(ctx context.Context, dir string, s []string) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if _, e := q.verify(dir, s); e != nil {
		return e
	}
	if len(s) == 0 {
		return nil
	}
	unit, e := trustedRootFile(qualifiedPanelUnit, 64<<10)
	if e != nil {
		return e
	}
	count := 0
	for _, line := range strings.Split(string(unit), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "ExecStart=") {
			if line != releaseExecStart {
				return errors.New("unapproved native panel unit invocation")
			}
			count++
		}
	}
	if count != 1 {
		return errors.New("ambiguous native panel unit invocation")
	}
	// Refuse runtime overrides until explicitly qualified. No arbitrary drop-ins
	// may replace the approved binary command, privileges or working directory.
	if _, e = os.Lstat(qualifiedPanelUnit + ".d"); e == nil {
		return errors.New("panel unit drop-in needs qualification")
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	return nil
}
func allowedUpdateSystemctl(args []string) bool {
	if len(args) == 2 && args[1] == PanelService && (args[0] == "stop" || args[0] == "start") {
		return true
	}
	return len(args) == 6 && args[0] == "show" && args[1] == "--property=LoadState" && args[2] == "--property=ActiveState" && args[3] == "--property=MainPID" && args[4] == "--property=FragmentPath" && args[5] == PanelService
}

type updateCapture struct {
	buf      bytes.Buffer
	overflow bool
}

func (w *updateCapture) Write(b []byte) (int, error) {
	n := len(b)
	remain := 8192 - w.buf.Len()
	if len(b) > remain {
		w.overflow = true
		b = b[:remain]
	}
	_, _ = w.buf.Write(b)
	return n, nil
}
func (q *qualifiedUpdateController) command(ctx context.Context, args ...string) (string, error) {
	if e := q.authority(); e != nil {
		return "", e
	}
	if !allowedUpdateSystemctl(args) {
		return "", errors.New("unapproved update systemctl command")
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, SystemctlPath, append([]string{"--no-pager", "--no-ask-password"}, args...)...)
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat"}
	cmd.Dir = "/"
	cmd.WaitDelay = 2 * time.Second
	var out, stderr updateCapture
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if e := cmd.Run(); e != nil || out.overflow || stderr.overflow || ctx.Err() != nil {
		return "", errors.New("qualified panel systemd action failed")
	}
	return out.buf.String(), nil
}

type updateUnitState struct {
	active string
	pid    int
}

func parseUpdateUnitStatus(raw string) (updateUnitState, error) {
	var s updateUnitState
	fields := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(raw), "\n") {
		k, v, ok := strings.Cut(l, "=")
		if !ok || fields[k] != "" {
			return s, errors.New("ambiguous systemd panel state")
		}
		fields[k] = v
	}
	if fields["LoadState"] != "loaded" || fields["FragmentPath"] != qualifiedPanelUnit {
		return s, errors.New("unexpected loaded panel unit")
	}
	n, e := strconv.Atoi(fields["MainPID"])
	if e != nil || n < 0 || strconv.Itoa(n) != fields["MainPID"] {
		return s, errors.New("invalid panel PID")
	}
	s = updateUnitState{active: fields["ActiveState"], pid: n}
	return s, nil
}
func (q *qualifiedUpdateController) state(ctx context.Context) (updateUnitState, error) {
	raw, e := q.command(ctx, "show", "--property=LoadState", "--property=ActiveState", "--property=MainPID", "--property=FragmentPath", PanelService)
	if e != nil {
		return updateUnitState{}, e
	}
	return parseUpdateUnitStatus(raw)
}
func (q *qualifiedUpdateController) Quiesce(ctx context.Context, dir string, s []string) error {
	if _, e := q.verify(dir, s); e != nil {
		return e
	}
	if len(s) == 0 {
		return nil
	}
	if _, e := q.state(ctx); e != nil {
		return e
	}
	if _, e := q.command(ctx, "stop", PanelService); e != nil {
		return e
	}
	status, e := q.state(ctx)
	if e != nil || status.active != "inactive" || status.pid != 0 {
		return errors.New("old panel failed to quiesce")
	}
	return nil
}
func (q *qualifiedUpdateController) Activate(ctx context.Context, dir string, s []string) error {
	if e := q.Validate(ctx, dir, s); e != nil {
		return e
	}
	if len(s) == 0 {
		return nil
	}
	status, e := q.state(ctx)
	if e != nil || status.active != "inactive" || status.pid != 0 {
		return errors.New("panel not stably inactive before activation")
	}
	_, e = q.command(ctx, "start", PanelService)
	return e
}
func (q *qualifiedUpdateController) Deactivate(context.Context, []string) error {
	return errors.New("qualified updater cannot deactivate a fresh installation")
}
func runningDigest(pid int) (string, error) {
	if pid <= 0 {
		return "", errors.New("panel PID unavailable")
	}
	f, e := os.Open(fmt.Sprintf("/proc/%d/exe", pid))
	if e != nil {
		return "", errors.New("running panel identity unavailable")
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, maxBinary+1))
	if e != nil || n <= 0 || n > maxBinary {
		return "", errors.New("running panel digest unavailable")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func (q *qualifiedUpdateController) probe(ctx context.Context, r verifiedUpdateRelease, path string) error {
	if path != "/__candidate-health" && path != "/__health" {
		return errors.New("unsupported panel health route")
	}
	// The live server exposes health inside the preserved private panel route.
	// Read that exact fixed root-owned unit (not an HTTP-supplied prefix) to
	// avoid probing a public path or timing out healthy private installations.
	unit, e := trustedRootFile(qualifiedPanelUnit, 64<<10)
	if e != nil {
		return e
	}
	prefix, e := parseLegacyPanelPath(unit)
	if e != nil {
		return e
	}
	path = prefix + path
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	tr := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: time.Second}).DialContext, ResponseHeaderTimeout: 2 * time.Second, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("health redirect refused") }}
	for {
		status, e := q.state(ctx)
		if e == nil && status.active == "active" && status.pid > 0 {
			got, e := runningDigest(status.pid)
			if e == nil && got == r.Digest {
				req, e := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:8090"+path, nil)
				if e == nil {
					resp, e := client.Do(req)
					if e == nil {
						b, er := io.ReadAll(io.LimitReader(resp.Body, 16))
						resp.Body.Close()
						if er == nil && resp.StatusCode == 200 && string(b) == "OK" && resp.Header.Get("X-Onyx-Version") == r.Version && resp.Header.Get("X-Onyx-Binary-SHA256") == r.Digest {
							return nil
						}
					}
				}
			}
		}
		timer := time.NewTimer(250 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.New("qualified panel health timeout")
		case <-timer.C:
		}
	}
}
func (q *qualifiedUpdateController) Health(ctx context.Context, dir string, s []string) error {
	v, e := q.verify(dir, s)
	if e != nil {
		return e
	}
	if len(s) == 0 {
		return nil
	}
	return q.probe(ctx, v, "/__candidate-health")
}
func (q *qualifiedUpdateController) FinalHealth(ctx context.Context, dir string, s []string) error {
	v, e := q.verify(dir, s)
	if e != nil {
		return e
	}
	if len(s) == 0 {
		return nil
	}
	return q.probe(ctx, v, "/__health")
}

// RunQualifiedUpdateJob composes fixed local material only. Source preview
// always refuses before reading any state, spawning systemctl or opening HTTP.
func RunQualifiedUpdateJob(ctx context.Context) (update.WorkerReceipt, error) {
	var zero update.WorkerReceipt
	if !ProductionAllowed() {
		return zero, ErrProductionLocked
	}
	version, digest, e := VerifyInstalledReleaseArtifact("bin/onyx-updater")
	if e != nil {
		return zero, e
	}
	self, e := runningDigest(os.Getpid())
	if e != nil || self != digest {
		return zero, errors.New("running updater digest mismatch")
	}
	permit, e := LoadRuntimePermit(version, NativePanelBinary)
	if e != nil {
		return zero, e
	}
	lock, e := AcquireInstallerLock(ctx, "/", permit)
	if e != nil {
		return zero, e
	}
	defer lock.Close()
	// Another installer could have finished between the initial permit check
	// and acquiring the shared lock. Re-bind identity under the lock.
	lockedVersion, lockedDigest, e := VerifyInstalledReleaseArtifact("bin/onyx-updater")
	if e != nil || lockedVersion != version || lockedDigest != digest {
		return zero, errors.New("active release changed before update lock")
	}
	permit, e = LoadRuntimePermit(version, NativePanelBinary)
	if e != nil {
		return zero, e
	}

	unit, e := trustedRootFile("/etc/systemd/system/"+NativeUpdateUnitName, 64<<10)
	if e != nil || string(unit) != NativeUpdateUnitContent() {
		return zero, errors.New("external update service unit mismatch")
	}
	// A detached systemd worker is required to survive stopping old panel.
	cgroup, e := os.ReadFile("/proc/self/cgroup")
	ownedCgroup := false
	for _, line := range strings.Split(string(cgroup), "\n") {
		for _, part := range strings.Split(line, "/") {
			if part == NativeUpdateUnitName {
				ownedCgroup = true
			}
		}
	}
	if e != nil || len(cgroup) > 64<<10 || !ownedCgroup {
		return zero, errors.New("update worker must run from external systemd service")
	}
	public, e := trustedRootFile(ReleasePublicKeyPath, ed25519.PublicKeySize)
	if e != nil || len(public) != ed25519.PublicKeySize {
		return zero, errors.New("release verification key unavailable")
	}
	key, e := trustedRootFile(QualificationKeyPath, ed25519.PublicKeySize)
	if e != nil || len(key) != ed25519.PublicKeySize || bytes.Equal(public, key) {
		return zero, errors.New("independent qualification key unavailable")
	}
	ctl := &qualifiedUpdateController{permit: permit, releaseKey: ed25519.PublicKey(public), qualificationKey: ed25519.PublicKey(key)}
	engine := update.Engine{Root: qualifiedReleaseRoot, PublicKey: ctl.releaseKey, Controller: ctl}
	worker := update.JobWorker{Engine: engine, JobFile: NativeUpdateJobPath, ReceiptFile: NativeUpdateReceiptPath, PackagesDir: UpdatePackagesPath, FixtureRoot: "/"}
	return worker.RunAuthorized(ctx, ctl.authority, func(ctx context.Context, j update.DurableJob, p update.Plan) error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := ctl.authority(); e != nil {
			return e
		}
		m, id, e := j.Release.Signed.Verify(ctl.releaseKey)
		if e != nil || id != p.ReleaseID || !qualifiedUpdateServices(p.Services) {
			return errors.New("unqualified release or service set")
		}
		panel, e := qualifiedUpdateManifest(m)
		if e != nil {
			return e
		}
		// A conventional panel update cannot replace the independent executable
		// in /usr/local/bin. Do not report a release whose manifest indicates
		// different relay bytes unless a separate relay switch already ran.
		relay, e := exactWebRelayArtifact(m)
		if e != nil {
			return e
		}
		installed, e := preflightBinary(WebRelayInstallPath, relay.SHA256, maxWebRelaySize)
		if e != nil {
			return errors.New("ordinary panel update cannot change the running WEB relay; a qualified supervised relay switch is required")
		}
		installed.Close()
		if _, e = exactDashboardFontArtifacts(m, true); e != nil {
			return e
		}
		if e = verifyInstalledDashboardFonts(); e != nil {
			return e
		}
		if e = verifyIndexedWorkerSelection(ctx, engine, j, p, ctl.releaseKey); e != nil {
			return e
		}
		if p.NoOp {
			if !permit.Allows(m.Version, panel.SHA256) {
				return errors.New("active release is not qualified")
			}
			return nil
		}
		if p.From == "" {
			return errors.New("fresh installs are not external updates")
		}
		parent := filepath.Dir(j.Release.ArtifactsDir)
		if parent == UpdatePackagesPath || !strings.HasPrefix(parent, UpdatePackagesPath+"/") {
			return errors.New("candidate qualification package parent unavailable")
		}
		raw, e := trustedRootFile(filepath.Join(parent, qualificationSidecarJSON), 64<<10)
		if e != nil {
			return e
		}
		sig, e := trustedRootFile(filepath.Join(parent, qualificationSidecarSig), ed25519.SignatureSize)
		if e != nil {
			return e
		}
		return publishQualification(SignedManifest{raw, sig}, ctl.qualificationKey, p.From, m.Version, panel.SHA256)
	})
}
