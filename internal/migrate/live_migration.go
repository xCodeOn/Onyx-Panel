package migrate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

func (e ReleaseMigrationEngine) authority() error {
	if !LiveExecutionAllowed() {
		return ErrProductionLocked
	}
	if e.Root != "/" || e.WorkDir != LiveMigrationWorkDir || os.Geteuid() != 0 {
		return errors.New("fixed production migration root required")
	}
	id, ok := e.permit.AuthorityIdentity()
	if !ok || (e.operator == nil && !ProductionAllowed()) {
		return ErrProductionLocked
	}
	if e.operator != nil {
		a, operatorID, verified := e.operator.Identity()
		if !verified || !e.permit.OperatorTrial() || id != operatorID || a.Operation != OperatorMigratePanel || a.Source != (update.ReleaseIdentity{Version: LegacyVersion}) || !e.permit.AllowsLive(a.Target.Version, a.PanelSHA256) {
			return ErrProductionLocked
		}
	}
	return nil
}
func (e ReleaseMigrationEngine) lock(ctx context.Context) (func(), error) {
	if e.Root != "/" {
		return e.base().lock()
	}
	if er := e.authority(); er != nil {
		return nil, er
	}
	lock, er := AcquireInstallerLock(ctx, "/", e.permit)
	if er != nil {
		return nil, er
	}
	fail := func(er error) (func(), error) { lock.Close(); return nil, er }
	if er = os.Mkdir(e.WorkDir, 0700); er != nil && !errors.Is(er, os.ErrExist) {
		return fail(er)
	}
	fi, er := os.Lstat(e.WorkDir)
	if er != nil || !fi.IsDir() || fi.Mode().Perm() != 0700 {
		return fail(errors.New("unsafe migration work directory"))
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		return fail(errors.New("migration work directory not root-owned"))
	}
	inner, er := acquire(filepath.Join(e.WorkDir, "lock"))
	if er != nil {
		return fail(er)
	}
	return func() { inner(); lock.Close() }, nil
}
func (e ReleaseMigrationEngine) archiveReceipt(j releaseReceipt) error {
	if er := e.authority(); er != nil {
		return er
	}
	if j.Phase != "committed" && j.Phase != "rolledback" {
		return errors.New("active migration receipt cannot be archived")
	}
	p := e.stage("migration-" + j.Phase + ".json")
	if _, er := os.Lstat(p); !errors.Is(er, os.ErrNotExist) {
		return errors.New("terminal migration receipt already exists")
	}
	if er := os.Rename(e.receiptPath(), p); er != nil {
		return er
	}
	return fsyncDir(e.WorkDir)
}
func (e ReleaseMigrationEngine) snapshot(ctx context.Context) error {
	if e.Root != "/" {
		return update.SnapshotLegacyFixture(ctx, e.Root, e.stage("backup"))
	}
	if er := e.authority(); er != nil {
		return er
	}
	return makeLegacyTar(ctx, e.Root, e.stage("backup"))
}
func (e ReleaseMigrationEngine) verifyBackup(ctx context.Context, dst string) error {
	if e.Root != "/" {
		return update.RestoreLegacyFixture(ctx, e.stage("backup"), dst)
	}
	if er := e.authority(); er != nil {
		return er
	}
	return restoreLegacyTar(ctx, e.stage("backup"), dst)
}
func (e ReleaseMigrationEngine) restoreMutable(ctx context.Context) error {
	if e.Root != "/" {
		return e.restoreMutableFixture(ctx)
	}
	if er := e.authority(); er != nil {
		return er
	}
	return e.restoreMutableTree(ctx, true)
}

// Exact owned maintenance units can be changed only after the verified
// private old-state snapshot. No core unit or protocol config is replaced.
func nativeMigrationUnits() []string {
	return []string{"etc/systemd/system/" + NativeUpdateUnitName, "etc/systemd/system/" + NativeComponentUnitName, "etc/systemd/system/" + NativeSystemJobUnitName, "etc/systemd/system/" + NativeSystemJobTimerName, "etc/systemd/system/" + NativeRestoreJobUnitName, "etc/systemd/system/" + NativeRestoreJobTimerName, "etc/systemd/system/onyx-panel-sync-tls.service", "etc/systemd/system/onyx-panel-sync-tls.timer"}
}
func nativeTLSService() string {
	return unitService("Onyx native TLS maintenance", "network-online.target caddy.service", "network-online.target", `Type=oneshot
User=root
Group=root
UMask=0077
ExecStart=/opt/onyx-next/current/bin/onyx-helper tls-sync --maintain
TimeoutStartSec=180
NoNewPrivileges=true
PrivateTmp=true
`, false)
}
func nativeTLSTimer() string {
	return "[Unit]\nDescription=Onyx native TLS maintenance\n\n[Timer]\nOnBootSec=5min\nOnUnitInactiveSec=6h\nPersistent=true\nUnit=onyx-panel-sync-tls.service\n\n[Install]\nWantedBy=timers.target\n"
}
func openFluxParentOwnership() (int, error) {
	g, e := user.LookupGroup("onyx-openflux")
	if e != nil {
		return 0, errors.New("qualified OpenFlux service group unavailable")
	}
	gid, e := strconv.Atoi(g.Gid)
	if e != nil || gid <= 0 {
		return 0, errors.New("invalid OpenFlux service group")
	}
	p, e := os.Lstat("/etc/onyx-panel")
	if e != nil || !p.IsDir() {
		return 0, errors.New("legacy configuration directory unavailable")
	}
	st, ok := p.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || !(((p.Mode().Perm() == 0700 || p.Mode().Perm() == 0755) && st.Gid == 0) || (p.Mode().Perm() == 0710 && int(st.Gid) == gid)) {
		return 0, errors.New("legacy configuration ownership not qualified for traversal change")
	}
	// Stock 3.1.5 creates the parent as 0755; the migration may tighten
	// it after the verified snapshot. Traversal grants no listing in the
	// new 0710 state; every credential/registry must stay private.
	for _, name := range []string{"primary-secret", "users.json", "tuic-bridge.key", "release.pub", "qualification.pub"} {
		fi, e := os.Lstat(filepath.Join("/etc/onyx-panel", name))
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil || !fi.Mode().IsRegular() {
			return 0, errors.New("legacy secret path unsafe")
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || st.Nlink != 1 || fi.Mode().Perm()&0022 != 0 {
			return 0, errors.New("legacy private file ownership invalid")
		}
		if name != "release.pub" && name != "qualification.pub" && fi.Mode().Perm()&0077 != 0 {
			return 0, errors.New("legacy credential permissions require qualification before traversal")
		}
	}
	p, e = os.Lstat("/etc/onyx-panel/openflux")
	if e == nil {
		st, ok := p.Sys().(*syscall.Stat_t)
		if !ok || !p.IsDir() || st.Uid != 0 || int(st.Gid) != gid || p.Mode().Perm() != 0750 {
			return 0, errors.New("existing OpenFlux directory ownership not qualified")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return 0, e
	}
	return gid, nil
}
func (e ReleaseMigrationEngine) prepareLiveTrust(request ReleaseMigrationRequest, j releaseReceipt) error {
	if er := e.authority(); er != nil {
		return er
	}
	if !e.permit.AllowsLive(j.Target, j.BinaryHash) || bytes.Equal(e.ReleaseKey, e.QualificationKey) {
		return errors.New("independent exact migration authority required")
	}
	if e.operator != nil {
		// Recheck after the old UI and background writers were quiesced, before
		// publishing any new core metadata. An old enabled/ambiguous TUIC user
		// created between early preflight and snapshot must abort the switch.
		if er := verifyOperatorMigrationJournal(j, *e.operator); er != nil {
			return er
		}
		if er := verifyOperatorMigrationRunReceipt(request.Release, e.ReleaseKey, e.QualificationKey); er != nil {
			return er
		}
		xgid, er := preflightGroup("xray")
		if er != nil {
			return er
		}
		if er = verifyMigrationDormantTUICRegistry(xgid); er != nil {
			return er
		}
	}
	for _, key := range []struct {
		path string
		data []byte
	}{{ReleasePublicKeyPath, e.ReleaseKey}, {QualificationKeyPath, e.QualificationKey}} {
		if b, er := trustedRootFile(key.path, ed25519.PublicKeySize); er == nil {
			if !bytes.Equal(b, key.data) {
				return errors.New("existing trusted key differs")
			}
		} else if errors.Is(er, os.ErrNotExist) {
			if er = write(key.path, key.data, 0600); er != nil {
				return er
			}
		} else {
			return er
		}
	}
	if e.operator == nil {
		if er := publishQualification(request.Qualification, e.QualificationKey, LegacyVersion, j.Target, j.BinaryHash); er != nil {
			return er
		}
	}
	if e.operator != nil {
		// Native UI job/receipt and offline package catalog require private
		// directories. Snapshot + StateTouched already protect these paths.
		for parent := filepath.Dir(filepath.Dir(UpdatePackagesPath)); ; parent = filepath.Dir(parent) {
			fi, er := os.Lstat(parent)
			if er != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
				return errors.New("unsafe operator updater parent")
			}
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok || st.Uid != 0 {
				return errors.New("untrusted operator updater parent")
			}
			if parent == "/" {
				break
			}
		}
		for _, dir := range []string{filepath.Dir(UpdatePackagesPath), UpdatePackagesPath} {
			if er := ensureDormantDir(dir, 0700, 0, 0); er != nil {
				return er
			}
		}
	}
	if er := os.Mkdir("/var/lib/onyx-panel/probes", 0700); er != nil && !errors.Is(er, os.ErrExist) {
		return er
	}
	if fi, er := os.Lstat("/var/lib/onyx-panel/probes"); er != nil || !fi.IsDir() || fi.Mode().Perm() != 0700 {
		return errors.New("unsafe private probes directory")
	}
	gid, er := openFluxParentOwnership()
	if er != nil {
		return er
	}
	// Snapshot and StateTouched journal are durable before this metadata change.
	if er = os.Chown("/etc/onyx-panel", 0, gid); er != nil {
		return er
	}
	if er = os.Chmod("/etc/onyx-panel", 0710); er != nil {
		return er
	}
	path := "/etc/onyx-panel/openflux"
	if er = os.Mkdir(path, 0700); er == nil {
		if er = os.Chown(path, 0, gid); er != nil {
			return er
		}
		if er = os.Chmod(path, 0750); er != nil {
			return er
		}
	} else if !errors.Is(er, os.ErrExist) {
		return er
	}
	if _, er = openFluxParentOwnership(); er != nil {
		return er
	}
	if r, ok := e.Runner.(*liveReleaseRunner); ok {
		if er = r.provision.Apply(e.permit); er != nil {
			return er
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if er = preflightInstalledDualCore(ctx, r.SystemdRunner); er != nil {
			return errors.New("published core prerequisite metadata failed exact compatibility recheck")
		}
	} else {
		return errors.New("qualified migration provisioning runner unavailable")
	}
	// Fixed unit contents only. Existing native unit paths may be absent.
	texts := []string{NativeUpdateUnitContent(), NativeComponentUnitContent(), NativeSystemJobUnitContent(), NativeSystemJobTimerContent(), NativeRestoreJobUnitContent(), NativeRestoreJobTimerContent(), nativeTLSService(), nativeTLSTimer()}
	for n, rel := range nativeMigrationUnits() {
		// Host-specific panel trial only needs the signed update service.
		// Do not replace legacy TLS maintenance or publish independent workers.
		if e.operator != nil && rel != "etc/systemd/system/"+NativeUpdateUnitName {
			continue
		}
		path := filepath.Join("/", rel)
		if fi, er := os.Lstat(path); er == nil {
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 || !ok || st.Uid != 0 || st.Nlink != 1 {
				return errors.New("unsafe old maintenance unit")
			}
		} else if !errors.Is(er, os.ErrNotExist) {
			return er
		}
		if er := write(path, []byte(texts[n]), 0644); er != nil {
			return er
		}
	}
	return nil
}

type migrationExecutor struct{ permit *RuntimePermit }

func (x migrationExecutor) Run(ctx context.Context, c CommandSpec) (CommandResult, error) {
	if _, ok := x.permit.AuthorityIdentity(); !ok || !LiveExecutionAllowed() || os.Geteuid() != 0 {
		return CommandResult{}, ErrProductionLocked
	}
	if c.FixtureRoot != "/" || c.Executable != SystemctlPath || len(c.Args) < 3 || c.Args[0] != "--no-pager" || c.Args[1] != "--no-ask-password" {
		return CommandResult{}, errors.New("invalid live migration invocation")
	}
	args := c.Args[2:]
	allowed := len(args) == 1 && args[0] == "daemon-reload"
	if len(args) == 2 {
		u := args[1]
		allowed = (u == PanelService && (args[0] == "start" || args[0] == "stop")) || ((containsName(maintenanceTimers, u) || (u == NativeSystemJobTimerName || u == NativeRestoreJobTimerName)) && (args[0] == "start" || args[0] == "stop" || args[0] == "enable" || args[0] == "disable"))
	}
	if len(args) == 4 && args[0] == "show" && args[2] == "--value" {
		u := args[3]
		field := args[1]
		allowed = (field == "--property=LoadState" || field == "--property=ActiveState" || field == "--property=UnitFileState") && (u == PanelService || containsName(maintenanceTimers, u) || containsName(writeServices, u) || (u == NativeSystemJobTimerName || u == NativeRestoreJobTimerName)) || field == "--property=MainPID" && u == PanelService
	}
	if len(args) == 4 && args[0] == "show" && args[2] == "--value" && args[3] == "tproxy-server.service" && (args[1] == "--property=MainPID" || args[1] == "--property=ActiveState") {
		allowed = true
	}
	if len(args) == 4 && args[0] == "show" && args[2] == "--value" && args[3] == preflightXrayUnit && (args[1] == "--property=MainPID" || args[1] == "--property=ActiveState") {
		allowed = true
	}
	if len(args) == 4 && args[0] == "show" && args[2] == "--value" && args[3] == preflightTUICUnit && (args[1] == "--property=LoadState" || args[1] == "--property=MainPID" || args[1] == "--property=ActiveState" || args[1] == "--property=UnitFileState") {
		allowed = true
	}
	if !allowed {
		return CommandResult{}, errors.New("unapproved live migration systemd operation")
	}
	cmd := exec.CommandContext(ctx, c.Executable, c.Args...)
	cmd.Dir = "/"
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin", "SYSTEMD_COLORS=0", "SYSTEMD_PAGER=cat"}
	cmd.WaitDelay = 2 * time.Second
	var out, stderr updateCapture
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	er := cmd.Run()
	if out.overflow || stderr.overflow || ctx.Err() != nil {
		return CommandResult{}, errors.New("live migration command output unavailable")
	}
	if er != nil {
		var status *exec.ExitError
		if errors.As(er, &status) {
			return CommandResult{ExitCode: status.ExitCode()}, nil
		}
		return CommandResult{}, errors.New("migration command failed")
	}
	return CommandResult{Stdout: out.buf.Bytes()}, nil
}

type liveReleaseRunner struct {
	*SystemdRunner
	ctl               *qualifiedUpdateController
	panelPath         string
	provision         migrationMetadataProvision
	preservedRelayPID int
}

var _ FullReleaseRunner = (*liveReleaseRunner)(nil)

func (r *liveReleaseRunner) verifyPreservedRelay(ctx context.Context) error {
	active, e := r.call(ctx, "show", "--property=ActiveState", "--value", "tproxy-server.service")
	if e != nil || strings.TrimSpace(string(active.Stdout)) != "active" {
		return errors.New("preserved legacy relay not active")
	}
	raw, e := r.call(ctx, "show", "--property=MainPID", "--value", "tproxy-server.service")
	if e != nil {
		return e
	}
	pid, e := strconv.Atoi(strings.TrimSpace(string(raw.Stdout)))
	if e != nil || pid <= 0 {
		return errors.New("preserved legacy relay PID unavailable")
	}
	digest, e := runningDigest(pid)
	if e != nil || digest != LegacyWebRelaySHA256 {
		return errors.New("preserved legacy relay executable identity mismatch")
	}
	if r.preservedRelayPID != 0 && r.preservedRelayPID != pid {
		return errors.New("preserved legacy relay PID changed during migration")
	}
	r.preservedRelayPID = pid
	return nil
}

func (r *liveReleaseRunner) CaptureMaintenance(ctx context.Context) (MaintenanceState, error) {
	if e := r.verifyPreservedRelay(ctx); e != nil {
		return MaintenanceState{}, e
	}
	m, e := r.SystemdRunner.CaptureMaintenance(ctx)
	if e != nil {
		return m, e
	}
	for _, u := range maintenanceTimers {
		state, e := r.state(ctx, u, true)
		if e != nil {
			return m, e
		}
		if state == "absent" {
			continue
		}
		v, e := r.call(ctx, "show", "--property=UnitFileState", "--value", u)
		if e != nil {
			return m, e
		}
		switch strings.TrimSpace(string(v.Stdout)) {
		case "enabled":
			m.EnabledTimers = append(m.EnabledTimers, u)
		case "disabled", "static":
		default:
			return m, errors.New("custom legacy timer enablement requires qualification")
		}
	}
	// A pre-existing native system-job timer before legacy migration implies
	// partial earlier installation; do not silently overwrite it.
	for _, u := range []string{NativeSystemJobTimerName, NativeRestoreJobTimerName} {
		if state, e := r.state(ctx, u, true); e != nil || state != "absent" {
			return m, errors.New("unexpected native supervisor timer in legacy installation")
		}
	}
	return m, nil
}
func (r *liveReleaseRunner) StopPanel(ctx context.Context) error {
	v, e := r.call(ctx, "show", "--property=LoadState", "--value", PanelService)
	if e != nil || strings.TrimSpace(string(v.Stdout)) != "loaded" {
		return errors.New("panel service not loaded")
	}
	if _, e = r.call(ctx, "stop", PanelService); e != nil {
		return e
	}
	state, e := r.state(ctx, PanelService, false)
	if e != nil || state != "inactive" {
		return errors.New("panel service did not stop")
	}
	v, e = r.call(ctx, "show", "--property=MainPID", "--value", PanelService)
	if e != nil || strings.TrimSpace(string(v.Stdout)) != "0" {
		return errors.New("panel process not quiescent")
	}
	return nil
}
func (r *liveReleaseRunner) CommitNativeMaintenance(ctx context.Context, m MaintenanceState) error {
	// Old Python traffic/metrics jobs are superseded by native Go workers.
	// Never re-enable their timers on a successful migration. Native TLS and
	// system jobs are fixed new unit bodies. Their helper gate and installer
	// lock refuse mutation while the migration journal is still present.
	if !validMaintenance(m) {
		return errors.New("invalid legacy maintenance receipt")
	}
	for _, u := range []string{"onyx-panel-traffic.timer", "onyx-panel-metrics.timer"} {
		if st, e := r.state(ctx, u, true); e != nil {
			return e
		} else if st != "absent" {
			if _, e = r.call(ctx, "disable", u); e != nil {
				return e
			}
		}
	}
	if r.permit.OperatorTrial() {
		// The native Go panel already runs metrics/traffic; do not duplicate
		// those Python jobs. Preserve the existing legacy TLS unit and exact
		// captured activity, without enabling independent native services.
		tls := MaintenanceState{}
		if containsName(m.ActiveTimers, "onyx-panel-sync-tls.timer") {
			tls.ActiveTimers = []string{"onyx-panel-sync-tls.timer"}
		}
		if containsName(m.EnabledTimers, "onyx-panel-sync-tls.timer") {
			tls.EnabledTimers = []string{"onyx-panel-sync-tls.timer"}
		}
		return r.SystemdRunner.RestoreMaintenance(ctx, tls)
	}
	for _, u := range []string{"onyx-panel-sync-tls.timer", NativeSystemJobTimerName, NativeRestoreJobTimerName} {
		if _, e := r.call(ctx, "enable", u); e != nil {
			return e
		}
		if _, e := r.call(ctx, "start", u); e != nil {
			return e
		}
	}
	return nil
}
func (r *liveReleaseRunner) EnsureMaintenanceQuiesced(ctx context.Context, m MaintenanceState) error {
	// Native system timer can have been enabled just before rollback.
	for _, u := range []string{NativeSystemJobTimerName, NativeRestoreJobTimerName} {
		if st, e := r.state(ctx, u, true); e != nil {
			return e
		} else if st != "absent" {
			if st == "active" {
				if _, e = r.call(ctx, "stop", u); e != nil {
					return e
				}
			}
			if _, e = r.call(ctx, "disable", u); e != nil {
				return e
			}
		}
	}
	// Native TLS timer may be active even if legacy TLS timer was disabled.
	if st, e := r.state(ctx, "onyx-panel-sync-tls.timer", true); e != nil {
		return e
	} else if st == "active" && !containsName(m.ActiveTimers, "onyx-panel-sync-tls.timer") {
		if _, e = r.call(ctx, "stop", "onyx-panel-sync-tls.timer"); e != nil {
			return e
		}
	}
	return r.SystemdRunner.EnsureMaintenanceQuiesced(ctx, m)
}
func (r *liveReleaseRunner) RestoreMaintenance(ctx context.Context, m MaintenanceState) error {
	// Restore exact approved legacy enablement after unit file rollback.
	for _, u := range maintenanceTimers {
		st, e := r.state(ctx, u, true)
		if e != nil {
			return e
		}
		if st == "absent" {
			continue
		}
		action := "disable"
		if containsName(m.EnabledTimers, u) {
			action = "enable"
		}
		if _, e = r.call(ctx, action, u); e != nil {
			return e
		}
	}
	return r.SystemdRunner.RestoreMaintenance(ctx, m)
}
func (r *liveReleaseRunner) FinalHealth(ctx context.Context, c Candidate) error {
	if e := r.verifyPreservedRelay(ctx); e != nil {
		return e
	}
	if c.Generation != "next" {
		return errors.New("native final health generation required")
	}
	state, e := r.ctl.state(ctx)
	if e != nil || state.active != "active" {
		return errors.New("native panel not active")
	}
	dir, e := filepath.EvalSymlinks(filepath.Dir(filepath.Dir(c.Binary)))
	if e != nil {
		return e
	}
	v, e := readLiveQualifiedUpdateRelease(dir, r.ctl.releaseKey, r.ctl.qualificationKey)
	if e != nil {
		return e
	}
	return r.ctl.probe(ctx, v, "/__health")
}
func (r *liveReleaseRunner) Health(ctx context.Context, c Candidate) error {
	if e := r.verifyPreservedRelay(ctx); e != nil {
		return e
	}
	if c.Generation == "next" {
		dir, e := filepath.EvalSymlinks(filepath.Dir(filepath.Dir(c.Binary)))
		if e != nil {
			return e
		}
		v, e := readLiveQualifiedUpdateRelease(dir, r.ctl.releaseKey, r.ctl.qualificationKey)
		if e != nil {
			return e
		}
		return r.ctl.probe(ctx, v, "/__candidate-health")
	}
	if c.Generation != "legacy" || c.Binary != "/opt/onyx-panel/panel.py" {
		return errors.New("unknown rollback health generation")
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	tr := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: time.Second}).DialContext, ResponseHeaderTimeout: 2 * time.Second}
	defer tr.CloseIdleConnections()
	h := &http.Client{Transport: tr, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("legacy health redirect rejected") }}
	for {
		v, e := r.call(ctx, "show", "--property=MainPID", "--value", PanelService)
		if e == nil {
			pid, e := strconv.Atoi(strings.TrimSpace(string(v.Stdout)))
			if e == nil && pid > 0 {
				b, e := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
				if e == nil && len(b) < 4096 && strings.Contains(string(b), "\x00/opt/onyx-panel/panel.py\x00") {
					req, e := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:8090"+r.panelPath+"/login", nil)
					if e == nil {
						resp, e := h.Do(req)
						if e == nil {
							body, er := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
							resp.Body.Close()
							if er == nil && resp.StatusCode == 200 && len(body) > 0 {
								return nil
							}
						}
					}
				}
			}
		}
		timer := time.NewTimer(250 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.New("legacy rollback health timeout")
		case <-timer.C:
		}
	}
}
func (r *liveReleaseRunner) Preflight(ctx context.Context, c Candidate) error {
	if !LiveExecutionAllowed() || r.SystemdRunner == nil {
		return ErrProductionLocked
	}
	if _, ok := r.SystemdRunner.permit.AuthorityIdentity(); !ok {
		return ErrProductionLocked
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	if c.Root != "/" || c.Generation != "next" {
		return errors.New("invalid native migration preflight")
	}
	for _, rel := range nativeMigrationUnits() {
		path := filepath.Join("/", rel)
		if fi, e := os.Lstat(path); e == nil {
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 || !ok || st.Uid != 0 || st.Nlink != 1 {
				return errors.New("unsafe legacy maintenance file")
			}
		} else if !errors.Is(e, os.ErrNotExist) {
			return e
		}
	}
	if _, e := openFluxParentOwnership(); e != nil {
		return e
	}
	return preflightProspectiveDualCore(ctx, r.SystemdRunner, r.provision)
}

func parseLegacyPanelPath(unit []byte) (string, error) {
	path := ""
	for _, l := range strings.Split(string(unit), "\n") {
		if v, ok := strings.CutPrefix(l, "Environment=ONYX_PANEL_PATH="); ok {
			if path != "" {
				return "", errors.New("ambiguous legacy panel path")
			}
			path = v
		}
	}
	if !strings.HasPrefix(path, "/") || len(path) < 4 || len(path) > 60 {
		return "", errors.New("legacy panel route unavailable")
	}
	for _, c := range path[1:] {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return "", errors.New("invalid legacy route")
		}
	}
	return path, nil
}

// NewQualifiedReleaseMigration checks a separately signed exact release and
// independent owner-supplied trust before constructing a live runner. Nothing
// is opened in preview because the hard gate precedes all IO.
func NewQualifiedReleaseMigration(request ReleaseMigrationRequest, releaseKey, qualificationKey ed25519.PublicKey) (ReleaseMigrationEngine, error) {
	var zero ReleaseMigrationEngine
	if (request.Operator == nil && !ProductionAllowed()) || (request.Operator != nil && !LiveExecutionAllowed()) {
		return zero, ErrProductionLocked
	}
	if os.Geteuid() != 0 || len(releaseKey) != ed25519.PublicKeySize || len(qualificationKey) != ed25519.PublicKeySize || bytes.Equal(releaseKey, qualificationKey) {
		return zero, errors.New("independent root-owned release trust required")
	}
	m, id, e := request.Release.Verify(releaseKey)
	if e != nil {
		return zero, e
	}
	panel, e := qualifiedUpdateManifest(m)
	if e != nil {
		return zero, e
	}
	if request.Operator != nil {
		if len(request.Qualification.Manifest) != 0 || len(request.Qualification.Signature) != 0 {
			return zero, errors.New("operator acceptance cannot be combined with a qualification receipt")
		}
		if _, e = verifyOperatorMigrationIdentity(*request.Operator, m, id, panel.SHA256); e != nil {
			return zero, e
		}
		if e = verifyOperatorMigrationRunReceipt(request.Release, releaseKey, qualificationKey); e != nil {
			return zero, e
		}
	} else if e = candidateReceipt(request.Qualification, qualificationKey, LegacyVersion, m.Version, panel.SHA256); e != nil {
		return zero, e
	}
	f, ok := request.Fetcher.(update.DirectoryFetcher)
	if !ok {
		return zero, errors.New("only trusted local offline migration package allowed")
	}
	// Panel-only migration never silently upgrades a live relay. Preserve
	// only the exact independently qualified historical executable; a later
	// native relay switch requires its own supervised health/rollback job.
	if request.Operator != nil {
		if e = verifyOperatorLegacyAssets(context.Background(), f, m, id, *request.Operator); e != nil {
			return zero, e
		}
	} else {
		if e = verifyLegacyRelayPreservation(context.Background(), f, m, id, qualificationKey); e != nil {
			return zero, e
		}
		if e = verifyLegacyDashboardFontProvision(context.Background(), f, m, id, qualificationKey); e != nil {
			return zero, e
		}
	}

	b, e := trustedRootFile(filepath.Join(f.Directory, "bin/onyx-panel"), maxBinary)
	if e != nil || hash(b) != panel.SHA256 || int64(len(b)) != panel.Size {
		return zero, errors.New("qualified migration executable mismatch")
	}
	var permit *RuntimePermit
	if request.Operator != nil {
		permit, e = NewOperatorRuntimePermit(*request.Operator)
	} else {
		permit, e = NewRuntimePermit(RuntimeQualification{Receipt: request.Qualification, TrustedKey: qualificationKey, Source: LegacyVersion, Target: m.Version, Binary: b})
	}
	if e != nil {
		return zero, e
	}
	if !permit.AllowsLive(m.Version, panel.SHA256) {
		return zero, errors.New("migration permit differs from exact staged artifact")
	}
	// During recovery the live unit may already be candidate: use the durable
	// private old unit backup if present, never infer a new route.
	var unit []byte
	// The private migration directory is deliberately created only by the
	// installer lock. On first migration it legitimately does not exist.
	// Never interpret an existing unsafe directory as an absent backup.
	if _, statErr := os.Lstat(LiveMigrationWorkDir); errors.Is(statErr, os.ErrNotExist) {
		unit, e = trustedRootFile(qualifiedPanelUnit, maxUnit)
	} else if statErr != nil {
		return zero, statErr
	} else {
		unit, e = trustedRootFile(filepath.Join(LiveMigrationWorkDir, "old.release.unit"), maxUnit)
		if errors.Is(e, os.ErrNotExist) {
			unit, e = trustedRootFile(qualifiedPanelUnit, maxUnit)
		}
	}
	if e != nil {
		return zero, e
	}
	path, e := parseLegacyPanelPath(unit)
	if e != nil {
		return zero, e
	}
	provision := migrationMetadataProvision{Files: map[string][]byte{}}
	if _, err := os.Lstat(filepath.Join(LiveMigrationWorkDir, "release-migration.json")); errors.Is(err, os.ErrNotExist) {
		provision, err = planMigrationMetadata(request, m, id, qualificationKey, permit)
		if err != nil {
			return zero, err
		}
	} else if err != nil {
		return zero, err
	}
	ctl := &qualifiedUpdateController{permit: permit, releaseKey: releaseKey, qualificationKey: qualificationKey}
	runner := &liveReleaseRunner{SystemdRunner: &SystemdRunner{root: "/", permit: permit, executor: migrationExecutor{permit: permit}}, ctl: ctl, panelPath: path, provision: provision}
	return ReleaseMigrationEngine{Root: "/", WorkDir: LiveMigrationWorkDir, ReleaseKey: releaseKey, QualificationKey: qualificationKey, Runner: runner, permit: permit, operator: request.Operator}, nil
}

// RunLocalQualifiedMigration is the fixed CLI backend. The independent keys
// must be supplied by the administrator from trusted root-owned files, not
// obtained from metadata in the release package. The offline package must
// remain available until terminal commit/rollback.
func RunLocalQualifiedMigration(ctx context.Context, packageDir, releaseKeyPath, qualificationFile, qualificationSignature, qualificationKeyPath string, recover bool) (ReleaseMigrationReport, error) {
	var zero ReleaseMigrationReport
	if !ProductionAllowed() {
		return zero, ErrProductionLocked
	}
	if os.Geteuid() != 0 || !filepath.IsAbs(packageDir) || filepath.Clean(packageDir) != packageDir {
		return zero, errors.New("root-owned absolute offline package required")
	}
	readKey := func(p string) (ed25519.PublicKey, error) {
		b, e := trustedRootFile(p, ed25519.PublicKeySize)
		if e != nil || len(b) != ed25519.PublicKeySize {
			return nil, errors.New("independent public key unavailable")
		}
		return ed25519.PublicKey(b), nil
	}
	rk, e := readKey(releaseKeyPath)
	if e != nil {
		return zero, e
	}
	qk, e := readKey(qualificationKeyPath)
	if e != nil {
		return zero, e
	}
	raw, e := trustedRootFile(filepath.Join(packageDir, "manifest.json"), 1<<20)
	if e != nil {
		return zero, e
	}
	sig, e := trustedRootFile(filepath.Join(packageDir, "manifest.sig"), ed25519.SignatureSize)
	if e != nil {
		return zero, e
	}
	qraw, e := trustedRootFile(qualificationFile, 64<<10)
	if e != nil {
		return zero, e
	}
	qsig, e := trustedRootFile(qualificationSignature, ed25519.SignatureSize)
	if e != nil {
		return zero, e
	}
	req := ReleaseMigrationRequest{Release: update.SignedManifest{Manifest: raw, Signature: sig}, Qualification: SignedManifest{Manifest: qraw, Signature: qsig}, Fetcher: update.DirectoryFetcher{Directory: filepath.Join(packageDir, "files")}}
	engine, e := NewQualifiedReleaseMigration(req, rk, qk)
	if e != nil {
		return zero, e
	}
	if recover {
		return zero, engine.Recover(ctx)
	}
	return engine.Apply(ctx, req)
}

// Newly provisioned dormant TUIC should never be started before release
// commit. If unexpected activity is observed, stop only the transaction's
// new unit (not a pre-existing transport) before removing its new artifacts.
func parseDormantStatus(raw string) (map[string]string, error) {
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || fields[k] != "" || (k != "LoadState" && k != "ActiveState" && k != "MainPID") || v == "" {
			return nil, errors.New("invalid dormant TUIC status")
		}
		fields[k] = v
	}
	if len(fields) != 3 {
		return nil, errors.New("incomplete dormant TUIC status")
	}
	return fields, nil
}
func dormantMissingInactive(raw string) bool {
	v, e := parseDormantStatus(raw)
	return e == nil && v["LoadState"] == "not-found" && v["ActiveState"] == "inactive" && v["MainPID"] == "0"
}

func (r *liveReleaseRunner) quiesceProvisionedTUIC(ctx context.Context, j releaseReceipt) error {
	if j.ProvisionedTUICDigest == "" && !j.ProvisionedTUICUnit {
		return nil
	}
	if !LiveExecutionAllowed() {
		return ErrProductionLocked
	}
	if _, ok := r.permit.AuthorityIdentity(); !ok {
		return ErrProductionLocked
	}
	call := func(args ...string) (string, error) {
		combined := len(args) == 5 && args[0] == "show" && args[1] == "--property=LoadState" && args[2] == "--property=ActiveState" && args[3] == "--property=MainPID" && args[4] == "onyx-panel-tuic.service"
		allowed := combined || len(args) == 3 && args[0] == "show" && (args[1] == "--property=LoadState" || args[1] == "--property=ActiveState" || args[1] == "--property=MainPID" || args[1] == "--property=FragmentPath" || args[1] == "--property=Names" || args[1] == "--property=DropInPaths" || args[1] == "--property=NeedDaemonReload") && args[2] == "onyx-panel-tuic.service" || len(args) == 2 && args[0] == "stop" && args[1] == "onyx-panel-tuic.service" && j.ProvisionedTUICUnit
		if !allowed {
			return "", errors.New("unapproved dormant TUIC rollback command")
		}
		c, cancel := context.WithTimeout(ctx, 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(c, SystemctlPath, append([]string{"--no-pager", "--no-ask-password"}, args...)...)
		cmd.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin"}
		cmd.WaitDelay = 2 * time.Second
		var out, stderr updateCapture
		cmd.Stdout = &out
		cmd.Stderr = &stderr
		e := cmd.Run()
		if out.overflow || stderr.overflow || c.Err() != nil {
			return "", errors.New("dormant TUIC rollback status unavailable")
		}
		if e != nil && !(combined && dormantMissingInactive(out.buf.String())) {
			return "", errors.New("dormant TUIC rollback command failed")
		}
		return strings.TrimSpace(out.buf.String()), nil
	}
	status, e := call("show", "--property=LoadState", "--property=ActiveState", "--property=MainPID", "onyx-panel-tuic.service")
	if e != nil {
		return e
	}
	if dormantMissingInactive(status) {
		return nil
	}
	fields, e := parseDormantStatus(status)
	if e != nil || fields["LoadState"] != "loaded" {
		return errors.New("unexpected dormant TUIC load state")
	}
	for _, v := range [][2]string{{"FragmentPath", "FragmentPath=" + dormantTUICUnitPath}, {"Names", "Names=onyx-panel-tuic.service"}, {"DropInPaths", "DropInPaths="}, {"NeedDaemonReload", "NeedDaemonReload=no"}} {
		actual, e := call("show", "--property="+v[0], "onyx-panel-tuic.service")
		if e != nil || actual != v[1] {
			return errors.New("loaded dormant TUIC unit identity changed; no automatic stop")
		}
	}

	state, e := call("show", "--property=ActiveState", "onyx-panel-tuic.service")
	if e != nil {
		return e
	}
	if state != "ActiveState=inactive" {
		if !j.ProvisionedTUICUnit {
			return errors.New("pre-existing TUIC transport active; no automatic stop allowed")
		}
		b, e := preflightRead(dormantTUICUnitPath, 0644, 0, 64<<10)
		if e != nil || string(b) != NativeTUICUnitContent() {
			return errors.New("new dormant TUIC unit mismatch")
		}
		if _, e = call("stop", "onyx-panel-tuic.service"); e != nil {
			return e
		}
	}
	state, e = call("show", "--property=ActiveState", "onyx-panel-tuic.service")
	if e != nil || state != "ActiveState=inactive" {
		return errors.New("dormant TUIC failed to stop")
	}
	pid, e := call("show", "--property=MainPID", "onyx-panel-tuic.service")
	if e != nil || pid != "MainPID=0" {
		return errors.New("dormant TUIC PID still running")
	}
	return nil
}
