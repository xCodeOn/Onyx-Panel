package app

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
)

const systemMaintenanceFile = "var/lib/onyx-panel/system-maintenance.json"
const restartJournalFile = "var/lib/onyx-panel/system-restart-transaction.json"

type systemMaintenance struct {
	ID    string `json:"id"`
	Phase string `json:"phase"`
}
type restartJournal struct {
	Version      int
	ID, Phase    string
	Snapshot     []byte
	SnapshotHash string
}

type PanelMaintenanceRuntime interface {
	Drain(context.Context, string, string) error
	Capture(context.Context, SystemPlan, []systemFile) ([]byte, error)
	StopPanel(context.Context) error
	Activate(context.Context, SystemPlan, []byte, bool) error
	Candidate(context.Context, string, string) error
	Ready(context.Context, string, string) error
}
type SystemMaintenanceWorker struct {
	Controller *FixtureSystem
	Runtime    PanelMaintenanceRuntime
}

func (w *SystemMaintenanceWorker) path(rel string) string {
	return filepath.Join(w.Controller.Root, rel)
}
func (w *SystemMaintenanceWorker) marker() (systemMaintenance, bool, error) {
	var m systemMaintenance
	e := readOwnedJournal(w.Controller.Root, w.path(systemMaintenanceFile), 4096, &m)
	if os.IsNotExist(e) {
		return m, false, nil
	}
	if e != nil {
		return m, false, e
	}
	if !updateHex(m.ID, 16) {
		return m, false, errors.New("invalid system maintenance identity")
	}
	switch m.Phase {
	case "candidate", "finalizing", "rollback", "rollback-finalizing":
	default:
		return m, false, errors.New("invalid system maintenance phase")
	}
	return m, true, nil
}
func (w *SystemMaintenanceWorker) mark(id, phase string) error {
	m, exists, e := w.marker()
	if e != nil {
		return e
	}
	if exists && m.ID != id {
		return errors.New("maintenance ownership conflict")
	}
	return writeOwnedJournal(w.Controller.Root, w.path(systemMaintenanceFile), systemMaintenance{id, phase}, 4096)
}
func (w *SystemMaintenanceWorker) clearMarker(id string) error {
	m, exists, e := w.marker()
	if e != nil {
		return e
	}
	if !exists {
		return nil
	}
	if m.ID != id {
		return errors.New("maintenance ownership conflict")
	}
	return fluxWriteOwned(w.Controller.Root, w.path(systemMaintenanceFile), nil, 0, false, nil)
}
func (w *SystemMaintenanceWorker) otherMaintenance() error {
	for _, rel := range []string{"opt/onyx-next/.onyx-update-journal.json", "var/lib/onyx-panel-migration/release-migration.json", "var/lib/onyx-panel-components/native-maintenance.json", restoreMaintenanceFile} {
		if _, e := os.Lstat(w.path(rel)); !os.IsNotExist(e) {
			return errors.New("other maintenance is pending or unavailable")
		}
	}
	return nil
}
func (w *SystemMaintenanceWorker) readJournal(id string) (restartJournal, error) {
	var j restartJournal
	e := readOwnedJournal(w.Controller.Root, w.path(restartJournalFile), 2<<20, &j)
	if e != nil {
		return j, e
	}
	if j.Version != 1 || j.ID != id || len(j.Snapshot) == 0 || len(j.Snapshot) > 1<<20 || restoreJobDigest(j.Snapshot) != j.SnapshotHash {
		return j, errors.New("invalid restart transaction snapshot")
	}
	switch j.Phase {
	case "prepared", "finalizing", "rollback", "rollback-finalizing":
	default:
		return j, errors.New("unknown system restart phase")
	}
	return j, nil
}
func (w *SystemMaintenanceWorker) saveJournal(j restartJournal) error {
	return writeOwnedJournal(w.Controller.Root, w.path(restartJournalFile), j, 2<<20)
}
func validatePanelJob(j SystemJob) error {
	r := j.Plan.Request
	if !((r.Kind == "service-restart" && r.Target == "panel") || r.Kind == "panel-path") || !panelPathPattern.MatchString(j.Plan.Before.Prefix) || !panelPathPattern.MatchString(j.Plan.After.Prefix) {
		return errors.New("invalid panel maintenance job")
	}
	if e := validateSystemRecords(j.Plan, j.Files); e != nil {
		return e
	}
	if r.Kind == "service-restart" {
		if len(j.Files) != 0 || j.Plan.Before.Prefix != j.Plan.After.Prefix {
			return errors.New("invalid panel restart plan")
		}
		return nil
	}
	if j.Plan.Before.Prefix != r.OldPath || j.Plan.After.Prefix != r.NewPath || len(j.Files) != 2 {
		return errors.New("path identity mismatch")
	}
	by := map[string]systemFile{}
	for _, x := range j.Files {
		if !x.BeforeExists || !x.AfterExists {
			return errors.New("missing path artifact")
		}
		by[x.Path] = x
	}
	c, u, e := RenderPanelPath(r.OldPath, r.NewPath, string(by[systemCaddy].Before), string(by[systemUnit].Before))
	if e != nil || c != string(by[systemCaddy].After) || u != string(by[systemUnit].After) {
		return errors.New("path candidate no longer matches approved renderer")
	}
	return nil
}
func (w *SystemMaintenanceWorker) finish(j SystemJob, phase string) error {
	f := w.Controller
	if e := f.locks(func() error {
		actual, e := f.loadJob()
		if e != nil || actual.ID != j.ID {
			return errors.New("restart job changed")
		}
		actual.Phase = phase
		actual.Files = nil
		actual.Plan.Files = nil
		if e = f.saveJob(actual); e != nil {
			return e
		}
		if phase == "done" {
			f.jobStatus(actual, "Перезапуск подтверждён.")
		} else {
			f.jobStatus(actual, "Перезапуск не выполнен; исходное состояние подтверждено.")
		}
		return nil
	}); e != nil {
		return e
	}
	if e := fluxWriteOwned(f.Root, w.path(restartJournalFile), nil, 0, false, nil); e != nil {
		return e
	}
	return w.clearMarker(j.ID)
}
func (w *SystemMaintenanceWorker) changeFiles(j SystemJob, after bool) error {
	f := w.Controller
	return f.locks(func() error {
		if _, e := os.Lstat(f.journal()); !os.IsNotExist(e) {
			return errors.New("unrelated controller journal present")
		}
		for _, x := range j.Files {
			if !f.matches(x, false) && !f.matches(x, true) {
				return errors.New("external system artifact changed")
			}
		}
		for _, x := range j.Files {
			if f.matches(x, after) {
				continue
			}
			if !f.matches(x, !after) {
				return errors.New("artifact changed before publication")
			}
			if e := f.writeCandidate(x, after); e != nil {
				return e
			}
		}
		return nil
	})
}
func (w *SystemMaintenanceWorker) verifyFiles(j SystemJob, after bool) error {
	return w.Controller.locks(func() error {
		for _, x := range j.Files {
			if !w.Controller.matches(x, after) {
				return errors.New("published system artifact changed")
			}
		}
		return nil
	})
}

// A failed drain/validation cannot have published files or changed units.
// Only reopen the old panel after exact old artifacts and full readiness.
func (w *SystemMaintenanceWorker) abortBeforeEffects(ctx context.Context, j SystemJob) error {
	if _, e := os.Lstat(w.path(restartJournalFile)); !os.IsNotExist(e) {
		return errors.New("uncertain restart snapshot; retain maintenance")
	}
	if e := w.verifyFiles(j, false); e != nil {
		return e
	}
	if e := w.mark(j.ID, "rollback-finalizing"); e != nil {
		return e
	}
	if e := w.Runtime.Ready(ctx, j.ID, j.Plan.Before.Prefix); e != nil {
		return e
	}
	return w.finish(j, "failed")
}
func (w *SystemMaintenanceWorker) rollback(ctx context.Context, j SystemJob, s restartJournal) error {
	if e := w.mark(j.ID, "rollback"); e != nil {
		return e
	}
	s.Phase = "rollback"
	if e := w.saveJournal(s); e != nil {
		return e
	}
	// No controller/shared state locks held during systemd operations or health.
	if e := w.Runtime.StopPanel(ctx); e != nil {
		return e
	}
	if e := w.changeFiles(j, false); e != nil {
		return e
	}
	if e := w.Runtime.Activate(ctx, j.Plan, s.Snapshot, false); e != nil {
		return e
	}
	if e := w.Runtime.Candidate(ctx, j.ID, j.Plan.Before.Prefix); e != nil {
		return e
	}
	s.Phase = "rollback-finalizing"
	if e := w.saveJournal(s); e != nil {
		return e
	}
	if e := w.mark(j.ID, s.Phase); e != nil {
		return e
	}
	if e := w.Runtime.Ready(ctx, j.ID, j.Plan.Before.Prefix); e != nil {
		return e
	}
	if e := w.verifyFiles(j, false); e != nil {
		return e
	}
	if e := w.finish(j, "failed"); e != nil {
		return e
	}
	return errors.New("system restart rolled back; original panel ready")
}

// RunPending uses the global installer exclusion; only short candidate/journal
// publication is under Data/Users locks. No HTTP handler calls this method.
func (w *SystemMaintenanceWorker) RunPending(ctx context.Context) (bool, error) {
	if w == nil {
		return false, errors.New("panel maintenance worker absent")
	}
	f := w.Controller
	if f == nil || w.Runtime == nil || !f.JobWorkerReady {
		return false, errors.New("panel maintenance supervisor unavailable")
	}
	if e := controllerRoot(f.Root, f.Permit); e != nil {
		return false, e
	}
	lock, e := migrate.AcquireInstallerLock(ctx, f.Root, f.Permit)
	if e != nil {
		return false, e
	}
	defer lock.Close()
	if e = w.otherMaintenance(); e != nil {
		return false, e
	}
	var j SystemJob
	e = f.locks(func() error { var e error; j, e = f.loadJob(); return e })
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	if j.Phase == "done" || j.Phase == "failed" {
		m, ex, e := w.marker()
		if e != nil {
			return false, e
		}
		if ex && m.ID == j.ID {
			if e = fluxWriteOwned(f.Root, w.path(restartJournalFile), nil, 0, false, nil); e != nil {
				return false, e
			}
			return false, w.clearMarker(j.ID)
		}
		return false, nil
	}
	if e = validatePanelJob(j); e != nil {
		return false, e
	}
	if j.FlushedAtMS == 0 || f.now().UnixMilli() < j.FlushedAtMS+2000 || f.now().Unix() < j.NotBefore {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
	defer cancel()
	marker, exists, e := w.marker()
	if e != nil || exists && marker.ID != j.ID {
		return false, errors.New("system maintenance marker mismatch")
	}
	s, e := w.readJournal(j.ID)
	if e == nil {
		if !exists {
			return false, errors.New("restart journal has no maintenance guard")
		}
		// Recover finalizing only if exact signed full readiness confirms; any
		// interrupted prepare/candidate activation is rolled back, never repeated.
		if s.Phase == "finalizing" && marker.Phase == "finalizing" && w.Runtime.Ready(ctx, j.ID, j.Plan.After.Prefix) == nil && w.verifyFiles(j, true) == nil {
			return true, w.finish(j, "done")
		}
		if s.Phase == "rollback-finalizing" && marker.Phase == "rollback-finalizing" && w.Runtime.Ready(ctx, j.ID, j.Plan.Before.Prefix) == nil && w.verifyFiles(j, false) == nil {
			return true, w.finish(j, "failed")
		}
		return true, w.rollback(ctx, j, s)
	}
	if os.IsNotExist(e) && j.Phase == "pending" && exists && marker.Phase == "rollback-finalizing" {
		return true, w.abortBeforeEffects(ctx, j)
	}
	if !os.IsNotExist(e) || j.Phase != "pending" || exists && marker.Phase != "candidate" {
		return false, errors.New("system restart transaction requires recovery")
	}
	if e = w.mark(j.ID, "candidate"); e != nil {
		return false, e
	}
	// Wait for HTTP + workers drain before capturing any mutable state.
	if e = w.Runtime.Drain(ctx, j.ID, j.Plan.Before.Prefix); e != nil {
		return true, errors.Join(e, w.abortBeforeEffects(ctx, j))
	}
	e = f.locks(func() error {
		actual, e := f.loadJob()
		if e != nil || actual.ID != j.ID || actual.Phase != "pending" {
			return errors.New("restart job changed after drain")
		}
		if _, e = os.Lstat(f.journal()); !os.IsNotExist(e) {
			return errors.New("unresolved controller transaction")
		}
		for _, x := range j.Files {
			if !f.matches(x, false) {
				return errors.New("original system artifact changed")
			}
		}
		b, e := w.Runtime.Capture(ctx, j.Plan, j.Files)
		if e != nil || len(b) == 0 || len(b) > 1<<20 {
			return errors.New("system runtime snapshot unavailable")
		}
		s = restartJournal{1, j.ID, "prepared", b, restoreJobDigest(b)}
		if e = w.saveJournal(s); e != nil {
			return e
		}
		j.Phase = "running"
		return f.saveJob(j)
	})
	if e != nil {
		if _, statErr := os.Lstat(w.path(restartJournalFile)); os.IsNotExist(statErr) {
			return true, errors.Join(e, w.abortBeforeEffects(ctx, j))
		}
		return true, e
	}
	fail := func(err error) (bool, error) {
		rb, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		return true, errors.Join(err, w.rollback(rb, j, s))
	}
	if e = w.Runtime.StopPanel(ctx); e != nil {
		return fail(e)
	}
	if e = w.changeFiles(j, true); e != nil {
		return fail(e)
	}
	if e = w.Runtime.Activate(ctx, j.Plan, s.Snapshot, true); e != nil {
		return fail(e)
	}
	if e = w.Runtime.Candidate(ctx, j.ID, j.Plan.After.Prefix); e != nil {
		return fail(e)
	}
	s.Phase = "finalizing"
	if e = w.saveJournal(s); e != nil {
		return true, e
	}
	if e = w.mark(j.ID, s.Phase); e != nil {
		return true, e
	}
	if e = w.Runtime.Ready(ctx, j.ID, j.Plan.After.Prefix); e != nil {
		return fail(e)
	}
	if e = w.verifyFiles(j, true); e != nil {
		return fail(e)
	}
	return true, w.finish(j, "done")
}

// Concrete runtime uses exact typed systemd service operations and validates
// both Caddy revisions. Candidate/ready probes use signed identity and no proxy.
type LinuxPanelMaintenance struct {
	Services platform.ServiceJobs
	Probe    SystemMaintenanceProbe
}

func (l LinuxPanelMaintenance) Drain(ctx context.Context, id, prefix string) error {
	return l.Probe.verify(ctx, id, prefix, "/__drain-health", false)
}
func (l LinuxPanelMaintenance) Candidate(ctx context.Context, id, prefix string) error {
	return l.Probe.verify(ctx, id, prefix, "/__candidate-health", true)
}
func (l LinuxPanelMaintenance) Ready(ctx context.Context, id, prefix string) error {
	return l.Probe.verify(ctx, id, prefix, "/__health", true)
}
func (l LinuxPanelMaintenance) Capture(ctx context.Context, p SystemPlan, files []systemFile) ([]byte, error) {
	for _, x := range files {
		if x.Path == systemCaddy {
			if e := l.Services.ValidateCaddy(ctx, x.Before); e != nil {
				return nil, e
			}
			if e := l.Services.ValidateCaddy(ctx, x.After); e != nil {
				return nil, e
			}
		}
	}
	mux := SystemRuntimeMux{Services: l.Services, PanelProbe: platform.LoopbackPanelProbe{Domain: l.Probe.Domain, AllowHost: true}, ExternalWorker: true}
	return mux.SnapshotSystem(ctx, p)
}
func (l LinuxPanelMaintenance) StopPanel(ctx context.Context) error {
	st, e := l.Services.Inspect(ctx, platform.PanelService)
	if e != nil || st.Load != "loaded" {
		return errors.New("panel service inventory unavailable")
	}
	if st.Active == "inactive" {
		return nil
	}
	return l.Services.Stop(ctx, platform.PanelService)
}
func (l LinuxPanelMaintenance) Activate(ctx context.Context, p SystemPlan, raw []byte, after bool) error {
	// Both old and new valid configuration retain service ownership/state.
	var snap jobRuntimeSnapshot
	if e := json.Unmarshal(raw, &snap); e != nil || snap.Kind != p.Request.Kind || snap.Target != p.Request.Target || snap.OldPath != p.Request.OldPath || snap.NewPath != p.Request.NewPath {
		return errors.New("invalid restart snapshot")
	}
	units := systemUnits(p)
	if len(snap.Units) != len(units) {
		return errors.New("invalid restart inventory")
	}
	for i, x := range snap.Units {
		if x.Unit != units[i] || x.Load != "loaded" || x.Active != "active" {
			return errors.New("original required service unavailable")
		}
	}
	if p.Request.Kind == "panel-path" {
		if e := l.Services.DaemonReload(ctx); e != nil {
			return e
		}
	}
	for i, u := range units {
		if e := l.Services.RestartVerified(ctx, u); e != nil {
			return e
		}
		got, e := l.Services.Inspect(ctx, u)
		if e != nil || got.Load != "loaded" || got.Active != "active" || got.Enabled != snap.Units[i].Enabled {
			return errors.New("restarted service ownership/state mismatch")
		}
	}
	return nil
}

type SystemMaintenanceProbe struct {
	Root, Domain, Version, BinarySHA256 string
	Permit                              *migrate.RuntimePermit
	Transport                           http.RoundTripper // fixture only
	FixtureTimeout                      time.Duration
	Commands                            platform.CommandExecutor
}

func (p SystemMaintenanceProbe) verify(ctx context.Context, id, prefix, route string, both bool) error {
	if e := controllerRoot(p.Root, p.Permit); e != nil {
		return e
	}
	if !updateHex(id, 16) || !updateHex(p.BinarySHA256, 32) || p.Version == "" || !panelPathPattern.MatchString(prefix) || !healDomain.MatchString(p.Domain) {
		return errors.New("invalid maintenance probe identity")
	}
	if route != "/__drain-health" && route != "/__candidate-health" && route != "/__health" {
		return errors.New("invalid maintenance probe route")
	}
	if p.Root == "/" && (p.Transport != nil || p.Commands == nil) || p.Root != "/" && p.Transport == nil {
		return errors.New("maintenance probe transport forbidden")
	}
	limit := 35 * time.Second
	if p.Root != "/" && p.FixtureTimeout > 0 && p.FixtureTimeout < limit {
		limit = p.FixtureTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	targets := []struct{ url, address string }{{"http://127.0.0.1:8090" + prefix + route, "127.0.0.1:8090"}}
	if both {
		targets = append(targets, struct{ url, address string }{"https://" + p.Domain + prefix + route, "127.0.0.1:443"})
	}
	for _, target := range targets {
		tr := p.Transport
		if tr == nil {
			t := &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true, TLSClientConfig: &tls.Config{ServerName: p.Domain, MinVersion: tls.VersionTLS12}, DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 2 * time.Second}
				return d.DialContext(c, "tcp", target.address)
			}}
			defer t.CloseIdleConnections()
			tr = t
		}
		client := http.Client{Transport: tr, Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		for {
			req, e := http.NewRequestWithContext(ctx, "GET", target.url, nil)
			if e != nil {
				return e
			}
			req.Host = p.Domain
			req.Header.Set("Cache-Control", "no-cache")
			resp, e := client.Do(req)
			if e == nil {
				b, er := io.ReadAll(io.LimitReader(resp.Body, 65))
				resp.Body.Close()
				if er == nil && resp.StatusCode == 200 && string(b) == "OK" && resp.Header.Get("X-Onyx-Maintenance-ID") == id && resp.Header.Get("X-Onyx-Version") == p.Version && strings.EqualFold(resp.Header.Get("X-Onyx-Binary-SHA256"), p.BinarySHA256) && (p.Root != "/" || p.verifyRunning(ctx) == nil) {
					break
				}
			}
			timer := time.NewTimer(250 * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return errors.New("signed panel maintenance health not confirmed")
			case <-timer.C:
			}
		}
	}
	return nil
}

func (p SystemMaintenanceProbe) verifyRunning(ctx context.Context) error {
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	res, e := p.Commands.Run(c, platform.Command{Executable: platform.Systemctl, Args: []string{"show", "--property=MainPID", "--property=ActiveState", platform.PanelService}})
	if e != nil || res.Code != 0 || len(res.Stdout) > 1024 {
		return errors.New("panel process identity unavailable")
	}
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return errors.New("invalid panel process metadata")
		}
		if _, seen := fields[k]; seen {
			return errors.New("ambiguous panel process metadata")
		}
		fields[k] = v
	}
	pid, e := strconv.ParseUint(fields["MainPID"], 10, 31)
	if e != nil || pid == 0 || len(fields) != 2 || fields["ActiveState"] != "active" {
		return errors.New("panel service not active")
	}
	f, e := os.Open(fmt.Sprintf("/proc/%d/exe", pid))
	if e != nil {
		return errors.New("running panel binary missing")
	}
	defer f.Close()
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, (128<<20)+1))
	if e != nil || n == 0 || n > 128<<20 || hex.EncodeToString(h.Sum(nil)) != p.BinarySHA256 {
		return errors.New("running panel digest mismatch")
	}
	return nil
}
