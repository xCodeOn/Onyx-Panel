package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type panelMaintenanceFixture struct {
	w                           *SystemMaintenanceWorker
	failReady                   bool
	stops, activates, rollbacks int
}

func (p *panelMaintenanceFixture) Drain(_ context.Context, id, prefix string) error {
	m, ex, e := p.w.marker()
	if e != nil || !ex || m.ID != id || m.Phase != "candidate" {
		return errors.New("drain before marker")
	}
	return nil
}
func (p *panelMaintenanceFixture) Capture(_ context.Context, _ SystemPlan, _ []systemFile) ([]byte, error) {
	return []byte("actual-fixture-snapshot"), nil
}
func (p *panelMaintenanceFixture) StopPanel(ctx context.Context) error {
	// Reacquire shared Users/Data locks as a restarting controller would:
	// if external supervisor held them, this goroutine would deadlock.
	done := make(chan error, 1)
	go func() { done <- p.w.Controller.locks(func() error { return nil }) }()
	select {
	case e := <-done:
		if e != nil {
			return e
		}
	case <-time.After(time.Second):
		return errors.New("system mutation locks held over process transition")
	}
	p.stops++
	return nil
}
func (p *panelMaintenanceFixture) Activate(_ context.Context, plan SystemPlan, raw []byte, after bool) error {
	if string(raw) != "actual-fixture-snapshot" {
		return errors.New("runtime snapshot invalid")
	}
	if after {
		p.activates++
	} else {
		p.rollbacks++
	}
	if plan.Request.Kind == "panel-path" {
		b, e := os.ReadFile(p.w.Controller.path(systemUnit))
		if e != nil {
			return e
		}
		want := plan.Before.Prefix
		if after {
			want = plan.After.Prefix
		}
		if !strings.Contains(string(b), "Environment=ONYX_PANEL_PATH="+want) {
			return errors.New("incorrect runtime path")
		}
	}
	return nil
}
func (p *panelMaintenanceFixture) Candidate(_ context.Context, id, prefix string) error {
	m, ex, e := p.w.marker()
	if e != nil || !ex || m.ID != id || m.Phase != "candidate" && m.Phase != "rollback" {
		return errors.New("candidate phase absent")
	}
	return nil
}
func (p *panelMaintenanceFixture) Ready(_ context.Context, id, prefix string) error {
	m, ex, e := p.w.marker()
	if e != nil || !ex || m.ID != id || m.Phase != "finalizing" && m.Phase != "rollback-finalizing" {
		return errors.New("full readiness phase absent")
	}
	if p.failReady && m.Phase == "finalizing" {
		return errors.New("new panel runtime not actually ready")
	}
	return nil
}
func setupPanelJob(t *testing.T, newPrefix string) (*SystemMaintenanceWorker, *panelMaintenanceFixture, SystemJob) {
	f, _, _ := fixtureSystem(t)
	now := time.Unix(1800000000, 0)
	f.Clock = func() time.Time { return now }
	req := SystemRequest{Kind: "service-restart", Target: "panel"}
	if newPrefix != "" {
		req = SystemRequest{Kind: "panel-path", OldPath: f.Prefix, NewPath: newPrefix}
	}
	receipt, e := f.ApplySystem(context.Background(), req, func(s SystemState) (SystemState, error) { return systemTransition(s, req, "", "") })
	if e != nil || !receipt.Scheduled {
		t.Fatal(receipt, e)
	}
	if e = f.ConfirmSystemResponse(context.Background(), receipt.JobID); e != nil {
		t.Fatal(e)
	}
	now = now.Add(3 * time.Second)
	j, e := f.loadJob()
	if e != nil {
		t.Fatal(e)
	}
	w := &SystemMaintenanceWorker{Controller: f}
	runtime := &panelMaintenanceFixture{w: w}
	w.Runtime = runtime
	return w, runtime, j
}
func TestFixtureSystemMaintenanceCommitAndRollback(t *testing.T) {
	for _, fail := range []bool{false, true} {
		w, r, j := setupPanelJob(t, "/new-panel")
		r.failReady = fail
		ran, e := w.RunPending(context.Background())
		if !ran || fail != (e != nil) {
			t.Fatal(ran, e)
		}
		final, e := w.Controller.loadJob()
		if e != nil {
			t.Fatal(e)
		}
		want, phase := j.Plan.After.Prefix, "done"
		if fail {
			want, phase = j.Plan.Before.Prefix, "failed"
			if r.rollbacks != 1 {
				t.Fatal("old service not restored")
			}
		}
		if final.Phase != phase || r.activates != 1 || r.stops < 1 {
			t.Fatal(final.Phase, r.activates, r.stops)
		}
		b, e := os.ReadFile(w.Controller.path(systemUnit))
		if e != nil || !strings.Contains(string(b), "Environment=ONYX_PANEL_PATH="+want) {
			t.Fatal("wrong final panel path", e)
		}
		if _, ex, e := w.marker(); e != nil || ex {
			t.Fatal("completed marker retained", e)
		}
		if _, e = os.Stat(w.path(restartJournalFile)); !os.IsNotExist(e) {
			t.Fatal("completed restart journal retained")
		}
	}
}
func TestFixtureSystemMaintenanceInterruptedPreparedRollsBack(t *testing.T) {
	w, r, j := setupPanelJob(t, "/new-panel")
	if e := w.mark(j.ID, "candidate"); e != nil {
		t.Fatal(e)
	}
	raw := []byte("actual-fixture-snapshot")
	if e := w.saveJournal(restartJournal{1, j.ID, "prepared", raw, restoreJobDigest(raw)}); e != nil {
		t.Fatal(e)
	}
	j.Phase = "running"
	if e := w.Controller.saveJob(j); e != nil {
		t.Fatal(e)
	}
	if e := w.changeFiles(j, true); e != nil {
		t.Fatal(e)
	}
	ran, e := w.RunPending(context.Background())
	if !ran || e == nil || r.activates != 0 || r.rollbacks != 1 {
		t.Fatal("interrupted candidate reapplied", ran, e, r.activates, r.rollbacks)
	}
}
func TestSystemMaintenanceRollbackGuardPhases(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	os.MkdirAll(filepath.Join(root, "opt/onyx-next"), 0700)
	os.MkdirAll(filepath.Join(root, "var/lib/onyx-panel"), 0700)
	rid := strings.Repeat("a", 64)
	id := strings.Repeat("b", 32)
	os.Symlink("releases/"+rid, filepath.Join(root, "opt/onyx-next/current"))
	m := &MaintenanceHTTP{Reader: MaintenanceReader{Root: root, ReleaseID: rid}, Prefix: "/panel-test", Version: "test", BinarySHA256: strings.Repeat("c", 64)}
	m.CandidateValidated()
	m.RuntimeReady(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(201) }))
	for _, phase := range []string{"rollback", "rollback-finalizing"} {
		if e := store.AtomicJSON(filepath.Join(root, systemMaintenanceFile), systemMaintenance{id, phase}); e != nil {
			t.Fatal(e)
		}
		probe := func(path string, want int) {
			rr := httptest.NewRecorder()
			m.ServeHTTP(rr, httptest.NewRequest("GET", path, nil))
			if rr.Code != want {
				t.Fatal(phase, path, rr.Code, want)
			}
		}
		probe("/panel-test/__candidate-health", 200)
		want := 503
		if phase == "rollback-finalizing" {
			want = 200
		}
		probe("/panel-test/__health", want)
		probe("/panel-test/dashboard", 503)
	}
}
