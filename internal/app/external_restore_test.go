package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/backup"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type restoreRuntimeFixture struct {
	s                                                         *ExternalRestoreScheduler
	calls                                                     []string
	panel, timers, locked                                     bool
	failCandidate, failResume, crashCandidate, corruptReceipt bool
}

func (r *restoreRuntimeFixture) AcquireMaintenance(_ context.Context, id string) (func() error, error) {
	if r.locked || !validRestoreID(id) {
		return nil, errors.New("busy")
	}
	r.locked = true
	r.calls = append(r.calls, "acquire")
	return func() error { r.locked = false; r.calls = append(r.calls, "release"); return nil }, nil
}
func (r *restoreRuntimeFixture) Capture(context.Context) ([]byte, error) {
	r.calls = append(r.calls, "capture")
	return []byte("old runtime snapshot"), nil
}
func (r *restoreRuntimeFixture) Quiesce(context.Context, []byte) error {
	r.calls = append(r.calls, "quiesce")
	r.panel = false
	r.timers = false
	return nil
}
func (r *restoreRuntimeFixture) Reconcile(_ context.Context, _ backup.RestorePlan, _ []byte) error {
	if r.panel || r.timers || !r.locked {
		return errors.New("not quiescent")
	}
	r.calls = append(r.calls, "reconcile")
	return nil
}
func (r *restoreRuntimeFixture) InvalidateSessions(context.Context) error {
	if r.panel {
		return errors.New("panel still active")
	}
	r.calls = append(r.calls, "rotate-session")
	return nil
}
func (r *restoreRuntimeFixture) RestoreRuntime(context.Context, []byte) error {
	if r.panel || r.timers {
		return errors.New("candidate not stopped before rollback")
	}
	r.calls = append(r.calls, "rollback")
	return nil
}
func (r *restoreRuntimeFixture) StartPanel(_ context.Context, _ []byte, applied bool) error {
	m, exists, e := r.s.marker()
	want := "rollback-finalizing"
	if applied {
		want = "finalizing"
	}
	if e != nil || !exists || m.Phase != want || r.timers {
		return errors.New("unsafe startup phase")
	}
	r.calls = append(r.calls, "start:"+want)
	r.panel = true
	if applied && r.crashCandidate {
		os.Exit(82)
	}
	return nil
}
func (r *restoreRuntimeFixture) VerifyPanel(_ context.Context, _ []byte, applied bool) error {
	r.calls = append(r.calls, "verify")
	if !r.panel || applied && r.failCandidate {
		return errors.New("candidate health failed")
	}
	if applied && r.corruptReceipt {
		r.corruptReceipt = false
		if e := os.Chmod(r.s.path(restoreJobFile), 0644); e != nil {
			return e
		}
	}
	return nil
}
func (r *restoreRuntimeFixture) Resume(context.Context, []byte) error {
	r.calls = append(r.calls, "resume")
	if !r.panel {
		return errors.New("panel unavailable")
	}
	if r.failResume {
		return errors.New("resume failed")
	}
	r.timers = true
	return nil
}
func restoreSchedulerFixture(t *testing.T) (*App, *ExternalRestoreScheduler, *backup.Archive, *time.Time) {
	t.Helper()
	a, p, _, _ := fixture(t)
	root := filepath.Dir(filepath.Dir(p.ConfigDir))
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	if e := store.UpdateObject(p.Users, func(d store.Document) error { d["subscriptions"] = []any{}; return nil }); e != nil {
		t.Fatal(e)
	}
	now := a.now()
	s := &ExternalRestoreScheduler{Root: root, Domain: a.cfg.Domain, Version: a.cfg.Version, WorkerReady: true, Clock: func() time.Time { return now }}
	raw, e := backup.Build(root, s.Domain, s.Version, now)
	if e != nil {
		t.Fatal(e)
	}
	aFile, e := backup.Parse(raw)
	if e != nil {
		t.Fatal(e)
	}
	var d store.Document
	if e = json.Unmarshal(aFile.Files["panel/data.json"], &d); e != nil {
		t.Fatal(e)
	}
	d["restore-fixture"] = "new"
	aFile.Files["panel/data.json"], _ = json.Marshal(d)
	return a, s, aFile, &now
}
func restoreData(t *testing.T, s *ExternalRestoreScheduler, opt bool) {
	t.Helper()
	d, e := store.ReadObject(s.path("var/lib/onyx-panel/data.json"))
	if e != nil {
		t.Fatal(e)
	}
	if (d["restore-fixture"] == "new") != opt {
		t.Fatal("unexpected data after restore")
	}
}
func queueAndFlush(t *testing.T, s *ExternalRestoreScheduler, a *backup.Archive, now *time.Time) RestoreJobReceipt {
	t.Helper()
	r, e := s.QueueRestore(context.Background(), a)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.ConfirmRestoreResponse(context.Background(), r.ID); e != nil {
		t.Fatal(e)
	}
	*now = now.Add(3 * time.Second)
	return r
}
func TestExternalRestoreHTTPAsyncAndSuccess(t *testing.T) {
	a, s, archive, now := restoreSchedulerFixture(t)
	a.cfg.Restore = s
	sid, _ := a.sessions.Issue("admin", a.now())
	cookie := "sid=" + sid
	b, e := backup.Encode(archive, *now)
	if e != nil {
		t.Fatal(e)
	}
	form := url.Values{"csrf": {a.sessions.CSRF(sid)}, "backup": {base64.StdEncoding.EncodeToString(b)}}
	w := req(a, "GET", a.cfg.Prefix+"/settings", "", cookie, "", "")
	assertCode(t, w, 200)
	if !strings.Contains(w.Body.String(), "pollRestore(true)") || !strings.Contains(w.Body.String(), `importForm.getAttribute("action")+"-status"`) {
		t.Fatal("async restore UI lacks status polling")
	}
	w = req(a, "GET", a.cfg.Prefix+"/import-status", "", cookie, "", "")
	assertCode(t, w, 404)
	w = req(a, "POST", a.cfg.Prefix+"/import", form.Encode(), cookie, "", "application/x-www-form-urlencoded")
	assertCode(t, w, 202)
	if !strings.Contains(w.Body.String(), `"phase":"pending"`) || strings.Contains(w.Body.String(), "Восстановление завершено") {
		t.Fatal(w.Body.String())
	}
	j, e := s.load()
	if e != nil || j.FlushedAtMS == 0 {
		t.Fatal("response not committed", e)
	}
	restoreData(t, s, false)
	rt := &restoreRuntimeFixture{s: s, panel: true, timers: true}
	worker := ExternalRestoreWorker{Scheduler: s, Runtime: rt}
	if ran, e := worker.RunPending(context.Background()); ran || e != nil || len(rt.calls) != 0 {
		t.Fatal("ran before grace period", ran, e, rt.calls)
	}
	*now = now.Add(3 * time.Second)
	if ran, e := worker.RunPending(context.Background()); !ran || e != nil {
		t.Fatal(ran, e, rt.calls)
	}
	restoreData(t, s, true)
	j, e = s.load()
	if e != nil || j.Phase != "done" || len(j.Archive) != 0 || len(j.Runtime) != 0 || !rt.panel || !rt.timers {
		t.Fatal("incomplete terminal restore", j.Phase, e, rt.calls)
	}
	if _, exists, e := s.marker(); e != nil || exists {
		t.Fatal("maintenance not cleared", e)
	}
	w = req(a, "GET", a.cfg.Prefix+"/import-status", "", cookie, "", "")
	assertCode(t, w, 200)
	if !strings.Contains(w.Body.String(), `"phase":"done"`) || strings.Contains(w.Body.String(), "snapshot") {
		t.Fatal(w.Body.String())
	}
}
func TestExternalRestoreCandidateFailureRollsBackBeforeResume(t *testing.T) {
	_, s, archive, now := restoreSchedulerFixture(t)
	queueAndFlush(t, s, archive, now)
	rt := &restoreRuntimeFixture{s: s, panel: true, timers: true, failCandidate: true}
	worker := ExternalRestoreWorker{Scheduler: s, Runtime: rt}
	if ran, e := worker.RunPending(context.Background()); !ran || e == nil {
		t.Fatal("candidate failure not reported", ran, e, rt.calls)
	}
	restoreData(t, s, false)
	j, e := s.load()
	if e != nil || j.Phase != "failed" || !rt.panel || !rt.timers {
		t.Fatal(j.Phase, e, rt.calls)
	}
	chain := strings.Join(rt.calls, ",")
	if !strings.Contains(chain, "start:finalizing,verify,quiesce,rollback,rotate-session,start:rollback-finalizing,verify") {
		t.Fatal("rollback was not quiescent", chain)
	}
	if _, e = os.Stat(s.path("var/lib/onyx-panel/restore-journal.json")); !os.IsNotExist(e) {
		t.Fatal("completed rollback journal retained")
	}
}
func TestExternalRestorePostCommitResumeFailureAndRecovery(t *testing.T) {
	_, s, archive, now := restoreSchedulerFixture(t)
	queueAndFlush(t, s, archive, now)
	rt := &restoreRuntimeFixture{s: s, panel: true, timers: true, failResume: true}
	worker := ExternalRestoreWorker{Scheduler: s, Runtime: rt}
	if _, e := worker.RunPending(context.Background()); e == nil {
		t.Fatal("resume failure falsely successful")
	}
	restoreData(t, s, true)
	j, e := s.load()
	if e != nil || j.Phase != "committed" || rt.timers {
		t.Fatal(j.Phase, e)
	}
	if _, exists, e := s.marker(); !exists || e != nil {
		t.Fatal("lost maintenance barrier")
	}
	rt.failResume = false
	if _, e = worker.RunPending(context.Background()); e != nil {
		t.Fatal(e)
	}
	j, e = s.load()
	if e != nil || j.Phase != "done" || strings.Count(strings.Join(rt.calls, ","), "reconcile") != 1 {
		t.Fatal(j.Phase, e, rt.calls)
	}
}
func TestExternalRestoreCommitReceiptFailureRetainsJournal(t *testing.T) {
	_, s, archive, now := restoreSchedulerFixture(t)
	queueAndFlush(t, s, archive, now)
	rt := &restoreRuntimeFixture{s: s, panel: true, timers: true, corruptReceipt: true}
	worker := ExternalRestoreWorker{Scheduler: s, Runtime: rt}
	if _, e := worker.RunPending(context.Background()); e == nil {
		t.Fatal("uncertain receipt reported success")
	}
	restoreData(t, s, true)
	if _, e := os.Stat(s.path("var/lib/onyx-panel/restore-journal.json")); e != nil {
		t.Fatal("commit journal removed before receipt", e)
	}
	if e := os.Chmod(s.path(restoreJobFile), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := worker.RunPending(context.Background()); e != nil {
		t.Fatal(e)
	}
	j, e := s.load()
	if e != nil || j.Phase != "done" || strings.Count(strings.Join(rt.calls, ","), "reconcile") != 1 {
		t.Fatal(j.Phase, e, rt.calls)
	}
}
func TestExternalRestoreCrashDuringCandidateStartup(t *testing.T) {
	if root := os.Getenv("ONYX_EXTERNAL_RESTORE_CRASH_FIXTURE"); root != "" {
		now := time.Unix(1798160403, 0)
		s := &ExternalRestoreScheduler{Root: root, Domain: "example.test", Version: "3.1.5-go-dev", WorkerReady: true, Clock: func() time.Time { return now }}
		rt := &restoreRuntimeFixture{s: s, panel: true, timers: true, crashCandidate: true}
		worker := ExternalRestoreWorker{Scheduler: s, Runtime: rt}
		_, _ = worker.RunPending(context.Background())
		os.Exit(83)
	}
	_, s, archive, now := restoreSchedulerFixture(t)
	queueAndFlush(t, s, archive, now)
	cmd := exec.Command(os.Args[0], "-test.run=^TestExternalRestoreCrashDuringCandidateStartup$")
	cmd.Env = append(os.Environ(), "ONYX_EXTERNAL_RESTORE_CRASH_FIXTURE="+s.Root)
	e := cmd.Run()
	var exit *exec.ExitError
	if !errors.As(e, &exit) || exit.ExitCode() != 82 {
		t.Fatal("child did not crash at candidate startup", e)
	}
	restoreData(t, s, true)
	rt := &restoreRuntimeFixture{s: s, panel: true, timers: false}
	worker := ExternalRestoreWorker{Scheduler: s, Runtime: rt}
	if _, e = worker.RunPending(context.Background()); e == nil {
		t.Fatal("crash rollback should report original restore failure")
	}
	restoreData(t, s, false)
	j, e := s.load()
	if e != nil || j.Phase != "failed" || !rt.panel || !rt.timers {
		t.Fatal(j.Phase, e, rt.calls)
	}
	if strings.Contains(strings.Join(rt.calls, ","), "reconcile") {
		t.Fatal("worker reapplied destructive import")
	}
}
func TestExternalRestoreUnflushedAndCorruptArchiveFailClosed(t *testing.T) {
	_, s, archive, now := restoreSchedulerFixture(t)
	r, e := s.QueueRestore(context.Background(), archive)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.ConfirmRestoreResponse(context.Background(), strings.Repeat("a", 32)); e == nil {
		t.Fatal("wrong response receipt accepted")
	}
	rt := &restoreRuntimeFixture{s: s, panel: true, timers: true}
	worker := ExternalRestoreWorker{Scheduler: s, Runtime: rt}
	*now = now.Add(5*time.Minute + time.Second)
	if ran, e := worker.RunPending(context.Background()); ran || e != nil || len(rt.calls) != 0 {
		t.Fatal("unflushed job touched runtime", ran, e, rt.calls)
	}
	j, e := s.load()
	if e != nil || j.ID != r.ID || j.Phase != "failed" || len(j.Archive) != 0 {
		t.Fatal(j.Phase, e)
	}
	queueAndFlush(t, s, archive, now)
	j, e = s.load()
	if e != nil {
		t.Fatal(e)
	}
	j.Archive[0] ^= 1
	if e = s.save(j); e != nil {
		t.Fatal(e)
	}
	if _, e = worker.RunPending(context.Background()); e == nil || len(rt.calls) != 0 {
		t.Fatal("tampered archive executed", e, rt.calls)
	}
	restoreData(t, s, false)
}
func TestExternalRestoreMaintenanceDecision(t *testing.T) {
	_, s, _, _ := restoreSchedulerFixture(t)
	rid := strings.Repeat("a", 64)
	dir := filepath.Join(s.Root, "opt/onyx-next")
	if e := os.MkdirAll(filepath.Join(dir, "releases", rid), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("releases/"+rid, filepath.Join(dir, "current")); e != nil {
		t.Fatal(e)
	}
	reader := MaintenanceReader{Root: s.Root, ReleaseID: rid}
	id := strings.Repeat("b", 32)
	for _, phase := range []string{"candidate", "finalizing", "rollback", "rollback-finalizing"} {
		if e := s.setMarker(id, phase); e != nil {
			t.Fatal(e)
		}
		d, e := reader.Decision()
		runtime := phase == "finalizing" || phase == "rollback-finalizing"
		if e != nil || !d.Pending || d.RequestsAllowed || d.RuntimeAllowed != runtime || d.ID != id {
			t.Fatal(d, e)
		}
	}
	if e := store.AtomicJSON(s.path("var/lib/onyx-panel/system-maintenance.json"), store.Document{"id": "other", "phase": "finalizing"}); e != nil {
		t.Fatal(e)
	}
	if _, e := reader.Decision(); e == nil {
		t.Fatal("overlapping maintenance accepted")
	}
	if e := os.Remove(s.path("var/lib/onyx-panel/system-maintenance.json")); e != nil {
		t.Fatal(e)
	}
	if e := s.clearMarker(id); e != nil {
		t.Fatal(e)
	}
	d, e := reader.Decision()
	if e != nil || d.Pending || !d.RequestsAllowed {
		t.Fatal(d, e)
	}
}
