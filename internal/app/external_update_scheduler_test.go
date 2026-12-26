package app

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

type updateSystemdFixture struct {
	phase, job               string
	starts                   int
	wrong, failStart, vanish bool
}

func (f *updateSystemdFixture) Run(_ context.Context, c platform.Command) (platform.Result, error) {
	if c.Executable != platform.Systemctl {
		return platform.Result{Code: 1}, nil
	}
	if strings.Join(c.Args, " ") == "start --no-block "+migrate.NativeUpdateUnitName {
		f.starts++
		if f.failStart {
			return platform.Result{Code: 1}, nil
		}
		if !f.vanish {
			f.phase = "activating"
			f.job = "123"
		}
		return platform.Result{}, nil
	}
	if len(c.Args) != 11 || c.Args[0] != "show" || c.Args[1] != "--all" || c.Args[len(c.Args)-1] != migrate.NativeUpdateUnitName {
		return platform.Result{Code: 1}, nil
	}
	fragment := "/etc/systemd/system/" + migrate.NativeUpdateUnitName
	if f.wrong {
		fragment = "/tmp/user-unit.service"
	}
	return platform.Result{Stdout: fmt.Sprintf("LoadState=loaded\nActiveState=%s\nUnitFileState=static\nFragmentPath=%s\nNeedDaemonReload=no\nDropInPaths=\nExecStart={ path=%s ; argv[]=%s run-job --prefix / ; ignore_errors=no ; pid=0 ; code=(null) ; status=0/0 }\nJob=%s\n", f.phase, fragment, migrate.NativeUpdaterBinary, migrate.NativeUpdaterBinary, f.job)}, nil
}
func externalUpdateFixture(t *testing.T) (*ExternalUpdateScheduler, *updateSystemdFixture, NativeUpdateJob, update.JobWorker) {
	t.Helper()
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	f := &updateSystemdFixture{phase: "inactive", job: "0"}
	s := &ExternalUpdateScheduler{Root: root, Commands: f}
	install := s.path("/opt/onyx-next")
	artifacts := filepath.Join(s.path(migrate.UpdatePackagesPath), "v4/files")
	for _, dir := range []string{install, filepath.Join(artifacts, "bin"), filepath.Dir(s.path(migrate.ReleasePublicKeyPath)), filepath.Dir(s.path("/etc/systemd/system/" + migrate.NativeUpdateUnitName))} {
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	private := ed25519.NewKeyFromSeed([]byte(strings.Repeat("x", 32)))
	pub := private.Public().(ed25519.PublicKey)
	if e := os.WriteFile(s.path(migrate.ReleasePublicKeyPath), pub, 0644); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(s.path("/etc/systemd/system/"+migrate.NativeUpdateUnitName), []byte(migrate.NativeUpdateUnitContent()), 0644); e != nil {
		t.Fatal(e)
	}
	blob := []byte("new panel")
	if e := os.WriteFile(filepath.Join(artifacts, "bin/panel"), blob, 0755); e != nil {
		t.Fatal(e)
	}
	digest := sha256.Sum256(blob)
	signed, e := update.Sign(update.Manifest{Format: 1, Version: "4.0.0", Sequence: 1, Files: []update.Artifact{{Path: "bin/panel", SHA256: hex.EncodeToString(digest[:]), Size: int64(len(blob)), Mode: 0755, Service: "onyx-panel"}}}, private)
	if e != nil {
		t.Fatal(e)
	}
	engine := update.Engine{Root: install, PublicKey: pub, Controller: &updateFixtureController{}}
	plan, e := engine.Plan(context.Background(), signed)
	if e != nil {
		t.Fatal(e)
	}
	job := NativeUpdateJob{ID: strings.Repeat("a", 32), Version: "v4.0.0", Sequence: 1, ReleaseID: plan.ReleaseID, EngineRoot: install, Release: NativeRelease{Signed: signed, ArtifactsDir: artifacts}, Plan: plan, Created: time.Now().Unix()}
	if e = store.AtomicJSON(s.path(migrate.NativeUpdateJobPath), job); e != nil {
		t.Fatal(e)
	}
	w := update.JobWorker{Engine: engine, JobFile: s.path(migrate.NativeUpdateJobPath), ReceiptFile: s.path(migrate.NativeUpdateReceiptPath), PackagesDir: s.path(migrate.UpdatePackagesPath), FixtureRoot: root}
	return s, f, job, w
}
func TestExternalUpdateSchedulerDurableWorker(t *testing.T) {
	s, f, j, w := externalUpdateFixture(t)
	ctx := context.Background()
	if e := s.Available(ctx); e != nil {
		t.Fatal(e)
	}
	r, e := s.Queue(ctx, s.path(migrate.NativeUpdateJobPath), j)
	if e != nil || r.ID != j.ID || r.Phase != "queued" || !r.Durable || f.starts != 1 {
		t.Fatalf("%+v %v starts=%d", r, e, f.starts)
	}
	if _, e = s.Poll(ctx, j.ID); e == nil {
		t.Fatal("missing receipt fabricated")
	}
	if _, e = w.RunFixture(ctx); e != nil {
		t.Fatal(e)
	}
	r, e = s.Poll(ctx, j.ID)
	if e != nil || r.Phase != "done" || !r.Durable {
		t.Fatalf("%+v %v", r, e)
	}
	// Repeated same completed request observes exact receipt, never starts again.
	r, e = s.Queue(ctx, s.path(migrate.NativeUpdateJobPath), j)
	if e != nil || r.Phase != "done" || f.starts != 1 {
		t.Fatal("duplicate start", r, e)
	}
}
func TestExternalUpdateSchedulerRejectsUntrusted(t *testing.T) {
	ctx := context.Background()
	s, f, j, _ := externalUpdateFixture(t)
	wrong := j
	wrong.Plan.DownloadBytes++
	if _, e := s.Queue(ctx, s.path(migrate.NativeUpdateJobPath), wrong); e == nil || f.starts != 0 {
		t.Fatal("changed job accepted")
	}
	if _, e := s.Queue(ctx, s.path("/wrong.json"), j); e == nil || f.starts != 0 {
		t.Fatal("arbitrary job path accepted")
	}
	f.wrong = true
	if _, e := s.Queue(ctx, s.path(migrate.NativeUpdateJobPath), j); e == nil || f.starts != 0 {
		t.Fatal("unapproved unit accepted")
	}
	f.wrong = false
	file := s.path(migrate.NativeUpdateJobPath)
	if e := os.Chmod(file, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Queue(ctx, file, j); e == nil || f.starts != 0 {
		t.Fatal("nonprivate job accepted")
	}
	_ = os.Chmod(file, 0600)
	malformed := update.WorkerReceipt{ID: strings.Repeat("b", 32), Phase: "done", Durable: true}
	raw, _ := json.Marshal(malformed)
	if e := os.WriteFile(s.path(migrate.NativeUpdateReceiptPath), raw, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := s.Poll(ctx, j.ID); e == nil {
		t.Fatal("stale receipt accepted")
	}
	malformed.ID = j.ID
	malformed.Phase = "queued"
	raw, _ = json.Marshal(malformed)
	_ = os.WriteFile(s.path(migrate.NativeUpdateReceiptPath), raw, 0600)
	if _, e := s.Poll(ctx, j.ID); e == nil {
		t.Fatal("fake durable queue receipt accepted")
	}
	_ = os.Remove(s.path(migrate.NativeUpdateReceiptPath))
	f.vanish = true
	if _, e := s.Queue(ctx, file, j); e == nil || f.starts != 1 {
		t.Fatal("systemd exit zero without acceptance/receipt accepted")
	}
}
func TestExternalUpdateSchedulerPreviewGuard(t *testing.T) {
	f := &updateSystemdFixture{phase: "inactive", job: "0"}
	s := ExternalUpdateScheduler{Root: "/", Commands: f}
	if e := s.Available(context.Background()); e == nil || f.starts != 0 {
		t.Fatal("preview host access accepted")
	}
	if _, e := s.Poll(context.Background(), strings.Repeat("a", 32)); e == nil {
		t.Fatal("preview host receipt accepted")
	}
}

func TestExternalUpdateSchedulerDebianEmptyJob(t *testing.T) {
	s, f, _, _ := externalUpdateFixture(t)
	for _, v := range []string{"", "0"} {
		f.job = v
		if err := s.Available(context.Background()); err != nil {
			t.Fatalf("inactive systemd Job=%q rejected: %v", v, err)
		}
	}
	for _, v := range []string{"00", "+0", " 0", "unknown", "123"} {
		f.job = v
		if err := s.Available(context.Background()); err == nil {
			t.Fatalf("malformed or active Job=%q accepted", v)
		}
	}
}

func TestOperatorTrialObservationDoesNotRequireRetainedArtifactDirectory(t *testing.T) {
	s, f, job, _ := externalUpdateFixture(t)
	if e := os.RemoveAll(job.Release.ArtifactsDir); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.job(job.ID); e == nil {
		t.Fatal("strict dispatch admitted missing artifacts")
	}
	if j, _, e := s.readJob(job.ID, false); e != nil || j.ID != job.ID || j.ReleaseID != job.ReleaseID {
		t.Fatal("read-only signed identity inaccessible after artifact loss", j.ID, e)
	}
	if _, e := s.Queue(context.Background(), s.path(migrate.NativeUpdateJobPath), job); e == nil || f.starts != 0 {
		t.Fatal("missing artifacts admitted dispatch", e, f.starts)
	}
}
