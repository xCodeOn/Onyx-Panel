package update

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func durableFixture(t *testing.T) (JobWorker, *recordController, DurableJob) {
	t.Helper()
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	install := filepath.Join(root, "opt/onyx-next")
	packages := filepath.Join(root, "var/lib/onyx-panel-update/packages")
	files := filepath.Join(packages, "v1", "files")
	for _, d := range []string{install, filepath.Join(files, "bin")} {
		if e := os.MkdirAll(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	pub, key := fixtureKey()
	ctl := &recordController{}
	engine := Engine{Root: install, PublicKey: pub, Controller: ctl}
	if e := os.WriteFile(filepath.Join(files, "bin/panel"), []byte("new panel"), 0755); e != nil {
		t.Fatal(e)
	}
	sig := signed(t, key, "4.0.0", 1, artifact("bin/panel", "new panel", "onyx-panel"))
	plan, e := engine.Plan(context.Background(), sig)
	if e != nil {
		t.Fatal(e)
	}
	j := DurableJob{ID: strings.Repeat("a", 32), Version: "v4.0.0", Sequence: 1, ReleaseID: plan.ReleaseID, EngineRoot: install, Plan: plan, Created: time.Now().Unix()}
	j.Release.Signed = sig
	j.Release.ArtifactsDir = files
	w := JobWorker{Engine: engine, JobFile: filepath.Join(root, "var/lib/onyx-panel-update/native-job.json"), ReceiptFile: filepath.Join(root, "var/lib/onyx-panel-update/native-receipt.json"), PackagesDir: packages, FixtureRoot: root}
	b, e := json.Marshal(j)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(w.JobFile, b, 0600); e != nil {
		t.Fatal(e)
	}
	return w, ctl, j
}
func TestDurableWorkerRecomputesAndConfirmsReceipt(t *testing.T) {
	w, c, j := durableFixture(t)
	r, e := w.RunFixture(context.Background())
	if e != nil || r.ID != j.ID || r.Phase != "done" || !r.Durable || len(c.active) != 1 {
		t.Fatalf("%+v %v", r, e)
	}
	ensureContent(t, filepath.Join(w.Engine.Root, "current/bin/panel"), "new panel")
	r, e = w.RunFixture(context.Background())
	if e != nil || r.Phase != "done" || len(c.active) != 1 {
		t.Fatal("duplicate job reactivated service")
	}
}
func TestDurableWorkerFailureReceiptAndTerminalRetry(t *testing.T) {
	w, c, _ := durableFixture(t)
	c.failHealth = 1
	if _, e := w.RunFixture(context.Background()); e == nil {
		t.Fatal("health failure treated as success")
	}
	r, e := w.prior()
	if e != nil || r.Phase != "failed" || !r.Durable {
		t.Fatal("failure receipt missing", e)
	}
	if _, e = os.Lstat(filepath.Join(w.Engine.Root, "current")); !os.IsNotExist(e) {
		t.Fatal("failed worker left candidate active")
	}
	if _, e = w.RunFixture(context.Background()); e == nil {
		t.Fatal("terminal failed job silently retried")
	}
}
func TestDurableWorkerRejectsOutsideSourceAndIdentity(t *testing.T) {
	w, c, j := durableFixture(t)
	j.Release.ArtifactsDir = "/etc"
	b, _ := json.Marshal(j)
	if e := os.WriteFile(w.JobFile, b, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := w.RunFixture(context.Background()); e == nil || len(c.active) != 0 {
		t.Fatal("outside package source accepted")
	}
	j.Release.ArtifactsDir = filepath.Join(w.PackagesDir, "v1/files")
	j.Sequence = 2
	b, _ = json.Marshal(j)
	if e := os.WriteFile(w.JobFile, b, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := w.RunFixture(context.Background()); e == nil || len(c.active) != 0 {
		t.Fatal("wrong signed sequence accepted")
	}
}
