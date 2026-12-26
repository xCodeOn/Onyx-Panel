package migrate

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestLiveMigrationGateBeforeHostIO(t *testing.T) {
	if _, e := NewQualifiedReleaseMigration(ReleaseMigrationRequest{}, nil, nil); !errors.Is(e, ErrProductionLocked) {
		t.Fatal(e)
	}
	if _, e := RunLocalQualifiedMigration(context.Background(), "/not/read", "/not/read", "/not/read", "/not/read", "/not/read", false); !errors.Is(e, ErrProductionLocked) {
		t.Fatal(e)
	}
	e := ReleaseMigrationEngine{Root: "/", WorkDir: LiveMigrationWorkDir}
	if _, err := e.Apply(context.Background(), ReleaseMigrationRequest{}); !errors.Is(err, ErrProductionLocked) {
		t.Fatal(err)
	}
	if err := e.Recover(context.Background()); !errors.Is(err, ErrProductionLocked) {
		t.Fatal(err)
	}
}

func TestMetadataSnapshotRoundTripAndTamper(t *testing.T) {
	old, _, _, _ := setup(t)
	src := filepath.Join(old.Root, "opt/onyx-panel/panel.py")
	tm := time.Unix(1700000000, 123456000)
	if e := os.Chtimes(src, tm, tm); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(src, 0740); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(old.Root, "opt/onyx-panel/preserved-link")
	if e := os.Symlink("panel.py", link); e != nil {
		t.Fatal(e)
	}
	xattr := unix.Setxattr(src, "user.onyx-fixture", []byte{0, 1, 2, 255}, 0) == nil
	ctx := context.Background()
	backup := filepath.Join(old.WorkDir, "live-fake-backup")
	if e := makeLegacyTar(ctx, old.Root, backup); e != nil {
		t.Fatal(e)
	}
	restored := filepath.Join(old.WorkDir, "restored-live-fixture")
	if e := restoreLegacyTar(ctx, backup, restored); e != nil {
		t.Fatal(e)
	}
	a, b := filepath.Join(old.Root, "opt/onyx-panel"), filepath.Join(restored, "opt/onyx-panel")
	if yes, e := sameLiveTree(a, b); e != nil || !yes {
		t.Fatal("metadata snapshot mismatch", yes, e)
	}
	if xattr {
		v := make([]byte, 4)
		n, e := unix.Getxattr(filepath.Join(b, "panel.py"), "user.onyx-fixture", v)
		if e != nil || n != 4 || v[3] != 255 {
			t.Fatal("xattr mismatch", v, e)
		}
	}
	stage := filepath.Join(old.WorkDir, "cross-fs-stage")
	if e := copyVerifiedTree(ctx, b, stage); e != nil {
		t.Fatal(e)
	}
	if yes, e := sameLiveTree(b, stage); e != nil || !yes {
		t.Fatal("staged metadata mismatch", yes, e)
	}
	f, e := os.OpenFile(filepath.Join(backup, "state.tar"), os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	_, e = f.WriteAt([]byte("tamper"), 1024)
	f.Close()
	if e != nil {
		t.Fatal(e)
	}
	if e = restoreLegacyTar(ctx, backup, filepath.Join(old.WorkDir, "tamper-target")); e == nil {
		t.Fatal("tampered private backup accepted")
	}
}

type finalFixtureRunner struct {
	ReleaseRunner
	e             *ReleaseMigrationEngine
	t             *testing.T
	fail          bool
	final, commit bool
}

func (r *finalFixtureRunner) FinalHealth(_ context.Context, c Candidate) error {
	r.t.Helper()
	b, e := os.ReadFile(r.e.receiptPath())
	if e != nil {
		r.t.Fatal(e)
	}
	var j releaseReceipt
	if e = json.Unmarshal(b, &j); e != nil || j.Phase != "finalizing" || !hashValid(j.ReleaseID) || c.Generation != "next" {
		r.t.Fatal(j, e)
	}
	r.final = true
	if r.fail {
		return errors.New("injected final runtime readiness fail")
	}
	return nil
}
func (r *finalFixtureRunner) CommitNativeMaintenance(context.Context, MaintenanceState) error {
	r.commit = true
	return nil
}
func TestMigrationCandidateThenFinalHealthRollback(t *testing.T) {
	var eng ReleaseMigrationEngine
	eng, f, req, state := releaseFixture(t, func(_ context.Context, c Candidate) error {
		b, e := os.ReadFile(eng.receiptPath())
		if e != nil {
			t.Fatal(e)
		}
		var j releaseReceipt
		if e = json.Unmarshal(b, &j); e != nil {
			t.Fatal(e)
		}
		if c.Generation == "next" && j.Phase != "switching" || c.Generation == "legacy" && j.Phase != "rollback" {
			t.Fatal(c.Generation, j.Phase)
		}
		return nil
	})
	full := &finalFixtureRunner{ReleaseRunner: eng.Runner, e: &eng, t: t, fail: true}
	eng.Runner = full
	p, e := eng.Apply(context.Background(), req)
	if e == nil || !p.RolledBack || p.Committed || !full.final || !full.commit {
		t.Fatal(p, e)
	}
	checkOld(t, eng.base(), state, false)
	assertFinalTimers(t, f)
	j, e := eng.load()
	if e != nil || j.Phase != "rolledback" {
		t.Fatal(j, e)
	}
}
