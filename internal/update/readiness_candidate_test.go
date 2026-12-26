package update

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestCandidateStartupReadOnlyDuringSwitchAndRollback(t *testing.T) {
	ctx := context.Background()
	engine, fetch, _, key := makeEngine(t)
	fetch.files["bin/panel"] = []byte("old")
	old := signed(t, key, "4.0.0", 1, artifact("bin/panel", "old", "onyx-panel"))
	prev, e := engine.Apply(ctx, old)
	if e != nil {
		t.Fatal(e)
	}
	fetch.files["bin/panel"] = []byte("new")
	next := signed(t, key, "4.0.1", 2, artifact("bin/panel", "new", "onyx-panel"))
	n, e := engine.Prepare(ctx, next)
	if e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		name, phase, active, wrong, version string
		strict                              bool
	}{
		{"switching", "switching", n.ReleaseID, prev.ReleaseID, "4.0.1", false},
		{"rollback", "rollback", prev.ReleaseID, n.ReleaseID, "4.0.0", false},
		{"finalizing", "finalizing", n.ReleaseID, prev.ReleaseID, "4.0.1", true},
		{"rollback finalizing", "rollback-finalizing", prev.ReleaseID, n.ReleaseID, "4.0.0", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tx := transaction{Previous: prev.ReleaseID, Next: n.ReleaseID, Services: []string{"onyx-panel"}, Phase: tc.phase}
			if e := engine.storeTransaction(tx); e != nil {
				t.Fatal(e)
			}
			if e := engine.setCurrent(tc.active); e != nil {
				t.Fatal(e)
			}
			journal := filepath.Join(engine.Root, journalName)
			before, e := os.ReadFile(journal)
			if e != nil {
				t.Fatal(e)
			}
			m, e := engine.VerifyActiveForCandidateStartup(ctx, tc.active)
			if e != nil || m.Version != tc.version {
				t.Fatal(m, e)
			}
			if _, e = engine.VerifyActiveForCandidateStartup(ctx, tc.wrong); e == nil {
				t.Fatal("wrong candidate admitted")
			}
			if _, e = engine.VerifyActiveForReadiness(ctx, tc.active); (e == nil) != tc.strict {
				t.Fatal("strict readiness changed", e)
			}
			if e = engine.setCurrent(tc.wrong); e != nil {
				t.Fatal(e)
			}
			if _, e = engine.VerifyActiveForCandidateStartup(ctx, tc.wrong); e == nil {
				t.Fatal("wrong selected phase identity admitted")
			}
			after, e := os.ReadFile(journal)
			if e != nil || string(before) != string(after) {
				t.Fatal("candidate check mutated journal")
			}
		})
	}
	if e = engine.storeTransaction(transaction{Previous: prev.ReleaseID, Next: n.ReleaseID, Services: []string{"xray"}, Phase: "switching"}); e != nil {
		t.Fatal(e)
	}
	if e = engine.setCurrent(n.ReleaseID); e != nil {
		t.Fatal(e)
	}
	if _, e = engine.VerifyActiveForCandidateStartup(ctx, n.ReleaseID); e == nil {
		t.Fatal("core-service candidate admitted")
	}
}
