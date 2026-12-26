package app

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func legacyReceiptFixture(phase string) (legacyMigrationReceipt, QualifiedReleaseIdentity) {
	id := QualifiedReleaseIdentity{ID: strings.Repeat("a", 64), Version: "4.0.0", BinarySHA256: strings.Repeat("b", 64)}
	return legacyMigrationReceipt{JobID: strings.Repeat("c", 32), ReleaseID: id.ID, BinarySHA256: id.BinarySHA256, Phase: phase, Started: 10, Finished: 20}, id
}

func legacyReaderFixture(t *testing.T, r legacyMigrationReceipt, id QualifiedReleaseIdentity, committed, pending bool) legacyStatusRead {
	t.Helper()
	raw, _ := json.Marshal(r)
	native, _ := json.Marshal(map[string]string{"phase": "committed", "release_id": id.ID, "binary_hash": id.BinarySHA256, "target": "4.0.0"})
	return func(path string, _ int64, private bool) ([]byte, error) {
		if !private {
			t.Fatal("receipt read not private")
		}
		switch path {
		case legacyBridgeReceipt:
			return raw, nil
		case legacyNativeCommitted:
			if committed {
				return native, nil
			}
		case legacyNativePending:
			if pending {
				return []byte("{}"), nil
			}
		}
		return nil, os.ErrNotExist
	}
}
func TestLegacyMigrationStatusPendingAndTerminal(t *testing.T) {
	for _, tc := range []struct{ in, out string }{
		{"queued", "queued"}, {"queue_uncertain", "running"}, {"running", "running"},
		{"recovery_required", "failed"}, {"rolled_back", "failed"}, {"schedule_failed", "failed"},
		{"done", "done"},
	} {
		t.Run(tc.in, func(t *testing.T) {
			r, id := legacyReceiptFixture(tc.in)
			d, e := legacyMigrationStatus(legacyReaderFixture(t, r, id, true, false), id)
			if e != nil || store.String(d["phase"]) != tc.out || store.Boolean(d["can_install"]) {
				t.Fatalf("%v %v", d, e)
			}
		})
	}
}
func TestLegacyMigrationStatusCommitEvidence(t *testing.T) {
	r, id := legacyReceiptFixture("done")
	if _, e := legacyMigrationStatus(legacyReaderFixture(t, r, id, false, false), id); e == nil {
		t.Fatal("missing commit accepted")
	}
	if _, e := legacyMigrationStatus(legacyReaderFixture(t, r, id, true, true), id); e == nil {
		t.Fatal("pending journal accepted")
	}
	wrong := id
	wrong.ID = strings.Repeat("d", 64)
	if _, e := legacyMigrationStatus(legacyReaderFixture(t, r, id, true, false), wrong); e == nil {
		t.Fatal("cross-release proof accepted")
	}
	later := id
	later.Version = "4.0.1"
	if d, e := legacyMigrationStatus(legacyReaderFixture(t, r, id, true, false), later); e != nil || d != nil {
		t.Fatalf("historical success must not mask new native release: %v %v", d, e)
	}
	r.Phase = "running"
	if _, e := legacyMigrationStatus(legacyReaderFixture(t, r, id, true, false), later); e == nil {
		t.Fatal("pending stale receipt ignored")
	}
}
func TestLegacyMigrationStatusMalformedReceipt(t *testing.T) {
	r, id := legacyReceiptFixture("done")
	raw, _ := json.Marshal(r)
	for _, data := range [][]byte{[]byte("{}"), append(append([]byte{}, raw[:len(raw)-1]...), []byte(`,"phase":"done"}`)...)} {
		if _, e := legacyMigrationStatus(func(string, int64, bool) ([]byte, error) { return data, nil }, id); e == nil {
			t.Fatal("invalid receipt accepted")
		}
	}
}
func TestLegacyMigrationUpdateCoordinatorBlocks(t *testing.T) {
	root := t.TempDir()
	n := &NativeUpdateCoordinator{Source: LocalNativeUpdateSource{}, StatusPath: filepath.Join(root, "status.json"),
		JobPath: filepath.Join(root, "job.json"), CurrentVersion: "4.0.0"}
	n.LegacyMigrationStatus = func() (store.Document, error) { return store.Document{"phase": "running", "can_install": false}, nil }
	ctx := context.Background()
	for _, f := range []func(context.Context) (store.Document, error){n.Status, n.Check} {
		d, e := f(ctx)
		if e != nil || store.String(d["phase"]) != "running" {
			t.Fatalf("wrong status %v %v", d, e)
		}
	}
	if _, e := n.Start(ctx, "v4.0.1"); e == nil || !strings.Contains(e.Error(), "legacy migration") {
		t.Fatalf("not blocked: %v", e)
	}
	if _, e := os.Stat(n.JobPath); !os.IsNotExist(e) {
		t.Fatal("job persisted despite bridge gate")
	}
	n.Clock = func() time.Time { return time.Unix(50, 0) }
	n.LegacyMigrationStatus = func() (store.Document, error) { return store.Document{"phase": "done", "finished": int64(20)}, nil }
	d, e := n.Check(ctx)
	if e != nil || store.String(d["phase"]) != "done" {
		t.Fatalf("automatic check erased completion %v %v", d, e)
	}
}
