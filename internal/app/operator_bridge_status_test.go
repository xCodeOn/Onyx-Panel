package app

import (
	"encoding/json"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOperatorBridgeMigrationStatus(t *testing.T) {
	id := QualifiedReleaseIdentity{ID: strings.Repeat("a", 64), Version: "4.0.2", BinarySHA256: strings.Repeat("b", 64), Sequence: 2}
	original := operatorBridgeReceipt{BinarySHA256: id.BinarySHA256, Finished: 20, JobID: strings.Repeat("c", 32), OperatorAuthorizationID: strings.Repeat("d", 64), Phase: "done", ReleaseID: id.ID, Started: 10, Target: id.Version}
	for _, tc := range []struct {
		name, phase                  string
		committed, pending, mismatch bool
		want                         string
		bad                          bool
	}{
		{"queued", "queued", false, false, false, "queued", false},
		{"running", "running", false, false, false, "running", false},
		{"uncertain", "queue_uncertain", false, false, false, "running", false},
		{"rollback warning", "rolled_back", false, false, false, "failed", false},
		{"done exact", "done", true, false, false, "done", false},
		{"forged done", "done", false, false, false, "", true},
		{"pending done", "done", true, true, false, "", true},
		{"wrong operator authorization", "done", true, false, true, "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := original
			r.Phase = tc.phase
			raw, _ := json.Marshal(r)
			auth := r.OperatorAuthorizationID
			if tc.mismatch {
				auth = strings.Repeat("0", 64)
			}
			archive, _ := json.Marshal(map[string]string{"phase": "committed", "release_id": r.ReleaseID, "binary_hash": r.BinarySHA256, "target": r.Target, "operator_authorization_id": auth})
			read := func(p string, _ int64, private bool) ([]byte, error) {
				if !private {
					t.Fatal("nonprivate read")
				}
				switch p {
				case operatorBridgeReceiptPath:
					return append(raw, '\n'), nil
				case legacyNativeCommitted:
					if tc.committed {
						return archive, nil
					}
				case legacyNativePending:
					if tc.pending {
						return []byte("{}"), nil
					}
				}
				return nil, os.ErrNotExist
			}
			d, e := operatorBridgeMigrationStatus(read, id)
			if tc.bad {
				if e == nil {
					t.Fatal("accepted invalid done")
				}
				return
			}
			if e != nil || store.String(d["phase"]) != tc.want || store.Boolean(d["can_install"]) {
				t.Fatal(d, e)
			}
			if tc.phase == "done" {
				if !legacyMigrationBlocks(d, time.Unix(60, 0)) || legacyMigrationBlocks(d, time.Unix(200, 0)) {
					t.Fatal("wrong completion retention")
				}
				later := id
				later.ID = strings.Repeat("e", 64)
				later.Version = "4.0.3"
				if d, e = operatorBridgeMigrationStatus(read, later); e != nil || d != nil {
					t.Fatal("prior exact commit blocked later signed release", d, e)
				}
			}
		})
	}
}

func TestOperatorBridgeOptionalMissingParent(t *testing.T) {
	s, _, _, _ := externalUpdateFixture(t)
	base := s.path("/var/lib")
	if err := os.MkdirAll(base, 0700); err != nil {
		t.Fatal(err)
	}
	f := s.path(operatorBridgeReceiptPath)
	if _, err := operatorBridgeStatusRead(s, operatorBridgeReceiptPath, 32768, true); !os.IsNotExist(err) {
		t.Fatal("manual migration missing optional parent not accepted", err)
	}
	if err := os.Symlink(filepath.Join(base, "nonexistent"), filepath.Dir(f)); err != nil {
		t.Fatal(err)
	}
	if _, err := operatorBridgeStatusRead(s, operatorBridgeReceiptPath, 32768, true); err == nil || os.IsNotExist(err) {
		t.Fatal("unsafe dangling symlink treated as absence", err)
	}
	if err := os.Remove(filepath.Dir(f)); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Dir(f), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := operatorBridgeStatusRead(s, operatorBridgeReceiptPath, 32768, true); !os.IsNotExist(err) {
		t.Fatal("trusted existing dir without receipt not accepted", err)
	}
}
