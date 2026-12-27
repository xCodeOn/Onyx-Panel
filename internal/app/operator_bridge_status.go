package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const operatorBridgeReceiptPath = "/var/lib/onyx-operator-bridge/migration-bridge.json"

var operatorBridgeTarget = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

// Alphabetical field order matches canonical Python JSON. This receipt is
// deliberately separate from the independent historical production bridge.
type operatorBridgeReceipt struct {
	BinarySHA256            string `json:"binary_sha256"`
	Finished                int64  `json:"finished"`
	JobID                   string `json:"job_id"`
	OperatorAuthorizationID string `json:"operator_authorization_id"`
	Phase                   string `json:"phase"`
	ReleaseID               string `json:"release_id"`
	Started                 int64  `json:"started"`
	Target                  string `json:"target"`
}

// Distinguish a genuinely absent optional bridge directory from an unsafe
// existing path. The generic scheduler reader deliberately refuses absent
// parents. Manual SSH migrations never create the bridge directory and must
// continue to expose normal native updates.
func operatorBridgeStatusRead(s *ExternalUpdateScheduler, path string, max int64, private bool) ([]byte, error) {
	p := s.path(path)
	if path == operatorBridgeReceiptPath {
		if e := s.checkRoot(); e != nil {
			return nil, e
		}
		parent := filepath.Dir(p)
		if e := qualifiedPackageDirectory(s, filepath.Dir(parent), false); e != nil {
			return nil, e
		}
		if _, e := os.Lstat(parent); os.IsNotExist(e) {
			return nil, os.ErrNotExist
		} else if e != nil {
			return nil, e
		}
	}
	return s.read(p, max, private)
}

func operatorBridgeMigrationStatus(read legacyStatusRead, active QualifiedReleaseIdentity) (store.Document, error) {
	raw, e := read(operatorBridgeReceiptPath, 32768, true)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var r operatorBridgeReceipt
	if e = json.Unmarshal(raw, &r); e != nil {
		return nil, e
	}
	canonical, e := json.Marshal(r)
	if e != nil || (!bytes.Equal(raw, canonical) && !bytes.Equal(raw, append(append([]byte(nil), canonical...), '\n'))) ||
		!updateHex(r.BinarySHA256, 32) || !updateHex(r.ReleaseID, 32) || !updateHex(r.OperatorAuthorizationID, 32) ||
		!updateHex(r.JobID, 16) || r.Started <= 0 || r.Finished < 0 || len(r.Target) > 80 || !operatorBridgeTarget.MatchString(r.Target) {
		return nil, errors.New("invalid operator migration bridge receipt")
	}
	if r.Phase == "done" {
		if r.Finished < r.Started {
			return nil, errors.New("operator bridge completion time invalid")
		}
		if _, pending := read(legacyNativePending, 1<<20, true); !os.IsNotExist(pending) {
			return nil, errors.New("native operator migration journal not definitively absent")
		}
		archive, ae := read(legacyNativeCommitted, 1<<20, true)
		var a struct {
			Phase                   string `json:"phase"`
			ReleaseID               string `json:"release_id"`
			Target                  string `json:"target"`
			BinaryHash              string `json:"binary_hash"`
			OperatorAuthorizationID string `json:"operator_authorization_id"`
		}
		if ae != nil || json.Unmarshal(archive, &a) != nil || a.Phase != "committed" || a.ReleaseID != r.ReleaseID || a.BinaryHash != r.BinarySHA256 || a.Target != r.Target || a.OperatorAuthorizationID != r.OperatorAuthorizationID {
			return nil, errors.New("matching native operator committed receipt absent")
		}
		if active.ID != r.ReleaseID && strings.TrimPrefix(active.Version, "v") != r.Target {
			// A later exact signed current release need not inherit a prior
			// completed bridge. The historical commit was verified above.
			return nil, nil
		}
	}
	if r.ReleaseID != active.ID || r.BinarySHA256 != active.BinarySHA256 || strings.TrimPrefix(active.Version, "v") != r.Target {
		return nil, errors.New("operator bridge receipt disagrees with active native identity")
	}
	phase, msg := "failed", "Состояние миграции требует проверки журнала через SSH."
	switch r.Phase {
	case "queued":
		phase, msg = "queued", "Миграция поставлена в очередь отдельной службы."
	case "queue_uncertain", "running":
		phase, msg = "running", "Ожидается подтверждение завершения миграции."
	case "recovery_required", "rolled_back", "schedule_failed":
	case "done":
		phase, msg = "done", "Миграция завершена; новая панель прошла проверку."
	default:
		return nil, errors.New("unknown operator migration bridge phase")
	}
	return store.Document{"native_signed": true, "current": strings.TrimPrefix(active.Version, "v"), "target": "v" + r.Target, "latest": "v" + r.Target, "phase": phase, "migration_phase": r.Phase, "message": msg, "started": r.Started, "finished": r.Finished, "available": false, "can_install": false, "releases": []string{}}, nil
}
