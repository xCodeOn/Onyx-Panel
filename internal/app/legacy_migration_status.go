package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const legacyBridgeReceipt = "/var/lib/onyx-legacy-bridge/migration-bridge.json"
const legacyNativeCommitted = "/var/lib/onyx-panel-migration/migration-committed.json"
const legacyNativePending = "/var/lib/onyx-panel-migration/release-migration.json"

// Alphabetic JSON fields match the canonical Python bridge receipt. Reject
// duplicate, unknown, missing and malformed fields instead of guessing state.
type legacyMigrationReceipt struct {
	BinarySHA256 string `json:"binary_sha256"`
	Finished     int64  `json:"finished"`
	JobID        string `json:"job_id"`
	Phase        string `json:"phase"`
	ReleaseID    string `json:"release_id"`
	Started      int64  `json:"started"`
}

type legacyStatusRead func(string, int64, bool) ([]byte, error)

func legacyMigrationStatus(read legacyStatusRead, active QualifiedReleaseIdentity) (store.Document, error) {
	raw, e := read(legacyBridgeReceipt, 32768, true)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var r legacyMigrationReceipt
	if e = json.Unmarshal(raw, &r); e != nil {
		return nil, e
	}
	canonical, e := json.Marshal(r)
	if e != nil || !bytes.Equal(bytes.TrimSpace(raw), canonical) ||
		!updateHex(r.BinarySHA256, 32) || !updateHex(r.ReleaseID, 32) ||
		!updateHex(r.JobID, 16) || r.Started <= 0 || r.Finished < 0 {
		return nil, errors.New("invalid or noncanonical legacy migration receipt")
	}
	// A prior terminal record can be ignored for a replaced release only
	// if the historical native committed receipt remains independently
	// verifiable; never trust a bare bridge "done" flag.
	if r.Phase == "done" {
		if e = verifyLegacyMigrationCommit(read, r); e != nil {
			return nil, e
		}
		if strings.TrimPrefix(active.Version, "v") != "4.0.0" {
			return nil, nil
		}
	}
	if r.ReleaseID != active.ID || r.BinarySHA256 != active.BinarySHA256 ||
		strings.TrimPrefix(active.Version, "v") != "4.0.0" {
		return nil, errors.New("legacy migration receipt disagrees with active native identity")
	}
	phase, message := "failed", "Состояние миграции требует проверки журнала через SSH."
	switch r.Phase {
	case "queued":
		phase, message = "queued", "Миграция поставлена в очередь отдельной службы."
	case "queue_uncertain", "running":
		phase, message = "running", "Ожидается подтверждение завершения миграции."
	case "recovery_required", "rolled_back", "schedule_failed":
		// Native panel is active but this receipt is not a successful commit:
		// fail closed; no new native update is admitted.
	case "done":
		// Exact terminal archive checked above.

		phase, message = "done", "Миграция завершена; новая панель прошла проверку."
	default:
		return nil, errors.New("unknown legacy migration phase")
	}
	return store.Document{"native_signed": true, "current": strings.TrimPrefix(active.Version, "v"),
		"target": "v4.0.0", "latest": "v4.0.0", "phase": phase, "migration_phase": r.Phase,
		"message": message, "started": r.Started, "finished": r.Finished,
		"available": false, "can_install": false, "releases": []string{}}, nil
}

func verifyLegacyMigrationCommit(read legacyStatusRead, r legacyMigrationReceipt) error {
	if r.Finished < r.Started {
		return errors.New("legacy migration completion time invalid")
	}
	if _, pending := read(legacyNativePending, 1<<20, true); !os.IsNotExist(pending) {
		return errors.New("native migration journal not definitively absent")
	}
	archive, ae := read(legacyNativeCommitted, 1<<20, true)
	var a struct {
		Phase        string `json:"phase"`
		ReleaseID    string `json:"release_id"`
		Target       string `json:"target"`
		BinarySHA256 string `json:"binary_hash"`
	}
	if ae != nil || json.Unmarshal(archive, &a) != nil || a.Phase != "committed" ||
		a.ReleaseID != r.ReleaseID || a.BinarySHA256 != r.BinarySHA256 || a.Target != "4.0.0" {
		return errors.New("matching native committed receipt absent")
	}
	return nil
}

func (n *NativeUpdateCoordinator) legacyBridgeStatus() (store.Document, error) {
	if n.LegacyMigrationStatus == nil {
		return nil, nil
	}
	return n.LegacyMigrationStatus()
}

// Retain the successful bridge result for the old UI polling across the
// native service switch; automatic catalogue refresh must not erase it before
// the authenticated old browser sees its terminal success.
func legacyMigrationBlocks(d store.Document, now time.Time) bool {
	if d == nil {
		return false
	}
	if store.String(d["phase"]) != "done" {
		return true
	}
	return now.Unix()-store.Integer(d["finished"]) < 120
}
