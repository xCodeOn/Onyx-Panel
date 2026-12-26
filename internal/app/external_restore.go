package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/backup"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
)

const restoreJobFile = "var/lib/onyx-panel/restore-external-job.json"
const restoreMaintenanceFile = "var/lib/onyx-panel/restore-maintenance.json"
const restoreJobMax = 32 << 20
const restoreRuntimeMax = 8 << 20

type RestoreJobReceipt struct {
	ID             string `json:"id"`
	Phase          string `json:"phase"`
	Message        string `json:"message"`
	Durable        bool   `json:"durable"`
	PendingDefense bool   `json:"pending_defense,omitempty"`
}
type AsyncRestoreController interface {
	QueueRestore(context.Context, *backup.Archive) (RestoreJobReceipt, error)
	ConfirmRestoreResponse(context.Context, string) error
	RestoreStatus(context.Context) (RestoreJobReceipt, error)
}
type externalRestoreJob struct {
	Version        int    `json:"version"`
	ID             string `json:"id"`
	Domain         string `json:"domain"`
	PanelVersion   string `json:"panel_version"`
	Created        int64  `json:"created"`
	FlushedAtMS    int64  `json:"flushed_at_ms"`
	Phase          string `json:"phase"`
	Archive        []byte `json:"archive,omitempty"`
	ArchiveHash    string `json:"archive_sha256"`
	Runtime        []byte `json:"runtime,omitempty"`
	RuntimeHash    string `json:"runtime_sha256,omitempty"`
	PendingDefense bool   `json:"pending_defense,omitempty"`
}
type restoreMaintenance struct {
	ID    string `json:"id"`
	Phase string `json:"phase"`
}

func restoreJobDigest(b []byte) string  { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func validRestoreID(s string) bool      { return updateHex(s, 16) }
func terminalRestore(phase string) bool { return phase == "done" || phase == "failed" }

// ExternalRestoreScheduler accepts and durably acknowledges only. A trusted
// independent worker must service the job; no subprocess or goroutine is
// launched by an HTTP request. Production remains explicitly unavailable
// pending qualification of the actual supervisor and cross-process exclusion.
type ExternalRestoreScheduler struct {
	Root, Domain, Version string
	Permit                *migrate.RuntimePermit
	Clock                 func() time.Time
	WorkerReady           bool
	QualifiedReady        bool
}

var _ RestoreController = (*ExternalRestoreScheduler)(nil)
var _ AsyncRestoreController = (*ExternalRestoreScheduler)(nil)

func (s *ExternalRestoreScheduler) now() time.Time {
	if s.Clock != nil {
		return s.Clock()
	}
	return time.Now()
}
func (s *ExternalRestoreScheduler) path(rel string) string { return filepath.Join(s.Root, rel) }
func (s *ExternalRestoreScheduler) check() error {
	if s == nil || !s.WorkerReady {
		return errors.New("independent restore worker unavailable")
	}
	if e := controllerRoot(s.Root, s.Permit); e != nil {
		return e
	}
	// Actual Linux service supervisor/dispatcher is not qualified in this
	// release. Even a future permit alone must not enable this fixture adapter.
	if s.Root == "/" && !s.QualifiedReady {
		return errors.New("production external restore supervisor not qualified")
	}
	if s.Domain == "" || s.Version == "" || len(s.Domain) > 253 || len(s.Version) > 128 {
		return errors.New("restore deployment identity missing")
	}
	dir := s.path("var/lib/onyx-panel")
	if e := fixturePath(s.Root, "var/lib/onyx-panel"); e != nil {
		return e
	}
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 {
		return errors.New("unsafe restore job directory")
	}
	if x, ok := st.Sys().(*syscall.Stat_t); !ok || x.Uid != uint32(os.Geteuid()) {
		return errors.New("restore job directory ownership rejected")
	}
	return nil
}
func (s *ExternalRestoreScheduler) lock(fn func() error) error {
	if e := s.check(); e != nil {
		return e
	}
	p := s.path("var/lib/onyx-panel/restore-external.lock")
	if e := fixturePath(s.Root, "var/lib/onyx-panel/restore-external.lock"); e != nil {
		return e
	}
	fd, e := syscall.Open(p, syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	i, e := f.Stat()
	if e != nil || i.Mode().Perm() != 0600 {
		return errors.New("invalid restore job lock")
	}
	owner, e := fileMeta(f, i)
	if e != nil || !sameFileOwner(owner, &fileOwner{os.Geteuid(), os.Getegid()}) {
		return errors.New("unsafe restore job lock")
	}
	if e = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return errors.New("restore worker busy")
	}
	defer syscall.Flock(fd, syscall.LOCK_UN)
	return fn()
}
func (s *ExternalRestoreScheduler) load() (externalRestoreJob, error) {
	var j externalRestoreJob
	b, m, exists, o, e := readAppOwned(s.Root, s.path(restoreJobFile), restoreJobMax, 0077)
	if e != nil {
		return j, e
	}
	if !exists {
		return j, os.ErrNotExist
	}
	if m != 0600 || !sameFileOwner(o, &fileOwner{os.Geteuid(), os.Getegid()}) {
		return j, errors.New("restore job owner rejected")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e = d.Decode(&j); e != nil {
		return j, errors.New("invalid restore job")
	}
	canonical, e := json.Marshal(j)
	if e != nil || !bytes.Equal(b, canonical) || j.Version != 1 || !validRestoreID(j.ID) || j.Domain != s.Domain || j.PanelVersion != s.Version || j.Created <= 0 || j.Created > s.now().Unix()+300 || j.FlushedAtMS > s.now().Add(5*time.Minute).UnixMilli() || j.FlushedAtMS < 0 || j.FlushedAtMS > 0 && j.FlushedAtMS/1000 < j.Created || !updateHex(j.ArchiveHash, 32) {
		return j, errors.New("restore job identity rejected")
	}
	switch j.Phase {
	case "pending", "running", "committed", "rolledback", "done", "failed":
	default:
		return j, errors.New("unknown restore job phase")
	}
	if terminalRestore(j.Phase) {
		if j.Phase == "done" && j.FlushedAtMS == 0 {
			return j, errors.New("completed restore without response receipt")
		}
		if len(j.Archive) != 0 || len(j.Runtime) != 0 || j.RuntimeHash != "" {
			return j, errors.New("terminal restore job retains secrets")
		}
	} else {
		if len(j.Archive) == 0 || len(j.Archive) > backup.MaxArchive || restoreJobDigest(j.Archive) != j.ArchiveHash {
			return j, errors.New("restore archive checksum mismatch")
		}
		if j.Phase == "pending" {
			if len(j.Runtime) != 0 || j.RuntimeHash != "" {
				return j, errors.New("pending restore has unexpected runtime state")
			}
		} else if j.FlushedAtMS == 0 || len(j.Runtime) == 0 || len(j.Runtime) > restoreRuntimeMax || restoreJobDigest(j.Runtime) != j.RuntimeHash {
			return j, errors.New("restore runtime snapshot checksum mismatch")
		}
	}
	return j, nil
}
func (s *ExternalRestoreScheduler) save(j externalRestoreJob) error {
	return writeOwnedJournal(s.Root, s.path(restoreJobFile), j, restoreJobMax)
}
func (s *ExternalRestoreScheduler) marker() (restoreMaintenance, bool, error) {
	var m restoreMaintenance
	e := readOwnedJournal(s.Root, s.path(restoreMaintenanceFile), 4096, &m)
	if os.IsNotExist(e) {
		return m, false, nil
	}
	if e != nil {
		return m, false, e
	}
	if !validRestoreID(m.ID) {
		return m, false, errors.New("invalid restore maintenance identity")
	}
	switch m.Phase {
	case "candidate", "finalizing", "rollback", "rollback-finalizing":
	default:
		return m, false, errors.New("invalid restore maintenance phase")
	}
	return m, true, nil
}
func (s *ExternalRestoreScheduler) setMarker(id, phase string) error {
	m, exists, e := s.marker()
	if e != nil {
		return e
	}
	if exists && m.ID != id {
		return errors.New("different restore maintenance transaction")
	}
	return writeOwnedJournal(s.Root, s.path(restoreMaintenanceFile), restoreMaintenance{ID: id, Phase: phase}, 4096)
}
func (s *ExternalRestoreScheduler) clearMarker(id string) error {
	m, exists, e := s.marker()
	if e != nil {
		return e
	}
	if !exists {
		return nil
	}
	if m.ID != id {
		return errors.New("restore maintenance identity changed")
	}
	return fluxWriteOwned(s.Root, s.path(restoreMaintenanceFile), nil, 0, false, nil)
}
func (s *ExternalRestoreScheduler) otherMaintenance() error {
	for _, rel := range []string{"opt/onyx-next/.onyx-update-journal.json", "var/lib/onyx-panel-migration/release-migration.json", "var/lib/onyx-panel/system-maintenance.json", "var/lib/onyx-panel-components/native-maintenance.json"} {
		if _, e := os.Lstat(s.path(rel)); e == nil {
			return errors.New("another maintenance transaction pending")
		} else if !os.IsNotExist(e) {
			return errors.New("cannot establish other maintenance state")
		}
	}
	return nil
}
func restoreJobReceipt(j externalRestoreJob) RestoreJobReceipt {
	msg := map[string]string{"pending": "Восстановление поставлено в очередь. Панель будет перезапущена; после завершения проверьте статус.", "running": "Восстанавливаются данные и проверяются службы. Это ещё не завершено.", "committed": "Данные применены, возобновление служб ещё не подтверждено.", "rolledback": "Данные возвращены, возобновление служб ещё не подтверждено.", "done": "Восстановление завершено, работоспособность панели подтверждена.", "failed": "Восстановление не выполнено. Изменения не применены или подтверждён откат."}[j.Phase]
	if j.Phase == "done" && j.PendingDefense {
		msg += " Настройки периметра восстановлены; слушатель подтвердит фоновый процесс."
	}
	return RestoreJobReceipt{ID: j.ID, Phase: j.Phase, Message: msg, Durable: true, PendingDefense: j.Phase == "done" && j.PendingDefense}
}
func (s *ExternalRestoreScheduler) Restore(context.Context, *backup.Archive) (string, error) {
	return "", errors.New("external restore requires asynchronous receipt")
}
func (s *ExternalRestoreScheduler) QueueRestore(ctx context.Context, a *backup.Archive) (RestoreJobReceipt, error) {
	var result RestoreJobReceipt
	if a == nil {
		return result, errors.New("nil restore archive")
	}
	err := s.lock(func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := s.otherMaintenance(); e != nil {
			return e
		}
		if _, exists, e := s.marker(); e != nil || exists {
			return errors.New("restore maintenance pending")
		}
		if j, e := s.load(); e == nil && !terminalRestore(j.Phase) {
			return errors.New("restore already pending")
		} else if e != nil && !os.IsNotExist(e) {
			return e
		}
		if _, e := os.Lstat(s.path("var/lib/onyx-panel/restore-journal.json")); !os.IsNotExist(e) {
			return errors.New("unresolved restore transaction")
		}
		blob, e := backup.Encode(a, s.now())
		if e != nil {
			return e
		}
		if _, e = backup.Parse(blob); e != nil {
			return e
		}
		var nonce [16]byte
		if _, e = rand.Read(nonce[:]); e != nil {
			return e
		}
		j := externalRestoreJob{Version: 1, ID: hex.EncodeToString(nonce[:]), Domain: s.Domain, PanelVersion: s.Version, Created: s.now().Unix(), Phase: "pending", Archive: blob, ArchiveHash: restoreJobDigest(blob)}
		if e = s.save(j); e != nil {
			return e
		}
		result = restoreJobReceipt(j)
		return nil
	})
	return result, err
}
func (s *ExternalRestoreScheduler) ConfirmRestoreResponse(ctx context.Context, id string) error {
	return s.lock(func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		j, e := s.load()
		if e != nil {
			return e
		}
		if j.ID != id || j.Phase != "pending" || s.now().Unix() < j.Created || s.now().Unix() > j.Created+300 {
			return errors.New("restore response receipt mismatch or expired")
		}
		if j.FlushedAtMS != 0 {
			return nil
		}
		j.FlushedAtMS = s.now().UnixMilli()
		return s.save(j)
	})
}
func (s *ExternalRestoreScheduler) RestoreStatus(ctx context.Context) (RestoreJobReceipt, error) {
	if e := ctx.Err(); e != nil {
		return RestoreJobReceipt{}, e
	}
	if e := s.check(); e != nil {
		return RestoreJobReceipt{}, e
	}
	j, e := s.load()
	if e != nil {
		return RestoreJobReceipt{}, e
	}
	return restoreJobReceipt(j), nil
}

// ExternalRestoreRuntime is deliberately explicit: implementation must own
// the common cross-process maintenance exclusion and restore all original
// service/timer states. No API payload chooses commands, units, or root.
// Quiesce stops both old/candidate panel and writer timers; RestoreRuntime
// reapplies prior services but does not start the panel or resume writers.
type ExternalRestoreRuntime interface {
	AcquireMaintenance(context.Context, string) (func() error, error)
	Capture(context.Context) ([]byte, error)
	Quiesce(context.Context, []byte) error
	Reconcile(context.Context, backup.RestorePlan, []byte) error
	// Invalidate old administrator/observer sessions before opening restored state.
	InvalidateSessions(context.Context) error
	RestoreRuntime(context.Context, []byte) error
	StartPanel(context.Context, []byte, bool) error
	VerifyPanel(context.Context, []byte, bool) error
	Resume(context.Context, []byte) error
}
type ExternalRestoreWorker struct {
	Scheduler *ExternalRestoreScheduler
	Runtime   ExternalRestoreRuntime
	Ownership *backup.RestoreOwnership
}

func (w *ExternalRestoreWorker) RunPending(ctx context.Context) (bool, error) {
	if w == nil || w.Scheduler == nil || w.Runtime == nil {
		return false, errors.New("external restore worker dependencies missing")
	}
	s := w.Scheduler
	ran := false
	err := s.lock(func() (retErr error) {
		if e := ctx.Err(); e != nil {
			return e
		}
		j, e := s.load()
		if os.IsNotExist(e) {
			return nil
		}
		if e != nil {
			return e
		}
		if terminalRestore(j.Phase) {
			return s.clearMarker(j.ID)
		}
		now := s.now()
		if j.Phase == "pending" && j.FlushedAtMS == 0 {
			if now.Unix() <= j.Created+300 {
				return nil
			}
			return w.finish(&j, "failed") // no old process or state was touched
		}
		if j.Phase == "pending" && (now.UnixMilli() < j.FlushedAtMS+2000 || now.Unix() < j.Created) {
			return nil
		}
		if e = s.otherMaintenance(); e != nil {
			return e
		}
		release, e := w.Runtime.AcquireMaintenance(ctx, j.ID)
		if e != nil {
			return e
		}
		if release == nil {
			return errors.New("common maintenance exclusion not confirmed")
		}
		defer func() { retErr = errors.Join(retErr, release()) }()
		if e = s.otherMaintenance(); e != nil {
			return e
		}
		ran = true
		// Once maintenance begins, recovery must not depend on the caller's
		// disconnected HTTP context. Bound the worker itself; retain journal on error.
		runctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Minute)
		defer cancel()
		startedNow := j.Phase == "pending"
		if startedNow {
			if _, e := os.Lstat(s.path("var/lib/onyx-panel/restore-journal.json")); !os.IsNotExist(e) {
				return errors.New("unrelated restore transaction pending")
			}
			if m, exists, e := s.marker(); e != nil {
				return e
			} else if exists && (m.ID != j.ID || m.Phase != "candidate") {
				return errors.New("pending restore marker mismatch")
			} else if !exists {
				if e = s.setMarker(j.ID, "candidate"); e != nil {
					return e
				}
			}
			snapshot, e := w.Runtime.Capture(runctx)
			if e != nil || len(snapshot) == 0 || len(snapshot) > restoreRuntimeMax {
				if x := w.finish(&j, "failed"); x != nil {
					return x
				}
				return errors.New("original runtime state capture failed")
			}
			if prepare, ok := w.Runtime.(interface {
				PrepareRestoreArchive(context.Context, *backup.Archive, []byte) ([]byte, error)
			}); ok {
				archive, e := backup.Parse(j.Archive)
				if e == nil {
					snapshot, e = prepare.PrepareRestoreArchive(runctx, archive, snapshot)
				}
				if e != nil || len(snapshot) == 0 || len(snapshot) > restoreRuntimeMax {
					if x := w.finish(&j, "failed"); x != nil {
						return x
					}
					return errors.New("pure restore runtime preflight rejected")
				}
			} else if preflight, ok := w.Runtime.(interface {
				ValidateRestoreArchive(context.Context, *backup.Archive, []byte) error
			}); ok {
				archive, e := backup.Parse(j.Archive)
				if e != nil || preflight.ValidateRestoreArchive(runctx, archive, snapshot) != nil {
					if x := w.finish(&j, "failed"); x != nil {
						return x
					}
					return errors.New("restore archive runtime preflight rejected")
				}
			} else if s.Root == "/" {
				if x := w.finish(&j, "failed"); x != nil {
					return x
				}
				return errors.New("qualified restore archive preflight unavailable")
			}
			if deferred, ok := w.Runtime.(interface{ RestoreDeferredDefense() bool }); ok {
				j.PendingDefense = deferred.RestoreDeferredDefense()
			}
			j.Runtime = append([]byte(nil), snapshot...)
			j.RuntimeHash = restoreJobDigest(snapshot)
			j.Phase = "running"
			if e = s.save(j); e != nil {
				return e
			}
		} else {
			if m, exists, e := s.marker(); e != nil || !exists || m.ID != j.ID {
				return errors.New("restore maintenance marker missing or mismatched")
			}
		}
		hooks := w.hooks(runctx, &j)
		// Previous worker death never automatically reapplies destructive import.
		// The backup journal is the source of truth for commit/rollback.
		if !startedNow {
			if e = backup.RecoverDurable(s.Root, hooks); e != nil {
				return e
			}
			if j.Phase == "running" {
				if e = hooks.BeforeRollback(); e != nil {
					return e
				}
				if e = hooks.Rollback(); e != nil {
					return e
				}
				if e = hooks.OnRolledBack(); e != nil {
					return e
				}
			}
		} else {
			if e = w.Runtime.Quiesce(runctx, j.Runtime); e != nil {
				if e = hooks.BeforeRollback(); e != nil {
					return e
				}
				if e = hooks.Rollback(); e != nil {
					return e
				}
				if e = hooks.OnRolledBack(); e != nil {
					return e
				}
			} else {
				archive, e := backup.Parse(j.Archive)
				if e != nil {
					return errors.New("verified restore archive unreadable")
				}
				_, applyErr := backup.ApplyDurable(s.Root, s.Domain, s.Version, archive, now, hooks)
				if applyErr != nil {
					if e = backup.RecoverDurable(s.Root, hooks); e != nil {
						return errors.Join(applyErr, e)
					}
					// No prepared journal means validation/preparation failed before data changes.
					if j.Phase == "running" {
						if e = hooks.BeforeRollback(); e != nil {
							return e
						}
						if e = hooks.Rollback(); e != nil {
							return e
						}
						if e = hooks.OnRolledBack(); e != nil {
							return e
						}
					}
				}
			}
		}
		if j.Phase != "committed" && j.Phase != "rolledback" {
			return errors.New("restore commit/rollback receipt incomplete")
		}
		committed := j.Phase == "committed"
		if e = w.Runtime.VerifyPanel(runctx, j.Runtime, committed); e != nil {
			// A reboot after durable commit can leave the verified candidate
			// stopped. Restart idempotently only under the matching marker.
			phase := "rollback-finalizing"
			if committed {
				phase = "finalizing"
			}
			if e = s.setMarker(j.ID, phase); e != nil {
				return e
			}
			if e = w.Runtime.StartPanel(runctx, j.Runtime, committed); e != nil {
				return errors.New("panel restart not confirmed; maintenance retained")
			}
			if e = w.Runtime.VerifyPanel(runctx, j.Runtime, committed); e != nil {
				return errors.New("panel runtime not confirmed; maintenance retained")
			}
		}
		if e = w.Runtime.Resume(runctx, j.Runtime); e != nil {
			return errors.New("maintenance resume incomplete; receipt retained")
		}
		if e = w.Runtime.VerifyPanel(runctx, j.Runtime, committed); e != nil {
			return errors.New("panel health after resume not confirmed")
		}
		if committed {
			return w.finish(&j, "done")
		}
		if e = w.finish(&j, "failed"); e != nil {
			return e
		}
		return errors.New("restore rolled back; old runtime confirmed")
	})
	return ran, err
}
func (w *ExternalRestoreWorker) hooks(ctx context.Context, j *externalRestoreJob) backup.RestoreHooks {
	s := w.Scheduler
	persist := func(phase string) error {
		if j.Phase == phase {
			return nil
		}
		if j.Phase != "running" {
			return errors.New("restore receipt phase conflict")
		}
		next := *j
		next.Phase = phase
		if e := s.save(next); e != nil {
			return e
		}
		*j = next
		return nil
	}
	deferDerived := false
	if typed, ok := w.Runtime.(interface{ UsesDeferredDerived() bool }); ok {
		deferDerived = typed.UsesDeferredDerived()
	}
	return backup.RestoreHooks{Ownership: w.Ownership, ExternalID: j.ID, DeferDerived: deferDerived,
		BeforeRollback: func() error {
			if e := s.setMarker(j.ID, "rollback"); e != nil {
				return e
			}
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
			defer cancel()
			return w.Runtime.Quiesce(rctx, j.Runtime)
		},
		Reconcile: func(p backup.RestorePlan) error {
			if e := w.Runtime.Reconcile(ctx, p, j.Runtime); e != nil {
				return e
			}
			if e := w.Runtime.InvalidateSessions(ctx); e != nil {
				return e
			}
			return w.startRestorePanel(ctx, j, true)
		},
		Rollback: func() error {
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
			defer cancel()
			if e := w.Runtime.RestoreRuntime(rctx, j.Runtime); e != nil {
				return e
			}
			if e := w.Runtime.InvalidateSessions(rctx); e != nil {
				return e
			}
			return w.startRestorePanel(rctx, j, false)
		},
		OnCommitted:  func() error { return persist("committed") },
		OnRolledBack: func() error { return persist("rolledback") },
	}
}

func (w *ExternalRestoreWorker) startRestorePanel(ctx context.Context, j *externalRestoreJob, applied bool) error {
	final := "rollback-finalizing"
	initial := "rollback"
	if applied {
		final = "finalizing"
		initial = "candidate"
	}
	if probe, ok := w.Runtime.(interface {
		VerifyCandidate(context.Context, []byte, bool) error
	}); ok {
		if e := w.Scheduler.setMarker(j.ID, initial); e != nil {
			return e
		}
		if e := w.Runtime.StartPanel(ctx, j.Runtime, applied); e != nil {
			return e
		}
		if e := probe.VerifyCandidate(ctx, j.Runtime, applied); e != nil {
			return e
		}
		if e := w.Scheduler.setMarker(j.ID, final); e != nil {
			return e
		}
	} else {
		if w.Scheduler.Root == "/" {
			return errors.New("signed restore candidate probe required")
		}
		if e := w.Scheduler.setMarker(j.ID, final); e != nil {
			return e
		}
		if e := w.Runtime.StartPanel(ctx, j.Runtime, applied); e != nil {
			return e
		}
	}
	return w.Runtime.VerifyPanel(ctx, j.Runtime, applied)
}
func (w *ExternalRestoreWorker) finish(j *externalRestoreJob, phase string) error {
	if !terminalRestore(phase) {
		return fmt.Errorf("invalid terminal restore phase")
	}
	next := *j
	next.Phase = phase
	next.Archive = nil
	next.Runtime = nil
	next.RuntimeHash = ""
	if e := w.Scheduler.save(next); e != nil {
		return e
	}
	*j = next
	return w.Scheduler.clearMarker(j.ID)
}
