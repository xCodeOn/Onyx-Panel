package app

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
)

// ReleaseMaintenance is a read-only decision over trusted local journals.
// A prepared/switched release may report candidate identity, but user traffic
// and writes are blocked. Only a verified finalizing phase allows full
// runtime initialization, still without background workers or user mutations.
type ReleaseMaintenance struct {
	Pending, RuntimeAllowed, RequestsAllowed bool
	Stage, ID                                string
}
type MaintenanceReader struct {
	Root, ReleaseID string
	Permit          *migrate.RuntimePermit
}
type maintenanceUpdate struct{ Phase, Previous, Next string }

func releaseDigest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && strings.ToLower(s) == s
}
func rootFileOwner(fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || st.Nlink != 1 {
		return errors.New("untrusted maintenance journal ownership")
	}
	return nil
}
func (r MaintenanceReader) Decision() (ReleaseMaintenance, error) {
	blocked := ReleaseMaintenance{Pending: true, Stage: "blocked"}
	if e := runtimeControllerRoot(r.Root, r.Permit); e != nil {
		return blocked, e
	}
	if !releaseDigest(r.ReleaseID) {
		return blocked, errors.New("runtime release identity missing")
	}
	read := func(rel string, d any) (bool, error) {
		path := filepath.Join(r.Root, rel)
		if e := fixturePath(r.Root, rel); e != nil {
			return false, e
		}
		fi, e := os.Lstat(path)
		if os.IsNotExist(e) {
			return false, nil
		}
		if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0077 != 0 || fi.Size() > 1<<20 {
			return false, errors.New("invalid maintenance journal")
		}
		if r.Root == "/" {
			if e := rootFileOwner(fi); e != nil {
				return false, e
			}
		}
		fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
		if e != nil {
			return false, e
		}
		f := os.NewFile(uintptr(fd), path)
		defer f.Close()
		opened, e := f.Stat()
		if e != nil || !os.SameFile(fi, opened) || !opened.Mode().IsRegular() || opened.Mode().Perm()&0077 != 0 || opened.Size() > 1<<20 {
			return false, errors.New("maintenance journal changed during open")
		}
		if r.Root == "/" {
			if e := rootFileOwner(opened); e != nil {
				return false, e
			}
		}
		b, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
		if e != nil || len(b) > 1<<20 || json.Unmarshal(b, d) != nil {
			return false, errors.New("invalid maintenance journal")
		}
		return true, nil
	}
	var up maintenanceUpdate
	upExists, e := read("opt/onyx-next/.onyx-update-journal.json", &up)
	if e != nil {
		return blocked, e
	}
	var migration struct {
		Phase     string `json:"phase"`
		ReleaseID string `json:"release_id"`
	}
	migExists, e := read("var/lib/onyx-panel-migration/release-migration.json", &migration)
	if e != nil {
		return blocked, e
	}
	var sys struct {
		Phase string `json:"phase"`
		ID    string `json:"id"`
	}
	sysExists, e := read("var/lib/onyx-panel/system-maintenance.json", &sys)
	if e != nil {
		return blocked, e
	}
	var component struct {
		ID        string `json:"id"`
		Component string `json:"component"`
		PackageID string `json:"package_id"`
	}
	compExists, e := read("var/lib/onyx-panel-components/native-maintenance.json", &component)
	if e != nil {
		return blocked, e
	}
	var restore restoreMaintenance
	restoreExists, e := read(restoreMaintenanceFile, &restore)
	if e != nil {
		return blocked, e
	}
	count := 0
	for _, p := range []bool{upExists, migExists, sysExists, compExists, restoreExists} {
		if p {
			count++
		}
	}
	if count > 1 {
		return blocked, errors.New("overlapping maintenance transactions")
	}

	current, err := os.Readlink(filepath.Join(r.Root, "opt/onyx-next/current"))
	if err != nil || current != "releases/"+r.ReleaseID {
		return blocked, errors.New("running release differs from selected immutable release")
	}
	if upExists {
		if !releaseDigest(up.Next) || up.Previous != "" && !releaseDigest(up.Previous) {
			return blocked, errors.New("invalid update release identities")
		}
		switch up.Phase {
		case "", "switching":
			if r.ReleaseID != up.Next && r.ReleaseID != up.Previous {
				return blocked, errors.New("update candidate identity mismatch")
			}
			return ReleaseMaintenance{Pending: true, Stage: "switching", ID: up.Next}, nil
		case "finalizing":
			if r.ReleaseID != up.Next {
				return blocked, errors.New("update finalizing identity mismatch")
			}
			return ReleaseMaintenance{Pending: true, RuntimeAllowed: true, Stage: "finalizing", ID: up.Next}, nil
		case "rollback":
			if r.ReleaseID != up.Previous && r.ReleaseID != up.Next {
				return blocked, errors.New("rollback identity mismatch")
			}
			return ReleaseMaintenance{Pending: true, Stage: "rollback", ID: up.Previous}, nil
		case "rollback-finalizing":
			if r.ReleaseID != up.Previous {
				return blocked, errors.New("rollback finalizing identity mismatch")
			}
			return ReleaseMaintenance{Pending: true, RuntimeAllowed: true, Stage: "rollback-finalizing", ID: up.Previous}, nil
		default:
			return blocked, errors.New("unknown update phase")
		}
	}
	if migExists {
		if !releaseDigest(migration.ReleaseID) || r.ReleaseID != migration.ReleaseID {
			return blocked, errors.New("migration candidate identity mismatch")
		}
		switch migration.Phase {
		case "prepared", "switching":
			return ReleaseMaintenance{Pending: true, Stage: "migration-candidate", ID: migration.ReleaseID}, nil
		case "finalizing", "committed":
			return ReleaseMaintenance{Pending: true, RuntimeAllowed: true, Stage: "migration-finalizing", ID: migration.ReleaseID}, nil
		default:
			return blocked, errors.New("migration requires external recovery")
		}
	}
	if compExists {
		if component.ID == "" || component.Component == "" || !releaseDigest(component.PackageID) {
			return blocked, errors.New("invalid component maintenance marker")
		}
		return ReleaseMaintenance{Pending: true, Stage: "component-maintenance", ID: component.ID}, nil
	}
	if restoreExists {
		if !validRestoreID(restore.ID) {
			return blocked, errors.New("invalid restore maintenance identity")
		}
		switch restore.Phase {
		case "candidate", "rollback":
			return ReleaseMaintenance{Pending: true, Stage: "restore-" + restore.Phase, ID: restore.ID}, nil
		case "finalizing", "rollback-finalizing":
			return ReleaseMaintenance{Pending: true, RuntimeAllowed: true, Stage: "restore-" + restore.Phase, ID: restore.ID}, nil
		default:
			return blocked, errors.New("restore maintenance requires recovery")
		}
	}
	if sysExists {
		if !updateHex(sys.ID, 16) {
			return blocked, errors.New("invalid system maintenance identity")
		}
		switch sys.Phase {
		case "candidate", "rollback":
			return ReleaseMaintenance{Pending: true, Stage: "system-" + sys.Phase, ID: sys.ID}, nil
		case "finalizing", "rollback-finalizing":
			return ReleaseMaintenance{Pending: true, RuntimeAllowed: true, Stage: "system-" + sys.Phase, ID: sys.ID}, nil
		default:
			return blocked, errors.New("system restart maintenance requires recovery")
		}
	}
	return ReleaseMaintenance{RuntimeAllowed: true, RequestsAllowed: true, Stage: "ready"}, nil
}

// MaintenanceHTTP serves only exact identity/health probes until the full
// native runtime is actually ready. The candidate flag is set only after
// validated signed binary and base state configuration, not by a marker alone.
// No GET/POST (including public subscription issue) reaches app while pending.
type MaintenanceHTTP struct {
	Reader                        MaintenanceReader
	Prefix, Version, BinarySHA256 string
	OperatorTrial                 bool
	mu                            sync.RWMutex
	candidate                     bool
	ready                         http.Handler
	active                        int
	workersActive                 bool
}

func (m *MaintenanceHTTP) CandidateValidated()         { m.mu.Lock(); m.candidate = true; m.mu.Unlock() }
func (m *MaintenanceHTTP) RuntimeReady(h http.Handler) { m.mu.Lock(); m.ready = h; m.mu.Unlock() }
func (m *MaintenanceHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if m.OperatorTrial || m.Reader.Permit.OperatorInstalledRuntime() {
		w.Header().Set("X-Onyx-Authority", "operator-trial")
		if m.Reader.Root == "/" && m.Reader.Permit.OperatorInstalledRuntime() != m.OperatorTrial {
			http.Error(w, "Maintenance", http.StatusServiceUnavailable)
			return
		}
	}
	// The decision is rechecked under the same mutex used by drain reporting
	// and active-request admission. A writer cannot slip in after drain receipt.
	m.mu.Lock()
	state, e := m.Reader.Decision()
	if e != nil {
		m.mu.Unlock()
		http.Error(w, "Maintenance", http.StatusServiceUnavailable)
		return
	}
	candidate, ready := m.candidate, m.ready
	if r.Method == http.MethodGet && (r.URL.Path == m.Prefix+"/__candidate-health" || r.URL.Path == m.Prefix+"/__health" || r.URL.Path == m.Prefix+"/__drain-health") {
		ok := false
		switch r.URL.Path {
		case m.Prefix + "/__candidate-health":
			ok = candidate
		case m.Prefix + "/__health":
			ok = ready != nil && state.RuntimeAllowed
		case m.Prefix + "/__drain-health":
			ok = ready != nil && state.Pending && state.ID != "" && m.active == 0 && !m.workersActive
		}
		m.mu.Unlock()
		if !ok {
			http.Error(w, "Maintenance", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("X-Onyx-Version", m.Version)
		w.Header().Set("X-Onyx-Binary-SHA256", m.BinarySHA256)
		if state.ID != "" {
			w.Header().Set("X-Onyx-Maintenance-ID", state.ID)
		}
		_, _ = io.WriteString(w, "OK")
		return
	}
	if !state.RequestsAllowed || ready == nil {
		m.mu.Unlock()
		w.Header().Set("Retry-After", "3")
		http.Error(w, "Maintenance", http.StatusServiceUnavailable)
		return
	}
	m.active++
	m.mu.Unlock()
	defer func() { m.mu.Lock(); m.active--; m.mu.Unlock() }()
	ready.ServeHTTP(w, r)
}

var errWorkerAdmissionDeferred = errors.New("maintenance defers worker admission")

// RunWorkers accounts for a worker group in drain receipts and rechecks the
// release journal under the admission mutex immediately before starting it.
func (m *MaintenanceHTTP) RunWorkers(ctx context.Context, run func(context.Context) error) error {
	return RunWhenClear(ctx, m.Reader, func(inner context.Context) error {
		m.mu.Lock()
		d, e := m.Reader.Decision()
		if e != nil || !d.RequestsAllowed {
			m.mu.Unlock()
			return errWorkerAdmissionDeferred
		}
		m.workersActive = true
		m.mu.Unlock()
		defer func() { m.mu.Lock(); m.workersActive = false; m.mu.Unlock() }()
		return run(inner)
	})
}

// RunWhenClear waits for a verified committed release before starting any
// worker group. A new journal cancels the group and waits for shutdown before
// restart; external supervisor additionally stops the old process before swap.
func RunWhenClear(ctx context.Context, r MaintenanceReader, run func(context.Context) error) error {
	if run == nil {
		return errors.New("worker runner missing")
	}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		d, e := r.Decision()
		if e == nil && d.RequestsAllowed {
			inner, cancel := context.WithCancel(ctx)
			done := make(chan error, 1)
			go func() { done <- run(inner) }()
			for {
				select {
				case err := <-done:
					cancel()
					if ctx.Err() != nil {
						return ctx.Err()
					}
					if errors.Is(err, errWorkerAdmissionDeferred) {
						goto wait
					}
					return err
				case <-ctx.Done():
					cancel()
					select {
					case <-done:
						return ctx.Err()
					case <-time.After(30 * time.Second):
						return errors.New("worker shutdown timed out")
					}
				case <-ticker.C:
					s, e := r.Decision()
					if e != nil || !s.RequestsAllowed {
						cancel()
						select {
						case <-done:
							goto wait
						case <-time.After(30 * time.Second):
							return errors.New("worker shutdown timed out during maintenance")
						}
					}
				}
			}
		}
	wait:
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
