package app

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/workers"
)

var errRuntimePending = errors.New("runtime recovery pending")

const admissionWait = 5 * time.Second

func (a *App) pendingRuntime() (system, deployment bool) {
	exists := func(p string) bool { _, e := os.Lstat(p); return !os.IsNotExist(e) }
	system = a.state.StateDir != "" && exists(filepath.Join(a.state.StateDir, "system-transaction.json"))
	root := a.cfg.Root
	if n, ok := a.cfg.Network.(*FixtureNetwork); ok && n != nil {
		root = n.Root
	}
	if s, ok := a.cfg.System.(*FixtureSystem); ok && s != nil {
		root = s.Root
		system = system || exists(s.journal())
	}
	if root != "" {
		dir := host.TransactionStateDir(root)
		deployment = exists(filepath.Join(dir, "deployment")) || exists(filepath.Join(dir, "transaction"))
	}
	return
}

func (a *App) acquireMutation(ctx context.Context) (func(), error) {
	if a.mutationGate == nil {
		return nil, errors.New("mutation gate unavailable")
	}
	wait, cancel := context.WithTimeout(ctx, admissionWait)
	defer cancel()
	select {
	case a.mutationGate <- struct{}{}:
		if e := wait.Err(); e != nil {
			<-a.mutationGate
			return nil, e
		}
		return func() {
			// Stop independent event intake before admitting any subsequent
			// operation when this one left an unresolved receipt.
			defer func() { <-a.mutationGate }()
			if s, d := a.pendingRuntime(); s || d {
				a.stopPendingListener()
			}
		}, nil
	case <-wait.Done():
		return nil, wait.Err()
	}
}

func (a *App) enterMutation(ctx context.Context) (func(), error) {
	release, e := a.acquireMutation(ctx)
	if e != nil {
		return nil, e
	}
	if s, d := a.pendingRuntime(); s || d {
		a.stopPendingListener()
		release()
		return nil, errRuntimePending
	}
	return release, nil
}
func (a *App) stopPendingListener() {
	if n, ok := a.cfg.Network.(*FixtureNetwork); ok && n != nil && n.WorkerStop != nil {
		n.WorkerStop()
	}
}

// All bearer authorization touches last_used; the router guards this before
// authentication. Public subscription GET can provision devices. Other GETs
// here are auditable exports or OAuth callbacks, not streaming/health reads.
func mutationRoute(q *httpcore.Request, access httpcore.Access) bool {
	if access == httpcore.ExternalBearer {
		return true
	}
	if q.HTTP.Method == http.MethodGet || q.HTTP.Method == http.MethodHead {
		return q.Path == "/export" || q.Path == "/gdrive-callback" || strings.HasPrefix(q.Path, "/onyx-sub/")
	}
	if q.HTTP.Method == http.MethodOptions {
		return false
	}
	switch q.Path {
	case "/logout", "/client-delete-status", "/component-status", "/diagnostics-run", "/import-preview":
		return false
	}
	return true
}

func (a *App) admitHTTPMutation(q *httpcore.Request, access httpcore.Access) (func(), bool) {
	if !mutationRoute(q, access) {
		return nil, true
	}
	release, e := a.acquireMutation(q.HTTP.Context())
	if e != nil {
		a.replyError(q, 503, "Другая операция выполняется. Повторите позже.")
		return nil, false
	}
	system, deployment := a.pendingRuntime()
	if !system && !deployment {
		return release, true
	}
	defer release()
	a.stopPendingListener()
	// This is an explicit existing admin system mutation. Recheck session
	// inside the gate before recovery, and never apply the submitted new
	// values on the same request. Standalone host journals require verified
	// startup recovery; do not guess an engine here.
	if system && q.Path == "/security-save" && q.HTTP.Method == http.MethodPost && q.Principal.Role == httpcore.Admin {
		current, ok := a.Session(q.HTTP)
		if ok && current == q.Principal {
			if controller, ok := a.cfg.System.(*FixtureSystem); ok && controller != nil {
				if e := controller.RecoverSystem(q.HTTP.Context()); e == nil {
					if s, d := a.pendingRuntime(); !s && !d {
						a.replyError(q, 409, "Восстановление завершено. Повторите изменение.")
						return nil, false
					}
				}
			}
		}
	}
	a.replyError(q, 503, "Ожидается восстановление состояния служб. Изменения заблокированы.")
	return nil, false
}

func (a *App) runAdmittedWorker(ctx context.Context, now time.Time, task workers.Task) error {
	release, e := a.enterMutation(ctx)
	if e != nil {
		return e
	}
	defer release()
	return task(ctx, now)
}
