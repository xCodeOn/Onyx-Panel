package app

import (
	"context"
	"errors"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"sync"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/backup"
)

// RestoreSupervisor is an explicit service/worker coordination boundary. Its
// Quiesce must stop other writers (including independent maintenance timers)
// without stopping the request that initiated restore; it returns a resume
// callback once no writer can clobber the restore journal. Reconcile and
// Rollback must apply and verify the actual services, not simply return nil.
// This type does not itself grant authority to stop any live host service.
type RestoreSupervisor interface {
	Quiesce(context.Context) (resume func(context.Context) error, err error)
	Reconcile(context.Context, backup.RestorePlan) error
	Rollback(context.Context) error
}
type NativeFixtureRestore struct {
	Permit                *migrate.RuntimePermit
	Root, Domain, Version string
	Supervisor            RestoreSupervisor
	Ownership             *backup.RestoreOwnership
	Clock                 func() time.Time
	mu                    sync.Mutex
}

var _ RestoreController = (*NativeFixtureRestore)(nil)

func (n *NativeFixtureRestore) session(ctx context.Context, run func(backup.RestoreHooks) error) error {
	if n.Root == "/" {
		return errors.New("synchronous live restore prohibited; use qualified external worker")
	}
	if e := controllerRoot(n.Root, n.Permit); e != nil {
		return e
	}
	if n.Supervisor == nil {
		return errors.New("restore runtime supervisor unavailable")
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	resume, e := n.Supervisor.Quiesce(ctx)
	if e != nil {
		return e
	}
	if resume == nil {
		return errors.New("restore writer quiescence not confirmed")
	}
	hooks := backup.RestoreHooks{Ownership: n.Ownership, Reconcile: func(p backup.RestorePlan) error { return n.Supervisor.Reconcile(ctx, p) }, Rollback: func() error {
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
		defer cancel()
		return n.Supervisor.Rollback(rctx)
	}}
	err := run(hooks)
	// On an unresolved rollback or recovery error, keep writers quiescent.
	// An independent supervisor may later recover the private journal and resume.
	if err != nil {
		if e := backup.RecoverDurable(n.Root, hooks); e != nil {
			return errors.Join(err, errors.New("runtime recovery incomplete; writers remain quiescent"))
		}
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	defer cancel()
	return errors.Join(err, resume(rctx))
}
func (n *NativeFixtureRestore) Recover(ctx context.Context) error {
	return n.session(ctx, func(h backup.RestoreHooks) error { return backup.RecoverDurable(n.Root, h) })
}
func (n *NativeFixtureRestore) Restore(ctx context.Context, a *backup.Archive) (string, error) {
	now := time.Now()
	if n.Clock != nil {
		now = n.Clock()
	}
	var snapshot string
	e := n.session(ctx, func(h backup.RestoreHooks) error {
		var err error
		snapshot, err = backup.ApplyDurable(n.Root, n.Domain, n.Version, a, now, h)
		return err
	})
	return snapshot, e
}
