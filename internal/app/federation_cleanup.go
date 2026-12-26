package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// Controllers which can issue subscriptions concurrently must supply an exact
// pre-mutation snapshot under the same registry transaction lock.
type SubscriptionMutationGuard interface {
	MutateSubscriptionGuarded(context.Context, store.Document, func(store.Document) error) (store.Document, error)
}
type federationCleanupTask struct{ NodeID, Revision, ExternalID string }
type federationCleanupJob struct {
	ID, SubscriptionID, Before string
	Ready                      bool
	Tasks                      []federationCleanupTask
}
type federationCleanupQueue struct{ Jobs []federationCleanupJob }

const maxFederationCleanupTasks = 8192

func (a *App) cleanupPath() string { return filepath.Join(a.state.StateDir, "federation-cleanup.json") }
func digestRecord(v store.Document) (string, error) {
	b, e := json.Marshal(v)
	if e != nil {
		return "", e
	}
	hash := sha256.Sum256(b)
	return hex.EncodeToString(hash[:]), nil
}
func (a *App) queueRead() (federationCleanupQueue, error) {
	d, e := store.ReadOrEmpty(a.cleanupPath())
	if e != nil {
		return federationCleanupQueue{}, e
	}
	b, e := json.Marshal(d)
	if e != nil {
		return federationCleanupQueue{}, e
	}
	var q federationCleanupQueue
	if e = json.Unmarshal(b, &q); e != nil {
		return q, e
	}
	n := 0
	for _, j := range q.Jobs {
		n += len(j.Tasks)
	}
	if n > maxFederationCleanupTasks {
		return q, errors.New("federation cleanup queue exceeds capacity")
	}
	return q, nil
}
func (a *App) queueUpdate(fn func(*federationCleanupQueue) error) error {
	return store.WithLock(a.cleanupPath()+".lock", func() error {
		q, e := a.queueRead()
		if e != nil {
			return e
		}
		if e = fn(&q); e != nil {
			return e
		}
		n := 0
		for _, j := range q.Jobs {
			n += len(j.Tasks)
		}
		if n > maxFederationCleanupTasks {
			return errors.New("federation cleanup queue full")
		}
		return store.AtomicJSON(a.cleanupPath(), q)
	})
}
func (a *App) queueRemove(id string) error {
	return a.queueUpdate(func(q *federationCleanupQueue) error {
		out := q.Jobs[:0]
		for _, j := range q.Jobs {
			if j.ID != id {
				out = append(out, j)
			}
		}
		q.Jobs = out
		return nil
	})
}
func (a *App) queueReady(id string) error {
	return a.queueUpdate(func(q *federationCleanupQueue) error {
		for i := range q.Jobs {
			if q.Jobs[i].ID == id {
				q.Jobs[i].Ready = true
				return nil
			}
		}
		return errors.New("federation cleanup intent missing")
	})
}
func (a *App) queuePlan(sub store.Document, request store.Document, remotes []nodes.Record, allowDeferred bool) (string, error) {
	ids, e := deviceIDs(sub)
	if e != nil {
		return "", e
	}
	if store.String(request["operation"]) == "revoke" {
		target := store.String(request["device_id"])
		ids = filterDevice(ids, target)
	}
	if len(ids) == 0 || len(remotes) == 0 {
		return "", nil
	}
	if a.cfg.RemoteCleanup == nil && !allowDeferred {
		return "", errors.New("remote cleanup controller unavailable")
	}
	var job federationCleanupJob
	buf := make([]byte, 16)
	if _, e = rand.Read(buf); e != nil {
		return "", e
	}
	job.ID = hex.EncodeToString(buf)
	job.SubscriptionID = store.String(sub["id"])
	job.Before, e = digestRecord(sub)
	if e != nil {
		return "", e
	}
	for _, n := range remotes {
		rev, e := digestRecord(n)
		if e != nil {
			return "", e
		}
		for _, did := range ids {
			job.Tasks = append(job.Tasks, federationCleanupTask{store.String(n["id"]), rev, federationDigest(a.cfg.Domain, job.SubscriptionID, did)})
		}
	}
	e = a.queueUpdate(func(q *federationCleanupQueue) error { q.Jobs = append(q.Jobs, job); return nil })
	if e != nil {
		return "", e
	}
	return job.ID, nil
}
func filterDevice(ids []string, target string) []string {
	for _, id := range ids {
		if id == target {
			return []string{id}
		}
	}
	return nil
}
func (a *App) enabledRemotes() ([]nodes.Record, error) {
	records, e := nodes.LoadNodes(filepath.Join(a.state.StateDir, "nodes.json"))
	if e != nil {
		return nil, e
	}
	out := []nodes.Record{}
	for _, n := range records {
		if enabled(n) {
			out = append(out, n)
		}
	}
	if len(out) > nodes.MaxNodes {
		return nil, errors.New("too many remote nodes")
	}
	return out, nil
}
func (a *App) subscriptionDigest(id string) (string, error) {
	reg, e := store.ReadObject(a.state.Users)
	if e != nil {
		return "", e
	}
	for _, raw := range store.Array(reg["subscriptions"]) {
		s := store.Object(raw)
		if store.String(s["id"]) == id {
			return digestRecord(s)
		}
	}
	return "", nil
}
func (a *App) drainFederationCleanup(ctx context.Context, only string) error {
	// Separate cooperative lock prevents duplicate drains; queue mutations do
	// not hold their state-file lock over network operations.
	return store.WithLock(a.cleanupPath()+".drain.lock", func() error {
		q, e := a.queueRead()
		if e != nil {
			return e
		}
		var pending bool
		for _, job := range q.Jobs {
			if only != "" && job.ID != only {
				continue
			}
			if !job.Ready {
				current, e := a.subscriptionDigest(job.SubscriptionID)
				if e != nil {
					return e
				}
				if current == job.Before {
					continue
				}
				if e = a.queueReady(job.ID); e != nil {
					return e
				}
			}
			for _, task := range job.Tasks {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if a.cfg.RemoteCleanup == nil {
					pending = true
					continue
				}
				remotes, e := a.enabledRemotes()
				if e != nil {
					return e
				}
				var found nodes.Record
				for _, n := range remotes {
					if store.String(n["id"]) == task.NodeID {
						rev, _ := digestRecord(n)
						if rev == task.Revision {
							found = n
						}
						break
					}
				}
				if found == nil || remoteCall(a.cfg.RemoteCleanup, ctx, found, task.ExternalID) != nil {
					pending = true
					continue
				}
				if e = a.queueUpdate(func(q *federationCleanupQueue) error {
					out := q.Jobs[:0]
					for _, j := range q.Jobs {
						if j.ID == job.ID {
							tasks := j.Tasks[:0]
							for _, x := range j.Tasks {
								if x != task {
									tasks = append(tasks, x)
								}
							}
							j.Tasks = tasks
						}
						if len(j.Tasks) > 0 {
							out = append(out, j)
						}
					}
					q.Jobs = out
					return nil
				}); e != nil {
					return e
				}
			}
		}
		if pending {
			return errors.New("remote federation cleanup pending")
		}
		return nil
	})
}
func needsRemoteCleanup(request store.Document) bool {
	switch store.String(request["operation"]) {
	case "update", "delete", "rotate", "toggle", "revoke":
		return true
	case "set-enabled":
		return request["enabled"] == false
	}
	return false
}

type subscriptionCleanupError struct {
	message      string
	localApplied bool
}

func (e *subscriptionCleanupError) Error() string { return e.message }
func (a *App) mutateSubscriptionWithRemote(ctx context.Context, m SubscriptionEditor, request store.Document, allowDeferred ...bool) (store.Document, error) {
	deferred := len(allowDeferred) > 0 && allowDeferred[0]
	if !needsRemoteCleanup(request) {
		res, e := m.MutateSubscription(ctx, request)
		if e == nil && store.Boolean(res["ok"]) && a.public != nil {
			a.public.InvalidateRemote()
		}
		return res, e
	}
	remotes, e := a.enabledRemotes()
	if e != nil {
		return nil, &subscriptionCleanupError{"Реестр нод недоступен. Изменение не выполнено.", false}
	}
	if len(remotes) == 0 {
		res, e := m.MutateSubscription(ctx, request)
		if e == nil && store.Boolean(res["ok"]) && a.public != nil {
			a.public.InvalidateRemote()
		}
		return res, e
	}
	guarded, ok := m.(SubscriptionMutationGuard)
	if !ok {
		return nil, &subscriptionCleanupError{"Атомарная очистка нод недоступна. Изменение не выполнено.", false}
	}
	var jobID string
	var result store.Document
	e = store.WithLock(a.cleanupPath()+".drain.lock", func() error {
		result, e = guarded.MutateSubscriptionGuarded(ctx, request, func(sub store.Document) error {
			var err error
			jobID, err = a.queuePlan(sub, request, remotes, deferred)
			if err != nil {
				return &subscriptionCleanupError{"Не удалось подготовить безопасную очистку нод. Изменение не выполнено.", false}
			}
			return nil
		})
		if e != nil || !store.Boolean(result["ok"]) {
			if jobID != "" {
				q, qe := a.queueRead()
				if qe == nil {
					for _, j := range q.Jobs {
						if j.ID == jobID {
							current, ce := a.subscriptionDigest(j.SubscriptionID)
							if ce == nil && current == j.Before {
								_ = a.queueRemove(jobID)
							}
							break
						}
					}
				}
			}
			if e == nil {
				e = errors.New("subscription mutation rejected")
			}
			return e
		}
		if a.public != nil {
			a.public.InvalidateRemote()
		}
		if jobID == "" {
			return nil
		}
		if e = a.queueReady(jobID); e != nil {
			return &subscriptionCleanupError{"Локальное изменение выполнено, состояние очистки нод не подтверждено.", true}
		}
		return nil
	})
	if e != nil {
		return result, e
	}
	if jobID == "" {
		return result, nil
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if e = a.drainFederationCleanup(cleanupCtx, jobID); e != nil {
		return result, &subscriptionCleanupError{"Локальное изменение выполнено, удалённые профили ещё не подтверждены как отозванные. Очистка ожидает повтора.", true}
	}
	if a.public != nil {
		a.public.InvalidateRemote()
	}
	return result, nil
}
func (a *App) replySubscriptionCleanup(q *httpcore.Request, e error) bool {
	var partial *subscriptionCleanupError
	if errors.As(e, &partial) {
		a.writeJSON(q, 503, store.Document{"ok": false, "message": partial.message, "local_applied": partial.localApplied, "remote_cleanup_complete": false})
		return true
	}
	return false
}
