package app

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/backup"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/workers"
)

// NativeWorkers connects the application-owned state and validated controller
// interfaces to the background runner. Call once after recovery is complete;
// it never starts tasks on its own. Production-only effects remain explicit.
func (a *App) NativeWorkers(d workers.Dependencies) (*workers.Runner, error) {
	return a.nativeWorkers(d, true)
}

// Fixture composition demands an explicitly injected sampler. A default
// sampler reads the real host /proc, disk and systemd rather than a fixture.
func (a *App) nativeWorkers(d workers.Dependencies, allowDefaultMetrics bool) (*workers.Runner, error) {
	d.Paths = a.state
	if d.Bell == nil {
		d.Bell = a.NotificationBell()
	}
	if d.Metrics == nil && allowDefaultMetrics {
		d.Metrics = a.metrics
	}
	if d.Telegram == nil {
		d.Telegram = a.cfg.Telegram
	}
	if d.Clients == nil && a.cfg.Clients != nil {
		d.Clients = workerClients{a}
	}
	if d.Backup == nil && a.cfg.Root != "" {
		d.Backup = &backup.Scheduled{Root: a.cfg.Root, Domain: a.cfg.Domain, Version: a.cfg.Version, Cloud: a.cfg.Cloud, Telegram: a.cfg.Telegram}
	}
	if d.OpenFluxHealth == "" {
		d.OpenFluxHealth = filepath.Join(a.state.StateDir, "openflux-health.json")
	}
	specs := workers.Native(d)
	live := a.liveNodes()
	var liveTask workers.Task
	if live.Client != nil {
		liveTask = live.Refresh
	}
	specs = append(specs, workers.Spec{Name: "nodes_live", Initial: 0, Interval: 10 * time.Second, Timeout: 35 * time.Second, Run: liveTask})
	var cleanup workers.Task
	if a.cfg.RemoteCleanup != nil {
		cleanup = func(ctx context.Context, _ time.Time) error { return a.drainFederationCleanup(ctx, "") }
	}
	specs = append(specs, workers.Spec{Name: "federation_cleanup", Initial: time.Minute, Interval: time.Minute, Timeout: 45 * time.Second, Run: cleanup})
	for i := range specs {
		// Metrics and historical-only samplers do not alter coordinator
		// file candidates or host policy. Keep telemetry independent.
		if specs[i].Run == nil || specs[i].Name == "metrics_sampler" || specs[i].Name == "traffic_sampler" || specs[i].Name == "traffic_collect" || specs[i].Name == "nodes_live" {
			continue
		}
		task := specs[i].Run
		specs[i].Run = func(ctx context.Context, now time.Time) error {
			return a.runAdmittedWorker(ctx, now, task)
		}
	}
	runner, e := workers.New(specs)
	if e != nil {
		return nil, e
	}
	if n, ok := a.cfg.Network.(*FixtureNetwork); ok && n != nil && n.WorkerStop != nil {
		if e = runner.AddStopHook(n.WorkerStop); e != nil {
			return nil, e
		}
	}
	return runner, nil
}

type workerClients struct{ a *App }

func (w workerClients) Snapshot(ctx context.Context) (workers.ClientState, error) {
	if e := ctx.Err(); e != nil {
		return workers.ClientState{}, e
	}
	r, e := store.ReadObject(w.a.state.Users)
	if e != nil {
		return workers.ClientState{}, e
	}
	traffic, e := store.ReadOrEmpty(w.a.state.Traffic)
	if e != nil {
		return workers.ClientState{}, e
	}
	return workers.ClientState{Users: store.Array(r["users"]), Subscriptions: store.Array(r["subscriptions"]), Traffic: traffic}, nil
}
func (w workerClients) SetEnabled(ctx context.Context, id string, on bool) error {
	if pendingSystem, pendingHost := w.a.pendingRuntime(); pendingSystem || pendingHost {
		return errRuntimePending
	}
	if w.a.cfg.Clients == nil {
		return errors.New("client controller unavailable")
	}
	r, e := store.ReadObject(w.a.state.Users)
	if e != nil {
		return e
	}
	for _, v := range store.Array(r["subscriptions"]) {
		if store.String(store.Object(v)["id"]) == id {
			m, ok := w.a.cfg.Clients.(SubscriptionEditor)
			if !ok {
				return errors.New("subscription controller unavailable")
			}
			_, e = w.a.mutateSubscriptionWithRemote(ctx, m, store.Document{"operation": "set-enabled", "id": id, "enabled": on}, !on)
			return e
		}
	}
	for _, v := range store.Array(r["users"]) {
		if store.String(store.Object(v)["id"]) == id {
			return w.a.cfg.Clients.Toggle(ctx, id, on)
		}
	}
	return fmt.Errorf("client no longer exists")
}
