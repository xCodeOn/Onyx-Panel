package workers

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/backup"
	"github.com/xCodeOn/Onyx-Panel/next/internal/metrics"
	"github.com/xCodeOn/Onyx-Panel/next/internal/notify"
	"github.com/xCodeOn/Onyx-Panel/next/internal/openflux"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type ClientState struct {
	Subscriptions, Users []any
	Traffic              store.Document
}
type Clients interface {
	Snapshot(context.Context) (ClientState, error)
	SetEnabled(context.Context, string, bool) error
}
type OpenFlux interface {
	Profiles(context.Context) ([]store.Document, error)
	Apply(context.Context, string, store.Document) error
}
type Bell func(context.Context, string, string, string) error
type Dependencies struct {
	Paths          store.Paths
	Clients        Clients
	Metrics        *metrics.Sampler
	Backup         *backup.Scheduled
	Telegram       *notify.Client
	Bell           Bell
	OpenFlux       OpenFlux
	Fetch          openflux.Fetch
	CheckOpenFlux  func(context.Context, string, string) (openflux.Check, error)
	OpenFluxHealth string
	// HostJobs explicitly supplied by a privileged controller; nil means
	// unavailable, not healthy. WARP probe is optional, not a legacy worker.
	HostJobs map[string]Task
}
type WorkerSet struct{ Deps Dependencies }

func Native(d Dependencies) []Spec {
	w := WorkerSet{Deps: d}
	makeSpec := func(name string, init, interval, timeout time.Duration, t Task) Spec {
		return Spec{name, init, interval, timeout, t}
	}
	sec := time.Second
	min := time.Minute
	var expiry, notices, limits, traffic, alerts, backups, flux, sampler Task
	if d.Clients != nil {
		expiry = w.Expiry
		notices = w.ExpiryNotifications
		limits = w.Limits
		traffic = w.Traffic
	}
	if d.Metrics != nil {
		alerts = w.Alerts
		sampler = func(ctx context.Context, _ time.Time) error { return d.Metrics.CollectOnce(ctx) }
	}
	if d.Metrics == nil && d.HostJobs["cert_watch"] != nil {
		alerts = d.HostJobs["cert_watch"]
	}
	if d.Backup != nil {
		backups = func(ctx context.Context, now time.Time) error { _, e := d.Backup.Tick(ctx, now, false); return e }
	}
	if d.OpenFlux != nil && d.OpenFluxHealth != "" && (d.Fetch != nil || d.CheckOpenFlux != nil) {
		flux = w.OpenFluxTick
	}
	out := []Spec{
		makeSpec("heal_caddy_route", 0, 0, 2*min, d.HostJobs["heal_caddy_route"]),
		makeSpec("expiry_sweep", min, min, 45*sec, expiry),
		makeSpec("notifications_worker", 5*min, 5*min, 45*sec, notices),
		makeSpec("backup_worker", min, min, 15*min, backups), // minute checks avoid missing configured hour
		makeSpec("failover_worker", 90*sec, 90*sec, 75*sec, d.HostJobs["failover_worker"]),
		makeSpec("openflux_watchdog", 75*sec, 5*min, 4*min, flux),
		makeSpec("limits_worker", 2*min, min, 45*sec, limits),
		makeSpec("alerts_worker", 150*sec, min, 45*sec, alerts),
		makeSpec("traffic_sampler", 100*sec, 5*min, 45*sec, traffic),
		makeSpec("censor_worker", 3*min, 6*time.Hour, 5*min, d.HostJobs["censor_worker"]),
		makeSpec("defense_worker", 0, 30*sec, 25*sec, d.HostJobs["defense_worker"]),
		makeSpec("unbound_worker", 0, 5*min, 2*min, d.HostJobs["unbound_worker"]),
		makeSpec("adblock_worker", 5*min, time.Hour, 10*min, d.HostJobs["adblock_worker"]),
		makeSpec("metrics_sampler", 30*sec, 30*sec, 25*sec, sampler),
	}
	if t := d.HostJobs["traffic_collect"]; t != nil {
		out = append(out, makeSpec("traffic_collect", 10*sec, 30*sec, 25*sec, t))
	}
	if t := d.HostJobs["warp_check"]; t != nil {
		out = append(out, makeSpec("warp_check", 5*min, time.Hour, min, t))
	}
	return out
}
func (w WorkerSet) send(ctx context.Context, event, target, text string, now time.Time) (bool, error) {
	delivered := false
	var errs []error
	if w.Deps.Bell != nil {
		if e := w.Deps.Bell(ctx, event, target, text); e != nil {
			errs = append(errs, errors.New("bell failed"))
		} else {
			delivered = true
		}
	}
	if w.Deps.Telegram != nil {
		d, e := store.ReadOrEmpty(w.Deps.Paths.Data)
		if e != nil {
			return delivered, e
		}
		cfg := notify.Normalize(store.Object(d["telegram"]))
		ok, e := w.Deps.Telegram.Notify(ctx, cfg, event, text, now)
		delivered = delivered || ok
		if e != nil {
			errs = append(errs, errors.New("Telegram failed"))
		}
	}
	return delivered, errors.Join(errs...)
}
func (w WorkerSet) Traffic(ctx context.Context, now time.Time) error {
	s, e := w.Deps.Clients.Snapshot(ctx)
	if e != nil {
		return e
	}
	totals := metrics.ClientTotals(s.Traffic, s.Subscriptions, s.Users)
	return store.UpdateObject(w.Deps.Paths.TrafficHistory, func(d store.Document) error { metrics.AppendTrafficHistory(d, totals, now); return nil })
}
func (w WorkerSet) OpenFluxTick(ctx context.Context, now time.Time) error {
	profiles, e := w.Deps.OpenFlux.Profiles(ctx)
	if e != nil {
		return e
	}
	health, e := store.ReadOrEmpty(w.Deps.OpenFluxHealth)
	if e != nil {
		return e
	}
	checks := map[string]openflux.Check{}
	// Apply expirations before making any remote document checks; one slow
	// provider must not postpone revocation of another expired profile.
	pre := openflux.Watchdog(profiles, health, nil, now)
	var errs []error
	stale := map[string]bool{}
	applyOps := func(plan *openflux.Plan) error {
		for _, op := range plan.Operations {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			e := w.Deps.OpenFlux.Apply(ctx, op.ID, op.Config)
			if errors.Is(e, openflux.ErrProfileChanged) {
				stale[op.ID] = true
				delete(plan.Health, op.ID)
				errs = append(errs, e)
				continue
			}
			if e != nil {
				errs = append(errs, errors.New("OpenFlux operation failed"))
			}
			openflux.Reconcile(plan, op, e == nil, now)
		}
		return nil
	}
	if e = applyOps(&pre); e != nil {
		return errors.Join(append(errs, e)...)
	}
	eligible := []store.Document{}
	for _, p := range profiles {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if exp := store.Integer(p["expires_at"]); exp > 0 && now.Unix() > exp {
			continue
		}
		eligible = append(eligible, p)
		if !openflux.Enabled(p) || !store.Boolean(p["active"]) {
			continue
		}
		id := store.String(p["id"])
		if id == "" {
			id = "main"
		}
		if !openflux.ProfileID(id) {
			continue
		}
		var check openflux.Check
		var e error
		if w.Deps.CheckOpenFlux != nil {
			check, e = w.Deps.CheckOpenFlux(ctx, store.String(p["url"]), openflux.Transport(p))
		} else {
			check, e = openflux.CheckDocument(ctx, store.String(p["url"]), openflux.Transport(p), w.Deps.Fetch)
		}
		if e == nil {
			checks[id] = check
		}
	}
	plan := openflux.Watchdog(eligible, pre.Health, checks, now)
	plan.Events = append(pre.Events, plan.Events...)
	if e = applyOps(&plan); e != nil {
		return errors.Join(append(errs, e)...)
	}
	// A user may update the profile even when no operation was requested.
	// Filter stale events/health with a fresh authoritative local revision.
	if v, ok := w.Deps.OpenFlux.(interface {
		CurrentObservations(context.Context) (map[string]bool, error)
	}); ok {
		valid, e := v.CurrentObservations(ctx)
		if e != nil {
			return errors.Join(append(errs, e)...)
		}
		for id := range plan.Health {
			if !valid[id] {
				delete(plan.Health, id)
			}
		}
		events := plan.Events[:0]
		for _, event := range plan.Events {
			if valid[event.ID] && !stale[event.ID] {
				events = append(events, event)
			}
		}
		plan.Events = events
	} else {
		events := plan.Events[:0]
		for _, event := range plan.Events {
			if !stale[event.ID] {
				events = append(events, event)
			}
		}
		plan.Events = events
	}
	if e = store.AtomicJSON(w.Deps.OpenFluxHealth, plan.Health); e != nil {
		return e
	}
	for _, ev := range plan.Events {
		msg := ev.Message
		if msg == "" {
			msg = ev.Event
		}
		if _, e = w.send(ctx, "openflux", ev.ID, msg, now); e != nil {
			errs = append(errs, e)
		}
	}
	return errors.Join(errs...)
}
func (w WorkerSet) Alerts(ctx context.Context, now time.Time) error {
	// Certificate expiry is independent of thresholds and of metrics availability.
	var certErr error
	if cert := w.Deps.HostJobs["cert_watch"]; cert != nil {
		certErr = cert(ctx, now)
	}
	d, e := store.ReadOrEmpty(w.Deps.Paths.Metrics)
	if e != nil {
		return errors.Join(e, certErr)
	}
	latest := store.Object(d["latest"])
	if latest == nil {
		return errors.Join(errors.New("metrics sample unavailable"), certErr)
	}
	var plan metrics.AlertPlan
	e = store.UpdateObject(w.Deps.Paths.Data, func(state store.Document) error { plan = metrics.PlanAlerts(state, latest, now); return nil })
	if e != nil {
		return e
	}
	var errs []error
	for _, text := range append(plan.Fired, plan.Recovered...) {
		if _, e = w.send(ctx, "alerts", "server", text, now); e != nil {
			errs = append(errs, e)
		}
	}
	errs = append(errs, certErr)
	return errors.Join(errs...)
}
func (w WorkerSet) LimitFile() string {
	return filepath.Join(w.Deps.Paths.StateDir, "traffic-month.json")
}
