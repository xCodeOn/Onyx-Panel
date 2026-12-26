package app

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/notify"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/workers"
)

// QualifiedWorkerOptions describes approved host inputs only. No configuration
// values from HTTP requests can select a new bind endpoint or probe target.
// Commands is the same concrete, permit-checked executor as deployment.
type QualifiedWorkerOptions struct {
	Permit        *migrate.RuntimePermit
	Commands      platform.LinuxExecutor
	Certificate   workers.CertificateExpiry
	Resolver      workers.DNSResolver
	DecoyAddress  string
	DecoyPort     int
	CensorTargets []workers.CensorTarget
}

// QualifiedWorkerFactory is a source-level future composition hook. Constructing
// it does no IO. Calling it while the hard production gate is closed returns
// before inspecting any App state, starting listeners, running commands, or
// contacting external services. It never starts workers; the owner starts the
// runner only after all recovery and startup qualifications pass.
func QualifiedWorkerFactory(o QualifiedWorkerOptions) func(*App) (map[string]workers.Task, error) {
	// Freeze the approved slice: later caller mutations cannot change destinations.
	o.CensorTargets = append([]workers.CensorTarget(nil), o.CensorTargets...)
	return func(a *App) (map[string]workers.Task, error) {
		if _, ok := o.Permit.ReceiptIdentity(); !ok {
			return nil, migrate.ErrProductionLocked
		}
		if a == nil || a.cfg.Root != "/" || a.cfg.Paths != store.LegacyPaths() || a.cfg.Lifetime == nil || a.cfg.Lifetime.Err() != nil {
			return nil, errors.New("qualified background runtime identity mismatch")
		}
		network, ok := a.cfg.Network.(*FixtureNetwork)
		if !ok || network == nil || network.Permit != o.Permit || network.Root != "/" || network.Prober == nil {
			return nil, errors.New("qualified network runtime not bound")
		}
		if o.Commands.Root != "/" || !o.Commands.AllowHost || o.Commands.Permit != o.Permit || !workerEffectPresent(o.Certificate) || !workerEffectPresent(o.Resolver) {
			return nil, errors.New("qualified worker effects incomplete")
		}
		// Reject options before any further check touches real host directories.
		if e := approvedBackgroundEndpoints(a.cfg.Domain, o.DecoyAddress, o.DecoyPort, o.CensorTargets); e != nil {
			return nil, e
		}
		if e := controllerRoot("/", o.Permit); e != nil {
			return nil, e
		}
		// Recheck the preserved legacy value after qualification. No guessing
		// or relocation: startup-derived port must still match persisted state.
		data, e := store.ReadObject(a.state.Data)
		if e != nil {
			return nil, e
		}
		if configuredDefensePort(data) != o.DecoyPort {
			return nil, errors.New("qualified decoy port differs from legacy state")
		}
		var probe qualifiedNetworkProbe
		switch p := network.Prober.(type) {
		case qualifiedNetworkProbe:
			probe = p
		case *qualifiedNetworkProbe:
			if p == nil {
				return nil, errors.New("qualified network probe missing")
			}
			probe = *p
		default:
			return nil, errors.New("qualified own-domain censor transport unavailable")
		}
		if probe.Permit != o.Permit || !probe.Native.AllowExternalProbe || !workerEffectPresent(probe.Native.Tunnel) || !strings.EqualFold(probe.Native.OwnDomain, a.cfg.Domain) {
			return nil, errors.New("qualified external probe capability not approved")
		}
		allow := func() bool {
			_, ok := o.Permit.ReceiptIdentity()
			return ok && a.cfg.Lifetime.Err() == nil
		}
		listener := &workers.SocketListener{Address: o.DecoyAddress, Port: o.DecoyPort, SequencePath: filepath.Join(a.state.StateDir, "defense-sequence.json"), Authorize: func() bool { return allow() && !defensePortReserved(o.DecoyPort) }, ValidateBind: network.validateDefenseListener}
		perimeter := workers.PerimeterAdapter{Listener: listener, Bans: &platform.OwnedBanController{Root: "/", Commands: o.Commands}}
		collector := platform.TrafficCollector{Paths: a.state, Clock: a.cfg.Clock, Commands: o.Commands, TUICStatsAddress: network.Xray.TUICStatsAddress}
		jobs, e := a.assembleBackgroundJobs(backgroundEffects{Allow: allow, Perimeter: perimeter, Censor: probe, Targets: o.CensorTargets, Certificate: o.Certificate, Resolver: o.Resolver, Traffic: collector.Collect})
		if e != nil {
			return nil, e
		}
		// Do not publish a superficially bound production worker set when an effect
		// is absent, even if a separate caller would otherwise supply a no-op.
		for _, name := range []string{"heal_caddy_route", "cert_watch", "unbound_worker", "adblock_worker", "defense_worker", "censor_worker", "failover_worker", "traffic_collect"} {
			if jobs[name] == nil {
				return nil, fmt.Errorf("required qualified worker missing: %s", name)
			}
		}
		// Service lifetime owns listener, not each 30-second worker context.
		context.AfterFunc(a.cfg.Lifetime, func() { _ = listener.Close() })
		// A legacy 8081 setting is preserved, rather than silently moved.
		// Its existing toggle can be disabled, while enabling is rejected by
		// checkDefenseTransition until an approved nonconflicting port exists.
		network.DefensePort = o.DecoyPort
		network.WorkerStop = func() { _ = listener.Close() }
		return jobs, nil
	}
}

// A typed nil pointer inside an interface is not a bound capability.
func workerEffectPresent(v any) bool {
	if v == nil {
		return false
	}
	switch x := reflect.ValueOf(v); x.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return !x.IsNil()
	default:
		return true
	}
}

func approvedBackgroundEndpoints(domain, address string, port int, targets []workers.CensorTarget) error {
	ip, e := netip.ParseAddr(address)
	if e != nil || ip.Zone() != "" || ip.IsMulticast() || (defensePortReserved(port) && port != 8081) {
		return errors.New("explicit valid perimeter address and port required")
	}
	if domain == "" || len(targets) == 0 || len(targets) > 16 {
		return errors.New("approved own-domain probes required")
	}
	seen := map[int]map[bool]bool{}
	for _, t := range targets {
		if !strings.EqualFold(t.Host, domain) || t.Port < 1 || t.Port > 65535 || t.Port == port || (t.SNI != "" && !strings.EqualFold(t.SNI, domain)) || len(t.Label) > 160 || strings.ContainsAny(t.Label, "\r\n\x00") {
			return errors.New("unapproved background probe endpoint")
		}
		if seen[t.Port] == nil {
			seen[t.Port] = map[bool]bool{}
		}
		tls := t.SNI != ""
		if seen[t.Port][tls] {
			return errors.New("duplicate background probe")
		}
		seen[t.Port][tls] = true
	}
	return nil
}

type backgroundEffects struct {
	Allow       func() bool
	Perimeter   workers.PerimeterController
	Censor      workers.CensorProbe
	Targets     []workers.CensorTarget
	Certificate workers.CertificateExpiry
	Resolver    workers.DNSResolver
	Traffic     func(context.Context) error
}

// assembleBackgroundJobs has explicit injected effect seams for fixture tests.
// Production callers can reach it only via QualifiedWorkerFactory.
func (a *App) assembleBackgroundJobs(o backgroundEffects) (map[string]workers.Task, error) {
	if o.Allow == nil || !o.Allow() {
		return nil, errors.New("background runtime not authorized")
	}
	if a == nil {
		return nil, errors.New("background app missing")
	}
	bell := a.NotificationBell()
	send := func(ctx context.Context, event, target, msg string) error {
		if !o.Allow() {
			return errors.New("background notification authorization expired")
		}
		var errs []error
		if e := bell(ctx, event, target, msg); e != nil {
			errs = append(errs, errors.New("panel bell persistence failed"))
		}
		if a.cfg.Telegram != nil {
			d, e := store.ReadObject(a.state.Data)
			if e != nil {
				errs = append(errs, e)
			} else {
				if _, e = a.cfg.Telegram.Notify(ctx, notify.Normalize(store.Object(d["telegram"])), event, msg, a.now()); e != nil {
					errs = append(errs, errors.New("Telegram notification failed"))
				}
			}
		}
		return errors.Join(errs...)
	}
	jobs := a.NativeCaddyHostJobs(o.Certificate, workers.Dependencies{Bell: bell, Telegram: a.cfg.Telegram})
	for k, v := range a.NativeDNSHostJobs(o.Resolver) {
		jobs[k] = v
	}
	if o.Perimeter != nil {
		jobs["defense_worker"] = (&workers.DefenseWorkflow{Paths: a.state, Controller: o.Perimeter, Notify: send}).Job()
	}
	if o.Censor != nil && len(o.Targets) > 0 {
		jobs["censor_worker"] = (&workers.CensorWorkflow{Paths: a.state, Approved: append([]workers.CensorTarget(nil), o.Targets...), Probe: o.Censor, Notify: func(ctx context.Context, msg string) error { return send(ctx, "censorship", "endpoints", msg) }}).Job()
	}
	if job := a.FailoverJob(func(ctx context.Context, r workers.FailoverNotification) error {
		return send(ctx, "cascades", r.DisabledID+":"+r.EnabledID, "Подтверждено переключение на резервный каскад.")
	}); job != nil {
		jobs["failover_worker"] = job
	}
	if o.Traffic != nil {
		jobs["traffic_collect"] = func(ctx context.Context, _ time.Time) error { return o.Traffic(ctx) }
	}
	// Revalidate the gate at every task entry (including injected fixture tasks).
	for k, job := range jobs {
		if job == nil {
			delete(jobs, k)
			continue
		}
		current := job
		jobs[k] = func(ctx context.Context, now time.Time) error {
			if !o.Allow() {
				return errors.New("background runtime authorization expired")
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return current(ctx, now)
		}
	}
	return jobs, nil
}
