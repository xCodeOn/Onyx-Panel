// Native fixture composition. Every side-effect dependency is explicit and
// must implement the actual runtime contracts; no synthetic success adapter is
// constructed here. Live installations remain gated outside this constructor.
package app

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/xCodeOn/Onyx-Panel/next/internal/backup"
	"github.com/xCodeOn/Onyx-Panel/next/internal/engine"
	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/workers"
)

type FixtureComposition struct {
	Base                  Config
	Engine                engine.Config
	Firewall              protocols.DeploymentState
	NetworkProbe          NetworkProber
	SystemRuntime         FixtureSystemRuntime
	SystemFactory         func(*FixtureNetwork) (FixtureSystemRuntime, error)
	ManualFirewall        FixtureManualFirewall
	Blocklist             FixtureBlocklistSource
	SystemJobWorkerReady  bool
	PanelMaintenanceReady bool
	SystemOwnership       TrustedFilePolicy
	FluxOwnership         TrustedFilePolicy
	FluxRuntime           FixtureFluxRuntime
	RestoreSupervisor     RestoreSupervisor
	RestoreScheduler      *ExternalRestoreScheduler
	RestoreOwnership      *backup.RestoreOwnership
	NodeClient            *nodes.Client
	WorkerDependencies    workers.Dependencies
	Resolver              workers.DNSResolver
	FailoverNotify        func(context.Context, workers.FailoverNotification) error
	WorkerFactory         func(*App) (map[string]workers.Task, error)
	FluxServiceGroup      FluxServiceGroup
}
type NativeFixture struct {
	App      *App
	Workers  *workers.Runner
	Clients  *engine.FixtureManager
	Network  *FixtureNetwork
	System   *FixtureSystem
	OpenFlux *FixtureOpenFlux
}

// ComposeNativeFixture recovers journaled controllers before exposing routes,
// binds the same registry/state across all HTTP and worker paths, and builds
// the runner but never starts it. No private root is created implicitly.
func ComposeNativeFixture(ctx context.Context, o FixtureComposition) (*NativeFixture, error) {
	if o.Engine.Permit != nil {
		return nil, errors.New("fixture cannot use production permit")
	}
	return composeNative(ctx, o, false)
}

// ComposeQualifiedRuntime is the future real-root wiring. With the present
// release gate, no permit can authorize it and no host state is accessed.
func ComposeQualifiedRuntime(ctx context.Context, o FixtureComposition) (*NativeFixture, error) {
	if o.Engine.Root != "/" {
		return nil, errors.New("qualified runtime requires exact live root")
	}
	if e := runtimeAuthorityAvailable(o.Engine.Permit); e != nil {
		return nil, e
	}
	return composeNative(ctx, o, true)
}

// A live application must use the dedicated externally supervised restore
// scheduler, not a synchronous controller passed through Base.Restore.
func qualifiedCompositionPrerequisites(o FixtureComposition) error {
	if o.Engine.Permit != nil && o.Engine.Permit.OperatorTrial() {
		if !o.Base.OperatorTrial || o.RestoreScheduler != nil || o.RestoreSupervisor != nil || o.Base.Restore != nil || o.Base.Components != nil || o.SystemJobWorkerReady || o.PanelMaintenanceReady {
			return errors.New("operator trial independent maintenance capability rejected")
		}
	} else if o.Base.OperatorTrial || o.RestoreScheduler == nil || o.RestoreSupervisor != nil || !o.RestoreScheduler.WorkerReady || !o.RestoreScheduler.QualifiedReady {
		return errors.New("qualified external restore scheduler required")
	}
	if (o.SystemRuntime == nil && o.SystemFactory == nil) || o.FluxRuntime == nil || o.NetworkProbe == nil || o.NodeClient == nil {
		return errors.New("complete production runtime controllers required")
	}
	return nil
}
func composeNative(ctx context.Context, o FixtureComposition, live bool) (*NativeFixture, error) {
	root := o.Engine.Root
	if e := runtimeControllerRoot(root, o.Engine.Permit); e != nil {
		return nil, e
	}
	if live {
		if err := qualifiedCompositionPrerequisites(o); err != nil {
			return nil, err
		}
	}

	if o.Engine.DeploymentRunner == nil || o.Engine.Inventory == nil {
		return nil, errors.New("typed deployment runtime and inventory are required")
	}
	base := o.Base
	if base.Root != "" && base.Root != root {
		return nil, errors.New("application root differs from controller root")
	}
	base.Root = root
	base.Paths = store.Under(root)
	if base.Lifetime == nil {
		return nil, errors.New("explicit service lifetime required")
	}
	if o.RestoreScheduler != nil {
		if o.RestoreSupervisor != nil {
			return nil, errors.New("ambiguous restore composition")
		}
		scheduler := o.RestoreScheduler
		if scheduler.Root != root || scheduler.Domain != base.Domain || scheduler.Version != base.Version || scheduler.Permit != o.Engine.Permit {
			return nil, errors.New("restore scheduler identity differs from composition")
		}
		// Check before constructing/recovering any mutable controller.
		if err := scheduler.check(); err != nil {
			return nil, err
		}
	}
	if pin, ok := o.NetworkProbe.(NetworkRuntimePinner); ok {
		o.Engine.PinRuntime = func(ctx context.Context, c protocols.XrayRenderConfig, u []protocols.Object) (protocols.XrayRenderConfig, error) {
			state := NetworkState{Routing: c.Routing, Reality: c.Reality, Warp: c.Warp, Bypass: c.Bypass, Cascades: c.Cascades, Users: u, Unbound: c.Unbound}
			p, err := pin.PinNetworkRuntime(ctx, state)
			if err != nil {
				return c, err
			}
			c.Warp = p.Warp
			c.Cascades = p.Cascades
			return c, nil
		}
	}
	var client *engine.FixtureManager
	var e error
	if live {
		client, e = engine.NewQualified(o.Engine)
	} else {
		client, e = engine.NewFixture(o.Engine)
	}
	if e != nil {
		return nil, e
	}
	x := protocols.XrayRenderConfig{Path: o.Engine.Path, CertFile: o.Engine.CertFile, KeyFile: o.Engine.KeyFile, APIAddress: o.Engine.APIAddress, TLSReady: o.Engine.TLSReady, Unbound: o.Engine.Unbound}
	if o.Engine.TUICCoreVersion != "" {
		if e = protocols.VerifyTUICStatsBuild(o.Engine.TUICCoreVersion); e != nil {
			return nil, e
		}
		if o.Engine.TUICStatsAddress == "" {
			return nil, errors.New("TUIC stats address required")
		}
		x.TUICManagedExternally = true
		x.TUICStatsAddress = o.Engine.TUICStatsAddress
		x.TUICBridgeKey = append([]byte(nil), o.Engine.TUICBridgeKey...)
		x.TUICBridgePort = o.Engine.TUICBridgePort
		if o.Engine.TUICBridgeOccupied != nil {
			x.TUICBridgeOccupied = append([]int{}, o.Engine.TUICBridgeOccupied...)
		}
	}
	network := &FixtureNetwork{Root: root, Runtime: o.Engine.DeploymentRunner, Xray: x, Firewall: o.Firewall, Prober: o.NetworkProbe, Permit: o.Engine.Permit, Ownership: o.Engine.Ownership}
	base.Clients = client
	base.Claim = client
	base.Network = network
	if base.Links == nil {
		base.Links = NativeLinks{Paths: base.Paths, Domain: base.Domain, Clock: base.Clock}
	}
	reg := nodes.NewRegistry(filepath.Join(base.Paths.StateDir, "nodes.json"), o.NodeClient)
	base.NodeActions = &NodeActions{Registry: reg, Federation: client, Routing: network, PortProfiles: client}
	if o.NodeClient != nil {
		remote := engine.RemoteFederation{Registry: reg, UsersPath: base.Paths.Users, Domain: base.Domain}
		base.RemoteLinks = remote.Links
		base.RemoteCleanup = remote.Cleanup
	}
	out := &NativeFixture{Clients: client, Network: network}
	if o.SystemFactory != nil {
		o.SystemRuntime, e = o.SystemFactory(network)
		if e != nil {
			return nil, e
		}
	}
	if o.SystemRuntime != nil {
		system := &FixtureSystem{Root: root, Prefix: base.Prefix, Runtime: o.SystemRuntime, Firewall: o.ManualFirewall, Blocklist: o.Blocklist, Clock: base.Clock, JobWorkerReady: o.SystemJobWorkerReady, PanelMaintenanceReady: o.PanelMaintenanceReady, Permit: o.Engine.Permit, Ownership: o.SystemOwnership}
		if e = system.RecoverSystem(ctx); e != nil {
			return nil, e
		}
		base.System = system
		out.System = system
	}
	if o.FluxRuntime != nil {
		flux := &FixtureOpenFlux{Root: root, Runtime: o.FluxRuntime, Permit: o.Engine.Permit, Ownership: o.FluxOwnership, ServiceGroup: o.FluxServiceGroup}
		if e = flux.Recover(ctx); e != nil {
			return nil, e
		}
		base.OpenFlux = flux
		out.OpenFlux = flux
	}
	if o.RestoreScheduler != nil {
		// External job recovery belongs only to independent worker. Candidate
		// panel startup must not recover or remove its journal in-process.
		base.Restore = o.RestoreScheduler
	} else if o.RestoreSupervisor != nil {
		rest := &NativeFixtureRestore{Root: root, Domain: base.Domain, Version: base.Version, Supervisor: o.RestoreSupervisor, Clock: base.Clock, Permit: o.Engine.Permit, Ownership: o.RestoreOwnership}
		if e = rest.Recover(ctx); e != nil {
			return nil, e
		}
		base.Restore = rest
	}
	a, e := New(base)
	if e != nil {
		return nil, e
	}
	out.App = a
	deps := o.WorkerDependencies
	if deps.HostJobs == nil {
		deps.HostJobs = map[string]workers.Task{}
	} else {
		cp := map[string]workers.Task{}
		for k, v := range deps.HostJobs {
			cp[k] = v
		}
		deps.HostJobs = cp
	}
	if o.Resolver != nil && base.System != nil {
		for k, v := range a.NativeDNSHostJobs(o.Resolver) {
			deps.HostJobs[k] = v
		}
	}
	if o.NetworkProbe != nil {
		if job := a.FailoverJob(o.FailoverNotify); job != nil {
			deps.HostJobs["failover_worker"] = job
			network.FailoverReady = true
		}
	}
	if out.OpenFlux != nil {
		if act, ok := o.FluxRuntime.(OpenFluxActiveProbe); ok {
			if checker, ok := base.OpenFluxProvider.(OpenFluxDocumentChecker); ok {
				deps.OpenFlux = &openFluxWorker{controller: out.OpenFlux, active: act}
				deps.CheckOpenFlux = checker.CheckDocument
			}
		}
	}
	if o.WorkerFactory != nil {
		jobs, err := o.WorkerFactory(a)
		if err != nil {
			return nil, err
		}
		for k, v := range jobs {
			if v == nil {
				return nil, errors.New("qualified worker factory returned empty job")
			}
			deps.HostJobs[k] = v
		}
	}
	out.Workers, e = a.nativeWorkers(deps, live)
	if e != nil {
		return nil, e
	}
	return out, nil
}
