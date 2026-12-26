// Fixed source-level wiring for independently qualified Linux installations.
// ProductionAllowed is deliberately closed in the current source candidate.
package app

import (
	"context"
	"errors"
	"net"
	"os/user"
	"strconv"

	"github.com/xCodeOn/Onyx-Panel/next/internal/backup"
	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/landing"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/notify"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/securitypolicy"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/workers"
)

func qualifiedGroup(name string) (int, error) {
	g, e := user.LookupGroup(name)
	if e != nil {
		return 0, errors.New("required installer service group unavailable")
	}
	n, e := strconv.ParseUint(g.Gid, 10, 31)
	if e != nil || n == 0 {
		return 0, errors.New("invalid installer service group")
	}
	return int(n), nil
}

// BuildQualifiedApplication is invoked only by signed panel startup after its
// external supervisor selects a runtime-allowed phase. It will not recover a
// pending external restore journal in-process.
func BuildQualifiedApplication(ctx context.Context, base Config, permit *migrate.RuntimePermit, releaseID, binaryDigest string) (*NativeFixture, error) {
	if e := qualificationAvailable(permit); e != nil {
		return nil, e
	}
	if base.Root != "/" || base.Paths != store.LegacyPaths() || base.Lifetime == nil ||
		!permit.Allows(base.Version, binaryDigest) || !releaseDigest(releaseID) {
		return nil, errors.New("qualified panel startup identity mismatch")
	}
	meta, e := LoadQualifiedRuntimeMetadata(ctx, permit, base.Domain)
	if e != nil {
		return nil, e
	}
	xrayGID, e := qualifiedGroup("xray")
	if e != nil {
		return nil, e
	}
	relayGID, e := qualifiedGroup("tproxy")
	if e != nil {
		return nil, e
	}
	caddyGID, e := qualifiedGroup("caddy")
	if e != nil {
		return nil, e
	}
	fluxGID, e := qualifiedGroup("onyx-openflux")
	if e != nil {
		return nil, e
	}
	meta.Core.Ownership = host.OwnershipPolicy{
		host.XrayConfig:    {UID: 0, GID: xrayGID, Mode: 0640},
		host.TUICConfig:    {UID: 0, GID: xrayGID, Mode: 0640},
		host.RelayProfiles: {UID: 0, GID: relayGID, Mode: 0400},
	}
	// The receipt's protocols-and-live-connections gate is deliberately hard
	// closed until these seven actual runtime protocols independently pass.
	meta.Core.VerifiedProtocols = []string{"vless", "hysteria", "awg20", "awg31", "tuic", "web", "mtproto"}
	adblock, e := platform.NewQualifiedAdblockDeployment(permit, QualifiedProbeDirectory)
	if e != nil {
		return nil, e
	}
	meta.Core.Adblock = adblock
	resolver := func(ctx context.Context, h string) ([]net.IP, error) {
		return net.DefaultResolver.LookupIP(ctx, "ip", h)
	}
	network, e := PrepareQualifiedNetworkProviders(ctx, QualifiedNetworkProviderInput{
		Core: meta.Core, Base: base, XraySHA256: meta.Core.XrayCoreSHA256, MTProtoHost: meta.MTProtoHost, ProbeDir: QualifiedProbeDirectory, Resolver: resolver,
		// Native workers probe only the configured own domain (or curated
		// public destinations). Registration is only a deliberate API action.
		AllowWARPRegistration: true, AllowExternalProbe: true,
	})
	if e != nil {
		return nil, e
	}
	core := network.Core
	base = network.Base
	if e = VerifySystemJobSupervisor(ctx, "/", permit, core.Executor); e != nil {
		return nil, e
	}
	if e = VerifyRestoreJobSupervisor(ctx, "/", permit, core.Executor); e != nil {
		return nil, e
	}
	update, e := PrepareQualifiedUpdateControllers(ctx, QualifiedUpdateControllerInput{Permit: permit, Domain: base.Domain, Prefix: base.Prefix, Services: core.Services})
	if e != nil {
		return nil, e
	}
	if update.Identity.ID != releaseID || update.Identity.Version != base.Version || update.Identity.BinarySHA256 != binaryDigest {
		return nil, errors.New("qualified controller release mismatch")
	}
	base.Updates = update.Updates
	base.Components = update.Components
	base.Cloud = backup.NewCloud(backup.CloudConfigPath)
	base.Telegram = notify.NewClient()
	base.TrustedLoopbackProxy = true
	public := platform.LandingLoopbackVerifier{Domain: base.Domain, Permit: permit}
	base.Landing, e = landing.New(landing.Config{StateDir: base.Paths.StateDir, PublicDir: "/srv/tproxy-site", PublicGID: &relayGID, Activate: public.Activate, VerifyPublicHeaders: public.VerifyPublicHeaders})
	if e != nil {
		return nil, e
	}
	if e = base.Landing.Recover(ctx); e != nil {
		return nil, e
	}
	if !validCoreDigest(meta.OpenFluxSHA256) {
		return nil, errors.New("qualified OpenFlux core required")
	}
	base.OpenFluxProvider = NewNativeOpenFluxProvider("/etc/onyx-panel/openflux")
	unbound, e := platform.NewQualifiedUnbound(QualifiedProbeDirectory, true, permit)
	if e != nil {
		return nil, e
	}
	inventory, e := core.Engine.Inventory(ctx)
	if e != nil {
		return nil, e
	}
	data, e := store.ReadObject(base.Paths.Data)
	if e != nil {
		return nil, e
	}
	port := int(store.Integer(store.Object(data["defense"])["port"]))
	port = securitypolicy.NormalizeDefense(securitypolicy.DefenseState{Port: port}).Port
	targets := []workers.CensorTarget{{Host: base.Domain, Port: 443, SNI: base.Domain, Label: "Домен (TLS)"}}
	reality, e := store.ReadOrEmpty(host.Reality)
	if e != nil {
		return nil, e
	}
	if store.Boolean(reality["enabled"]) {
		p := int(store.Integer(reality["port"]))
		if p > 0 && p != 443 {
			targets = append(targets, workers.CensorTarget{Host: base.Domain, Port: p, Label: "Reality"})
		}
	}
	systemOwnership := TrustedFilePolicy{
		systemCaddy:       {UID: 0, GID: caddyGID, Mode: 0640},
		systemUnit:        {UID: 0, GID: 0, Mode: 0644},
		systemAdblockConf: {UID: 0, GID: 0, Mode: 0644},
	}
	// Profile credentials use the installer-provisioned 0750 root:group
	// subtree; individual existing owner/mode is retained transactionally.
	fluxRuntime := &OpenFluxServiceRuntime{Root: "/", Permit: permit, Services: core.Services, CoreSHA256: meta.OpenFluxSHA256, CoreDigest: func() (string, error) { return ReadQualifiedOpenFluxDigest(permit, meta.OpenFluxSHA256) }}
	rest := &ExternalRestoreScheduler{Root: "/", Domain: base.Domain, Version: base.Version, Permit: permit, Clock: base.Clock, WorkerReady: true, QualifiedReady: true}
	bundle, e := ComposeQualifiedRuntime(ctx, FixtureComposition{
		Base: base, Engine: core.Engine, Firewall: inventory, NetworkProbe: network.NetworkProbe, NodeClient: network.NodeClient, Resolver: unbound,
		SystemFactory: func(n *FixtureNetwork) (FixtureSystemRuntime, error) {
			return &SystemRuntimeMux{DNS: DNSSystemRuntime{Resolver: unbound, ReconfigureXrayDNS: n.ReconfigureDNSLocked, ApplySecurityPolicy: n.ReconfigureSecurityLocked, ResolveSecurityPolicy: n.ResolveSecurityLocked}, Services: core.Services, PanelProbe: platform.LoopbackPanelProbe{Domain: base.Domain, AllowHost: true}}, nil
		},
		ManualFirewall: &platform.ManualFirewallAdapter{Root: "/", Commands: core.Executor}, Blocklist: platform.OISDBlocklistSource{},
		SystemJobWorkerReady: true, PanelMaintenanceReady: true, SystemOwnership: systemOwnership,
		FluxRuntime: fluxRuntime, FluxServiceGroup: func(context.Context) (int, error) { return fluxGID, nil }, RestoreScheduler: rest,
		WorkerFactory: QualifiedWorkerFactory(QualifiedWorkerOptions{Permit: permit, Commands: core.Executor, Certificate: workers.PEMCertificateSource{Path: meta.Core.Certificate}, Resolver: unbound, DecoyAddress: "0.0.0.0", DecoyPort: port, CensorTargets: targets}),
	})
	if e != nil {
		return nil, e
	}
	if e = VerifyQualifiedServiceReadiness(ctx, permit, core, bundle, unbound); e != nil {
		return nil, e
	}
	return bundle, nil
}
