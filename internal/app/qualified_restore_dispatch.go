package app

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/backup"
	"github.com/xCodeOn/Onyx-Panel/next/internal/engine"
	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/landing"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func restorePanelIdentity() (string, string, error) {
	b, _, exists, o, e := readSystemOwned("/", systemUnit)
	if e != nil || !exists || o.UID != 0 {
		return "", "", errors.New("trusted panel unit unavailable")
	}
	values := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		for _, key := range []string{"ONYX_DOMAIN", "ONYX_PANEL_PATH"} {
			prefix := "Environment=" + key + "="
			if strings.HasPrefix(line, prefix) {
				if _, ok := values[key]; ok {
					return "", "", errors.New("ambiguous panel service identity")
				}
				values[key] = strings.TrimPrefix(line, prefix)
			}
		}
	}
	if !healDomain.MatchString(values["ONYX_DOMAIN"]) || !panelPathPattern.MatchString(values["ONYX_PANEL_PATH"]) {
		return "", "", errors.New("invalid panel service identity")
	}
	return values["ONYX_DOMAIN"], values["ONYX_PANEL_PATH"], nil
}

// RunQualifiedRestoreJob is the signed helper's fixed-argument dispatcher.
// The helper verifies its running executable before calling this function,
// and both the independent runtime permit and exact supervised timer are
// required here. No host paths derive from the request or command arguments.
func RunQualifiedRestoreJob(ctx context.Context, permit *migrate.RuntimePermit) error {
	if e := qualificationAvailable(permit); e != nil {
		return e
	}
	domain, prefix, e := restorePanelIdentity()
	if e != nil {
		return e
	}
	version, digest, e := migrate.VerifyInstalledReleaseArtifact("bin/onyx-panel")
	if e != nil || !permit.Allows(version, digest) {
		return errors.New("qualified panel release unavailable")
	}
	scheduler := &ExternalRestoreScheduler{Root: "/", Domain: domain, Version: version, Permit: permit, WorkerReady: true, QualifiedReady: true}
	j, e := scheduler.load()
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	// No network/core composition for an unacknowledged or terminal job.
	if terminalRestore(j.Phase) || j.FlushedAtMS == 0 && scheduler.now().Unix() > j.Created+300 {
		lock, e := migrate.AcquireInstallerLock(ctx, "/", permit)
		if e != nil {
			return e
		}
		defer lock.Close()
		return scheduler.lock(func() error {
			actual, e := scheduler.load()
			if e != nil {
				return e
			}
			if actual.ID != j.ID {
				return errors.New("restore job identity changed")
			}
			if terminalRestore(actual.Phase) {
				return scheduler.clearMarker(actual.ID)
			}
			if actual.Phase != "pending" || actual.FlushedAtMS != 0 {
				return nil
			}
			actual.Phase = "failed"
			actual.Archive = nil
			actual.Runtime = nil
			actual.RuntimeHash = ""
			if e = scheduler.save(actual); e != nil {
				return e
			}
			return scheduler.clearMarker(actual.ID)
		})
	}
	if j.FlushedAtMS == 0 || j.Phase == "pending" && scheduler.now().UnixMilli() < j.FlushedAtMS+2000 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	global, e := migrate.AcquireInstallerLock(ctx, "/", permit)
	if e != nil {
		return e
	}
	defer global.Close()
	if e = scheduler.otherMaintenance(); e != nil {
		return e
	}
	actual, e := scheduler.load()
	if e != nil || actual.ID != j.ID || actual.Phase != j.Phase {
		return errors.New("restore job changed before preparation")
	}
	var meta QualifiedRuntimeMetadata
	if j.Phase == "pending" {
		meta, e = LoadQualifiedRuntimeMetadata(ctx, permit, domain)
	} else {
		// scheduler.load already verified the root-owned job and runtime hash.
		var snapshot qualifiedRestoreSnapshot
		if json.Unmarshal(j.Runtime, &snapshot) != nil || snapshot.Version != 1 || snapshot.ID != j.ID {
			return errors.New("invalid restore recovery metadata")
		}
		var prior []byte
		for _, a := range snapshot.Engine.Artifacts {
			if a.Path == host.XrayConfig {
				if prior != nil {
					return errors.New("ambiguous prior Xray restore snapshot")
				}
				prior = a.Data
			}
		}
		if len(prior) == 0 {
			return errors.New("prior Xray restore snapshot missing")
		}
		meta, e = LoadQualifiedRuntimeMetadataForRecovery(ctx, permit, domain, prior)
	}
	if e != nil {
		return e
	}
	xrayGID, e := qualifiedGroup("xray")
	if e != nil {
		return e
	}
	relayGID, e := qualifiedGroup("tproxy")
	if e != nil {
		return e
	}
	meta.Core.Ownership = host.OwnershipPolicy{
		host.XrayConfig: {UID: 0, GID: xrayGID, Mode: 0640}, host.TUICConfig: {UID: 0, GID: xrayGID, Mode: 0640}, host.RelayProfiles: {UID: 0, GID: relayGID, Mode: 0400},
	}
	meta.Core.VerifiedProtocols = []string{"vless", "hysteria", "awg20", "awg31", "tuic", "web", "mtproto"}
	meta.Core.Adblock, e = platform.NewQualifiedAdblockDeployment(permit, QualifiedProbeDirectory)
	if e != nil {
		return e
	}
	base := Config{Root: "/", Paths: store.LegacyPaths(), Prefix: prefix, Domain: domain, Version: version, Lifetime: ctx}
	resolver := func(ctx context.Context, h string) ([]net.IP, error) {
		return net.DefaultResolver.LookupIP(ctx, "ip", h)
	}
	network, e := PrepareQualifiedNetworkProviders(ctx, QualifiedNetworkProviderInput{Core: meta.Core, Base: base, XraySHA256: meta.Core.XrayCoreSHA256, MTProtoHost: meta.MTProtoHost, ProbeDir: QualifiedProbeDirectory, Resolver: resolver})
	if e != nil {
		return e
	}
	core := network.Core
	if e = VerifyRestoreJobSupervisor(ctx, "/", permit, core.Executor); e != nil {
		return e
	}
	manager, e := engine.NewQualified(core.Engine)
	if e != nil {
		return e
	}
	public := platform.LandingLoopbackVerifier{Domain: domain, Permit: permit}
	editor, e := landing.New(landing.Config{StateDir: base.Paths.StateDir, PublicDir: "/srv/tproxy-site", PublicGID: &relayGID, Activate: public.Activate, VerifyPublicHeaders: public.VerifyPublicHeaders})
	if e != nil {
		return e
	}
	dns, e := platform.NewQualifiedUnbound(QualifiedProbeDirectory, true, permit)
	if e != nil {
		return e
	}
	runtime := &QualifiedRestoreRuntime{DNS: dns, Landing: editor, PublicGID: relayGID, FailoverReady: true, DefenseReady: true, DefenseXray: protocols.XrayRenderConfig{TUICBridgePort: meta.Core.TUICBridgePort, TUICStatsAddress: "127.0.0.1:10086", APIAddress: "127.0.0.1:10085"}, DefensePorts: func(context.Context) ([]int, error) { tcp, _, e := platform.ReadPortInventory("/proc"); return tcp, e }, Root: "/", Prefix: prefix, Permit: permit, Services: core.Services, Probe: SystemMaintenanceProbe{Root: "/", Domain: domain, Version: version, BinarySHA256: digest, Permit: permit, Commands: core.Executor}, Manager: manager, Traffic: core.Traffic.Collect, installerLock: global}
	worker := ExternalRestoreWorker{Scheduler: scheduler, Runtime: runtime, Ownership: &backup.RestoreOwnership{XrayGID: xrayGID}}
	_, e = worker.RunPending(ctx)
	return e
}
