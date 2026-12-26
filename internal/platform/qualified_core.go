package platform

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/engine"
	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// QualifiedCore is the actual typed native core composition for a future
// independently qualified live installation. The public constructor rejects
// before any host access with the present release gate. It accepts only the
// installer-owned configuration/qualification metadata, not request data.
type QualifiedCoreInput struct {
	Permit                                *migrate.RuntimePermit
	XrayPath, Certificate, CertificateKey string
	TLSReady, Unbound                     bool
	TUICCoreSHA256, TUICVersion           string
	XrayCoreSHA256                        string
	XrayDigest                            func() (string, error)
	TUICBridgeKey                         []byte
	TUICBridgePort                        int
	TUICBridgeOccupied                    []int
	Ownership                             host.OwnershipPolicy
	VerifiedProtocols                     []string
	PinRuntime                            func(context.Context, protocols.XrayRenderConfig, []protocols.Object) (protocols.XrayRenderConfig, error)
	Adblock                               Adapter
}
type QualifiedCore struct {
	Executor   LinuxExecutor
	Deployment *Runner
	Services   ServiceJobs
	Traffic    TrafficCollector
	Engine     engine.Config
}

func PrepareQualifiedCore(i QualifiedCoreInput) (*QualifiedCore, error) {
	if _, ok := i.Permit.ReceiptIdentity(); !ok {
		return nil, errors.New("production core composition qualification unavailable")
	}
	if os.Geteuid() != 0 || i.PinRuntime == nil || len(i.TUICBridgeKey) != 32 || !protocols.TUICBridgeReserved(i.TUICBridgePort) || i.TUICBridgeOccupied == nil || i.Adblock == nil {
		return nil, errors.New("complete trusted core configuration required")
	}
	if e := protocols.VerifyTUICStatsBuild(i.TUICVersion); e != nil {
		return nil, e
	}
	if i.Certificate != "/etc/onyx-panel-xray/tls/domain.crt" || i.CertificateKey != "/etc/onyx-panel-xray/tls/domain.key" {
		return nil, errors.New("unexpected certificate paths")
	}
	xray, err := openVerifiedXrayCore(i.XrayCoreSHA256)
	if err != nil {
		return nil, err
	}
	xray.Close()
	e := LinuxExecutor{Root: "/", AllowHost: true, TUICCoreSHA256: i.TUICCoreSHA256, XrayCoreSHA256: i.XrayCoreSHA256, XrayDigest: i.XrayDigest, Permit: i.Permit}
	paths := store.Under("/")
	traffic := TrafficCollector{Commands: e, Paths: paths, TUICStatsAddress: "127.0.0.1:10086"}
	counter := func(ctx context.Context, _ []string) error { return traffic.Collect(ctx) }
	services := ServiceJobs{Root: "/", Commands: e, TUICCoreSHA256: i.TUICCoreSHA256, BeforeCounterReset: counter}
	runner := &Runner{Root: "/", Commands: e, Firewall: &OwnedFirewallAdapter{Root: "/", Commands: e}, Relay: &RelayAdapter{Root: "/", Commands: e}, Adblock: i.Adblock, TUICCoreSHA256: i.TUICCoreSHA256, RequireCounterSnapshot: true, BeforeCounterReset: func(ctx context.Context, _ []host.RuntimeStep) error { return traffic.Collect(ctx) }}
	inventory := func(ctx context.Context) (protocols.DeploymentState, error) {
		u, files, err := engine.InspectQualifiedInventoryFiles(i.Permit)
		if err != nil {
			return protocols.DeploymentState{}, err
		}
		active := map[string]bool{}
		for name := range files {
			if !strings.HasSuffix(name, ".conf") {
				continue
			}
			id := strings.TrimSuffix(name, ".conf")
			unit := "onyx-panel-awg@" + id + ".service"
			st, err := services.Inspect(ctx, unit)
			if err != nil {
				return protocols.DeploymentState{}, err
			}
			active[id] = st.Active == "active"
		}
		ext, err := DefaultIPv4Interface("/proc")
		if err != nil {
			return protocols.DeploymentState{}, err
		}
		return protocols.DeploymentState{ExistingUnits: u, AWGFiles: files, AWGActive: active, ExternalInterface: ext}, nil
	}
	ec := engine.Config{Root: "/", Path: i.XrayPath, CertFile: i.Certificate, KeyFile: i.CertificateKey, APIAddress: "127.0.0.1:10085", TLSReady: i.TLSReady, Unbound: i.Unbound, TUICCoreVersion: i.TUICVersion, TUICStatsAddress: "127.0.0.1:10086", TUICBridgeKey: append([]byte(nil), i.TUICBridgeKey...), TUICBridgePort: i.TUICBridgePort, TUICBridgeOccupied: append([]int{}, i.TUICBridgeOccupied...), DeploymentRunner: runner, Inventory: inventory, PortInventory: func(context.Context) ([]int, []int, error) { return ReadPortInventory(filepath.Clean("/proc")) }, PinRuntime: i.PinRuntime, Permit: i.Permit, Ownership: i.Ownership, VerifiedProtocols: i.VerifiedProtocols}
	return &QualifiedCore{Executor: e, Deployment: runner, Services: services, Traffic: traffic, Engine: ec}, nil
}
