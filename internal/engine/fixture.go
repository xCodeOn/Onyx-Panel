// MIT — integration harness for the native profile/configuration transaction.
// Root must be an isolated private temporary directory. No systemd runner is
// supplied here; the injected host.Runner defines the test controller.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/cascade"
	"github.com/xCodeOn/Onyx-Panel/next/internal/clients"
	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type Config struct {
	Root                                string
	Path, CertFile, KeyFile, APIAddress string
	TLSReady, Unbound                   bool
	TUICCoreVersion, TUICStatsAddress   string
	TUICBridgeKey                       []byte
	TUICBridgePort                      int
	TUICBridgeOccupied                  []int
	Runner                              host.Runner
	DeploymentRunner                    host.DeploymentRunner
	Inventory                           InventoryProvider
	PortInventory                       func(context.Context) (tcp, udp []int, err error)
	PinRuntime                          func(context.Context, protocols.XrayRenderConfig, []protocols.Object) (protocols.XrayRenderConfig, error)
	Clock                               func() time.Time
	Permit                              *migrate.RuntimePermit
	Ownership                           host.OwnershipPolicy
	VerifiedProtocols                   []string
}
type FixtureManager struct {
	mu      sync.Mutex
	manager *protocols.ClientManager
	root    string
	config  Config
}

func NewFixture(c Config) (*FixtureManager, error) {
	if c.Root == "/" || c.Permit != nil {
		return nil, errors.New("isolated fixture runner required")
	}
	return newManager(c)
}

// NewQualified accepts a real root only with a valid opaque exact-binary
// live authority (production or exact operator trial) and complete typed
// runtime dependencies. It refuses before any host state is accessed.
func NewQualified(c Config) (*FixtureManager, error) {
	if c.Root != "/" || c.DeploymentRunner == nil || c.Runner != nil || c.Inventory == nil || c.PortInventory == nil || c.PinRuntime == nil {
		return nil, errors.New("complete qualified typed runtime required")
	}
	if _, ok := c.Permit.AuthorityIdentity(); !ok || !migrate.LiveExecutionAllowed() {
		return nil, errors.New("live runtime authority unavailable")
	}
	return newManager(c)
}
func newManager(c Config) (*FixtureManager, error) {
	if (c.Runner == nil && c.DeploymentRunner == nil) || c.Root == "" || !filepath.IsAbs(c.Root) || filepath.Clean(c.Root) != c.Root {
		return nil, errors.New("invalid runtime root")
	}
	c.TUICBridgeKey = append([]byte(nil), c.TUICBridgeKey...)
	if c.TUICBridgeOccupied != nil {
		c.TUICBridgeOccupied = append([]int{}, c.TUICBridgeOccupied...)
	}
	c.VerifiedProtocols = append([]string(nil), c.VerifiedProtocols...)
	policy := host.OwnershipPolicy{}
	for k, v := range c.Ownership {
		policy[k] = v
	}
	c.Ownership = policy
	// The host engines perform stronger path/ownership validation before a write.
	if c.DeploymentRunner != nil {
		if c.Inventory == nil {
			return nil, errors.New("typed fixture deployment requires an explicit inventory provider")
		}
		if e := (host.DeploymentEngine{Root: c.Root, Runner: c.DeploymentRunner, Ownership: c.Ownership, Permit: c.Permit}).Recover(context.Background()); e != nil {
			return nil, e
		}
	} else if e := (host.Engine{Root: c.Root, Runner: c.Runner, Ownership: c.Ownership, Permit: c.Permit}).Recover(context.Background()); e != nil {
		return nil, e
	}
	p := store.Under(c.Root)
	f := &FixtureManager{root: c.Root, config: c}
	f.manager = &protocols.ClientManager{
		Load: func() (protocols.Object, error) { return store.ReadObject(p.Users) },
		Save: func(v protocols.Object) error { return store.AtomicJSON(p.Users, v) },
		Now:  c.Clock,
	}
	return f, nil
}

func (f *FixtureManager) deployment() host.DeploymentEngine {
	return host.DeploymentEngine{Root: f.root, Runner: f.config.DeploymentRunner, Ownership: f.config.Ownership, Permit: f.config.Permit}
}
func (f *FixtureManager) simpleEngine() host.Engine {
	return host.Engine{Root: f.root, Runner: f.config.Runner, Ownership: f.config.Ownership, Permit: f.config.Permit}
}
func (f *FixtureManager) NodeCapabilities() []string {
	if _, ok := f.config.Permit.AuthorityIdentity(); !ok || !migrate.LiveExecutionAllowed() {
		return nil
	}
	return append([]string(nil), f.config.VerifiedProtocols...)
}

// The native manager supports a request-scoped apply closure. Serialize the
// outer adapter to avoid swapping the apply callback across requests.
func (f *FixtureManager) run(ctx context.Context, call func(*protocols.ClientManager) (protocols.Object, error)) (store.Document, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	restored := false
	pending := false
	committed := false
	originalSave := f.manager.Save
	f.manager.Apply = func(next, previous protocols.Object) error {
		if restored {
			restored = false
			return nil
		} // host proved exact rollback, do not re-render over it
		if pending {
			pending = false
			// ClientManager requests compensation after failed Apply. A typed
			// journal, not a reverse render, owns recovery of partial runtime.
			return f.deployment().Recover(context.Background())
		}
		report, err := f.apply(ctx, next, previous)
		if err != nil && report.RolledBack {
			restored = true
		} else if err != nil && f.config.DeploymentRunner != nil {
			pending = true
		} else if err == nil {
			committed = true
		}
		return err
	}
	if f.config.DeploymentRunner != nil {
		f.manager.Save = func(v protocols.Object) error {
			p := store.Under(f.root)
			if committed {
				// The journal already included the registry. Never write it a
				// second time after successful runtime activation.
				actual, err := store.ReadObject(p.Users)
				if err != nil {
					return err
				}
				want, err := json.Marshal(v)
				if err != nil {
					return err
				}
				got, err := json.Marshal(actual)
				if err != nil {
					return err
				}
				if string(want) != string(got) {
					return errors.New("committed registry differs from draft")
				}
				return nil
			}
			b, err := json.Marshal(v)
			if err != nil {
				return err
			}
			b = append(b, '\n')
			_, err = f.deployment().Apply(ctx, protocols.DeploymentPlan{}, []host.Config{{Path: host.Users, Data: b}})
			return err
		}
	}
	defer func() { f.manager.Apply = nil; f.manager.Save = originalSave }()
	// Same cooperative lock order as CreateAccount, covering draft generation,
	// actual filesystem inventory, and publication across manager instances.
	p := store.Under(f.root)
	var result store.Document
	err := store.WithLock(p.Data+".lock", func() error {
		return store.WithLock(p.Users+".lock", func() error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if f.config.PortInventory != nil {
				tcp, udp, err := f.config.PortInventory(ctx)
				if err != nil {
					return err
				}
				f.manager.OccupiedTCP = append([]int(nil), tcp...)
				f.manager.OccupiedUDP = append([]int(nil), udp...)
			}
			var err error
			result, err = call(f.manager)
			return err
		})
	})
	return result, err
}
func maps(v any) []protocols.Object {
	if a, ok := v.([]protocols.Object); ok {
		return a
	}
	out := []protocols.Object{}
	for _, x := range store.Array(v) {
		if m := store.Object(x); m != nil {
			out = append(out, m)
		}
	}
	return out
}
func (f *FixtureManager) buildApply(ctx context.Context, next, previous protocols.Object, restore *RestoreReconcileOptions, extras ...host.Config) (builtApply, error) {
	untouched := builtApply{}
	p := store.Under(f.root)
	read := func(path, name string, required bool) (store.Document, error) {
		if restore != nil {
			if b, ok := restore.Overlay[path]; ok {
				var d store.Document
				if json.Unmarshal(b, &d) != nil || d == nil {
					return nil, errors.New("invalid restore policy overlay")
				}
				return d, nil
			}
		}
		if required {
			return store.ReadObject(name)
		}
		return store.ReadOrEmpty(name)
	}
	state, e := read(host.PanelData, p.Data, true)
	if e != nil {
		return untouched, e
	}
	relay, e := store.ReadOrEmpty(filepath.Join(f.root, "etc/tproxy-server/profiles.json"))
	if e != nil {
		return untouched, e
	}
	reality, e := read(host.Reality, filepath.Join(p.StateDir, "reality.json"), false)
	if e != nil {
		return untouched, e
	}
	routing, e := read(host.Routing, filepath.Join(p.StateDir, "routing.json"), false)
	if e != nil {
		return untouched, e
	}
	warp, e := read(host.Warp, filepath.Join(p.StateDir, "warp.json"), false)
	if e != nil {
		return untouched, e
	}
	users := maps(next["users"])
	oldUsers := maps(previous["users"])
	// The system controller may toggle this marker after manager composition.
	// Missing marker means disabled, exactly like FixtureNetwork.load.
	unbound := false
	marker, markerErr := os.Lstat(filepath.Join(p.ConfigDir, "unbound.enabled"))
	if markerErr == nil {
		if !marker.Mode().IsRegular() {
			return untouched, errors.New("invalid Unbound marker")
		}
		unbound = true
	} else if !errors.Is(markerErr, os.ErrNotExist) {
		return untouched, markerErr
	}
	var plan protocols.DeploymentPlan
	if f.config.DeploymentRunner != nil {
		inventory, err := f.inventory(ctx)
		if err != nil {
			return untouched, err
		}
		inventory.Restart = true
		inventory.Force = restore != nil
		inventory.Bypass = store.Object(state["bypass"])
		inventory.Reality = reality
		plan, err = protocols.PlanDeployment(inventory, oldUsers, users)
		if err != nil {
			return untouched, err
		}
		if restore != nil && f.config.TUICCoreVersion != "" && !plan.SyncTUIC {
			plan.SyncTUIC = true
			plan.Steps = append(plan.Steps, protocols.DeploymentStep{Action: protocols.DeployTUIC})
		}
	} else {
		// Legacy fixture runner can only apply core config changes.
		for _, u := range append(append([]protocols.Object{}, oldUsers...), users...) {
			protocol := store.String(u["protocol"])
			if protocol == "awg20" || protocol == "awg31" || protocol == "mtproto" {
				return untouched, errors.New("AWG/MTProto runtime transaction not configured")
			}
		}
	}
	var cascades []store.Document
	if restore != nil && restore.Overlay[host.Cascades] != nil {
		if json.Unmarshal(restore.Overlay[host.Cascades], &cascades) != nil {
			return untouched, errors.New("invalid restore cascade overlay")
		}
	} else if err := store.ReadJSON(filepath.Join(p.StateDir, "cascades.json"), &cascades); err != nil && !errors.Is(err, os.ErrNotExist) {
		return untouched, errors.New("cascade registry is unreadable")
	}
	normalized := []protocols.Object{}
	for _, record := range cascades {
		v, err := cascade.Normalize(record)
		if err != nil {
			return untouched, errors.New("cascade registry contains invalid configuration")
		}
		normalized = append(normalized, v)
	}
	cfg := protocols.XrayRenderConfig{Path: f.config.Path, CertFile: f.config.CertFile, KeyFile: f.config.KeyFile, APIAddress: f.config.APIAddress, TLSReady: f.config.TLSReady, Unbound: unbound, Bypass: store.Object(state["bypass"]), Reality: reality, Routing: routing, Warp: warp, Cascades: normalized}
	// The original Xray cannot serve TUIC. Only a separate explicit typed
	// service/traffic-capability adapter may turn TUIC into a valid deployment.
	if f.config.TUICCoreVersion != "" && f.config.TUICStatsAddress != "" && f.config.DeploymentRunner != nil {
		if err := protocols.VerifyTUICStatsBuild(f.config.TUICCoreVersion); err != nil {
			return untouched, err
		}
		cfg.TUICManagedExternally = true
		cfg.TUICStatsAddress = f.config.TUICStatsAddress
		if len(f.config.TUICBridgeKey) > 0 {
			if len(f.config.TUICBridgeKey) != 32 || f.config.TUICBridgePort == 0 || f.config.TUICBridgeOccupied == nil {
				return untouched, errors.New("stable verified TUIC bridge key, port and inventory required")
			}
			cfg.TUICBridgeKey = append([]byte(nil), f.config.TUICBridgeKey...)
			cfg.TUICBridgePort = f.config.TUICBridgePort
			cfg.TUICBridgeOccupied = append([]int{}, f.config.TUICBridgeOccupied...)
			if plan.SyncTUIC && !plan.SyncXray {
				plan.SyncXray = true
				for i, step := range plan.Steps {
					if step.Action == protocols.DeployTUIC {
						plan.Steps = append(plan.Steps, protocols.DeploymentStep{})
						copy(plan.Steps[i+1:], plan.Steps[i:])
						plan.Steps[i] = protocols.DeploymentStep{Action: protocols.DeployXray}
						break
					}
				}
			}
		}
	}
	if plan.SyncTUIC && !cfg.TUICManagedExternally {
		return untouched, protocols.ErrTUICExternalCore
	}
	basePin := pinBaseSHA(cfg)
	var capturedPin *PinnedRestorePolicy
	if f.config.DeploymentRunner == nil || plan.SyncXray || plan.SyncTUIC {
		if f.config.PinRuntime != nil || restore != nil && restore.Pinned != nil {
			if restore != nil && restore.Pinned != nil {
				if restore.Pinned.BaseSHA != basePin {
					return untouched, errors.New("restore pinned policy identity mismatch")
				}
				cfg.Warp = restore.Pinned.Warp
				cfg.Cascades = restore.Pinned.Cascades
			} else {
				pinned, err := f.config.PinRuntime(ctx, cfg, users)
				if err != nil {
					return untouched, err
				}
				cfg = pinned
			}
			capturedPin = capturePin(cfg, basePin)
			if store.String(cfg.Warp["private_key"]) != "" {
				host, port, err := net.SplitHostPort(store.String(cfg.Warp["endpoint"]))
				p, pe := strconv.Atoi(port)
				if err != nil || pe != nil || p < 1 || p > 65535 || !nodes.PublicIP(net.ParseIP(host)) {
					return untouched, errors.New("runtime WARP endpoint not pinned public")
				}
			}
			for _, remote := range cfg.Cascades {
				if store.Boolean(remote["enabled"]) && !nodes.PublicIP(net.ParseIP(store.String(remote["address"]))) {
					return untouched, errors.New("runtime cascade endpoint not pinned public")
				}
			}
		} else {
			// Never let an unqualified daemon independently resolve remote policy.
			if store.String(cfg.Warp["private_key"]) != "" {
				return untouched, errors.New("runtime WARP endpoint pinning required")
			}
			for _, remote := range cfg.Cascades {
				if store.Boolean(remote["enabled"]) {
					return untouched, errors.New("runtime cascade endpoint pinning required")
				}
			}
		}
	}

	u, e := json.Marshal(next)
	if e != nil {
		return untouched, e
	}
	u = append(u, '\n')
	if restore != nil {
		if b, ok := restore.Preserve[host.Users]; ok {
			if !sameJSONBytes(b, u) {
				return untouched, errors.New("restored registry differs from verified exact bytes")
			}
			u = b
		}
	}
	configs := append([]host.Config{{Path: host.Users, Data: u}}, extras...)
	if f.config.DeploymentRunner == nil || plan.SyncRelay {
		relayData, err := protocols.RenderRelayProfiles(relay, users)
		if err != nil {
			return untouched, err
		}
		r, err := json.MarshalIndent(relayData, "", "  ")
		if err != nil {
			return untouched, err
		}
		configs = append(configs, host.Config{Path: host.RelayProfiles, Data: r})
	}
	if f.config.DeploymentRunner == nil || plan.SyncXray {
		xray, err := protocols.RenderXray(cfg, users)
		if err != nil {
			return untouched, err
		}
		x, err := json.MarshalIndent(xray, "", "  ")
		if err != nil {
			return untouched, err
		}
		configs = append(configs, host.Config{Path: host.XrayConfig, Data: x})
	}
	if plan.SyncTUIC {
		render, err := protocols.RenderTUIC(cfg, users)
		if err != nil {
			return untouched, err
		}
		// An empty inbound list instructs the typed adapter to stop the separate
		// service. No listening placeholder remains after last TUIC deletion.
		if render == nil {
			render = protocols.Object{"inbounds": []any{}}
		}
		b, err := json.MarshalIndent(render, "", "  ")
		if err != nil {
			return untouched, err
		}
		configs = append(configs, host.Config{Path: host.TUICConfig, Data: b})
	}
	if restore != nil {
		if capturedPin == nil {
			capturedPin = capturePin(cfg, basePin)
		}
		for i, c := range configs {
			if b, ok := restore.Preserve[c.Path]; ok {
				if !sameJSONBytes(b, c.Data) {
					return untouched, errors.New("archived runtime configuration does not match trusted renderer")
				}
				configs[i].Data = b
			}
		}
		allowedAWG := map[string]string{}
		for _, u := range users {
			proto := store.String(u["protocol"])
			enabled := true
			if x, ok := u["enabled"]; ok {
				enabled = store.Boolean(x)
			}
			if enabled && (proto == "awg20" || proto == "awg31") {
				artifacts, e := protocols.RenderAWGArtifacts(u)
				if e != nil {
					return untouched, e
				}
				for _, a := range artifacts {
					allowedAWG[a.Path] = a.Content
				}
			}
		}
		for path, b := range restore.Preserve {
			if strings.HasPrefix(path, "/etc/onyx-panel/awg/") {
				if want, ok := allowedAWG[path]; !ok || want != string(b) {
					return untouched, errors.New("archive AWG artifact not identical to trusted renderer")
				}
			}
		}
		for _, step := range plan.Steps {
			if b, ok := restore.Preserve[step.Path]; ok {
				if step.Action == protocols.DeployRemove || step.Artifact == nil || string(b) != step.Artifact.Content {
					return untouched, errors.New("archived managed artifact differs from trusted renderer")
				}
			}
		}
	}
	return builtApply{Plan: plan, Configs: configs, Pinned: capturedPin}, nil
}
func (f *FixtureManager) apply(ctx context.Context, next, previous protocols.Object, extras ...host.Config) (host.Report, error) {
	r, e := f.buildApply(ctx, next, previous, nil, extras...)
	if e != nil {
		return host.Report{RolledBack: true}, e
	}
	if f.config.DeploymentRunner != nil {
		return f.deployment().Apply(ctx, r.Plan, r.Configs)
	}
	return f.simpleEngine().Apply(ctx, r.Configs)
}
func (f *FixtureManager) Create(ctx context.Context, name, protocol string, devices int) (store.Document, error) {
	return f.run(ctx, func(m *protocols.ClientManager) (protocols.Object, error) {
		return m.Add(protocols.Object{"operation": "add", "name": name, "protocol": protocol, "devices": devices})
	})
}

// CreateWithPort is the explicit MTProto custom-port control surface.
func (f *FixtureManager) CreateWithPort(ctx context.Context, name, protocol string, devices, port int) (store.Document, error) {
	if protocol != "mtproto" || port < 1024 || port > 65535 {
		return nil, errors.New("explicit custom port is supported for MTProto only")
	}
	return f.run(ctx, func(m *protocols.ClientManager) (protocols.Object, error) {
		return m.Add(protocols.Object{"operation": "add", "name": name, "protocol": protocol, "devices": devices, "port": port})
	})
}
func (f *FixtureManager) Toggle(ctx context.Context, id string, on bool) error {
	_, e := f.run(ctx, func(m *protocols.ClientManager) (protocols.Object, error) { return m.SetUser(id, &on, nil) })
	return e
}
func (f *FixtureManager) Rename(ctx context.Context, id, name string) error {
	_, e := f.run(ctx, func(m *protocols.ClientManager) (protocols.Object, error) { return m.SetUser(id, nil, &name) })
	return e
}
func (f *FixtureManager) Delete(ctx context.Context, id string) error {
	_, e := f.run(ctx, func(m *protocols.ClientManager) (protocols.Object, error) { return m.Delete(id) })
	return e
}
func (f *FixtureManager) MutateSubscription(ctx context.Context, r store.Document) (store.Document, error) {
	return f.run(ctx, func(m *protocols.ClientManager) (protocols.Object, error) { return m.MutateSubscription(r) })
}
func (f *FixtureManager) IssueSubscription(ctx context.Context, r store.Document) (store.Document, error) {
	return f.run(ctx, func(m *protocols.ClientManager) (protocols.Object, error) { return m.IssueSubscription(r) })
}

// CreateAccount includes the registry and panel policy (expiry/quota/audit) in
// one fixture journal; a failed deployment leaves exact prior state intact.
func (f *FixtureManager) CreateAccount(ctx context.Context, req clients.AccountRequest) (store.Document, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p := store.Under(f.root)
	var result store.Document
	err := store.WithLock(p.Data+".lock", func() error {
		return store.WithLock(p.Users+".lock", func() error {
			state, err := store.ReadObject(p.Data)
			if err != nil {
				return err
			}
			reg, err := store.ReadObject(p.Users)
			if err != nil {
				return err
			}
			now := time.Now()
			if f.config.Clock != nil {
				now = f.config.Clock()
			}
			if f.config.PortInventory != nil {
				tcp, udp, err := f.config.PortInventory(ctx)
				if err != nil {
					return err
				}
				f.manager.OccupiedTCP = append([]int(nil), tcp...)
				f.manager.OccupiedUDP = append([]int(nil), udp...)
			}
			d, err := clients.DraftAccount(f.manager, reg, state, req, now)
			if err != nil {
				return err
			}
			b, err := json.Marshal(d.Panel)
			if err != nil {
				return err
			}
			b = append(b, '\n')
			extra := host.Config{Path: host.PanelData, Data: b}
			if d.RuntimeChanged {
				_, err = f.apply(ctx, d.Registry, reg, extra)
			} else {
				r, e := json.Marshal(d.Registry)
				if e != nil {
					return e
				}
				r = append(r, '\n')
				if f.config.DeploymentRunner != nil {
					_, err = f.deployment().Apply(ctx, protocols.DeploymentPlan{}, []host.Config{{Path: host.Users, Data: r}, extra})
				} else {
					_, err = f.simpleEngine().Apply(ctx, []host.Config{{Path: host.Users, Data: r}, extra})
				}
			}
			if err != nil {
				return err
			}
			result = d.Result
			return nil
		})
	})
	return result, err
}
