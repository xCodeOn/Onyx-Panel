package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// FixtureNetwork is an explicitly isolated native controller. The real host
// runner remains injected and a fixture root is mandatory. Network probes
// are never implicitly performed.
type FixtureNetwork struct {
	Root          string
	Runtime       host.DeploymentRunner
	Xray          protocols.XrayRenderConfig
	Firewall      protocols.DeploymentState
	FailoverReady bool
	// DefensePort is set only when the typed background controller is bound.
	// Zero means the toggle is unavailable; a configured reserved legacy port
	// can be disabled but cannot be enabled.
	DefensePort int
	WorkerStop  func() // synchronous background perimeter resource drain
	Prober      NetworkProber
	Pinner      NetworkRuntimePinner
	Permit      *migrate.RuntimePermit
	Ownership   host.OwnershipPolicy
	mu          sync.Mutex
}

var _ NetworkController = (*FixtureNetwork)(nil)
var _ NodeRoutingController = (*FixtureNetwork)(nil)
var _ NetworkProber = (*FixtureNetwork)(nil)

// controllerRoot remains the production-only boundary for independent
// components, external restores and supervised panel maintenance jobs.
func controllerRoot(root string, permit *migrate.RuntimePermit) error {
	return checkedControllerRoot(root, permit, false)
}

// runtimeControllerRoot is restricted to regular panel operations over
// existing cores. A locally authorized trial is not a production receipt.
func runtimeControllerRoot(root string, permit *migrate.RuntimePermit) error {
	return checkedControllerRoot(root, permit, true)
}
func checkedControllerRoot(root string, permit *migrate.RuntimePermit, allowOperator bool) error {
	if root != "/" {
		if permit != nil {
			return errors.New("permit cannot be used with fixture root")
		}
		return fixtureRoot(root)
	}
	if allowOperator {
		if e := runtimeAuthorityAvailable(permit); e != nil {
			return e
		}
	} else if _, ok := permit.ReceiptIdentity(); !ok {
		return errors.New("production controller qualification unavailable")
	}
	if os.Geteuid() != 0 {
		return errors.New("qualified production controller requires root")
	}
	for _, p := range []string{"/", "/var", "/var/lib", "/var/lib/onyx-panel", "/etc", "/etc/onyx-panel"} {
		fi, e := os.Lstat(p)
		if e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
			return errors.New("unsafe production controller directory")
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return errors.New("production directory not root-owned")
		}
	}
	return nil
}
func fixtureRoot(root string) error {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return errors.New("private temporary fixture root required")
	}
	real, e := filepath.EvalSymlinks(root)
	if e != nil || real != root {
		return errors.New("unsafe fixture root")
	}
	tmp, e := filepath.EvalSymlinks(os.TempDir())
	if e != nil {
		return e
	}
	rel, e := filepath.Rel(tmp, root)
	if e != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return errors.New("fixture root outside temporary directory")
	}
	i, e := os.Lstat(root)
	if e != nil || !i.IsDir() || i.Mode().Perm()&0077 != 0 {
		return errors.New("private fixture directory required")
	}
	return nil
}
func fixturePath(root, rel string) error {
	current := root
	for _, p := range strings.Split(strings.TrimPrefix(rel, "/"), "/") {
		if p == "" || p == "." || p == ".." {
			return errors.New("unsafe fixture path")
		}
		current = filepath.Join(current, p)
		i, e := os.Lstat(current)
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return e
		}
		if i.Mode()&os.ModeSymlink != 0 {
			return errors.New("symlink fixture path rejected")
		}
	}
	return nil
}
func jsonEqual(a, b any) bool {
	aa, e := json.Marshal(a)
	if e != nil {
		return false
	}
	bb, e := json.Marshal(b)
	return e == nil && bytes.Equal(aa, bb)
}
func mergeUnknown(old, next store.Document, keys ...string) store.Document {
	out := store.Document{}
	for k, v := range old {
		out[k] = v
	}
	for _, k := range keys {
		delete(out, k)
	}
	for k, v := range next {
		out[k] = v
	}
	return out
}
func doc(v any) store.Document {
	if d := store.Object(v); d != nil {
		return d
	}
	return store.Document{}
}
func docs(v any) ([]store.Document, error) {
	a := store.Array(v)
	if a == nil {
		return nil, errors.New("invalid registry array")
	}
	out := make([]store.Document, 0, len(a))
	for _, x := range a {
		m := store.Object(x)
		if m == nil {
			return nil, errors.New("invalid registry item")
		}
		out = append(out, m)
	}
	return out, nil
}
func (f *FixtureNetwork) load() (NetworkState, store.Document, error) {
	p := store.Under(f.Root)
	var s NetworkState
	for _, path := range []string{host.PanelData, host.Users, host.Routing, host.Reality, host.Warp, host.Cascades, "/etc/onyx-panel/unbound.enabled"} {
		if e := fixturePath(f.Root, path); e != nil {
			return s, nil, e
		}
	}
	data, e := store.ReadObject(p.Data)
	if e != nil {
		return s, nil, e
	}
	reg, e := store.ReadObject(p.Users)
	if e != nil {
		return s, nil, e
	}
	s.Users, e = docs(reg["users"])
	if e != nil {
		return s, nil, e
	}
	s.Bypass = doc(data["bypass"])
	s.Failover = doc(data["failover"])
	if s.Routing, e = store.ReadOrEmpty(filepath.Join(p.StateDir, "routing.json")); e != nil {
		return s, nil, e
	}
	if s.Reality, e = store.ReadOrEmpty(filepath.Join(p.StateDir, "reality.json")); e != nil {
		return s, nil, e
	}
	if s.Warp, e = store.ReadOrEmpty(filepath.Join(p.StateDir, "warp.json")); e != nil {
		return s, nil, e
	}
	if e = store.ReadJSON(filepath.Join(p.StateDir, "cascades.json"), &s.Cascades); e != nil && !os.IsNotExist(e) {
		return s, nil, e
	}
	if s.Cascades == nil {
		s.Cascades = []store.Document{}
	}
	i, e := os.Lstat(filepath.Join(p.ConfigDir, "unbound.enabled"))
	if e == nil {
		if !i.Mode().IsRegular() {
			return s, nil, errors.New("invalid Unbound marker")
		}
		s.Unbound = true
	} else if !os.IsNotExist(e) {
		return s, nil, e
	}
	return s, data, nil
}
func (f *FixtureNetwork) render(s NetworkState) (store.Document, protocols.FirewallPlan, error) {
	c := f.Xray
	c.Bypass = s.Bypass
	c.Reality = s.Reality
	c.Routing = s.Routing
	c.Warp = s.Warp
	c.Cascades = s.Cascades
	c.Unbound = s.Unbound
	if c.Path == "" {
		path := filepath.Join(f.Root, "etc/onyx-panel/xray-path")
		if e := fixturePath(f.Root, "/etc/onyx-panel/xray-path"); e != nil {
			return nil, protocols.FirewallPlan{}, e
		}
		file, e := os.Open(path)
		if e != nil {
			return nil, protocols.FirewallPlan{}, e
		}
		defer file.Close()
		raw, e := io.ReadAll(io.LimitReader(file, 256))
		if e != nil || len(raw) >= 256 {
			return nil, protocols.FirewallPlan{}, errors.New("invalid stored Xray path")
		}
		c.Path = strings.TrimSpace(string(raw))
	}
	x, e := protocols.RenderXray(c, s.Users)
	if e != nil {
		return nil, protocols.FirewallPlan{}, e
	}
	fire, e := f.firewallFor(s)
	return x, fire, e
}
func (f *FixtureNetwork) firewallFor(s NetworkState) (protocols.FirewallPlan, error) {
	fw := f.Firewall
	fw.HysteriaPort = f.Xray.HysteriaPort
	fw.TUICPort = f.Xray.TUICPort
	fw.Bypass = s.Bypass
	fw.Reality = s.Reality
	return protocols.RenderFirewall(fw, s.Users)
}

// runtimePinned returns a daemon-only snapshot. Never commit it as UI state.
func (f *FixtureNetwork) runtimePinned(ctx context.Context, s NetworkState) (NetworkState, error) {
	if !networkRuntimePinRequired(s) {
		return cloneNetwork(s)
	}
	pinner := f.Pinner
	if pinner == nil {
		pinner, _ = f.Prober.(NetworkRuntimePinner)
	}
	if pinner == nil {
		return NetworkState{}, errors.New("remote network policy requires trusted runtime DNS pinning")
	}
	runtime, e := pinner.PinNetworkRuntime(ctx, s)
	if e != nil {
		return NetworkState{}, e
	}
	if e = validatePinnedNetworkRuntime(runtime); e != nil {
		return NetworkState{}, e
	}
	return runtime, nil
}
func (f *FixtureNetwork) ApplyNetwork(ctx context.Context, transition func(NetworkState) (NetworkState, error)) error {
	if e := runtimeControllerRoot(f.Root, f.Permit); e != nil {
		return e
	}
	if f.Runtime == nil || transition == nil {
		return errors.New("fixture network runtime unavailable")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	p := store.Under(f.Root)
	return store.WithLock(p.Data+".lock", func() error {
		return store.WithLock(p.Users+".lock", func() error {
			engine := host.DeploymentEngine{Root: f.Root, Runner: f.Runtime, Permit: f.Permit, Ownership: f.Ownership}
			if e := engine.Recover(ctx); e != nil {
				return e
			}
			before, data, e := f.load()
			if e != nil {
				return e
			}
			input, e := cloneNetwork(before)
			if e != nil {
				return e
			}
			next, e := transition(input)
			if e != nil {
				return e
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !jsonEqual(before.Users, next.Users) {
				return errors.New("network controller cannot edit client registry")
			}
			if before.Unbound != next.Unbound {
				return errors.New("Unbound service transaction unavailable")
			}
			honeypotChanged := store.Boolean(before.Bypass["honeypot"]) != store.Boolean(next.Bypass["honeypot"])
			if e := checkDefenseTransition(f.DefensePort, before, next, data, f.Xray); e != nil {
				return e
			}
			if store.Boolean(before.Failover["enabled"]) != store.Boolean(next.Failover["enabled"]) && !f.FailoverReady {
				return errors.New("failover worker unavailable")
			}
			// Preserve unknown legacy policy fields which pure normalizers omit.
			next.Routing = mergeUnknown(before.Routing, next.Routing, "block_torrents", "direct_ips", "direct_domains", "ipv4_domains")
			next.Bypass = mergeUnknown(before.Bypass, next.Bypass, "fragment", "fp_rotation", "fp_pool", "least_ping", "hopping_ports", "honeypot", "ipv6")
			next.Failover = mergeUnknown(before.Failover, next.Failover, "enabled")
			if next.Cascades == nil {
				next.Cascades = []store.Document{}
			}
			configs := []host.Config{}
			add := func(path string, value any) error {
				b, e := json.MarshalIndent(value, "", "  ")
				if e != nil {
					return e
				}
				configs = append(configs, host.Config{Path: path, Data: append(b, '\n')})
				return nil
			}
			changed := false
			for _, item := range []struct {
				path     string
				old, new any
			}{{host.Routing, before.Routing, next.Routing}, {host.Reality, before.Reality, next.Reality}, {host.Warp, before.Warp, next.Warp}, {host.Cascades, before.Cascades, next.Cascades}} {
				if !jsonEqual(item.old, item.new) {
					changed = true
					if e = add(item.path, item.new); e != nil {
						return e
					}
				}
			}
			if !jsonEqual(before.Bypass, next.Bypass) || !jsonEqual(before.Failover, next.Failover) {
				data["bypass"] = next.Bypass
				data["failover"] = next.Failover
				if honeypotChanged {
					recordDefensePending(data, store.Boolean(next.Bypass["honeypot"]))
				}
				if e = add(host.PanelData, data); e != nil {
					return e
				}
			}
			if len(configs) == 0 {
				return nil
			}
			plan := protocols.DeploymentPlan{}
			// Runtime-relevant policy must be validated and installed before its JSON
			// is committed. Metadata-only failover changes require a real worker flag.
			if changed || !jsonEqual(before.Bypass, next.Bypass) {
				oldFirewall, e := f.firewallFor(before)
				if e != nil {
					return e
				}
				runtimeNext, e := f.runtimePinned(ctx, next)
				if e != nil {
					return e
				}
				xray, fire, e := f.render(runtimeNext)
				if e != nil {
					return e
				}
				if !jsonEqual(oldFirewall, fire) {
					plan.SyncFirewall = true
					plan.Firewall = fire
					plan.Steps = append(plan.Steps, protocols.DeploymentStep{Action: protocols.DeployFirewall})
				}
				if e = fixturePath(f.Root, host.XrayConfig); e != nil {
					return e
				}
				current, e := store.ReadOrEmpty(filepath.Join(f.Root, strings.TrimPrefix(host.XrayConfig, "/")))
				if e != nil {
					return e
				}
				if !jsonEqual(current, xray) {
					plan.SyncXray = true
					plan.Steps = append(plan.Steps, protocols.DeploymentStep{Action: protocols.DeployXray})
					if e = add(host.XrayConfig, xray); e != nil {
						return e
					}
				}
				// Policy changes are applied to the external TUIC core as
				// well as Xray; transactions never silently bypass a policy.
				if f.Xray.TUICManagedExternally {
					c := f.Xray
					c.Bypass = runtimeNext.Bypass
					c.Reality = runtimeNext.Reality
					c.Routing = runtimeNext.Routing
					c.Warp = runtimeNext.Warp
					c.Cascades = runtimeNext.Cascades
					c.Unbound = runtimeNext.Unbound
					tuic, err := protocols.RenderTUIC(c, runtimeNext.Users)
					if err != nil {
						return err
					}
					if tuic != nil {
						if err = fixturePath(f.Root, host.TUICConfig); err != nil {
							return err
						}
						prior, err := store.ReadOrEmpty(filepath.Join(f.Root, strings.TrimPrefix(host.TUICConfig, "/")))
						if err != nil {
							return err
						}
						if !jsonEqual(prior, tuic) {
							plan.SyncTUIC = true
							plan.Steps = append(plan.Steps, protocols.DeploymentStep{Action: protocols.DeployTUIC})
							if err = add(host.TUICConfig, tuic); err != nil {
								return err
							}
						}
					}
				}
			}
			report, e := engine.Apply(ctx, plan, configs)
			if e != nil {
				return e
			}
			if !report.Committed && !report.NoOp {
				return errors.New("network deployment not committed")
			}
			return nil
		})
	})
}
func (f *FixtureNetwork) ProbeNetwork(ctx context.Context, p NetworkProbe) (store.Document, error) {
	if f.Prober == nil {
		return nil, errors.New("network probe adapter unavailable")
	}
	if e := runtimeControllerRoot(f.Root, f.Permit); e != nil {
		return nil, e
	}
	return f.Prober.ProbeNetwork(ctx, p)
}
func (f *FixtureNetwork) ApplyNodeRouting(ctx context.Context, policy store.Document) error {
	return f.ApplyNetwork(ctx, func(s NetworkState) (NetworkState, error) {
		d, e := protocols.NormalizeRouting(policy)
		if e != nil {
			return s, e
		}
		s.Routing = d
		return s, nil
	})
}
