package app

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// ReconfigureDNSLocked is the concrete callback for DNSSystemRuntime. It is
// ONLY for the FixtureSystem transaction while that controller holds the
// shared Data and Users locks. It must not call ApplyNetwork (which would
// reacquire the same locks). It independently journals the typed core runtime
// change; outer rollback restores the resolver marker and re-renders from the
// prior policy.
func (f *FixtureNetwork) ReconfigureDNSLocked(ctx context.Context, on bool) error {
	return f.reconfigureDNSPolicyLocked(ctx, on, nil)
}

func (f *FixtureNetwork) ReconfigureSecurityLocked(ctx context.Context, p SystemPlan) error {
	if p.Request.Kind != "security-save" || p.Security == nil {
		return errors.New("invalid coordinated security plan")
	}
	return f.reconfigureDNSPolicyLocked(ctx, p.After.Unbound, p.Security)
}
func (f *FixtureNetwork) ResolveSecurityLocked(ctx context.Context, p SystemPlan) error {
	if p.Request.Kind != "security-save" {
		return errors.New("invalid security coordinator")
	}
	if _, _, e := securityPlanBypasses(p.Security); e != nil {
		return e
	}
	if e := runtimeControllerRoot(f.Root, f.Permit); e != nil {
		return e
	}
	d := host.DeploymentEngine{Root: f.Root, Runner: f.Runtime, Permit: f.Permit, Ownership: f.Ownership}
	return d.ResolveCoordinated(ctx, p.Security.ID)
}

func (f *FixtureNetwork) reconfigureDNSPolicyLocked(ctx context.Context, on bool, security *SecurityPolicyPlan) error {
	if e := runtimeControllerRoot(f.Root, f.Permit); e != nil {
		return e
	}
	if f.Runtime == nil {
		return errors.New("DNS core runtime unavailable")
	}
	engine := host.DeploymentEngine{Root: f.Root, Runner: f.Runtime, Permit: f.Permit, Ownership: f.Ownership}
	if e := engine.Recover(ctx); e != nil {
		return e
	}
	state, _, e := f.load()
	if e != nil {
		return e
	}
	if state.Unbound != on {
		return errors.New("resolver marker does not match requested route")
	}
	var priorFirewall protocols.FirewallPlan
	if security != nil {
		before, after, e := securityPlanBypasses(security)
		if e != nil || !jsonEqual(state.Bypass, after) {
			return errors.New("staged security policy mismatch")
		}
		prior := state
		prior.Bypass = before
		priorFirewall, e = f.firewallFor(prior)
		if e != nil {
			return e
		}
	}
	state, e = f.runtimePinned(ctx, state)
	if e != nil {
		return e
	}
	xray, fire, e := f.render(state)
	if e != nil {
		return e
	}
	plan := protocols.DeploymentPlan{}
	if security != nil && !jsonEqual(priorFirewall, fire) {
		plan.SyncFirewall = true
		plan.Firewall = fire
		plan.Steps = append(plan.Steps, protocols.DeploymentStep{Action: protocols.DeployFirewall})
	}
	configs := []host.Config{}
	add := func(path string, value store.Document, action protocols.DeploymentAction) error {
		if e := fixturePath(f.Root, path); e != nil {
			return e
		}
		old, e := store.ReadOrEmpty(filepath.Join(f.Root, strings.TrimPrefix(path, "/")))
		if e != nil {
			return e
		}
		if jsonEqual(old, value) {
			return nil
		}
		b, e := json.MarshalIndent(value, "", "  ")
		if e != nil {
			return e
		}
		configs = append(configs, host.Config{Path: path, Data: append(b, '\n')})
		plan.Steps = append(plan.Steps, protocols.DeploymentStep{Action: action})
		if action == protocols.DeployXray {
			plan.SyncXray = true
		} else if action == protocols.DeployTUIC {
			plan.SyncTUIC = true
		}
		return nil
	}
	if e = add(host.XrayConfig, xray, protocols.DeployXray); e != nil {
		return e
	}
	if f.Xray.TUICManagedExternally {
		c := f.Xray
		c.Bypass = state.Bypass
		c.Reality = state.Reality
		c.Routing = state.Routing
		c.Warp = state.Warp
		c.Cascades = state.Cascades
		c.Unbound = on
		tuic, e := protocols.RenderTUIC(c, state.Users)
		if e != nil {
			return e
		}
		if tuic != nil {
			if e = add(host.TUICConfig, tuic, protocols.DeployTUIC); e != nil {
				return e
			}
		}
	}
	if len(configs) == 0 && !plan.SyncFirewall {
		return nil
	}
	if security != nil {
		report, e := engine.ApplyCoordinated(ctx, plan, configs, security.ID)
		if e != nil {
			return e
		}
		if !report.AwaitingCoordinator && !report.NoOp {
			return errors.New("coordinated security deployment not confirmed")
		}
		return nil
	}
	report, e := engine.Apply(ctx, plan, configs)
	if e != nil {
		return e
	}
	if !report.Committed && !report.NoOp {
		return errors.New("DNS core deployment not verified")
	}
	return nil
}
