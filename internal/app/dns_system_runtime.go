package app

import (
	"context"
	"encoding/json"
	"errors"
)

type DNSRuntimeResolver interface {
	Active(context.Context) (bool, error)
	Healthy(context.Context) error
	Restart(context.Context) error
	Reload(context.Context) error
	ValidateCandidate(context.Context, []byte) error
	ValidateInstalled(context.Context) error
	VerifyBlocked(context.Context, []byte) error
}

// DNSSystemRuntime can be composed with other SystemRuntime handlers. It
// implements only DNS-related plans. ReconfigureXrayDNS must actually render,
// validate and apply the requested DNS route, not merely toggle a marker.
type DNSSystemRuntime struct {
	Resolver              DNSRuntimeResolver
	ReconfigureXrayDNS    func(context.Context, bool) error
	ApplySecurityPolicy   func(context.Context, SystemPlan) error
	ResolveSecurityPolicy func(context.Context, SystemPlan) error
}
type dnsRuntimeSnapshot struct{ Unbound, Adblock, Active bool }

func dnsPlan(p SystemPlan) bool {
	return p.Request.Kind == "unbound-toggle" || p.Request.Kind == "adblock-save" || p.Request.Kind == "adblock-update" || p.Request.Kind == "security-save"
}
func ownedDNSFragment(p SystemPlan) ([]byte, bool) {
	for _, f := range p.Files {
		if f.Path == systemAdblockConf && f.Exists {
			return f.Data, true
		}
	}
	return nil, false
}
func (r DNSSystemRuntime) ValidateSystem(ctx context.Context, p SystemPlan) error {
	if !dnsPlan(p) || r.Resolver == nil {
		return errors.New("DNS runtime unavailable")
	}
	if p.Request.Kind == "security-save" {
		if p.Security == nil || r.ApplySecurityPolicy == nil || r.ResolveSecurityPolicy == nil {
			return errors.New("coordinated security runtime unavailable")
		}
	} else if p.Before.Unbound != p.After.Unbound && r.ReconfigureXrayDNS == nil {
		return errors.New("Xray DNS apply/health adapter unavailable")
	}
	if p.After.Adblock.Enabled && !p.After.Unbound {
		return errors.New("adblock requires active resolver")
	}
	if raw, exists := ownedDNSFragment(p); exists {
		return r.Resolver.ValidateCandidate(ctx, raw)
	}
	// A simple enable without a fragment must validate installed resolver config.
	if p.After.Unbound && !p.Before.Unbound {
		return r.Resolver.ValidateInstalled(ctx)
	}
	return nil
}
func (r DNSSystemRuntime) SnapshotSystem(ctx context.Context, p SystemPlan) ([]byte, error) {
	if !dnsPlan(p) || r.Resolver == nil {
		return nil, errors.New("DNS runtime unavailable")
	}
	if p.Request.Kind == "security-save" && p.Before.Unbound == p.After.Unbound {
		// No resolver mutation in bypass-only operation.
		return json.Marshal(dnsRuntimeSnapshot{Unbound: p.Before.Unbound, Adblock: p.Before.Adblock.Enabled})
	}
	active, e := r.Resolver.Active(ctx)
	if e != nil {
		return nil, e
	}
	if p.Request.Kind == "security-save" && p.After.Unbound && !active {
		if _, ok := r.Resolver.(interface{ Stop(context.Context) error }); !ok {
			return nil, errors.New("Unbound runtime rollback stop unavailable")
		}
	}
	return json.Marshal(dnsRuntimeSnapshot{Unbound: p.Before.Unbound, Adblock: p.Before.Adblock.Enabled, Active: active})
}
func (r DNSSystemRuntime) ApplySystemRuntime(ctx context.Context, p SystemPlan) (bool, error) {
	if !dnsPlan(p) || r.Resolver == nil {
		return false, errors.New("DNS runtime unavailable")
	}
	changed := p.Before.Unbound != p.After.Unbound
	if p.Request.Kind == "security-save" {
		if r.ApplySecurityPolicy == nil || r.ResolveSecurityPolicy == nil {
			return false, errors.New("security runtime unavailable")
		}
		if changed && p.After.Unbound {
			if e := r.Resolver.Restart(ctx); e != nil {
				return false, e
			}
			if e := r.Resolver.Healthy(ctx); e != nil {
				return false, e
			}
		}
		// If disabling Unbound, core switches away first; no stop is
		// performed on successful disable (legacy service remains available).
		if e := r.ApplySecurityPolicy(ctx, p); e != nil {
			return false, e
		}
		return true, nil
	}
	if changed && r.ReconfigureXrayDNS == nil {
		return false, errors.New("Xray DNS apply/health adapter unavailable")
	}
	if p.After.Unbound {
		// Resolver must be verified before sending any Xray DNS traffic to it.
		var e error
		if !p.Before.Unbound {
			e = r.Resolver.Restart(ctx)
		} else {
			e = r.Resolver.Reload(ctx)
		}
		if e != nil {
			return false, e
		}
		if raw, exists := ownedDNSFragment(p); exists && p.After.Adblock.Enabled {
			if e = r.Resolver.VerifyBlocked(ctx, raw); e != nil {
				return false, e
			}
		}
		if changed {
			if e = r.ReconfigureXrayDNS(ctx, true); e != nil {
				return false, e
			}
		}
	} else {
		// Disable route first. If watchdog proved the service is already down,
		// don't force another failed reload and undo the verified system DNS fallback.
		if changed {
			if e := r.ReconfigureXrayDNS(ctx, false); e != nil {
				return false, e
			}
		}
		if p.Before.Adblock.Enabled {
			active, e := r.Resolver.Active(ctx)
			if e != nil {
				return false, e
			}
			if active {
				if e = r.Resolver.Reload(ctx); e != nil {
					return false, e
				}
			}
		}
	}
	return true, nil
}
func (r DNSSystemRuntime) RestoreSystemRuntime(ctx context.Context, p SystemPlan, snapshot []byte) error {
	if !dnsPlan(p) || r.Resolver == nil {
		return errors.New("DNS recovery unavailable")
	}
	var s dnsRuntimeSnapshot
	if e := json.Unmarshal(snapshot, &s); e != nil || s.Unbound != p.Before.Unbound || s.Adblock != p.Before.Adblock.Enabled {
		return errors.New("invalid DNS recovery snapshot")
	}
	changed := p.Before.Unbound != p.After.Unbound
	if p.Request.Kind == "security-save" {
		if r.ResolveSecurityPolicy == nil {
			return errors.New("security runtime recovery unavailable")
		}
		// If the old route uses a previously active resolver, verify it
		// before restoring that exact route. Preserve inactive state when
		// rollback was from a failed enable.
		if changed && s.Unbound && s.Active {
			if e := r.Resolver.Healthy(ctx); e != nil {
				if e = r.Resolver.Restart(ctx); e != nil {
					return e
				}
			}
		}
		if e := r.ResolveSecurityPolicy(ctx, p); e != nil {
			return e
		}
		if !changed {
			return nil
		}
		active, e := r.Resolver.Active(ctx)
		if e != nil {
			return e
		}
		if s.Active {
			if !active {
				if e = r.Resolver.Restart(ctx); e != nil {
					return e
				}
			}
			return r.Resolver.Healthy(ctx)
		}
		if active {
			stop, ok := r.Resolver.(interface{ Stop(context.Context) error })
			if !ok {
				return errors.New("Unbound rollback stop unavailable")
			}
			if e = stop.Stop(ctx); e != nil {
				return e
			}
		}
		active, e = r.Resolver.Active(ctx)
		if e != nil || active {
			return errors.New("Unbound rollback inactive state unconfirmed")
		}
		return nil
	}
	if changed && r.ReconfigureXrayDNS == nil {
		return errors.New("Xray DNS recovery unavailable")
	}
	// Controller has already restored owned files. Restore resolver before
	// restoring a route that depends on it. If previous resolver was down,
	// return error if it cannot be made healthy instead of claiming rollback.
	if s.Unbound {
		if e := r.Resolver.Reload(ctx); e != nil {
			return e
		}
		if changed {
			return r.ReconfigureXrayDNS(ctx, true)
		}
		return nil
	}
	if changed {
		if e := r.ReconfigureXrayDNS(ctx, false); e != nil {
			return e
		}
	}
	if s.Active {
		if e := r.Resolver.Reload(ctx); e != nil {
			return e
		}
	}
	return nil
}

var _ FixtureSystemRuntime = DNSSystemRuntime{}

func (r DNSSystemRuntime) FinalizeSecurity(ctx context.Context, p SystemPlan) error {
	if p.Request.Kind != "security-save" || p.Security == nil || r.ResolveSecurityPolicy == nil {
		return errors.New("security finalizer unavailable")
	}
	return r.ResolveSecurityPolicy(ctx, p)
}
