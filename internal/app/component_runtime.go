package app

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"sync"

	"github.com/xCodeOn/Onyx-Panel/next/internal/components"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
)

var componentOpenFluxUnit = regexp.MustCompile(`^onyx-panel-openflux(?:-[a-f0-9]{16})?\.service$`)
var componentAWGUnit = regexp.MustCompile(`^onyx-panel-awg@[a-f0-9]{16}\.service$`)

// NativeComponentServiceRuntime uses only the typed service runtime. Validator
// must perform actual per-component candidate compatibility checks (Xray
// current config parser, OpenFlux startup ABI, AWG/MTProto executable checks).
// UnitInventory must enumerate all active OpenFlux/AWG units without filtering
// away failed profiles; it is deliberately mandatory for those components.
type NativeComponentServiceRuntime struct {
	Rebind        func(context.Context, string) (platform.ServiceJobs, error)
	Services      platform.ServiceJobs
	Drain         func(context.Context, string) error
	Validator     func(context.Context, components.Spec, string) error
	UnitInventory func(context.Context, components.Spec) ([]string, error)
	mu            sync.Mutex
	prepared      map[string][]platform.ServiceObservation
}

var _ ComponentRuntime = (*NativeComponentServiceRuntime)(nil)

func (r *NativeComponentServiceRuntime) QuiesceComponent(ctx context.Context, id string) error {
	if r.Drain == nil {
		return errors.New("component maintenance drain unavailable")
	}
	return r.Drain(ctx, id)
}

func componentUnitAllowed(id, u string) bool {
	switch id {
	case "xray":
		return u == components.Specs()[id].Service
	case "mtproto":
		return u == components.Specs()[id].Service
	case "openflux":
		return componentOpenFluxUnit.MatchString(u)
	case "awg":
		return componentAWGUnit.MatchString(u)
	}
	return false
}
func (r *NativeComponentServiceRuntime) units(ctx context.Context, spec components.Spec) ([]string, error) {
	id, e := componentBySpec(spec)
	if e != nil {
		return nil, e
	}
	if id == "xray" || id == "mtproto" {
		return []string{spec.Service}, nil
	}
	if r.UnitInventory == nil {
		return nil, errors.New("component active-unit inventory unavailable")
	}
	units, e := r.UnitInventory(ctx, spec)
	if e != nil {
		return nil, e
	}
	if len(units) > 4096 {
		return nil, errors.New("component unit inventory limit exceeded")
	}
	units = append([]string(nil), units...)
	sort.Strings(units)
	for i, u := range units {
		if !componentUnitAllowed(id, u) || i > 0 && units[i-1] == u {
			return nil, errors.New("invalid or duplicate component unit")
		}
	}
	return units, nil
}
func (r *NativeComponentServiceRuntime) ValidateCandidate(ctx context.Context, spec components.Spec, path string) error {
	if _, e := componentBySpec(spec); e != nil {
		return e
	}
	if r.Services.Commands == nil || r.Validator == nil {
		return errors.New("component runtime validator unavailable")
	}
	return r.Validator(ctx, spec, path)
}
func (r *NativeComponentServiceRuntime) SnapshotComponent(ctx context.Context, spec components.Spec) ([]byte, error) {
	id, e := componentBySpec(spec)
	if e != nil {
		return nil, e
	}
	units, e := r.units(ctx, spec)
	if e != nil {
		return nil, e
	}
	snapshots, e := r.Services.Snapshot(ctx, units)
	if e != nil {
		return nil, e
	}
	for _, u := range snapshots {
		if u.Load != "loaded" || u.Active != "active" && u.Active != "inactive" {
			return nil, errors.New("component unit state unknown")
		}
	}
	r.mu.Lock()
	if r.prepared == nil {
		r.prepared = map[string][]platform.ServiceObservation{}
	}
	r.prepared[id] = snapshots
	r.mu.Unlock()
	return json.Marshal(snapshots)
}
func (r *NativeComponentServiceRuntime) ActivateComponent(ctx context.Context, spec components.Spec) error {
	id, e := componentBySpec(spec)
	if e != nil {
		return e
	}
	r.mu.Lock()
	prior, ok := r.prepared[id]
	r.mu.Unlock()
	if !ok {
		return errors.New("component service snapshot missing")
	}
	units, e := r.units(ctx, spec)
	if e != nil || len(units) != len(prior) {
		return errors.New("component unit inventory changed")
	}
	for i, u := range prior {
		if units[i] != u.Unit {
			return errors.New("component unit inventory changed")
		}
		current, e := r.Services.Inspect(ctx, u.Unit)
		if e != nil || current.Load != u.Load || current.Active != u.Active || current.Enabled != u.Enabled || current.Invocation != u.Invocation {
			return errors.New("component service changed")
		}
		if u.Active == "active" {
			if e = r.Services.RestartVerified(ctx, u.Unit); e != nil {
				return e
			}
		}
	}
	for _, u := range prior {
		if u.Active == "active" {
			if e = r.Services.Stable(ctx, u.Unit); e != nil {
				return e
			}
		}
	}
	return nil
}
func (r *NativeComponentServiceRuntime) RestoreComponent(ctx context.Context, spec components.Spec, raw []byte) error {
	id, e := componentBySpec(spec)
	if e != nil {
		return e
	}
	var old []platform.ServiceObservation
	if json.Unmarshal(raw, &old) != nil || len(old) > 4096 {
		return errors.New("component snapshot rejected")
	}
	seen := map[string]bool{}
	for _, u := range old {
		if !componentUnitAllowed(id, u.Unit) || seen[u.Unit] || u.Load != "loaded" || u.Active != "active" && u.Active != "inactive" {
			return errors.New("component snapshot rejected")
		}
		seen[u.Unit] = true
	}
	if (id == "xray" || id == "mtproto") && len(old) != 1 {
		return errors.New("component fixed unit missing")
	}
	for _, u := range old {
		if e = r.Services.Restore(ctx, u); e != nil {
			return e
		}
	}
	units, e := r.units(ctx, spec)
	if e != nil || len(units) != len(old) {
		return errors.New("component restored unit inventory not confirmed")
	}
	for _, u := range units {
		if !seen[u] {
			return errors.New("component restored unit inventory not confirmed")
		}
	}
	return nil
}

// BeforeXraySwitch records counters using the old verified binary immediately
// before replacement, while the supervised panel is drained.
func (r *NativeComponentServiceRuntime) BeforeXraySwitch(ctx context.Context, digest string) error {
	if !updateHex(digest, 32) || r.Services.BeforeCounterReset == nil {
		return errors.New("Xray pre-switch counter capture unavailable")
	}
	r.mu.Lock()
	prior, ok := r.prepared["xray"]
	r.mu.Unlock()
	if !ok || len(prior) != 1 {
		return errors.New("Xray service snapshot unavailable")
	}
	switch e := r.Services.Commands.(type) {
	case platform.LinuxExecutor:
		if e.XrayCoreSHA256 != digest {
			return errors.New("old Xray executor digest differs")
		}
	case *platform.LinuxExecutor:
		if e == nil || e.XrayCoreSHA256 != digest {
			return errors.New("old Xray executor digest differs")
		}
	default:
		if r.Services.Root == "/" {
			return errors.New("old Xray executor unavailable")
		}
	}
	if prior[0].Active == "active" {
		return r.Services.BeforeCounterReset(ctx, []string{prior[0].Unit})
	}
	return nil
}
func (r *NativeComponentServiceRuntime) RebindXrayDigest(ctx context.Context, digest string) error {
	if !updateHex(digest, 32) || r.Rebind == nil {
		return errors.New("Xray runtime rebind unavailable")
	}
	services, e := r.Rebind(ctx, digest)
	if e != nil {
		return e
	}
	if services.Root != r.Services.Root || services.Commands == nil || services.BeforeCounterReset == nil {
		return errors.New("Xray rebound service runtime invalid")
	}
	switch cmd := services.Commands.(type) {
	case platform.LinuxExecutor:
		if cmd.XrayCoreSHA256 != digest {
			return errors.New("new Xray executor digest differs")
		}
	case *platform.LinuxExecutor:
		if cmd == nil || cmd.XrayCoreSHA256 != digest {
			return errors.New("new Xray executor digest differs")
		}
	default:
		if services.Root == "/" {
			return errors.New("new Xray executor unavailable")
		}
	}
	r.Services = services
	return nil
}
