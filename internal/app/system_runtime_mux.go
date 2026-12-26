package app

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
)

// SystemRuntimeMux provides the concrete per-kind runtime adapter for the
// fixture transaction controller. Supervisor must instantiate it in the
// external worker process, not in the panel process that will be restarted.
type SystemRuntimeMux struct {
	DNS            FixtureSystemRuntime
	Services       platform.ServiceJobs
	PanelProbe     platform.PanelRouteVerifier
	ExternalWorker bool
}

var _ FixtureSystemRuntime = (*SystemRuntimeMux)(nil)

type jobRuntimeSnapshot struct {
	Kind, Target, OldPath, NewPath string
	Units                          []platform.ServiceObservation
	PriorRouteHealthy              bool
}

func systemUnits(p SystemPlan) []string {
	if p.Request.Kind == "caddy-heal" {
		return []string{platform.CaddyService}
	}
	if p.Request.Kind == "panel-path" {
		return []string{platform.CaddyService, platform.PanelService}
	}
	if p.Request.Kind == "service-restart" && p.Request.Target == "panel" {
		return []string{platform.PanelService}
	}
	if p.Request.Kind == "service-restart" && p.Request.Target == "modules" {
		return []string{host.XrayUnit, host.RelayUnit, platform.PrimaryService, host.TUICUnit}
	}
	return nil
}
func (m *SystemRuntimeMux) ValidateSystem(ctx context.Context, p SystemPlan) error {
	if dnsPlan(p) {
		if m.DNS == nil {
			return errors.New("DNS runtime unavailable")
		}
		return m.DNS.ValidateSystem(ctx, p)
	}
	if len(systemUnits(p)) == 0 || m.Services.Commands == nil {
		return errors.New("unsupported service runtime plan")
	}
	if p.Request.Kind == "panel-path" || p.Request.Kind == "caddy-heal" || p.Request.Target == "panel" {
		if m.PanelProbe == nil {
			return errors.New("panel route verifier unavailable")
		}
	}
	if p.Request.Kind == "panel-path" || p.Request.Kind == "caddy-heal" {
		for _, f := range p.Files {
			if f.Path == systemCaddy && f.Exists {
				return m.Services.ValidateCaddy(ctx, f.Data)
			}
		}
		return errors.New("Caddy candidate absent")
	}
	return nil
}
func (m *SystemRuntimeMux) SnapshotSystem(ctx context.Context, p SystemPlan) ([]byte, error) {
	if dnsPlan(p) {
		if m.DNS == nil {
			return nil, errors.New("DNS runtime unavailable")
		}
		return m.DNS.SnapshotSystem(ctx, p)
	}
	if !m.ExternalWorker && p.Request.Kind != "caddy-heal" {
		return nil, errors.New("external restart worker required")
	}
	units := systemUnits(p)
	if len(units) == 0 {
		return nil, errors.New("unsupported service runtime plan")
	}
	states, e := m.Services.Snapshot(ctx, units)
	if e != nil {
		return nil, e
	}
	if p.Request.Kind == "panel-path" || p.Request.Kind == "caddy-heal" || p.Request.Target == "panel" {
		for _, s := range states {
			if s.Load != "loaded" || s.Active != "active" {
				return nil, errors.New("panel route service unavailable")
			}
		}
	}
	healthy := false
	if p.Request.Kind == "caddy-heal" {
		healthy = m.PanelProbe.VerifyPanelRoute(ctx, p.Before.Prefix) == nil
	}
	return json.Marshal(jobRuntimeSnapshot{Kind: p.Request.Kind, Target: p.Request.Target, OldPath: p.Request.OldPath, NewPath: p.Request.NewPath, Units: states, PriorRouteHealthy: healthy})
}
func (m *SystemRuntimeMux) verifyPanel(ctx context.Context, prefix string) error {
	if m.PanelProbe == nil {
		return errors.New("panel route verifier unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for {
		if e := m.PanelProbe.VerifyPanelRoute(ctx, prefix); e == nil {
			return nil
		}
		t := time.NewTimer(250 * time.Millisecond)
		select {
		case <-ctx.Done():
			t.Stop()
			return errors.New("panel route health failed")
		case <-t.C:
		}
	}
}
func (m *SystemRuntimeMux) ValidateCaddyRollback(ctx context.Context, raw []byte) error {
	return m.Services.ValidateCaddy(ctx, raw)
}
func (m *SystemRuntimeMux) VerifyCaddyRoute(ctx context.Context, prefix string) error {
	if m.PanelProbe == nil {
		return errors.New("panel route verifier unavailable")
	}
	return m.PanelProbe.VerifyPanelRoute(ctx, prefix)
}
func (m *SystemRuntimeMux) ApplySystemRuntime(ctx context.Context, p SystemPlan) (bool, error) {
	if p.Request.Kind == "caddy-heal" {
		if e := m.Services.ReloadCaddy(ctx); e != nil {
			return false, e
		}
		if e := m.verifyPanel(ctx, p.After.Prefix); e != nil {
			if e = m.Services.RestartVerified(ctx, platform.CaddyService); e != nil {
				return false, e
			}
			if e = m.verifyPanel(ctx, p.After.Prefix); e != nil {
				return false, e
			}
		}
		return true, nil
	}
	if dnsPlan(p) {
		if m.DNS == nil {
			return false, errors.New("DNS runtime unavailable")
		}
		return m.DNS.ApplySystemRuntime(ctx, p)
	}
	if !m.ExternalWorker && p.Request.Kind != "caddy-heal" {
		return false, errors.New("external restart worker required")
	}
	units := systemUnits(p)
	if len(units) == 0 {
		return false, errors.New("unsupported service runtime plan")
	}
	if p.Request.Kind == "panel-path" {
		if e := m.Services.DaemonReload(ctx); e != nil {
			return false, e
		}
	}
	count := 0
	for _, u := range units {
		got, e := m.Services.Inspect(ctx, u)
		if e != nil {
			return false, e
		}
		if got.Load != "loaded" || got.Active != "active" {
			if p.Request.Target == "modules" {
				continue
			}
			return false, errors.New("required service inactive")
		}
		if e = m.Services.RestartVerified(ctx, u); e != nil {
			return false, e
		}
		count++
	}
	if count == 0 {
		return false, errors.New("no active managed service to restart")
	}
	if p.Request.Kind == "panel-path" || p.Request.Target == "panel" {
		if e := m.verifyPanel(ctx, p.After.Prefix); e != nil {
			return false, e
		}
	}
	return true, nil
}
func (m *SystemRuntimeMux) RestoreSystemRuntime(ctx context.Context, p SystemPlan, raw []byte) error {
	if dnsPlan(p) {
		if m.DNS == nil {
			return errors.New("DNS runtime unavailable")
		}
		return m.DNS.RestoreSystemRuntime(ctx, p, raw)
	}
	if !m.ExternalWorker && p.Request.Kind != "caddy-heal" {
		return errors.New("external restart worker required")
	}
	units := systemUnits(p)
	var snap jobRuntimeSnapshot
	if json.Unmarshal(raw, &snap) != nil || snap.Kind != p.Request.Kind || snap.Target != p.Request.Target || snap.OldPath != p.Request.OldPath || snap.NewPath != p.Request.NewPath || len(snap.Units) != len(units) {
		return errors.New("invalid restart recovery snapshot")
	}
	for i, s := range snap.Units {
		if s.Unit != units[i] {
			return errors.New("invalid restart unit snapshot")
		}
	}
	if p.Request.Kind == "panel-path" {
		if e := m.Services.DaemonReload(ctx); e != nil {
			return e
		}
	}
	if p.Request.Kind == "caddy-heal" {
		if e := m.Services.Restore(ctx, snap.Units[0]); e != nil {
			return e
		}
		if snap.PriorRouteHealthy {
			return m.verifyPanel(ctx, p.Before.Prefix)
		}
		return nil
	}
	for _, s := range snap.Units {
		if e := m.Services.Restore(ctx, s); e != nil {
			return e
		}
	}
	if p.Request.Kind == "panel-path" || p.Request.Target == "panel" {
		return m.verifyPanel(ctx, p.Before.Prefix)
	}
	return nil
}

func (m *SystemRuntimeMux) FinalizeSecurity(ctx context.Context, p SystemPlan) error {
	if p.Request.Kind != "security-save" {
		return errors.New("invalid security finalizer operation")
	}
	r, ok := m.DNS.(SecurityRuntimeFinalizer)
	if !ok {
		return errors.New("DNS security finalizer unavailable")
	}
	return r.FinalizeSecurity(ctx, p)
}
