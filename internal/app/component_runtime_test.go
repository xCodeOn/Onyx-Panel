package app

import (
	"context"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/components"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
)

func TestNativeComponentTypedServiceRuntime(t *testing.T) {
	c, _, _, spec := componentFixture(t)
	ctx := context.Background()
	unit := spec.Service
	f := &serviceFake{root: c.Root, active: map[string]bool{unit: true, platform.PanelService: true}, enabled: map[string]bool{unit: true, platform.PanelService: true}, gen: map[string]int{unit: 1, platform.PanelService: 1}, fixed: map[string]bool{unit: true, platform.PanelService: true}}
	captured, validated, drained := 0, 0, 0
	runtime := &NativeComponentServiceRuntime{Services: platform.ServiceJobs{Root: c.Root, Commands: f, CheckInterval: time.Millisecond, CheckTimeout: 50 * time.Millisecond, BeforeCounterReset: func(_ context.Context, units []string) error {
		if len(units) != 1 || units[0] != unit {
			t.Fatal("wrong counter capture")
		}
		captured++
		return nil
	}}, Drain: func(context.Context, string) error { drained++; return nil }, Validator: func(context.Context, components.Spec, string) error { validated++; return nil }}
	if e := runtime.QuiesceComponent(ctx, "fixture"); e != nil {
		t.Fatal(e)
	}
	if e := runtime.ValidateCandidate(ctx, spec, "fixture"); e != nil {
		t.Fatal(e)
	}
	raw, e := runtime.SnapshotComponent(ctx, spec)
	if e != nil {
		t.Fatal(e)
	}
	if e = runtime.ActivateComponent(ctx, spec); e != nil {
		t.Fatal(e)
	}
	if f.gen[unit] != 2 || f.gen[platform.PanelService] != 1 || captured != 1 || validated != 1 || drained != 1 {
		t.Fatal(f.gen, captured, validated, drained)
	}
	if e = runtime.RestoreComponent(ctx, spec, raw); e != nil {
		t.Fatal(e)
	}
	if f.gen[unit] != 3 || f.gen[platform.PanelService] != 1 || captured != 2 {
		t.Fatal("rollback runtime scope", f.gen, captured)
	}
	runtime.UnitInventory = func(context.Context, components.Spec) ([]string, error) { return []string{platform.PanelService}, nil }
	if _, e = runtime.SnapshotComponent(ctx, components.Specs()["openflux"]); e == nil {
		t.Fatal("panel restart injection accepted")
	}
}
