package platform

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/securitypolicy"
)

func adblockDeployFixture(t *testing.T, enabled bool) (*AdblockDeploymentAdapter, *unboundFixture, string, string) {
	t.Helper()
	root := t.TempDir()
	_ = os.Chmod(root, 0700)
	commands := &unboundFixture{active: true}
	runtime := UnboundRuntime{Commands: commands, TempDir: t.TempDir(), Interval: time.Millisecond, ReadyTimeout: 5 * time.Millisecond, Probe: func(context.Context, string, int) error { return nil }}
	adapter := &AdblockDeploymentAdapter{Root: root, Resolver: runtime}
	write := func(p, s string, mode os.FileMode) {
		p = adapter.path(p)
		if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(p, []byte(s), mode); e != nil {
			t.Fatal(e)
		}
	}
	write(host.Users, `{"users":[{"protocol":"awg20","server_address":"10.70.0.1/30","enabled":true}]}`, 0600)
	write(host.PanelData, `{"adblock":{"allow":["allowed.example.org"],"deny":["custom.example.org"]}}`, 0600)
	cache := "||ads.example.org^\n"
	write(adblockCachePath, cache, 0644)
	if enabled {
		write(adblockMarkerPath, "1", 0600)
		write(unboundMarkerPath, "1", 0600)
	}
	list, _ := securitypolicy.ParseList(strings.NewReader(cache))
	state := securitypolicy.AdblockState{Allow: []string{"allowed.example.org"}, Deny: []string{"custom.example.org"}}
	old, _, e := securitypolicy.MergeAdblock(list, state, []string{"10.70.0.1"})
	if e != nil {
		t.Fatal(e)
	}
	if enabled {
		write(adblockFragmentPath, old, 0644)
	}
	dir := stageDir(root)
	if e = os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	staged := filepath.Join(dir, "00.new")
	if e = os.WriteFile(staged, []byte(`{"users":[{"protocol":"awg31","server_address":"10.70.0.5/30","enabled":true}]}`), 0600); e != nil {
		t.Fatal(e)
	}
	return adapter, commands, old, staged
}
func TestAdblockDeploymentStagedRegistryAndRollback(t *testing.T) {
	a, f, old, staged := adblockDeployFixture(t, true)
	ctx := context.Background()
	step := host.RuntimeStep{Action: protocols.DeployAdblock}
	r := Runner{Root: a.Root, Commands: &fakeSystem{}, Adblock: a}
	if e := r.Validate(ctx, []host.StagedConfig{{Path: host.Users, File: staged}}); e != nil {
		t.Fatal(e)
	}
	raw, e := a.Snapshot(ctx, []host.RuntimeStep{step})
	if e != nil || len(raw) > 1<<20 {
		t.Fatal(e)
	}
	if e = a.Apply(ctx, step); e != nil {
		t.Fatal(e)
	}
	after, _ := os.ReadFile(a.path(adblockFragmentPath))
	if !strings.Contains(string(after), "10.70.0.5") || strings.Contains(string(after), "10.70.0.1") || !strings.Contains(string(after), "custom.example.org") {
		t.Fatal("new gateways not rendered")
	}
	// Reload is genuine runtime adapter call; persistence is not the health test.
	reloaded := false
	for _, op := range f.ops {
		if op == UnboundReload {
			reloaded = true
		}
	}
	if !reloaded {
		t.Fatal("resolver not reloaded")
	}
	// A new adapter instance must recover using only the compact durable receipt.
	fresh := &AdblockDeploymentAdapter{Root: a.Root, Resolver: a.Resolver}
	if e = fresh.Restore(ctx, raw, []host.RuntimeStep{step}); e != nil {
		t.Fatal(e)
	}
	got, _ := os.ReadFile(a.path(adblockFragmentPath))
	if string(got) != old {
		t.Fatal("old config not restored")
	}
}
func TestAdblockDeploymentFailedDNSAndDisabled(t *testing.T) {
	a, _, old, staged := adblockDeployFixture(t, true)
	ctx := context.Background()
	step := host.RuntimeStep{Action: protocols.DeployAdblock}
	runtime := a.Resolver.(UnboundRuntime)
	runtime.Probe = func(_ context.Context, _ string, code int) error {
		raw, _ := os.ReadFile(a.path(adblockFragmentPath))
		if code == 3 && strings.Contains(string(raw), "10.70.0.5") {
			return errors.New("fixture NXDOMAIN failed")
		}
		return nil
	}
	a.Resolver = runtime
	if e := a.Validate(ctx, []host.StagedConfig{{Path: host.Users, File: staged}}); e != nil {
		t.Fatal(e)
	}
	raw, e := a.Snapshot(ctx, []host.RuntimeStep{step})
	if e != nil {
		t.Fatal(e)
	}
	if e = a.Apply(ctx, step); e == nil {
		t.Fatal("bad DNS policy accepted")
	}
	if e = a.Restore(ctx, raw, []host.RuntimeStep{step}); e != nil {
		t.Fatal(e)
	}
	got, _ := os.ReadFile(a.path(adblockFragmentPath))
	if string(got) != old {
		t.Fatal("rollback failed")
	}
	a, f, _, staged := adblockDeployFixture(t, false)
	if e = a.Validate(ctx, []host.StagedConfig{{Path: host.Users, File: staged}}); e != nil {
		t.Fatal(e)
	}
	raw, e = a.Snapshot(ctx, []host.RuntimeStep{step})
	if e != nil {
		t.Fatal(e)
	}
	if e = a.Apply(ctx, step); e != nil {
		t.Fatal(e)
	}
	if e = a.Restore(ctx, raw, []host.RuntimeStep{step}); e != nil || len(f.ops) != 0 {
		t.Fatal("disabled policy caused effects", e, f.ops)
	}
}
func TestAdblockDeploymentDriftAndGate(t *testing.T) {
	a, f, _, staged := adblockDeployFixture(t, true)
	ctx := context.Background()
	step := host.RuntimeStep{Action: protocols.DeployAdblock}
	if e := a.Validate(ctx, []host.StagedConfig{{Path: host.Users, File: staged}}); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(a.path(adblockFragmentPath), []byte("unmanaged"), 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := a.Snapshot(ctx, []host.RuntimeStep{step}); e == nil {
		t.Fatal("unmanaged config accepted")
	}
	for _, op := range f.ops {
		if op == UnboundReload || op == UnboundRestart {
			t.Fatal("unmanaged config changed runtime")
		}
	}
	if _, e := NewQualifiedAdblockDeployment(nil, "/tmp"); e == nil {
		t.Fatal("production gate bypass")
	}
}
