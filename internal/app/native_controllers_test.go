package app

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/openflux"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type fixtureNetworkRuntime struct {
	fail, restore bool
	steps         []host.RuntimeStep
}

func (r *fixtureNetworkRuntime) Validate(context.Context, []host.StagedConfig) error { return nil }
func (r *fixtureNetworkRuntime) Snapshot(context.Context, []host.RuntimeStep) ([]byte, error) {
	return []byte("before"), nil
}
func (r *fixtureNetworkRuntime) Execute(_ context.Context, s host.RuntimeStep) error {
	r.steps = append(r.steps, s)
	if r.fail {
		return errors.New("fixture failure")
	}
	return nil
}
func (r *fixtureNetworkRuntime) Restore(_ context.Context, b []byte, _ []host.RuntimeStep) error {
	r.restore = string(b) == "before"
	return nil
}
func TestFixtureNetworkRollback(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	p := store.Under(root)
	for _, dir := range []string{p.StateDir, p.ConfigDir, filepath.Join(root, "etc/onyx-panel-xray"), filepath.Join(root, "usr/local/sbin")} {
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	data := store.Document{"unknown": 42, "bypass": store.Document{"future": "keep"}}
	users := store.Document{"users": []any{store.Document{"id": "0123456789abcdef", "protocol": "vless", "secret": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "enabled": true, "backend_port": 443}}}
	if e := store.AtomicJSON(p.Data, data); e != nil {
		t.Fatal(e)
	}
	if e := store.AtomicJSON(p.Users, users); e != nil {
		t.Fatal(e)
	}
	r := &fixtureNetworkRuntime{fail: true}
	f := FixtureNetwork{Root: root, Runtime: r, Xray: protocols.XrayRenderConfig{Path: "/vless-0123456789abcdef01234567"}}
	policy := store.Document{"direct_domains": []any{"domain:example.org"}, "block_torrents": true}
	if e := f.ApplyNodeRouting(context.Background(), policy); e == nil || !r.restore {
		t.Fatal(e, r.restore)
	}
	if _, e := os.Stat(filepath.Join(p.StateDir, "routing.json")); !os.IsNotExist(e) {
		t.Fatal("failed routing published")
	}
	r.fail = false
	if e := f.ApplyNodeRouting(context.Background(), policy); e != nil {
		t.Fatal(e)
	}
	d, e := store.ReadObject(filepath.Join(p.StateDir, "routing.json"))
	if e != nil || !store.Boolean(d["block_torrents"]) {
		t.Fatal(d, e)
	}
	x, e := store.ReadObject(filepath.Join(root, "etc/onyx-panel-xray/config.json"))
	if e != nil || len(store.Array(store.Object(x["routing"])["rules"])) == 0 {
		t.Fatal(x, e)
	}
	if e = f.ApplyNetwork(context.Background(), func(s NetworkState) (NetworkState, error) { s.Unbound = true; return s, nil }); e == nil {
		t.Fatal("unsupported Unbound accepted")
	}
	if e = f.ApplyNetwork(context.Background(), func(s NetworkState) (NetworkState, error) {
		s.Warp = store.Document{"metadata": "fixture"}
		s.Cascades = []store.Document{}
		return s, nil
	}); e != nil {
		t.Fatal(e)
	}
	d, e = store.ReadObject(filepath.Join(p.StateDir, "warp.json"))
	if e != nil || d["metadata"] != "fixture" {
		t.Fatal(d, e)
	}
	reality, e := protocols.RealityNewState(2053, "example.org:443", time.Now())
	if e != nil {
		t.Fatal(e)
	}
	before := len(r.steps)
	if e = f.ApplyNetwork(context.Background(), func(s NetworkState) (NetworkState, error) { s.Reality = reality; return s, nil }); e != nil {
		t.Fatal(e)
	}
	sawFW, sawXray := false, false
	for _, step := range r.steps[before:] {
		if step.Action == protocols.DeployFirewall {
			for _, p := range step.TCP {
				if p == 2053 {
					sawFW = true
				}
			}
		}
		if step.Action == protocols.DeployXray {
			sawXray = true
		}
	}
	if !sawFW || !sawXray {
		t.Fatal("Reality must apply firewall and Xray")
	}
	d, _ = store.ReadObject(p.Data)
	if store.Integer(d["unknown"]) != 42 {
		t.Fatal(d)
	}
}

type fixtureFluxRuntime struct {
	fail, restored bool
	applies        int
}

func (r *fixtureFluxRuntime) ValidateOpenFlux(context.Context, OpenFluxState, OpenFluxState) error {
	return nil
}
func (r *fixtureFluxRuntime) SnapshotOpenFlux(context.Context, OpenFluxState, OpenFluxState) ([]byte, error) {
	return []byte("before"), nil
}
func (r *fixtureFluxRuntime) ApplyOpenFluxRuntime(context.Context, OpenFluxState, OpenFluxState) error {
	r.applies++
	if r.fail {
		return errors.New("fixture failed")
	}
	return nil
}
func (r *fixtureFluxRuntime) RestoreOpenFluxRuntime(_ context.Context, b []byte, _, _ OpenFluxState) error {
	r.restored = string(b) == "before"
	return nil
}
func TestFixtureOpenFluxRollback(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	r := &fixtureFluxRuntime{}
	f := FixtureOpenFlux{Root: root, Runtime: r}
	now := time.Now()
	create := func(s OpenFluxState) (OpenFluxState, error) {
		p, e := openflux.MainConfig(nil, "https://docs.yandex.ru/d", "yandex", false, now)
		s.Main = p
		return s, e
	}
	if e := f.ApplyOpenFlux(context.Background(), create); e != nil {
		t.Fatal(e)
	}
	p, _ := openflux.ProfilePaths(root, "main")
	before, e := os.ReadFile(p.Key)
	if e != nil {
		t.Fatal(e)
	}
	s, e := f.ReadOpenFlux(context.Background())
	if e != nil || !openflux.Configured(s.Main) {
		t.Fatal(e)
	}
	r.fail = true
	rotate := func(s OpenFluxState) (OpenFluxState, error) {
		p, e := openflux.Rotate(s.Main, now.Add(time.Hour))
		s.Main = p
		return s, e
	}
	if e = f.ApplyOpenFlux(context.Background(), rotate); e == nil || !r.restored {
		t.Fatal(e)
	}
	after, _ := os.ReadFile(p.Key)
	if string(before) != string(after) {
		t.Fatal("key rollback failed")
	}
	if _, e = os.Stat(f.journal()); !os.IsNotExist(e) {
		t.Fatal("completed rollback journal remains")
	}
	r.fail = false
	if e = f.ApplyOpenFlux(context.Background(), func(s OpenFluxState) (OpenFluxState, error) { s.Main = store.Document{}; return s, nil }); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(p.Key); !os.IsNotExist(e) {
		t.Fatal("deleted profile key remains")
	}
}

func TestFixtureNetworkTUICPolicyBridge(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	p := store.Under(root)
	for _, d := range []string{p.StateDir, p.ConfigDir, filepath.Join(root, "etc/onyx-panel-xray"), filepath.Join(root, "etc/onyx-panel-tuic"), filepath.Join(root, "usr/local/sbin")} {
		if e := os.MkdirAll(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	id := "0123456789abcdef"
	if e := store.AtomicJSON(p.Data, store.Document{}); e != nil {
		t.Fatal(e)
	}
	if e := store.AtomicJSON(p.Users, store.Document{"users": []any{store.Document{"id": id, "protocol": "tuic", "secret": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "enabled": true, "backend_port": 9443}}}); e != nil {
		t.Fatal(e)
	}
	runtime := &fixtureNetworkRuntime{}
	f := FixtureNetwork{Root: root, Runtime: runtime, Xray: protocols.XrayRenderConfig{Path: "/vless-0123456789abcdef01234567", TLSReady: true, TUICManagedExternally: true, TUICStatsAddress: "127.0.0.1:10086", TUICBridgeKey: bytes.Repeat([]byte{7}, 32), TUICBridgePort: 10087, TUICBridgeOccupied: []int{}}}
	if e := f.ApplyNodeRouting(context.Background(), store.Document{"ipv4_domains": []any{"domain:example.org"}, "block_torrents": true}); e != nil {
		t.Fatal(e)
	}
	x, y := -1, -1
	for i, s := range runtime.steps {
		if s.Action == protocols.DeployXray {
			x = i
		}
		if s.Action == protocols.DeployTUIC {
			y = i
		}
	}
	if x < 0 || y <= x {
		t.Fatal("both separate cores must apply in order", runtime.steps)
	}
	for _, file := range []string{"etc/onyx-panel-xray/config.json", "etc/onyx-panel-tuic/config.json"} {
		if _, e := store.ReadObject(filepath.Join(root, file)); e != nil {
			t.Fatal(e)
		}
	}
}
func TestFixtureDNSCoreReconfigure(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	p := store.Under(root)
	for _, dir := range []string{p.StateDir, p.ConfigDir, filepath.Join(root, "etc/onyx-panel-xray")} {
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e := store.AtomicJSON(p.Data, store.Document{}); e != nil {
		t.Fatal(e)
	}
	if e := store.AtomicJSON(p.Users, store.Document{"users": []any{store.Document{"id": "0123456789abcdef", "protocol": "vless", "secret": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "enabled": true, "backend_port": 443}}}); e != nil {
		t.Fatal(e)
	}
	r := &fixtureNetworkRuntime{}
	f := FixtureNetwork{Root: root, Runtime: r, Xray: protocols.XrayRenderConfig{Path: "/vless-0123456789abcdef01234567"}}
	marker := filepath.Join(p.ConfigDir, "unbound.enabled")
	os.WriteFile(marker, []byte("1\n"), 0600)
	if e := f.ReconfigureDNSLocked(context.Background(), true); e != nil {
		t.Fatal(e)
	}
	d, e := store.ReadObject(filepath.Join(root, "etc/onyx-panel-xray/config.json"))
	if e != nil || len(store.Array(store.Object(d["dns"])["servers"])) != 1 {
		t.Fatal("DNS route absent", e)
	}
	os.Remove(marker)
	if e = f.ReconfigureDNSLocked(context.Background(), false); e != nil {
		t.Fatal(e)
	}
	d, _ = store.ReadObject(filepath.Join(root, "etc/onyx-panel-xray/config.json"))
	if _, ok := d["dns"]; ok {
		t.Fatal("system resolver fallback not rendered")
	}
	if e = f.ReconfigureDNSLocked(context.Background(), true); e == nil {
		t.Fatal("mismatched marker accepted")
	}
}
