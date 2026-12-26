package app

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type runtimePinnerFunc func(context.Context, NetworkState) (NetworkState, error)

func (f runtimePinnerFunc) PinNetworkRuntime(ctx context.Context, s NetworkState) (NetworkState, error) {
	return f(ctx, s)
}
func pinCascadeFixture() store.Document {
	return store.Document{"id": "aaaaaaaaaaaaaaaa", "enabled": true, "mode": "all", "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "address": "cascade.example.test", "port": 443, "network": "xhttp", "security": "tls", "stream": store.Document{"xhttpSettings": store.Document{"path": "/vless-fixture"}}}
}
func TestNetworkRuntimePinCopiesAndSelects(t *testing.T) {
	cascade := pinCascadeFixture()
	disabled := pinCascadeFixture()
	disabled["id"] = "bbbbbbbbbbbbbbbb"
	disabled["enabled"] = false
	disabled["address"] = "private.example.test"
	calls := 0
	resolve := func(_ context.Context, host string) ([]net.IP, error) {
		calls++
		if host == "private.example.test" {
			t.Fatal("disabled record unexpectedly resolved")
		}
		if calls%2 == 0 {
			return []net.IP{net.ParseIP("8.8.8.8"), net.ParseIP("2001:4860:4860::8888"), net.ParseIP("9.9.9.9")}, nil
		}
		return []net.IP{net.ParseIP("9.9.9.9"), net.ParseIP("8.8.8.8"), net.ParseIP("2001:4860:4860::8888")}, nil
	}
	s := NetworkState{Cascades: []store.Document{cascade, disabled}, Warp: store.Document{"private_key": strings.Repeat("A", 43) + "=", "endpoint": "engage.cloudflareclient.com:2408"}}
	got, e := PinNetworkRuntime(context.Background(), s, resolve, "panel.example.test")
	if e != nil {
		t.Fatal(e)
	}
	if store.String(got.Cascades[0]["address"]) != "8.8.8.8" || store.String(got.Warp["endpoint"]) != "8.8.8.8:2408" {
		t.Fatal("runtime endpoint not deterministically pinned")
	}
	if store.String(store.Object(store.Object(got.Cascades[0]["stream"])["tlsSettings"])["serverName"]) != "cascade.example.test" {
		t.Fatal("TLS SNI lost")
	}
	if cascade["address"] != "cascade.example.test" || s.Warp["endpoint"] != "engage.cloudflareclient.com:2408" || store.Object(cascade["stream"])["tlsSettings"] != nil {
		t.Fatal("stored UI state mutated")
	}
	if got.Cascades[1]["address"] != "private.example.test" {
		t.Fatal("disabled record rewritten")
	}
	if calls != 2 {
		t.Fatalf("expected 2 public DNS checks, got %d", calls)
	}
	mixed := func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("8.8.8.8"), net.ParseIP("192.168.1.1")}, nil
	}
	if _, e = PinNetworkRuntime(context.Background(), s, mixed, "panel.example.test"); e == nil {
		t.Fatal("mixed DNS accepted")
	}
}
func TestFixtureNetworkPinnedDeployment(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	paths := store.Under(root)
	for _, dir := range []string{paths.StateDir, paths.ConfigDir, filepath.Join(root, "etc/onyx-panel-xray"), filepath.Join(root, "usr/local/sbin")} {
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e := store.AtomicJSON(paths.Data, store.Document{}); e != nil {
		t.Fatal(e)
	}
	if e := store.AtomicJSON(paths.Users, store.Document{"users": []store.Document{{"id": "0123456789abcdef", "protocol": "vless", "secret": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "enabled": true, "backend_port": 443}}}); e != nil {
		t.Fatal(e)
	}
	runtime := &fixtureNetworkRuntime{}
	f := FixtureNetwork{Root: root, Runtime: runtime, Xray: protocols.XrayRenderConfig{Path: "/vless-0123456789abcdef01234567"}}
	transition := func(s NetworkState) (NetworkState, error) {
		s.Cascades = []store.Document{pinCascadeFixture()}
		return s, nil
	}
	statePath := filepath.Join(paths.StateDir, "cascades.json")
	if e := f.ApplyNetwork(context.Background(), transition); e == nil {
		t.Fatal("missing trusted pinner accepted")
	}
	if _, e := os.Stat(statePath); !os.IsNotExist(e) {
		t.Fatal("failed candidate stored")
	}
	f.Pinner = runtimePinnerFunc(func(_ context.Context, s NetworkState) (NetworkState, error) { return s, nil })
	if e := f.ApplyNetwork(context.Background(), transition); e == nil {
		t.Fatal("un-pinned output from injected pinner accepted")
	}
	f.Pinner = nil

	bad := false
	calls := 0
	f.Prober = NativeNetworkProber{Resolver: func(context.Context, string) ([]net.IP, error) {
		calls++
		if bad {
			return []net.IP{net.ParseIP("8.8.8.8"), net.ParseIP("10.0.0.1")}, nil
		}
		return []net.IP{net.ParseIP("9.9.9.9"), net.ParseIP("8.8.8.8")}, nil
	}}
	if e := f.ApplyNetwork(context.Background(), transition); e != nil {
		t.Fatal(e)
	}
	var records []store.Document
	if e := store.ReadJSON(statePath, &records); e != nil {
		t.Fatal(e)
	}
	if len(records) != 1 || records[0]["address"] != "cascade.example.test" {
		t.Fatal("persisted policy was pinned instead of preserving original host")
	}
	runtimePath := filepath.Join(root, "etc/onyx-panel-xray/config.json")
	runtimeConfig, e := os.ReadFile(runtimePath)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(string(runtimeConfig), "\"address\": \"8.8.8.8\"") || !strings.Contains(string(runtimeConfig), "\"serverName\": \"cascade.example.test\"") {
		t.Fatal("runtime not pinned or hostname verification lost")
	}
	bad = true
	if e = f.ApplyNodeRouting(context.Background(), store.Document{"block_torrents": true}); e == nil {
		t.Fatal("rebinding candidate accepted")
	}
	after, _ := os.ReadFile(runtimePath)
	if string(after) != string(runtimeConfig) {
		t.Fatal("runtime modified after rejected DNS")
	}
	if calls != 2 {
		t.Fatalf("expected DNS revalidation in each runtime candidate: %d", calls)
	}
	// A pre-existing hostname record without a pinner cannot be redeployed,
	// but its removal should remain possible without contacting the dead host.
	f.Prober = nil
	if e = f.ApplyNodeRouting(context.Background(), store.Document{"block_torrents": true}); e == nil {
		t.Fatal("existing remote hostname redeployed without pinner")
	}
	if e = f.ApplyNetwork(context.Background(), func(s NetworkState) (NetworkState, error) { s.Cascades = []store.Document{}; return s, nil }); e != nil {
		t.Fatalf("remote removal blocked by absent DNS pinner: %v", e)
	}
}
