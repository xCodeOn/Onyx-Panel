package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/clients"
	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type typedFixtureRunner struct {
	active              map[string]bool
	steps               []host.RuntimeStep
	snapshots, restores int
	fail                protocols.DeploymentAction
}

func (r *typedFixtureRunner) Validate(_ context.Context, s []host.StagedConfig) error {
	for _, f := range s {
		fi, e := os.Stat(f.File)
		if e != nil || fi.Mode().Perm() != 0600 {
			return errors.New("invalid staged privacy")
		}
		b, e := os.ReadFile(f.File)
		if e != nil {
			return e
		}
		if strings.HasSuffix(f.Path, ".json") && !json.Valid(b) {
			return errors.New("invalid staged JSON")
		}
	}
	return nil
}
func (r *typedFixtureRunner) Snapshot(context.Context, []host.RuntimeStep) ([]byte, error) {
	r.snapshots++
	return json.Marshal(r.active)
}
func (r *typedFixtureRunner) Execute(_ context.Context, s host.RuntimeStep) error {
	r.steps = append(r.steps, s)
	switch s.Action {
	case protocols.DeployDisable:
		delete(r.active, s.Unit)
	case protocols.DeployStart, protocols.DeployRestart:
		r.active[s.Unit] = true
	case protocols.DeployCheckActive:
		if !r.active[s.Unit] {
			return errors.New("unit inactive")
		}
	}
	if s.Action == r.fail {
		return errors.New("simulated runtime failure")
	}
	return nil
}
func (r *typedFixtureRunner) Restore(_ context.Context, b []byte, _ []host.RuntimeStep) error {
	r.restores++
	r.active = map[string]bool{}
	return json.Unmarshal(b, &r.active)
}
func typedFixture(t *testing.T) (*FixtureManager, store.Paths, *typedFixtureRunner) {
	t.Helper()
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	p := store.Under(root)
	for _, dir := range []string{p.ConfigDir, p.StateDir, filepath.Join(root, "etc/tproxy-server"), filepath.Join(root, "etc/onyx-panel-xray"), filepath.Join(root, "etc/onyx-panel-tuic"), filepath.Join(root, "etc/systemd/system"), filepath.Join(root, "etc/onyx-panel/awg"), filepath.Join(root, "usr/local/sbin")} {
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	for _, v := range []struct {
		path string
		data store.Document
	}{
		{p.Data, store.Document{}}, {p.Users, store.Document{"users": []any{}, "subscriptions": []any{}, "untouched": "retained"}},
		{filepath.Join(root, "etc/tproxy-server/profiles.json"), store.Document{"profiles": []any{}}}, {filepath.Join(root, "etc/onyx-panel-xray/config.json"), store.Document{"inbounds": []any{}}},
	} {
		if e := store.AtomicJSON(v.path, v.data); e != nil {
			t.Fatal(e)
		}
	}
	r := &typedFixtureRunner{active: map[string]bool{}}
	inventory := func(context.Context) (protocols.DeploymentState, error) {
		units, files, e := InspectInventoryFiles(root)
		if e != nil {
			return protocols.DeploymentState{}, e
		}
		active := map[string]bool{}
		for k, v := range r.active {
			if strings.HasPrefix(k, "onyx-panel-awg@") {
				active[strings.TrimSuffix(strings.TrimPrefix(k, "onyx-panel-awg@"), ".service")] = v
			}
		}
		return protocols.DeploymentState{ExistingUnits: units, AWGFiles: files, AWGActive: active, ExternalInterface: "eth0"}, nil
	}
	m, e := NewFixture(Config{Root: root, Path: "/vless-0123456789abcdef01234567", TLSReady: true, DeploymentRunner: r, Inventory: inventory, TUICCoreVersion: "sing-box fixture\nTags: with_quic,with_v2ray_api", TUICStatsAddress: "127.0.0.1:10086", TUICBridgeKey: bytes.Repeat([]byte{7}, 32), TUICBridgePort: 10087, TUICBridgeOccupied: []int{}})
	if e != nil {
		t.Fatal(e)
	}
	return m, p, r
}
func TestTypedFixtureAllSevenNativeClientLifecycles(t *testing.T) {
	for _, proto := range []string{"web", "mtproto", "vless", "hysteria", "tuic", "awg20", "awg31"} {
		t.Run(proto, func(t *testing.T) {
			m, p, r := typedFixture(t)
			ctx := context.Background()
			u, e := m.Create(ctx, "Native "+proto, proto, 1)
			if e != nil {
				t.Fatal(e)
			}
			id := store.String(u["id"])
			if id == "" || len(r.steps) == 0 {
				t.Fatal("missing real lifecycle intents")
			}
			direct := proto == "web" || proto == "mtproto"
			awg := strings.HasPrefix(proto, "awg")
			if direct {
				path := filepath.Join(m.root, "etc/systemd/system", "onyx-user-"+id+".service")
				if _, e = os.Stat(path); e != nil || !r.active["onyx-user-"+id+".service"] {
					t.Fatal("direct unit not created and activated", e)
				}
			}
			if proto == "tuic" {
				cfg, e := store.ReadObject(filepath.Join(m.root, "etc/onyx-panel-tuic/config.json"))
				if e != nil || len(store.Array(cfg["inbounds"])) != 1 {
					t.Fatal("separate TUIC config missing", e)
				}
				xray, e := store.ReadObject(filepath.Join(m.root, "etc/onyx-panel-xray/config.json"))
				if e != nil {
					t.Fatal(e)
				}
				bridge := false
				for _, v := range store.Array(xray["inbounds"]) {
					b := store.Object(v)
					if b["tag"] == "tuic-bridge" && b["listen"] == "127.0.0.1" {
						bridge = true
					}
				}
				if !bridge {
					t.Fatal("missing isolated Xray bridge")
				}
				xi, ti := -1, -1
				for i, s := range r.steps {
					switch s.Action {
					case protocols.DeployXray:
						xi = i
					case protocols.DeployTUIC:
						ti = i
					case protocols.DeployFirewall:
						for _, p := range s.TCP {
							if p == 10087 {
								t.Fatal("bridge port exposed by firewall")
							}
						}
					}
				}
				if xi < 0 || ti <= xi {
					t.Fatal("Xray bridge must activate before TUIC", r.steps)
				}
			}
			if awg {
				for _, suffix := range []string{".conf", ".json"} {
					fi, e := os.Stat(filepath.Join(m.root, "etc/onyx-panel/awg", id+suffix))
					if e != nil || fi.Mode().Perm() != 0600 {
						t.Fatal("missing private AWG artifact", e)
					}
				}
				if !r.active["onyx-panel-awg@"+id+".service"] {
					t.Fatal("AWG runtime not activated")
				}
			}
			n, s := len(r.steps), r.snapshots
			if e = m.Rename(ctx, id, "Renamed fixture"); e != nil || len(r.steps) != n || r.snapshots != s {
				t.Fatal("metadata unexpectedly restarted runtime", e)
			}
			if e = m.Toggle(ctx, id, false); e != nil {
				t.Fatal("disable", e)
			}
			if direct {
				if _, e = os.Stat(filepath.Join(m.root, "etc/systemd/system", "onyx-user-"+id+".service")); !os.IsNotExist(e) {
					t.Fatal("disabled direct unit remains")
				}
			}
			if awg {
				if _, e = os.Stat(filepath.Join(m.root, "etc/onyx-panel/awg", id+".conf")); !os.IsNotExist(e) {
					t.Fatal("disabled AWG config remains")
				}
			}
			if proto == "tuic" {
				cfg, e := store.ReadObject(filepath.Join(m.root, "etc/onyx-panel-tuic/config.json"))
				if e != nil || len(store.Array(cfg["inbounds"])) != 0 {
					t.Fatal("disabled TUIC must not leave listener", e)
				}
			}
			if e = m.Toggle(ctx, id, true); e != nil {
				t.Fatal("enable", e)
			}
			if e = m.Delete(ctx, id); e != nil {
				t.Fatal("delete", e)
			}
			state, e := store.ReadObject(p.Users)
			if e != nil || len(store.Array(state["users"])) != 0 || state["untouched"] != "retained" {
				t.Fatal("registry not preserved", e)
			}
			if r.restores != 0 {
				t.Fatal("successful lifecycle unexpectedly rolled back")
			}
		})
	}
}
func TestTypedFixtureFailureRollsBackWithoutCompensatingRerender(t *testing.T) {
	m, p, r := typedFixture(t)
	ctx := context.Background()
	u, e := m.Create(ctx, "MTProto", "mtproto", 2)
	if e != nil {
		t.Fatal(e)
	}
	id := store.String(u["id"])
	unit := filepath.Join(m.root, "etc/systemd/system", "onyx-user-"+id+".service")
	before, e := os.ReadFile(p.Users)
	if e != nil {
		t.Fatal(e)
	}
	oldUnit, e := os.ReadFile(unit)
	if e != nil {
		t.Fatal(e)
	}
	r.fail = protocols.DeployFirewall
	if e = m.Toggle(ctx, id, false); e == nil {
		t.Fatal("failed firewall accepted")
	}
	after, e := os.ReadFile(p.Users)
	if e != nil || string(before) != string(after) {
		t.Fatal("registry rollback mismatch")
	}
	unitAfter, e := os.ReadFile(unit)
	if e != nil || string(unitAfter) != string(oldUnit) || !r.active["onyx-user-"+id+".service"] {
		t.Fatal("unit or runtime rollback mismatch", e)
	}
	if r.restores != 1 {
		t.Fatalf("expected one journal compensation, got %d", r.restores)
	}
}
func TestTypedFixtureAccountExtrasAreAtomic(t *testing.T) {
	m, p, r := typedFixture(t)
	ctx := context.Background()
	oldData, e := os.ReadFile(p.Data)
	if e != nil {
		t.Fatal(e)
	}
	oldUsers, e := os.ReadFile(p.Users)
	if e != nil {
		t.Fatal(e)
	}
	r.fail = protocols.DeployCheckPort
	req := clients.AccountRequest{Name: "Account policy", Kind: "mtproto", MTProtoDevices: "2", Limit: "5"}
	if _, e = m.CreateAccount(ctx, req); e == nil {
		t.Fatal("unhealthy account accepted")
	}
	b, e := os.ReadFile(p.Data)
	if e != nil || string(b) != string(oldData) {
		t.Fatal("policy state changed on failure")
	}
	b, e = os.ReadFile(p.Users)
	if e != nil || string(b) != string(oldUsers) {
		t.Fatal("registry changed on failure")
	}
	r.fail = ""
	if _, e = m.CreateAccount(ctx, req); e != nil {
		t.Fatal("account", e)
	}
	b, e = os.ReadFile(p.Data)
	if e != nil || string(b) == string(oldData) {
		t.Fatal("policy extras not committed")
	}
	b, e = os.ReadFile(p.Users)
	if e != nil || string(b) == string(oldUsers) {
		t.Fatal("account registry not committed")
	}
}
func TestTypedFixtureRejectsStaleInventory(t *testing.T) {
	m, p, r := typedFixture(t)
	ctx := context.Background()
	m.config.Inventory = func(context.Context) (protocols.DeploymentState, error) {
		return protocols.DeploymentState{ExistingUnits: []string{"onyx-user-aabbccddeeff0011.service"}, AWGFiles: map[string]string{}, AWGActive: map[string]bool{}}, nil
	}
	before, e := os.ReadFile(p.Users)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = m.Create(ctx, "stale", "mtproto", 1); e == nil || len(r.steps) != 0 {
		t.Fatal("stale inventory reached runtime")
	}
	after, e := os.ReadFile(p.Users)
	if e != nil || string(before) != string(after) {
		t.Fatal("registry changed")
	}
}

func TestTUICRequiresSeparateVerifiedRuntime(t *testing.T) {
	m, p, r := typedFixture(t)
	before, e := os.ReadFile(p.Users)
	if e != nil {
		t.Fatal(e)
	}
	m.config.TUICCoreVersion = ""
	m.config.TUICStatsAddress = ""
	if _, e = m.Create(context.Background(), "TUIC blocked", "tuic", 1); !errors.Is(e, protocols.ErrTUICExternalCore) {
		t.Fatalf("unexpected result %v", e)
	}
	after, e := os.ReadFile(p.Users)
	if e != nil || string(before) != string(after) || len(r.steps) != 0 {
		t.Fatal("unqualified TUIC changed real state")
	}
}

func TestNativeMTProtoCustomPortVerifiedInventory(t *testing.T) {
	m, p, r := typedFixture(t)
	ctx := context.Background()
	before, _ := os.ReadFile(p.Users)
	m.config.PortInventory = func(context.Context) ([]int, []int, error) { return []int{12001}, nil, nil }
	if _, err := m.CreateWithPort(ctx, "Occupied fixture", "mtproto", 1, 12001); err == nil {
		t.Fatal("occupied port accepted")
	}
	after, _ := os.ReadFile(p.Users)
	if string(after) != string(before) || len(r.steps) != 0 {
		t.Fatal("port conflict mutated state")
	}
	u, err := m.CreateWithPort(ctx, "Custom fixture", "mtproto", 1, 12002)
	if err != nil {
		t.Fatal(err)
	}
	if store.Integer(u["backend_port"]) != 12002 {
		t.Fatal("custom port not retained", u)
	}
	if _, err = m.CreateWithPort(ctx, "Unsupported fixture", "vless", 1, 12003); err == nil {
		t.Fatal("unsupported port override")
	}
}

func TestNativeCRUDRejectsUnpinnedRemotePolicy(t *testing.T) {
	m, p, r := typedFixture(t)
	ctx := context.Background()
	if e := store.AtomicJSON(filepath.Join(p.StateDir, "cascades.json"), []store.Document{{"id": "aaaaaaaaaaaaaaaa", "enabled": true, "mode": "all", "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "address": "cascade.example.test", "port": 443, "network": "tcp", "security": "tls", "stream": store.Document{"tlsSettings": store.Document{"serverName": "cascade.example.test"}}}}); e != nil {
		t.Fatal(e)
	}
	before, _ := os.ReadFile(p.Users)
	if _, e := m.Create(ctx, "Must not bypass pins", "vless", 1); e == nil {
		t.Fatal("unpinned runtime accepted")
	}
	after, _ := os.ReadFile(p.Users)
	if string(before) != string(after) || len(r.steps) != 0 {
		t.Fatal("unsafe partial mutation")
	}
	seen := false
	m.config.PinRuntime = func(_ context.Context, c protocols.XrayRenderConfig, _ []protocols.Object) (protocols.XrayRenderConfig, error) {
		seen = true
		for _, v := range c.Cascades {
			v["address"] = "8.8.8.8"
			v["stream"] = map[string]any{"tlsSettings": map[string]any{"serverName": "cascade.example.test"}}
		}
		return c, nil
	}
	if _, e := m.Create(ctx, "Pinned config", "vless", 1); e != nil {
		t.Fatal(e)
	}
	if !seen {
		t.Fatal("pinner not invoked")
	}
	raw, _ := os.ReadFile(filepath.Join(p.StateDir, "cascades.json"))
	if !strings.Contains(string(raw), "cascade.example.test") || strings.Contains(string(raw), "8.8.8.8") {
		t.Fatal("stored endpoint overwritten")
	}
}
func TestFixtureClientRenderUsesCurrentUnboundMarker(t *testing.T) {
	m, p, _ := typedFixture(t)
	ctx := context.Background()
	marker := filepath.Join(p.ConfigDir, "unbound.enabled")
	cfgPath := filepath.Join(m.root, "etc/onyx-panel-xray/config.json")
	// Start configuration deliberately differs from current persisted marker.
	m.config.Unbound = false
	if e := os.WriteFile(marker, []byte("1"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := m.Create(ctx, "DNS enabled", "vless", 1); e != nil {
		t.Fatal(e)
	}
	d, e := store.ReadObject(cfgPath)
	if e != nil {
		t.Fatal(e)
	}
	if servers := store.Array(store.Object(d["dns"])["servers"]); len(servers) != 1 || servers[0] != "127.0.0.1" {
		t.Fatal("Unbound marker ignored", d["dns"])
	}
	if e = os.Remove(marker); e != nil {
		t.Fatal(e)
	}
	m.config.Unbound = true
	if _, e = m.Create(ctx, "DNS disabled", "vless", 1); e != nil {
		t.Fatal(e)
	}
	d, e = store.ReadObject(cfgPath)
	if e != nil || d["dns"] != nil {
		t.Fatal("deleted marker reverted by stale startup config", d["dns"], e)
	}
	if e = os.Symlink(cfgPath, marker); e != nil {
		t.Fatal(e)
	}
	before, _ := os.ReadFile(p.Users)
	if _, e = m.Create(ctx, "Invalid marker", "vless", 1); e == nil {
		t.Fatal("symlink marker accepted")
	}
	after, _ := os.ReadFile(p.Users)
	if !bytes.Equal(before, after) {
		t.Fatal("invalid marker committed client")
	}
}
