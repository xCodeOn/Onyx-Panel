package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/securitypolicy"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type systemRuntimeFixture struct {
	root         string
	fail, rolled bool
	calls        int
}

func (r *systemRuntimeFixture) ValidateSystem(context.Context, SystemPlan) error { return nil }
func (r *systemRuntimeFixture) SnapshotSystem(context.Context, SystemPlan) ([]byte, error) {
	return []byte("fixture-before"), nil
}
func (r *systemRuntimeFixture) ApplySystemRuntime(_ context.Context, p SystemPlan) (bool, error) {
	r.calls++
	for _, f := range p.Files {
		b, e := os.ReadFile(filepath.Join(r.root, strings.TrimPrefix(f.Path, "/")))
		if f.Exists && (e != nil || string(b) != string(f.Data)) || !f.Exists && !os.IsNotExist(e) {
			return false, errors.New("candidate not published")
		}
	}
	if r.fail {
		return false, errors.New("fixture failure")
	}
	return true, nil
}
func (r *systemRuntimeFixture) RestoreSystemRuntime(_ context.Context, _ SystemPlan, raw []byte) error {
	r.rolled = string(raw) == "fixture-before"
	return nil
}

type fixtureBlocklist struct{ calls int }

func (b *fixtureBlocklist) FetchBlocklist(context.Context) ([]byte, error) {
	b.calls++
	return []byte("||ads.example.org^\n||tracker.example.org^\n@@||allowed.example.org^\n"), nil
}

type manualFixture struct {
	existing, verified securitypolicy.FirewallState
	fail, restored     bool
}

func (m *manualFixture) InspectManualFirewall(context.Context) (securitypolicy.FirewallState, securitypolicy.FirewallState, error) {
	return m.existing, m.verified, nil
}
func (m *manualFixture) set(spec string, on bool) {
	remove := func(a []string) []string {
		n := []string{}
		for _, p := range a {
			if p != spec {
				n = append(n, p)
			}
		}
		return n
	}
	m.existing.Rules = remove(m.existing.Rules)
	m.verified.Rules = remove(m.verified.Rules)
	if on {
		m.existing.Rules = append(m.existing.Rules, spec)
		m.verified.Rules = append(m.verified.Rules, spec)
	}
}
func (m *manualFixture) ApplyManualPort(_ context.Context, spec string, on bool) error {
	m.set(spec, on)
	if m.fail {
		return errors.New("fixture failed")
	}
	return nil
}
func (m *manualFixture) RestoreManualPort(_ context.Context, spec string, old bool) error {
	m.set(spec, old)
	m.restored = true
	return nil
}
func fixtureSystem(t *testing.T) (*FixtureSystem, *systemRuntimeFixture, *fixtureBlocklist) {
	t.Helper()
	root := t.TempDir()
	os.Chmod(root, 0700)
	p := store.Under(root)
	for _, dir := range []string{p.StateDir, p.ConfigDir, filepath.Join(root, "etc/caddy"), filepath.Join(root, "etc/systemd/system"), filepath.Join(root, "etc/unbound/unbound.conf.d")} {
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e := store.AtomicJSON(p.Data, store.Document{"unknown": 42, "adblock": store.Document{"future": "keep"}}); e != nil {
		t.Fatal(e)
	}
	if e := store.AtomicJSON(p.Users, store.Document{"users": []any{}}); e != nil {
		t.Fatal(e)
	}
	caddy := "example.test {\n    handle /panel-test/* {\n        reverse_proxy 127.0.0.1:8090\n    }\n    reverse_proxy 127.0.0.1:8080\n}\n"
	if e := os.WriteFile(filepath.Join(root, "etc/caddy/Caddyfile"), []byte(caddy), 0640); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(root, "etc/systemd/system/onyx-panel.service"), []byte("[Service]\nEnvironment=ONYX_PANEL_PATH=/panel-test\n"), 0644); e != nil {
		t.Fatal(e)
	}
	r := &systemRuntimeFixture{root: root}
	b := &fixtureBlocklist{}
	return &FixtureSystem{Root: root, Prefix: "/panel-test", Runtime: r, Blocklist: b, JobWorkerReady: true}, r, b
}
func TestFixtureSystemPolicyRollback(t *testing.T) {
	f, r, b := fixtureSystem(t)
	ctx := context.Background()
	now := time.Unix(1800000000, 0)
	f.Clock = func() time.Time { return now }
	call := func(req SystemRequest, allow, deny string) (SystemReceipt, error) {
		return f.ApplySystem(ctx, req, func(s SystemState) (SystemState, error) { return systemTransition(s, req, allow, deny) })
	}
	rec, e := call(SystemRequest{Kind: "unbound-toggle", Enabled: true}, "", "")
	if e != nil || !rec.Applied {
		t.Fatal(rec, e)
	}
	r.fail = true
	rec, e = call(SystemRequest{Kind: "unbound-toggle", Enabled: false}, "", "")
	if e == nil || rec.Applied || !r.rolled {
		t.Fatal(rec, e)
	}
	if _, e = os.Stat(f.path(systemUnbound)); e != nil {
		t.Fatal("old marker not restored", e)
	}
	r.fail = false
	rec, e = call(SystemRequest{Kind: "adblock-save", Enabled: true}, "ads.example.org", "custom.example.org")
	if e != nil || !rec.Applied || rec.Domains != 2 || b.calls != 1 {
		t.Fatal(rec, e, b.calls)
	}
	data, e := store.ReadObject(f.path(systemPanelData))
	if e != nil || store.Integer(data["unknown"]) != 42 || store.Object(data["adblock"])["future"] != "keep" {
		t.Fatal(data, e)
	}
	before, _ := os.ReadFile(f.path(systemAdblockConf))
	r.fail = true
	rec, e = call(SystemRequest{Kind: "adblock-update", Refresh: true}, "", "")
	if e == nil || rec.Applied || b.calls != 2 {
		t.Fatal(rec, e, b.calls)
	}
	after, _ := os.ReadFile(f.path(systemAdblockConf))
	if string(after) != string(before) {
		t.Fatal("blocklist rollback changed config")
	}
	r.fail = false
	if _, e = call(SystemRequest{Kind: "unbound-toggle", Enabled: false}, "", ""); e == nil {
		t.Fatal("disabled resolver with active adblock")
	}
	rec, e = call(SystemRequest{Kind: "adblock-save", Enabled: false}, "", "")
	if e != nil || !rec.Applied {
		t.Fatal(rec, e)
	}
	if _, e = os.Stat(f.path(systemAdblockConf)); !os.IsNotExist(e) {
		t.Fatal("old adblock conf left")
	}
}
func TestFixtureSystemManualOwnership(t *testing.T) {
	f, _, _ := fixtureSystem(t)
	m := &manualFixture{existing: securitypolicy.FirewallState{Rules: []string{"22/tcp"}}}
	f.Firewall = m
	call := func(port int, on bool) (SystemReceipt, error) {
		r := SystemRequest{Kind: "firewall-port", Port: port, Protocol: "tcp", Enabled: on}
		return f.ApplySystem(context.Background(), r, func(s SystemState) (SystemState, error) { return systemTransition(s, r, "", "") })
	}
	if _, e := call(22, true); e == nil {
		t.Fatal("administrator rule adopted")
	}
	if r, e := call(34567, true); e != nil || !r.Applied {
		t.Fatal(r, e)
	}
	m.fail = true
	if r, e := call(34567, false); e == nil || r.Applied || !m.restored || !hasRule(m.existing.Rules, "34567/tcp") {
		t.Fatal(r, e, m.existing)
	}
	d, e := store.ReadObject(f.path(systemManual))
	if e != nil || !hasRule(stringList(d["rules"]), "34567/tcp") {
		t.Fatal(d, e)
	}
	m.fail = false
	if r, e := call(34567, false); e != nil || !r.Applied || hasRule(m.existing.Rules, "34567/tcp") {
		t.Fatal(r, e)
	}
}
func TestFixtureSystemDurableJob(t *testing.T) {
	f, r, _ := fixtureSystem(t)
	ctx := context.Background()
	now := time.Unix(1800000000, 0)
	f.Clock = func() time.Time { return now }
	req := SystemRequest{Kind: "panel-path", OldPath: "/panel-test", NewPath: "/new-panel"}
	rec, e := f.ApplySystem(ctx, req, func(s SystemState) (SystemState, error) { return systemTransition(s, req, "", "") })
	if e != nil || !rec.Scheduled || rec.Applied || r.calls != 0 {
		t.Fatal(rec, e)
	}
	unit, _ := os.ReadFile(f.path(systemUnit))
	if !strings.Contains(string(unit), "/panel-test") {
		t.Fatal("changed before scheduled worker")
	}
	if ran, e := f.RunPendingSystemJob(ctx, false); ran || e == nil {
		t.Fatal("executed before response flush")
	}
	if ran, e := f.RunPendingSystemJob(ctx, true); ran || e != nil {
		t.Fatal("executed too early", ran, e)
	}
	now = now.Add(3 * time.Second)
	if ran, e := f.RunPendingSystemJob(ctx, true); !ran || e != nil {
		t.Fatal(ran, e)
	}
	unit, _ = os.ReadFile(f.path(systemUnit))
	if !strings.Contains(string(unit), "/new-panel") {
		t.Fatal("path not applied")
	}
	status, e := store.ReadObject(f.statusPath())
	if e != nil || status["phase"] != "done" {
		t.Fatal(status, e)
	}
	if ran, e := f.RunPendingSystemJob(ctx, true); ran || e != nil {
		t.Fatal("job repeated", ran, e)
	}
	// Schedule another path and force runtime failure, exact old path restored.
	req.OldPath, req.NewPath = "/new-panel", "/failed-panel"
	rec, e = f.ApplySystem(ctx, req, func(s SystemState) (SystemState, error) { return systemTransition(s, req, "", "") })
	if e != nil || !rec.Scheduled {
		t.Fatal(rec, e)
	}
	now = now.Add(3 * time.Second)
	r.fail = true
	ran, e := f.RunPendingSystemJob(ctx, true)
	if !ran || e == nil || !r.rolled {
		t.Fatal(ran, e)
	}
	unit, _ = os.ReadFile(f.path(systemUnit))
	if !strings.Contains(string(unit), "/new-panel") || strings.Contains(string(unit), "/failed-panel") {
		t.Fatal("path rollback failed")
	}
	status, _ = store.ReadObject(f.statusPath())
	if status["phase"] != "failed" {
		t.Fatal(status)
	}
}
