package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type securityDNSFixture struct {
	dnsFixtureResolver
	stopFail bool
	stops    int
}

func (r *securityDNSFixture) Stop(context.Context) error {
	r.stops++
	if r.stopFail {
		return errors.New("fixture stop failure")
	}
	r.active = false
	return nil
}

type interruptedSecurityRuntime struct {
	DNSSystemRuntime
	afterApply  bool
	afterCommit bool
}

func (r *interruptedSecurityRuntime) ApplySystemRuntime(ctx context.Context, p SystemPlan) (bool, error) {
	ok, e := r.DNSSystemRuntime.ApplySystemRuntime(ctx, p)
	if ok && e == nil && r.afterApply {
		panic("fixture process interrupted before outer commit")
	}
	return ok, e
}
func (r *interruptedSecurityRuntime) FinalizeSecurity(ctx context.Context, p SystemPlan) error {
	if r.afterCommit {
		return errors.New("fixture interruption after outer commit")
	}
	return r.DNSSystemRuntime.FinalizeSecurity(ctx, p)
}

type securityTestSetup struct {
	a                *App
	p                store.Paths
	n                *FixtureNetwork
	s                *FixtureSystem
	resolver         *securityDNSFixture
	runtime          *fixtureNetworkRuntime
	dns              DNSSystemRuntime
	oldData, oldXray []byte
	xray             string
}

func securityFixture(t *testing.T) securityTestSetup {
	t.Helper()
	a, p, _, _ := fixture(t)
	root := filepath.Dir(filepath.Dir(p.ConfigDir))
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	for _, d := range []string{"etc/onyx-panel-xray", "usr/local/sbin"} {
		if e := os.MkdirAll(filepath.Join(root, d), 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e := store.UpdateObject(p.Data, func(d store.Document) error {
		d["defense"] = store.Document{"port": 18081}
		d["bypass"] = store.Document{"future": "preserved", "honeypot": false}
		// Keep >53-bit counter exactly through journal serialization and rollback.
		d["big_counter"] = json.Number("9007199254740993")
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	oldData, e := os.ReadFile(p.Data)
	if e != nil {
		t.Fatal(e)
	}
	oldXray := []byte("{ \"old\": 1 }\n")
	x := filepath.Join(root, strings.TrimPrefix(host.XrayConfig, "/"))
	if e = os.WriteFile(x, oldXray, 0640); e != nil {
		t.Fatal(e)
	}
	core := &fixtureNetworkRuntime{}
	n := &FixtureNetwork{Root: root, Runtime: core, Xray: protocols.XrayRenderConfig{Path: "/vless-0123456789abcdef01234567"}, DefensePort: 18081}
	res := &securityDNSFixture{dnsFixtureResolver: dnsFixtureResolver{root: root}}
	dns := DNSSystemRuntime{Resolver: res, ReconfigureXrayDNS: n.ReconfigureDNSLocked, ApplySecurityPolicy: n.ReconfigureSecurityLocked, ResolveSecurityPolicy: n.ResolveSecurityLocked}
	s := &FixtureSystem{Root: root, Prefix: a.cfg.Prefix, Clock: a.cfg.Clock, Runtime: &SystemRuntimeMux{DNS: dns}}
	a.cfg.Network = n
	a.cfg.System = s
	return securityTestSetup{a, p, n, s, res, core, dns, oldData, oldXray, x}
}
func assertSecurityOld(t *testing.T, q securityTestSetup, old []byte) {
	t.Helper()
	d, e := os.ReadFile(q.p.Data)
	if e != nil || string(d) != string(old) {
		t.Fatal("old data not exactly restored", e)
	}
	x, e := os.ReadFile(q.xray)
	if e != nil || string(x) != string(q.oldXray) {
		t.Fatal("old core bytes changed", e)
	}
	fi, e := os.Stat(q.xray)
	if e != nil || fi.Mode().Perm() != 0640 {
		t.Fatal("old core mode changed", e)
	}
	if _, e = os.Stat(q.n.Root + systemUnbound); !os.IsNotExist(e) {
		t.Fatal("old marker not restored", e)
	}
	if q.resolver.active {
		t.Fatal("previously inactive resolver left active")
	}
	if _, e = os.Stat(q.s.journal()); !os.IsNotExist(e) {
		t.Fatal("outer journal not cleaned", e)
	}
}
func TestCombinedSecuritySaveCommitAndFailure(t *testing.T) {
	for _, scenario := range []string{"success", "resolver-failure", "core-failure"} {
		t.Run(scenario, func(t *testing.T) {
			q := securityFixture(t)
			q.resolver.restartFail = scenario == "resolver-failure"
			q.runtime.fail = scenario == "core-failure"
			cookie := signin(t, q.a, "admin", "test-admin-password")
			old, _ := os.ReadFile(q.p.Data)
			csrf := q.a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
			form := url.Values{"csrf": {csrf}, "fragment": {"light"}, "fp_pool": {"chrome,firefox"}, "least_ping": {"1"}, "honeypot": {"1"}, "unbound": {"1"}}
			w := req(q.a, "POST", "/panel-test/security-save", form.Encode(), cookie, "", "application/x-www-form-urlencoded")
			if scenario != "success" {
				if w.Code == 200 {
					t.Fatal("failed combined operation reported success", w.Body.String())
				}
				assertSecurityOld(t, q, old)
				if scenario == "core-failure" && (!q.runtime.restore || q.resolver.stops != 1) {
					t.Fatal("missing exact rollback effects")
				}
				return
			}
			assertCode(t, w, 200)
			d, _ := store.ReadObject(q.p.Data)
			bp := store.Object(d["bypass"])
			defense := store.Object(d["defense"])
			if bp["fragment"] != "light" || bp["future"] != "preserved" || !store.Boolean(bp["honeypot"]) || store.Integer(d["big_counter"]) != 9007199254740993 || store.Object(defense["runtime"])["status"] != "pending" {
				t.Fatal("combined commit wrong", bp, defense)
			}
			if !q.resolver.active {
				t.Fatal("resolver not confirmed")
			}
			xr, e := store.ReadObject(q.xray)
			if e != nil || len(store.Array(store.Object(xr["dns"])["servers"])) != 1 {
				t.Fatal("new DNS core route absent", e)
			}
			if _, e = os.Stat(q.s.journal()); !os.IsNotExist(e) {
				t.Fatal("outer journal retained", e)
			}
		})
	}
}

func testSecurityTransition(s NetworkState) (NetworkState, error) {
	s.Bypass = store.Document{"fragment": "light", "fp_pool": []string{"chrome", "firefox"}, "least_ping": true, "honeypot": true}
	s.Unbound = true
	return s, nil
}
func TestCombinedSecurityCrashBeforeAndAfterOuterCommit(t *testing.T) {
	for _, stage := range []string{"prepared", "committed"} {
		t.Run(stage, func(t *testing.T) {
			q := securityFixture(t)
			r := &interruptedSecurityRuntime{DNSSystemRuntime: q.dns, afterApply: stage == "prepared", afterCommit: stage == "committed"}
			q.s.Runtime = r
			ctx := context.Background()
			if stage == "prepared" {
				func() {
					defer func() {
						if recover() == nil {
							t.Fatal("expected interruption")
						}
					}()
					_ = q.s.ApplySecuritySave(ctx, q.n, testSecurityTransition)
				}()
			} else if e := q.s.ApplySecuritySave(ctx, q.n, testSecurityTransition); e == nil {
				t.Fatal("uncertain finalization succeeded")
			}
			var j systemJournal
			if e := store.ReadJSON(q.s.journal(), &j); e != nil || j.Phase != stage {
				t.Fatal("outer journal phase", j.Phase, e)
			}
			// Match real startup ordering: host coordinator recovery precedes system
			// recovery. New serving cannot start until both are resolved.
			engine := host.DeploymentEngine{Root: q.n.Root, Runner: q.runtime}
			if stage == "committed" {
				candidate, e := os.ReadFile(q.p.Data)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(q.p.Data, []byte(`{"external":true}`), 0600); e != nil {
					t.Fatal(e)
				}
				if e = engine.Recover(ctx); e == nil {
					t.Fatal("host startup committed despite outer drift")
				}
				if e = q.s.RecoverSystem(ctx); e == nil {
					t.Fatal("system committed receipt cleared despite drift")
				}
				if _, e = os.Stat(q.s.journal()); e != nil {
					t.Fatal("outer conflict receipt lost", e)
				}
				if e = os.WriteFile(q.p.Data, candidate, 0600); e != nil {
					t.Fatal(e)
				}
			}
			if e := engine.Recover(ctx); e != nil {
				t.Fatal(e)
			}
			r.afterApply = false
			r.afterCommit = false
			if e := q.s.RecoverSystem(ctx); e != nil {
				t.Fatal(e)
			}
			if stage == "prepared" {
				assertSecurityOld(t, q, q.oldData)
				if q.resolver.stops != 1 || !q.runtime.restore {
					t.Fatal("old runtime not restored")
				}
			}
			if stage == "committed" {
				d, _ := store.ReadObject(q.p.Data)
				if !store.Boolean(store.Object(d["bypass"])["honeypot"]) || !q.resolver.active {
					t.Fatal("committed state lost")
				}
				if _, e := os.Stat(q.s.journal()); !os.IsNotExist(e) {
					t.Fatal("outer cleanup failed", e)
				}
			}
		})
	}
}
