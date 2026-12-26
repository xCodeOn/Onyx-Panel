package app

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/engine"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func TestNativeFixtureCompositionSharesActualState(t *testing.T) {
	a, p, _, pw := fixture(t)
	root := filepath.Dir(filepath.Dir(p.ConfigDir))
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	for _, d := range []string{"etc/tproxy-server", "etc/onyx-panel-xray", "etc/onyx-panel-tuic", "etc/systemd/system", "etc/onyx-panel/awg", "usr/local/sbin"} {
		if e := os.MkdirAll(filepath.Join(root, d), 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e := store.AtomicJSON(filepath.Join(root, "etc/tproxy-server/profiles.json"), store.Document{"profiles": []any{}}); e != nil {
		t.Fatal(e)
	}
	life, cancel := context.WithCancel(context.Background())
	defer cancel()
	base := a.cfg
	base.Lifetime = life
	r := &fixtureNetworkRuntime{}
	inventory := func(context.Context) (protocols.DeploymentState, error) {
		units, files, e := engine.InspectInventoryFiles(root)
		return protocols.DeploymentState{ExistingUnits: units, AWGFiles: files, AWGActive: map[string]bool{}, ExternalInterface: "eth0"}, e
	}
	scheduler := &ExternalRestoreScheduler{Root: root, Domain: base.Domain, Version: base.Version, WorkerReady: true, Clock: base.Clock}
	bundle, e := ComposeNativeFixture(life, FixtureComposition{Base: base, RestoreScheduler: scheduler, Engine: engine.Config{Root: root, Path: "/vless-0123456789abcdef01234567", TLSReady: true, DeploymentRunner: r, Inventory: inventory, Clock: base.Clock}})
	if e != nil {
		t.Fatal(e)
	}
	if bundle.App == nil || bundle.Workers == nil || bundle.Network == nil || bundle.Clients == nil || bundle.App.cfg.NodeActions.PortProfiles == nil {
		t.Fatal("required native controller not bound")
	}
	a = bundle.App
	if a.cfg.Restore != scheduler {
		t.Fatal("external restore scheduler not composed")
	}
	cookie := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	body := url.Values{"name": {"Composed VLESS"}, "protocol": {"vless"}, "csrf": {csrf}}.Encode()
	assertCode(t, req(a, "POST", "/panel-test/add-user", body, cookie, "", "application/x-www-form-urlencoded"), 200)
	d, e := store.ReadObject(p.Users)
	if e != nil || len(store.Array(d["users"])) != 2 {
		t.Fatal("native controller did not publish registry", d, e)
	}
	if len(r.steps) == 0 {
		t.Fatal("missing typed deployment work")
	}
	if bundle.Workers.Snapshot()["metrics_sampler"].State != "unavailable" {
		t.Fatal("fixture unexpectedly bound real host metrics")
	}
	q := a.RuntimeReadiness(bundle.Workers)
	if q.AllBound {
		t.Fatal("injected fixture incorrectly qualified for live operation")
	}
}

func TestUnqualifiedProductionCompositionFailsBeforeIO(t *testing.T) {
	if _, err := ComposeQualifiedRuntime(context.Background(), FixtureComposition{Engine: engine.Config{Root: "/"}}); err == nil {
		t.Fatal("production gate bypassed")
	}
}

func TestQualifiedCompositionRequiresExternalRestoreScheduler(t *testing.T) {
	o := FixtureComposition{}
	if e := qualifiedCompositionPrerequisites(o); e == nil || !strings.Contains(e.Error(), "external restore") {
		t.Fatal(e)
	}
	o.RestoreScheduler = &ExternalRestoreScheduler{WorkerReady: true}
	if e := qualifiedCompositionPrerequisites(o); e == nil || !strings.Contains(e.Error(), "external restore") {
		t.Fatal(e)
	}
	o.RestoreScheduler.QualifiedReady = true
	if e := qualifiedCompositionPrerequisites(o); e == nil || strings.Contains(e.Error(), "external restore") {
		t.Fatal("valid async scheduler incorrectly rejected", e)
	}
}
