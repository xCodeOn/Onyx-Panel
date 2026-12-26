package app

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
)

const healFixture = `{
  email admin@example.test
}
other.test {
    handle /keep/* {
        reverse_proxy 127.0.0.1:8090
    }
}
example.test {
    handle /onyx-sub/* {
        reverse_proxy 127.0.0.1:8090
    }
    handle /onyx-sub/* {
        reverse_proxy 127.0.0.1:8090
    }
    handle /old-panel/* {
        reverse_proxy 127.0.0.1:8090
    }
    handle /custom/* {
        reverse_proxy 127.0.0.1:8081
    }
    reverse_proxy 127.0.0.1:8080 {
        header_up Host {host}
    }
}
`

func TestCaddyHealParser(t *testing.T) {
	candidate, changed, e := RenderHealedCaddy(healFixture, "example.test", "/panel-test")
	if e != nil || !changed || strings.Contains(candidate, "/old-panel") || strings.Count(candidate, "/onyx-sub/*") != 1 || strings.Count(candidate, "/panel-test/*") != 1 || !strings.Contains(candidate, "/keep/*") || !strings.Contains(candidate, "/custom/*") || !strings.Contains(candidate, "header_up Host {host}") {
		t.Fatalf("%v %v %s", changed, e, candidate)
	}
	next, ch, e := RenderHealedCaddy(candidate, "example.test", "/panel-test")
	if e != nil || ch || next != candidate {
		t.Fatal("not idempotent", e)
	}
	for _, bad := range []string{strings.Replace(healFixture, "reverse_proxy 127.0.0.1:8080 {", "reverse_proxy 127.0.0.1:8082 {", 1), strings.Replace(healFixture, "/custom/*", "/panel-test/*", 1), healFixture + "example.test {\n}\n", healFixture + "}\n"} {
		if _, _, e = RenderHealedCaddy(bad, "example.test", "/panel-test"); e == nil {
			t.Fatal("ambiguous candidate accepted")
		}
	}
}
func TestCaddyHealJournalRollback(t *testing.T) {
	f, r, _ := fixtureSystem(t)
	if e := os.WriteFile(f.path(systemCaddy), []byte(healFixture), 0640); e != nil {
		t.Fatal(e)
	}
	r.fail = true
	if e := f.HealCaddyRoute(context.Background(), "example.test"); e == nil || !r.rolled {
		t.Fatal("failed runtime not rolled back", e)
	}
	b, _ := os.ReadFile(f.path(systemCaddy))
	if string(b) != healFixture {
		t.Fatal("file not restored")
	}
	r.fail = false
	if e := f.HealCaddyRoute(context.Background(), "example.test"); e != nil {
		t.Fatal(e)
	}
	b, _ = os.ReadFile(f.path(systemCaddy))
	if strings.Contains(string(b), "/old-panel") {
		t.Fatal("stale route retained")
	}
	unit, _ := os.ReadFile(f.path(systemUnit))
	if !strings.Contains(string(unit), "/panel-test") {
		t.Fatal("panel service changed")
	}
}
func TestCaddyHealTypedRuntimeNoPanelRestart(t *testing.T) {
	f, _, _ := fixtureSystem(t)
	if e := os.WriteFile(f.path(systemCaddy), []byte(healFixture), 0640); e != nil {
		t.Fatal(e)
	}
	fake := &serviceFake{root: f.Root, active: map[string]bool{platform.PanelService: true, platform.CaddyService: true}, enabled: map[string]bool{platform.PanelService: true, platform.CaddyService: true}, gen: map[string]int{platform.PanelService: 1, platform.CaddyService: 1}, fixed: map[string]bool{platform.CaddyService: true}}
	probe := &routeProbeFixture{}
	f.Runtime = &SystemRuntimeMux{Services: platform.ServiceJobs{Root: f.Root, Commands: fake, CheckTimeout: 50 * time.Millisecond, CheckInterval: time.Millisecond}, PanelProbe: probe}
	if e := f.HealCaddyRoute(context.Background(), "example.test"); e != nil {
		t.Fatal(e)
	}
	reloaded := false
	for _, c := range fake.calls {
		if c.Executable == platform.Systemctl && c.Args[0] == "reload" && c.Args[1] == platform.CaddyService {
			reloaded = true
		}
		if c.Executable == platform.Systemctl && c.Args[0] == "restart" && c.Args[1] == platform.PanelService {
			t.Fatal("panel restarted")
		}
	}
	if !reloaded || len(probe.prefixes) != 2 {
		t.Fatal("Caddy reload and health not verified")
	}
	before := len(fake.calls)
	if e := f.HealCaddyRoute(context.Background(), "example.test"); e != nil {
		t.Fatal(e)
	}
	if len(fake.calls) != before {
		t.Fatal("healthy unchanged route caused reload")
	}
}
