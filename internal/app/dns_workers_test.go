package app

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type dnsFixtureResolver struct {
	active, restartFail, blockedFail bool
	calls                            []string
	root                             string
}

func (r *dnsFixtureResolver) Active(context.Context) (bool, error) {
	r.calls = append(r.calls, "active")
	return r.active, nil
}
func (r *dnsFixtureResolver) Healthy(context.Context) error {
	r.calls = append(r.calls, "healthy")
	if !r.active {
		return errors.New("fixture resolver down")
	}
	return nil
}
func (r *dnsFixtureResolver) Restart(context.Context) error {
	r.calls = append(r.calls, "restart")
	if r.restartFail {
		return errors.New("fixture restart failed")
	}
	r.active = true
	return nil
}
func (r *dnsFixtureResolver) Reload(context.Context) error {
	r.calls = append(r.calls, "reload")
	r.active = true
	return nil
}
func (r *dnsFixtureResolver) ValidateCandidate(_ context.Context, b []byte) error {
	r.calls = append(r.calls, "validate")
	_, e := platform.ValidateAdblockFragment(b)
	return e
}
func (r *dnsFixtureResolver) ValidateInstalled(context.Context) error {
	r.calls = append(r.calls, "full-validate")
	return nil
}
func (r *dnsFixtureResolver) VerifyBlocked(_ context.Context, b []byte) error {
	r.calls = append(r.calls, "verify")
	published, e := os.ReadFile(r.root + systemAdblockConf)
	if e != nil || string(published) != string(b) {
		return errors.New("zones not published")
	}
	if r.blockedFail {
		return errors.New("fixture NXDOMAIN absent")
	}
	return nil
}

type dnsSourceFixture struct {
	raw   string
	fail  bool
	calls int
}

func (s *dnsSourceFixture) FetchBlocklist(context.Context) ([]byte, error) {
	s.calls++
	if s.fail {
		return nil, errors.New("fixture source unavailable")
	}
	return []byte(s.raw), nil
}
func TestNativeDNSJobsAtomicRefreshAndFallback(t *testing.T) {
	controller, _, _ := fixtureSystem(t)
	ctx := context.Background()
	now := time.Unix(1700000000, 0)
	controller.Clock = func() time.Time { return now }
	source := &dnsSourceFixture{raw: "||ads.example.org^\n||tracker.example.org^\n"}
	controller.Blocklist = source
	resolver := &dnsFixtureResolver{root: controller.Root}
	var routes []bool
	controller.Runtime = DNSSystemRuntime{Resolver: resolver, ReconfigureXrayDNS: func(_ context.Context, on bool) error {
		routes = append(routes, on)
		exists, e := markerExists(controller.Root + systemUnbound)
		if e != nil || exists != on {
			return errors.New("new DNS marker not committed")
		}
		return nil
	}}
	a := &App{cfg: Config{System: controller, Clock: func() time.Time { return now }}, state: store.Under(controller.Root)}
	first := SystemRequest{Kind: "adblock-save", Enabled: true}
	if r, e := controller.ApplySystem(ctx, first, func(s SystemState) (SystemState, error) {
		return systemTransition(s, first, "allowed.example.org", "custom.example.org")
	}); e != nil || !r.Applied {
		t.Fatal(r, e)
	}
	if len(routes) != 1 || !routes[0] || source.calls != 1 {
		t.Fatal("DNS enable not applied", routes, source.calls)
	}
	jobs := a.NativeDNSHostJobs(resolver)
	if e := jobs["adblock_worker"](ctx, now); e != nil || source.calls != 1 {
		t.Fatal("refreshed too early")
	}
	now = now.Add(25 * time.Hour)
	source.raw = "||newads.example.org^\n@@||allowed.example.org^\n"
	if e := jobs["adblock_worker"](ctx, now); e != nil || source.calls != 2 {
		t.Fatal(e, source.calls)
	}
	cachePath := controller.Root + systemAdblockCache
	old, e := os.ReadFile(cachePath)
	if e != nil || string(old) != source.raw {
		t.Fatal("cache not committed")
	}
	conf, e := os.ReadFile(controller.Root + systemAdblockConf)
	if e != nil || !strings.Contains(string(conf), "newads.example.org") || strings.Contains(string(conf), "tracker.example.org") {
		t.Fatal("zones not refreshed")
	}
	data, _ := store.ReadObject(a.state.Data)
	ad := store.Object(data["adblock"])
	ts := store.Integer(ad["updated_ts"])
	if ts != now.Unix() || store.Integer(ad["domains"]) != 2 || ad["error"] != "" || ad["future"] != "keep" {
		t.Fatal(ad)
	}
	now = now.Add(25 * time.Hour)
	source.fail = true
	if e := jobs["adblock_worker"](ctx, now); e == nil {
		t.Fatal("failed download marked success")
	}
	b, _ := os.ReadFile(cachePath)
	if string(b) != string(old) {
		t.Fatal("failed download corrupted previous cache")
	}
	data, _ = store.ReadObject(a.state.Data)
	ad = store.Object(data["adblock"])
	if store.Integer(ad["updated_ts"]) != ts || store.String(ad["error"]) == "" {
		t.Fatal("failure metadata", ad)
	}
	// Failure after candidate publication must restore both old cache and zones.
	source.fail = false
	source.raw = "||replacement.example.org^\n"
	resolver.blockedFail = true
	if e := jobs["adblock_worker"](ctx, now); e == nil {
		t.Fatal("failed DNS policy marked success")
	}
	b, _ = os.ReadFile(cachePath)
	if string(b) != string(old) {
		t.Fatal("runtime failure corrupted cache")
	}
	restored, _ := os.ReadFile(controller.Root + systemAdblockConf)
	if string(restored) != string(conf) {
		t.Fatal("runtime failure corrupted zones")
	}
	resolver.blockedFail = false
	// A dead Unbound watchdog atomically switches actual Xray route and markers,
	// while preserving raw cache for a future verified re-enable.
	resolver.active = false
	resolver.restartFail = true
	if e := jobs["unbound_worker"](ctx, now); e == nil {
		t.Fatal("degradation hidden")
	}
	if len(routes) != 2 || routes[1] {
		t.Fatal("system DNS fallback not applied", routes)
	}
	for _, p := range []string{systemUnbound, systemAdblock, systemAdblockConf} {
		if _, e = os.Stat(controller.Root + p); !os.IsNotExist(e) {
			t.Fatal("marker/fragment retained", p)
		}
	}
	b, _ = os.ReadFile(cachePath)
	if string(b) != string(old) {
		t.Fatal("fallback removed cache")
	}
	data, _ = store.ReadObject(a.state.Data)
	ad = store.Object(data["adblock"])
	if store.Boolean(ad["enabled"]) || store.String(ad["error"]) == "" {
		t.Fatal("degradation metadata missing")
	}
}
func TestDNSRuntimeRequiresVerifiedXrayAndController(t *testing.T) {
	r := DNSSystemRuntime{Resolver: &dnsFixtureResolver{}}
	if e := r.ValidateSystem(context.Background(), SystemPlan{Request: SystemRequest{Kind: "unbound-toggle"}, After: SystemState{Unbound: true}}); e == nil {
		t.Fatal("missing Xray adapter allowed switch")
	}
	a := &App{}
	if len(a.NativeDNSHostJobs(nil)) != 0 {
		t.Fatal("missing system controller generated available workers")
	}
}
