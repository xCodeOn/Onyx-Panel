package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/openflux"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type serviceFake struct {
	root            string
	active, enabled map[string]bool
	gen             map[string]int
	calls           []platform.Command
	fail            string
	fixed           map[string]bool
}

func (s *serviceFake) loaded(unit string) bool {
	if s.fixed[unit] {
		return true
	}
	_, e := os.Stat(filepath.Join(s.root, "etc/systemd/system", unit))
	return e == nil
}
func (s *serviceFake) Run(_ context.Context, c platform.Command) (platform.Result, error) {
	s.calls = append(s.calls, c)
	a := c.Args
	if c.Executable == platform.Caddy {
		if len(a) != 5 || !strings.Contains(a[2], ".caddy-") {
			return platform.Result{Code: 1}, nil
		}
		return platform.Result{}, nil
	}
	if c.Executable == platform.SystemdAnalyze {
		return platform.Result{}, nil
	}
	if c.Executable != platform.Systemctl {
		return platform.Result{Code: 1}, nil
	}
	if a[0] == "daemon-reload" {
		return platform.Result{}, nil
	}
	u := a[len(a)-1]
	loaded := s.loaded(u)
	act := "inactive"
	if s.active[u] {
		act = "active"
	}
	enable := "disabled"
	if s.enabled[u] {
		enable = "enabled"
	}
	if !loaded {
		enable = ""
	}
	switch a[0] {
	case "show":
		if len(a) == 4 {
			return platform.Result{Stdout: fmt.Sprintf("InvocationID=%032x\nActiveState=%s\n", s.gen[u], act)}, nil
		}
		load := "loaded"
		if !loaded {
			load = "not-found"
		}
		return platform.Result{Stdout: fmt.Sprintf("LoadState=%s\nActiveState=%s\nUnitFileState=%s\n", load, act, enable)}, nil
	case "restart":
		if s.fail == u {
			s.fail = ""
			return platform.Result{Code: 1}, nil
		}
		s.active[u] = true
		s.gen[u]++
	case "start":
		s.active[u] = true
		s.gen[u]++
	case "stop":
		s.active[u] = false
	case "enable":
		s.enabled[u] = true
	case "disable":
		s.enabled[u] = false
		if len(a) == 3 && a[1] == "--now" {
			s.active[u] = false
		}
	case "is-active":
		if !s.active[u] {
			return platform.Result{Code: 3}, nil
		}
	}
	return platform.Result{}, nil
}

type routeProbeFixture struct{ prefixes []string }

func (p *routeProbeFixture) VerifyPanelRoute(_ context.Context, prefix string) error {
	p.prefixes = append(p.prefixes, prefix)
	return nil
}
func TestNativeSystemMuxDurableRestart(t *testing.T) {
	f, _, _ := fixtureSystem(t)
	ctx := context.Background()
	now := time.Unix(1800000000, 0)
	f.Clock = func() time.Time { return now }
	fake := &serviceFake{root: f.Root, active: map[string]bool{platform.PanelService: true, platform.CaddyService: true}, enabled: map[string]bool{platform.PanelService: true, platform.CaddyService: true}, gen: map[string]int{platform.PanelService: 1, platform.CaddyService: 1}, fixed: map[string]bool{platform.CaddyService: true}}
	probe := &routeProbeFixture{}
	mux := &SystemRuntimeMux{Services: platform.ServiceJobs{Root: f.Root, Commands: fake, CheckTimeout: 20 * time.Millisecond, CheckInterval: time.Millisecond}, PanelProbe: probe}
	f.Runtime = mux
	req := SystemRequest{Kind: "panel-path", OldPath: "/panel-test", NewPath: "/new-panel"}
	rec, e := f.ApplySystem(ctx, req, func(s SystemState) (SystemState, error) { return systemTransition(s, req, "", "") })
	if e != nil || !rec.Scheduled {
		t.Fatal(rec, e)
	}
	for _, c := range fake.calls {
		if c.Executable == platform.Systemctl && c.Args[0] == "restart" {
			t.Fatal("panel restarted before external worker")
		}
	}
	now = now.Add(3 * time.Second)
	mux.ExternalWorker = true
	if ran, e := f.RunPendingSystemJob(ctx, true); !ran || e != nil {
		t.Fatal(ran, e)
	}
	if len(probe.prefixes) != 1 || probe.prefixes[0] != "/new-panel" || fake.gen[platform.PanelService] != 2 || fake.gen[platform.CaddyService] != 2 {
		t.Fatal(probe.prefixes, fake.gen)
	}
	req.OldPath, req.NewPath = "/new-panel", "/rollback-panel"
	rec, e = f.ApplySystem(ctx, req, func(s SystemState) (SystemState, error) { return systemTransition(s, req, "", "") })
	if e != nil || !rec.Scheduled {
		t.Fatal(rec, e)
	}
	fake.fail = platform.PanelService
	now = now.Add(3 * time.Second)
	if ran, e := f.RunPendingSystemJob(ctx, true); !ran || e == nil {
		t.Fatal(ran, e)
	}
	if len(probe.prefixes) != 2 || probe.prefixes[1] != "/new-panel" {
		t.Fatal("old route not verified", probe.prefixes)
	}
	got, _ := os.ReadFile(f.path(systemUnit))
	if !strings.Contains(string(got), "/new-panel") {
		t.Fatal("unit not rolled back")
	}
}
func TestOpenFluxConcreteRuntime(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	os.MkdirAll(filepath.Join(root, "etc/systemd/system"), 0700)
	core := []byte("fixture-core")
	path := filepath.Join(root, strings.TrimPrefix(fluxCore, "/"))
	os.MkdirAll(filepath.Dir(path), 0700)
	os.WriteFile(path, core, 0700)
	h := sha256.Sum256(core)
	fake := &serviceFake{root: root, active: map[string]bool{}, enabled: map[string]bool{}, gen: map[string]int{}, fixed: map[string]bool{}}
	runtime := &OpenFluxServiceRuntime{Root: root, CoreSHA256: hex.EncodeToString(h[:]), Services: platform.ServiceJobs{Root: root, Commands: fake, CheckTimeout: 20 * time.Millisecond, CheckInterval: time.Millisecond}}
	f := FixtureOpenFlux{Root: root, Runtime: runtime}
	now := time.Now()
	ctx := context.Background()
	id := "0123456789abcdef"
	create := func(s OpenFluxState) (OpenFluxState, error) {
		p, e := openflux.CreateProfile(nil, id, "Fixture", "https://docs.yandex.ru/doc", "android", "yandex", "", now)
		if e == nil {
			s.Profiles = append(s.Profiles, p)
		}
		return s, e
	}
	if e := f.ApplyOpenFlux(ctx, create); e != nil {
		t.Fatal(e)
	}
	paths, _ := openflux.ProfilePaths(root, id)
	unit, e := os.ReadFile(paths.Unit)
	if e != nil || !strings.Contains(string(unit), "--transport=yandex") || strings.Contains(string(unit), "docs.yandex.ru") {
		t.Fatal("unit not fixed template")
	}
	oldKey, _ := os.ReadFile(paths.Key)
	if e = os.Chmod(paths.Unit, 0640); e != nil {
		t.Fatal(e)
	}
	_, _, _, unitOwner, e := runtime.readUnit(id)
	if e != nil {
		t.Fatal(e)
	}
	if !fake.active[paths.Service] || !fake.enabled[paths.Service] {
		t.Fatal("profile not active")
	}
	fake.fail = paths.Service
	rotate := func(s OpenFluxState) (OpenFluxState, error) {
		p, e := openflux.Rotate(s.Profiles[0], now.Add(time.Hour))
		s.Profiles[0] = p
		return s, e
	}
	if e = f.ApplyOpenFlux(ctx, rotate); e == nil {
		t.Fatal("runtime restart failure ignored")
	}
	key, _ := os.ReadFile(paths.Key)
	_, unitMode, unitExists, afterOwner, e := runtime.readUnit(id)
	if e != nil || !unitExists || unitMode != 0640 || !sameFileOwner(unitOwner, afterOwner) {
		t.Fatal("unit ownership rollback failed", e)
	}
	if string(key) != string(oldKey) || !fake.active[paths.Service] {
		t.Fatal("profile runtime/key rollback failed")
	}
	if e = f.ApplyOpenFlux(ctx, func(s OpenFluxState) (OpenFluxState, error) { s.Profiles = []store.Document{}; return s, nil }); e != nil {
		t.Fatal(e)
	}
	if fake.active[paths.Service] || fake.enabled[paths.Service] {
		t.Fatal("profile not stopped")
	}
	if _, e = os.Stat(paths.Unit); !os.IsNotExist(e) {
		t.Fatal("profile unit not removed")
	}
}
