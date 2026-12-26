package app

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func TestRequiredRuntimeSelection(t *testing.T) {
	empty := store.Document{"users": []any{}}
	base, err := requiredRuntimeFrom(empty, OpenFluxState{}, []byte(`{"inbounds":[]}`), []byte(`{"inbounds":[]}`), false)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(base.Units, []string{platform.CaddyService, platform.PrimaryService, host.RelayUnit}) || !reflect.DeepEqual(base.TCP, []int{443, 2398, 8080, 8081, 8888}) || len(base.UDP) != 0 || base.Unbound {
		t.Fatal(base)
	}
	users := store.Document{"users": []any{
		store.Document{"id": "0000000000000001", "protocol": "web", "backend_port": 2399, "stats_port": 8889},
		store.Document{"id": "0000000000000002", "protocol": "mtproto", "backend_port": 3000, "stats_port": 8890, "enabled": false},
		store.Document{"id": "0000000000000003", "protocol": "awg31", "backend_port": 52001, "awg_interface": "wa00000000000"},
		store.Document{"id": "0000000000000004", "protocol": "vless"},
		store.Document{"id": "0000000000000005", "protocol": "hysteria"},
		store.Document{"id": "0000000000000006", "protocol": "tuic"},
	}}
	flux := OpenFluxState{Main: store.Document{"url": "https://disk.yandex.ru/i/abcdefghi", "key": strings.Repeat("a", 32)}}
	xray := []byte(`{"inbounds":[{"tag":"vless-xhttp","protocol":"vless","port":10083},{"tag":"hysteria2","protocol":"hysteria","port":8443},{"tag":"tuic-bridge","protocol":"vless","port":10087}]}`)
	tuic := []byte(`{"inbounds":[{"type":"tuic","tag":"tuic5","listen_port":9443}]}`)
	got, err := requiredRuntimeFrom(users, flux, xray, tuic, true)
	if err != nil {
		t.Fatal(err)
	}
	expected := []string{platform.CaddyService, platform.PrimaryService, "onyx-panel-awg@0000000000000003.service", "onyx-panel-openflux.service", host.TUICUnit, host.XrayUnit, "onyx-user-0000000000000001.service", host.RelayUnit}
	// Constant naming/order is independently tested by a set, while output must sort.
	for _, u := range expected {
		if !containsReady(got.Units, u) {
			t.Fatalf("missing %s: %v", u, got)
		}
	}
	if len(got.Units) != len(expected) || !reflect.DeepEqual(got.TCP, []int{443, 2398, 2399, 8080, 8081, 8888, 8889, 10083, 10085, 10086, 10087}) || !reflect.DeepEqual(got.UDP, []int{8443, 9443, 52001}) || !got.Unbound || len(got.AWG) != 2 || got.AWG[1].MTU != protocols.AWG31MTU {
		t.Fatal(got)
	}
	for _, bad := range [][]byte{nil, []byte(`{"inbounds":[]}`), []byte(`{"inbounds":[{"tag":"vless-xhttp","protocol":"vless","port":10083}]}`), []byte(`{"inbounds":null}`)} {
		if _, e := requiredRuntimeFrom(users, flux, bad, tuic, true); e == nil {
			t.Fatal("missing enabled inbound accepted")
		}
	}
	if _, err = requiredRuntimeFrom(users, flux, xray, nil, true); err == nil {
		t.Fatal("missing TUIC accepted")
	}
}
func containsReady(items []string, s string) bool {
	for _, v := range items {
		if v == s {
			return true
		}
	}
	return false
}

type lockReadyService struct {
	mu           sync.Mutex
	fake         *serviceFake
	rotate       string
	observations int
}

func (f *lockReadyService) Run(ctx context.Context, c platform.Command) (platform.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if c.Executable != platform.Systemctl || c.Args[0] != "show" {
		return platform.Result{}, errors.New("readiness attempted mutation")
	}
	if len(c.Args) == 4 && c.Args[len(c.Args)-1] == f.rotate {
		f.observations++
		if f.observations == 3 {
			f.fake.gen[f.rotate]++
		}
	}
	return f.fake.Run(ctx, c)
}

type readyResolver struct {
	n   int
	err error
}

func (r *readyResolver) Healthy(context.Context) error { r.n++; return r.err }
func TestVerifyRequiredRuntimeReadOnly(t *testing.T) {
	want, err := requiredRuntimeFrom(store.Document{"users": []any{}}, OpenFluxState{}, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"healthy", "inactive", "generation", "missing-port", "relay", "dns", "dns-failure", "awg-failure"} {
		t.Run(variant, func(t *testing.T) {
			f := &serviceFake{root: t.TempDir(), active: map[string]bool{}, enabled: map[string]bool{}, gen: map[string]int{}, fixed: map[string]bool{}}
			for _, u := range want.Units {
				f.fixed[u] = true
				f.active[u] = true
				f.enabled[u] = true
				f.gen[u] = 1
			}
			d := &lockReadyService{fake: f}
			r := &readyResolver{}
			need := want
			tcp := append([]int(nil), want.TCP...)
			relay := func(context.Context) error { return nil }
			switch variant {
			case "inactive":
				f.active[platform.PrimaryService] = false
			case "generation":
				d.rotate = platform.PrimaryService
			case "missing-port":
				tcp = tcp[1:]
			case "relay":
				relay = func(context.Context) error { return errors.New("bad relay") }
			case "dns":
				need.Unbound = true
			case "dns-failure":
				need.Unbound = true
				r.err = errors.New("bad dns")
			case "awg-failure":
				need.AWG = []host.RuntimeStep{{Action: protocols.DeployCheckAWG, Interface: "wa00000000000"}}
			}
			e := verifyRequiredRuntime(context.Background(), need, runtimeReadinessEffects{Services: platform.ServiceJobs{Root: f.root, Commands: d, CheckInterval: time.Millisecond}, Ports: func(context.Context) ([]int, []int, error) { return tcp, nil, nil }, Relay: relay, Resolver: r, CheckAWG: func(context.Context, host.RuntimeStep) error { return errors.New("bad AWG") }})
			success := variant == "healthy" || variant == "dns"
			if (e == nil) != success {
				t.Fatalf("variant %s: %v", variant, e)
			}
			if variant == "healthy" || variant == "dns" {
				for _, c := range f.calls {
					if !containsReady(want.Units, c.Args[len(c.Args)-1]) {
						t.Fatal("optional unit checked", c)
					}
				}
			}
			if variant == "dns" || variant == "dns-failure" {
				if r.n != 1 {
					t.Fatal(r.n)
				}
			} else if r.n != 0 {
				t.Fatal("disabled resolver accessed")
			}
		})
	}
}
