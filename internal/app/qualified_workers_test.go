package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/securitypolicy"
	"github.com/xCodeOn/Onyx-Panel/next/internal/workers"
)

type backgroundProbeFixture struct{ calls int }

func (p *backgroundProbeFixture) ProbeCensor(context.Context, workers.CensorTarget) (workers.CensorReceipt, error) {
	p.calls++
	return workers.CensorReceipt{Verdict: "ok"}, nil
}

type backgroundPerimeterFixture struct{ calls int }

func (p *backgroundPerimeterFixture) SetListener(_ context.Context, on bool, _ int) (bool, error) {
	p.calls++
	return on, nil
}
func (p *backgroundPerimeterFixture) Events(context.Context, uint64, int) ([]workers.DefenseEvent, error) {
	p.calls++
	return nil, nil
}
func (p *backgroundPerimeterFixture) BanOwned(context.Context, securitypolicy.BanRule) error {
	p.calls++
	return errors.New("unexpected fixture ban")
}
func TestQualifiedWorkersGateBeforeAppOrEffects(t *testing.T) {
	for _, permit := range []*migrate.RuntimePermit{nil, new(migrate.RuntimePermit)} {
		f := QualifiedWorkerFactory(QualifiedWorkerOptions{Permit: permit})
		if jobs, e := f(nil); !errors.Is(e, migrate.ErrProductionLocked) || jobs != nil {
			t.Fatal(jobs, e)
		}
		probe := qualifiedNetworkProbe{Permit: permit}
		if _, e := probe.ProbeCensor(context.Background(), workers.CensorTarget{Host: "example.test", Port: 443}); !errors.Is(e, migrate.ErrProductionLocked) {
			t.Fatal("censor gate bypass")
		}
	}
}
func TestBackgroundEndpointsStrictOwnDomainAndDecoy(t *testing.T) {
	targets := []workers.CensorTarget{{Host: "example.test", Port: 443, SNI: "example.test"}}
	if e := approvedBackgroundEndpoints("example.test", "0.0.0.0", 8081, targets); e != nil {
		t.Fatal(e)
	}
	for _, p := range []int{443, 8090, 9443, 8888, 2398} {
		if e := approvedBackgroundEndpoints("example.test", "0.0.0.0", p, targets); e == nil {
			t.Fatal("reserved/invalid decoy port", p)
		}
	}
	if e := approvedBackgroundEndpoints("other.test", "0.0.0.0", 8081, targets); e == nil {
		t.Fatal("external target allowed")
	}
	if e := approvedBackgroundEndpoints("example.test", "0.0.0.0", 8081, append(targets, targets[0])); e == nil {
		t.Fatal("duplicated target accepted")
	}
}
func TestBackgroundFixtureCompositionDoesNotRunBeforeExplicitTask(t *testing.T) {
	a, p, _, _ := fixture(t)
	a.cfg.Network = &failoverFixtureNetwork{paths: p}
	allow := true
	probe := &backgroundProbeFixture{}
	perimeter := &backgroundPerimeterFixture{}
	traffic := 0
	jobs, e := a.assembleBackgroundJobs(backgroundEffects{Allow: func() bool { return allow }, Perimeter: perimeter, Censor: probe, Targets: []workers.CensorTarget{{Host: "example.test", Port: 443, SNI: "example.test"}}, Traffic: func(context.Context) error { traffic++; return nil }})
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"defense_worker", "censor_worker", "failover_worker", "traffic_collect"} {
		if jobs[name] == nil {
			t.Fatal("missing", name)
		}
	}
	if perimeter.calls != 0 || probe.calls != 0 || traffic != 0 {
		t.Fatal("construction performed effects")
	}
	allow = false
	for _, job := range jobs {
		if e := job(context.Background(), a.now()); e == nil {
			t.Fatal("revoked task ran")
		}
	}
	if perimeter.calls != 0 || probe.calls != 0 || traffic != 0 {
		t.Fatal("revoked task reached effects")
	}
	allow = true
	if e := jobs["traffic_collect"](context.Background(), a.now()); e != nil || traffic != 1 {
		t.Fatal(e, traffic)
	}
	if e := jobs["censor_worker"](context.Background(), a.now()); e != nil || probe.calls != 1 {
		t.Fatal(e, probe.calls)
	}
	if e := jobs["defense_worker"](context.Background(), a.now().Add(time.Second)); e != nil || perimeter.calls != 1 {
		t.Fatal(e, perimeter.calls)
	}
}
