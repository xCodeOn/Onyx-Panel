package app

import (
	"github.com/xCodeOn/Onyx-Panel/next/internal/workers"
	"testing"
)

func TestRuntimeReadinessCannotMistakePreviewForProduction(t *testing.T) {
	a, _, _, _ := fixture(t)
	r, e := a.NativeWorkers(workers.Dependencies{})
	if e != nil {
		t.Fatal(e)
	}
	q := a.RuntimeReadiness(r)
	if q.AllBound || q.Total != 45 || q.Bound >= q.Total {
		t.Fatal(q)
	}
	required := map[string]bool{"client-runtime": false, "system-runtime": false, "signed-update": false, "worker:traffic_collect": false, "worker:defense_worker": false, "worker:nodes_live": false}
	for _, k := range q.Missing {
		if _, ok := required[k]; ok {
			required[k] = true
		}
	}
	for k, ok := range required {
		if !ok {
			t.Fatalf("preview missing requirement not reported: %s", k)
		}
	}
}
func TestRuntimeReadinessProbeWrapperAndLiveWorker(t *testing.T) {
	a, _, _, _ := fixture(t)
	a.cfg.Network = &FixtureNetwork{}
	r, e := a.nativeWorkers(workers.Dependencies{}, false)
	if e != nil {
		t.Fatal(e)
	}
	q := a.RuntimeReadiness(r)
	missing := map[string]bool{}
	for _, name := range q.Missing {
		missing[name] = true
	}
	for _, name := range []string{"network-probe", "worker:nodes_live", "worker:metrics_sampler"} {
		if !missing[name] {
			t.Fatal("wrapper/default falsely reported ready", name)
		}
	}
	if r.Snapshot()["metrics_sampler"].State != "unavailable" {
		t.Fatal("fixture defaults to host collector")
	}
}
