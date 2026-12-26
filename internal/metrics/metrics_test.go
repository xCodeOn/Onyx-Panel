package metrics

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func TestQuotaAuditTraffic(t *testing.T) {
	for _, s := range []string{"-1", "bad", "1000001", "2.5", "9e2"} {
		if _, e := ValidateLimit(s); e == nil {
			t.Fatal(s)
		}
	}
	if n, e := ValidateLimit(" 15 "); n != 15 || e != nil {
		t.Fatal(n, e)
	}
	now := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	traffic := store.Document{"p1": store.Document{"up": 2 * GB, "down": 1 * GB}}
	bases := store.Document{}
	if !RollBases(bases, traffic, []string{"p1"}, now) || UsageFor(bases, traffic, []string{"p1"}, now) != 0 {
		t.Fatal(bases)
	}
	store.Object(traffic["p1"])["down"] = GB + GB/2
	if got := UsageFor(bases, traffic, []string{"p1"}, now); got != GB/2 {
		t.Fatal(got)
	}
	store.Object(traffic["p1"])["down"] = 100
	if got := UsageFor(bases, traffic, []string{"p1"}, now); got != 0 {
		t.Fatal(got)
	}
	if Evaluate(10, 8*GB-1) != "" || Evaluate(10, 8*GB) != "warn" || Evaluate(10, 10*GB) != "stop" || Evaluate(0, 100*GB) != "" {
		t.Fatal("threshold")
	}
	state := store.Document{"limit_marks": store.Document{"c1": store.Document{"month": "2000-01"}}, "limit_disabled": store.Document{"c1": store.Document{"month": "2000-01"}}}
	m, d := ExpiredMarks(state, now)
	if len(m) != 1 || m[0] != "c1" || len(d) != 1 || len(store.Object(state["limit_marks"])) != 0 || len(store.Object(state["limit_disabled"])) != 1 {
		t.Fatal(m, d, state)
	}
	for i := 0; i < 600; i++ {
		RecordAudit(state, now, "login", fmt.Sprint(i), strings.Repeat("Я", 350), "")
	}
	a := AuditEntries(state, 1000, "login")
	if len(a) != 500 || store.Object(a[0])["target"] != "599" || store.Object(a[499])["target"] != "100" || len([]rune(store.String(store.Object(a[0])["details"]))) != 300 {
		t.Fatal("audit")
	}
	subs := []any{store.Document{"id": "c1", "profile_ids": []any{"p1", "p2"}, "name": "Иван"}}
	users := []any{store.Document{"id": "p1", "subscription_id": "c1"}, store.Document{"id": "p3"}}
	if ids := ProfileIDs("c1", subs, users); len(ids) != 2 || ids[1] != "p2" || ClientName("c1", subs, users) != "Иван" || !IsEnabled("c1", subs, users) {
		t.Fatal(ids)
	}
	totals := ClientTotals(traffic, subs, users)
	if len(totals) != 2 || store.Integer(totals["c1"]) != 2*GB+100 {
		t.Fatal(totals)
	}
	doc := store.Document{"extension": true}
	AppendTrafficHistory(doc, store.Document{"c1": int64(100)}, now)
	AppendTrafficHistory(doc, store.Document{"c1": int64(200)}, now.Add(5*time.Minute))
	AppendTrafficHistory(doc, store.Document{"c1": int64(20)}, now.Add(10*time.Minute))
	line := Sparkline("c1", store.Array(doc["points"]))
	if len(line) != 1 || line[0] != 100 || doc["extension"] != true {
		t.Fatal(line, doc)
	}
}
func TestFixtureSampling(t *testing.T) {
	paths := store.Under(t.TempDir())
	now := time.Date(2026, 12, 25, 12, 30, 0, 0, time.UTC)
	stat := "cpu 110 0 100 900 0 0 0 0"
	proc := map[string]string{"net/tcp": "sl local_address rem_address st\n0: 00000000:01BB 0:0000 0A\n1: 00000000:1234 0:0000 01", "net/udp": "sl local_address rem_address st\n0: 00000000:0035 0:0000 07", "stat": stat, "meminfo": "MemTotal: 1048576 kB\nMemAvailable: 524288 kB\nSwapTotal: 512 kB\nSwapFree: 256 kB", "sys/kernel/random/boot_id": "test-boot", "uptime": "10.2 2.0", "loadavg": "0.5 0.1 0.2 1/2 0"}
	if e := os.MkdirAll(filepath.Join(paths.ConfigDir, "openflux/profiles/0123456789abcdef"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.MkdirAll(filepath.Join(paths.ConfigDir, "awg"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(paths.ConfigDir, "awg/0123456789abcdef.conf"), nil, 0600); e != nil {
		t.Fatal(e)
	}
	probes := 0
	sampler := &Sampler{Paths: paths, ReadProc: func(k string) string { return proc[k] }, Now: func() time.Time { return now }, Disk: func(string) (int64, int64, error) { return 999, 333, nil }, Probe: func(ctx context.Context, units []string) map[string]store.Document {
		probes++
		if len(units) != 7 {
			t.Fatalf("units: %v", units)
		}
		out := map[string]store.Document{}
		for _, u := range units {
			out[u] = store.Document{"state": "active", "memory": int64(50), "tasks": int64(2), "start_us": int64(10)}
		}
		return out
	}}
	previous := store.Document{"latest": store.Document{"time": now.Unix() - 30, "cpu_ticks": []int64{1000, 800}, "boot_id": "test-boot", "up": 1000, "down": 2000, "traffic_time": now.Unix() - 30, "extension": "keep"}, "future": true}
	if e := store.AtomicJSON(paths.Metrics, previous); e != nil {
		t.Fatal(e)
	}
	traffic := store.Document{"p": store.Document{"up": 1300, "down": 2600, "updated_at": now.Unix()}}
	if e := sampler.Sample(context.Background(), traffic, false); e != nil {
		t.Fatal(e)
	}
	d, e := sampler.DashboardData(1, now)
	if e != nil {
		t.Fatal(e)
	}
	latest := store.Object(d["latest"])
	rate, ok := number(latest["up_rate"])
	if !ok || rate != 10 || store.Integer(latest["ram_used"]) != 536870912 || latest["extension"] != "keep" || latest["traffic_fresh"] != true {
		t.Fatal(latest)
	}
	cpu, ok := number(latest["cpu"])
	if !ok || cpu < 9 || cpu > 10 {
		t.Fatal(cpu)
	}
	services := store.Object(latest["services"])
	if store.Integer(store.Object(services["openflux"])["memory"]) != 100 || store.Integer(store.Object(services["awg"])["active_profiles"]) != 1 {
		t.Fatal(services)
	}
	if store.String(store.Object(store.Object(services["openflux_profiles"])["main"])["state"]) != "active" || store.String(store.Object(store.Object(services["openflux_profiles"])["0123456789abcdef"])["state"]) != "active" {
		t.Fatal("missing individual OpenFlux service evidence")
	}
	listeners := store.Array(latest["listener_inventory"])
	if len(listeners) != 2 || store.Integer(store.Object(listeners[0])["port"]) != 53 || store.Integer(store.Object(listeners[1])["port"]) != 443 {
		t.Fatal(listeners)
	}
	if e = sampler.Sample(context.Background(), traffic, false); e != nil || probes != 1 {
		t.Fatal(e, probes)
	}
	now = now.Add(30 * time.Second)
	proc["sys/kernel/random/boot_id"] = "reboot"
	traffic["p"] = store.Document{"up": 3, "down": 5, "updated_at": now.Unix()}
	pt := sampler.MakeSample(context.Background(), traffic, latest, now)
	if pt["up_rate"] != nil || pt["down_rate"] != nil || pt["cpu"] != nil {
		t.Fatal("reboot fabricated rates", pt)
	}
}
func TestHistoryAndServices(t *testing.T) {
	now := time.Unix(3600*10+100, 0)
	history := []any{
		store.Document{"time": now.Unix() - 3500, "cpu": 10.0, "up_rate": nil},
		store.Document{"time": now.Unix() - 3400, "cpu": 40.0, "up_rate": 100.0},
		store.Document{"time": now.Unix() - 3300, "cpu": 40.0, "up_rate": 200.0},
		store.Document{"time": now.Unix() - 30, "cpu": 30.0, "up_rate": 1.0},
		store.Document{"time": now.Unix(), "cpu": 50.0, "up_rate": 3.0}}
	rollup := RollHourly(nil, history, now)
	if len(rollup) != 1 || store.Object(rollup[0])["cpu"] != 30.0 || store.Object(rollup[0])["up_rate"] != 150.0 {
		t.Fatal(rollup)
	}
	if series := RangeSeries(store.Document{"history": history, "rollup": rollup}, 168, now); len(series) != 2 || store.Object(series[1])["cpu"] != 40.0 {
		t.Fatal(series)
	}
	raw := "Id=onyx-panel.service\nMemoryCurrent=100\nTasksCurrent=2\nActiveState=active\nExecMainStartTimestampMonotonic=50\n\nId=caddy.service\nMemoryCurrent=[not set]\nTasksCurrent=18446744073709551615\nActiveState=inactive\n"
	s := parseServices(raw)
	if s["onyx-panel.service"]["memory"] != int64(100) || s["caddy.service"]["tasks"] != nil || s["caddy.service"]["memory"] != nil {
		t.Fatal(s)
	}
	if !allowedUnit.MatchString("onyx-panel-awg@0123456789abcdef.service") || allowedUnit.MatchString("--root=/tmp") {
		t.Fatal("unit validation")
	}
}
func TestFixtureReadWriteCompatible(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.json")
	source := `{"latest":{"time":1700000000,"up":9007199254740993,"down":3,"cpu":null},"history":[{"time":1700000000,"cpu":null,"up_rate":null,"down_rate":null}],"rollup":[],"future":{"x":"сохранено"}}`
	if e := os.WriteFile(p, []byte(source), 0600); e != nil {
		t.Fatal(e)
	}
	d, e := store.ReadObject(p)
	if e != nil {
		t.Fatal(e)
	}
	if v := store.Object(d["latest"])["up"]; v != json.Number("9007199254740993") {
		t.Fatal(v)
	}
	if e = store.AtomicJSON(p, d); e != nil {
		t.Fatal(e)
	}
	r, e := store.ReadObject(p)
	if e != nil || store.String(store.Object(r["future"])["x"]) != "сохранено" {
		t.Fatal(r, e)
	}
}
func TestPolicyTransitions(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	state := store.Document{"traffic_limits": store.Document{"c": 10}, "alerts": store.Document{"enabled": true, "cpu": 90, "cooldown": 600}}
	subs := []any{store.Document{"id": "c", "profile_ids": []any{"p"}, "enabled": true, "name": "Клиент"}}
	traffic := store.Document{"p": store.Document{"up": 8 * GB}}
	p := PlanLimits(state, store.Document{}, traffic, subs, nil, now)
	if !p.Changed || len(p.Notices) != 1 || len(p.Operations) != 0 {
		t.Fatal(p)
	}
	if p = PlanLimits(state, store.Document{}, traffic, subs, nil, now); len(p.Notices) != 0 {
		t.Fatal(p)
	}
	store.Object(traffic["p"])["up"] = 10 * GB
	if p = PlanLimits(state, store.Document{}, traffic, subs, nil, now); len(p.Operations) != 1 || p.Operations[0].Enable {
		t.Fatal(p)
	}
	store.Object(subs[0])["enabled"] = false
	if p = PlanLimits(state, store.Document{}, traffic, subs, nil, now); len(p.Operations) != 0 {
		t.Fatal(p)
	}
	if p = PlanLimits(state, store.Document{}, traffic, subs, nil, now.AddDate(0, 1, 0)); len(p.Operations) != 1 || !p.Operations[0].Enable {
		t.Fatal(p)
	}
	a := PlanAlerts(state, store.Document{"cpu": 95.0}, now)
	if !a.Changed || len(a.Fired) != 1 {
		t.Fatal(a)
	}
	if a = PlanAlerts(state, store.Document{"cpu": 95.0}, now.Add(time.Minute)); a.Changed {
		t.Fatal(a)
	}
	if a = PlanAlerts(state, store.Document{"cpu": nil}, now.Add(time.Minute)); a.Changed {
		t.Fatal(a)
	}
	if a = PlanAlerts(state, store.Document{"cpu": 10.0}, now.Add(time.Minute)); len(a.Recovered) != 1 {
		t.Fatal(a)
	}
}
