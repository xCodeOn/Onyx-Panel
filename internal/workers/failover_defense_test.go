package workers

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/securitypolicy"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func policyPaths(t *testing.T) store.Paths {
	t.Helper()
	p := store.Under(t.TempDir())
	if e := os.MkdirAll(p.StateDir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := store.AtomicJSON(p.Data, store.Document{}); e != nil {
		t.Fatal(e)
	}
	return p
}

type mockPerimeter struct {
	events                []DefenseEvent
	Running               bool
	failBan, failListener bool
	bans                  []securitypolicy.BanRule
	polls                 int
}

func (m *mockPerimeter) SetListener(_ context.Context, on bool, port int) (bool, error) {
	if port != 8081 {
		return false, errors.New("bad port")
	}
	if m.failListener {
		return false, errors.New("bind failed")
	}
	m.Running = on
	return on, nil
}
func (m *mockPerimeter) Events(_ context.Context, after uint64, max int) ([]DefenseEvent, error) {
	m.polls++
	var out []DefenseEvent
	for _, v := range m.events {
		if v.Sequence > after && len(out) < max {
			out = append(out, v)
		}
	}
	return out, nil
}
func (m *mockPerimeter) BanOwned(_ context.Context, r securitypolicy.BanRule) error {
	m.bans = append(m.bans, r)
	if m.failBan {
		return errors.New("nft unconfirmed")
	}
	return nil
}
func TestDefenseDurablePendingAndJournal(t *testing.T) {
	p := policyPaths(t)
	if e := store.AtomicJSON(p.Data, store.Document{"bypass": store.Document{"honeypot": true}, "untouched": "retained"}); e != nil {
		t.Fatal(e)
	}
	now := time.Unix(1700000000, 0)
	m := &mockPerimeter{failBan: true}
	for i := 1; i <= 3; i++ {
		m.events = append(m.events, DefenseEvent{uint64(i), "192.0.2.7", 8081, []byte("SSH-2.0"), now.Add(-time.Duration(4-i) * time.Second)})
	}
	m.events = append(m.events, DefenseEvent{4, "127.0.0.1", 8081, []byte("GET "), now})
	alerts := 0
	notify := func(_ context.Context, event, target, text string) error {
		if event != "scanners" || target != "192.0.2.7" {
			t.Fatal(event, target)
		}
		alerts++
		return nil
	}
	w := &DefenseWorkflow{Paths: p, Controller: m, Notify: notify}
	if e := w.Tick(context.Background(), now); e == nil {
		t.Fatal("unconfirmed ban reported success")
	}
	state, e := store.ReadObject(p.Data)
	if e != nil {
		t.Fatal(e)
	}
	s, rt, e := decodeDefense(state)
	if e != nil || len(s.Journal) != 1 || s.Journal[0].Kind != "SSH" || rt.Cursor != 4 || rt.Confirmed != 0 || rt.Pending["192.0.2.7"] == 0 || state["untouched"] != "retained" {
		t.Fatalf("invalid pending receipt: %+v %+v", s, rt)
	}
	if len(m.bans) != 1 || m.bans[0].Set != "ban4" || m.bans[0].Timeout != 24*time.Hour {
		t.Fatal("incorrect typed ban")
	}
	m.failBan = false
	if alerts != 0 {
		t.Fatal("unconfirmed ban notified")
	}
	w = &DefenseWorkflow{Paths: p, Controller: m, Notify: notify}
	if e = w.Tick(context.Background(), now.Add(30*time.Second)); e != nil {
		t.Fatal(e)
	}
	state, _ = store.ReadObject(p.Data)
	s, rt, e = decodeDefense(state)
	if e != nil || len(s.Journal) != 1 || rt.Confirmed != 1 || len(rt.Pending) != 0 || rt.Cursor != 4 || len(m.bans) != 2 {
		t.Fatalf("restart/replay failed: %+v", rt)
	}
	if e = w.Tick(context.Background(), now.Add(time.Minute)); e != nil || len(m.bans) != 2 || alerts != 1 {
		t.Fatal("confirmed ban repeated")
	}
	if e = store.UpdateObject(p.Data, func(d store.Document) error { store.Object(d["bypass"])["honeypot"] = false; return nil }); e != nil {
		t.Fatal(e)
	}
	polls := m.polls
	if e = w.Tick(context.Background(), now.Add(90*time.Second)); e != nil || m.Running || m.polls != polls {
		t.Fatal("disabled honeypot still running")
	}
}
func TestDefenseRejectsStalePendingAndUnconfirmedListener(t *testing.T) {
	p := policyPaths(t)
	now := time.Unix(1700000000, 0)
	if e := store.AtomicJSON(p.Data, store.Document{"bypass": store.Document{"honeypot": true}, "defense": store.Document{"runtime": defenseRuntime{Pending: map[string]int64{"2001:db8::1": now.Unix() - 601}}}}); e != nil {
		t.Fatal(e)
	}
	m := &mockPerimeter{}
	w := &DefenseWorkflow{Paths: p, Controller: m}
	if e := w.Tick(context.Background(), now); e != nil || len(m.bans) != 0 {
		t.Fatal("stale ban executed")
	}
	m.failListener = true
	if e := w.Tick(context.Background(), now.Add(time.Minute)); e == nil {
		t.Fatal("failed listener accepted")
	}
	d, _ := store.ReadObject(p.Data)
	_, rt, e := decodeDefense(d)
	if e != nil || rt.RunningKnown {
		t.Fatal("unconfirmed listener represented as confirmed")
	}
}

type mockFailover struct {
	s                              FailoverSnapshot
	good, probeErr, switchErr, lie bool
	checks, probes, switches       int
	changeDuringProbe              bool
}

func (m *mockFailover) Snapshot(context.Context) (FailoverSnapshot, error) { return m.s, nil }
func (m *mockFailover) Probe(_ context.Context, r store.Document) (CascadeCheck, error) {
	m.probes++
	if store.String(r["mode"]) != "all" {
		panic("per-user cascade probed")
	}
	if m.changeDuringProbe {
		m.s.Cascades[1]["enabled"] = false
	}
	if m.probeErr {
		return CascadeCheck{}, errors.New("probe unavailable")
	}
	return CascadeCheck{OK: m.good, LatencyMS: 42}, nil
}
func (m *mockFailover) RecordCheck(_ context.Context, rev, id string, c CascadeCheck) error {
	current, _ := FailoverRevision(m.s)
	if current != rev {
		return errors.New("stale")
	}
	m.checks++
	for _, r := range m.s.Cascades {
		if r["id"] == id {
			r["last_check"] = c
		}
	}
	return nil
}
func (m *mockFailover) Switch(_ context.Context, s CascadeSwitch) error {
	m.switches++
	rev, _ := FailoverRevision(m.s)
	if rev != s.ExpectedRevision {
		return errors.New("stale")
	}
	if m.switchErr {
		return errors.New("apply failure")
	}
	if m.lie {
		return nil
	}
	for _, r := range m.s.Cascades {
		if r["id"] == s.DisableID {
			r["enabled"] = false
		}
		if r["id"] == s.EnableID {
			r["enabled"] = true
		}
	}
	return nil
}
func failoverMock() *mockFailover {
	return &mockFailover{s: FailoverSnapshot{Enabled: true, Cascades: []store.Document{{"id": strings.Repeat("a", 16), "enabled": true, "mode": "users"}, {"id": strings.Repeat("b", 16), "enabled": true, "mode": "all", "uuid": "private-fixture"}, {"id": strings.Repeat("c", 16), "enabled": false, "mode": "all"}, {"id": strings.Repeat("d", 16), "enabled": false, "mode": "all"}}}}
}
func TestFailoverTwoConfirmedChecksAndNoFailback(t *testing.T) {
	p := policyPaths(t)
	now := time.Unix(1700000000, 0)
	m := failoverMock()
	notes := 0
	newWorker := func() *FailoverWorkflow {
		return &FailoverWorkflow{Paths: p, Controller: m, Notify: func(_ context.Context, n FailoverNotification) error {
			notes++
			if n.DisabledID != strings.Repeat("b", 16) || n.EnabledID != strings.Repeat("c", 16) {
				t.Fatal("wrong standby")
			}
			return nil
		}}
	}
	w := newWorker()
	if e := w.Tick(context.Background(), now); e != nil || m.switches != 0 {
		t.Fatal("first failure switched")
	}
	w = newWorker()
	if e := w.Tick(context.Background(), now.Add(90*time.Second)); e != nil || notes != 1 || m.switches != 1 {
		t.Fatalf("second confirmed failure did not switch: %v", e)
	}
	m.good = true
	if e := w.Tick(context.Background(), now.Add(180*time.Second)); e != nil || m.switches != 1 || notes != 1 || m.s.Cascades[0]["enabled"] != true || m.s.Cascades[2]["enabled"] != true {
		t.Fatal("automatic failback/per-user mutation")
	}
	rt, e := w.load()
	if e != nil || rt.Failures != 0 || rt.LastSwitch == nil {
		t.Fatal("missing durable transition")
	}
}
func TestFailoverApplyFailureDoesNotNotify(t *testing.T) {
	p := policyPaths(t)
	now := time.Unix(1700000000, 0)
	m := failoverMock()
	notes := 0
	w := &FailoverWorkflow{Paths: p, Controller: m, Notify: func(context.Context, FailoverNotification) error { notes++; return nil }}
	if e := w.Tick(context.Background(), now); e != nil {
		t.Fatal(e)
	}
	m.probeErr = true
	if e := w.Tick(context.Background(), now.Add(90*time.Second)); e == nil {
		t.Fatal("unavailable probe accepted")
	}
	m.probeErr = false
	if e := w.Tick(context.Background(), now.Add(180*time.Second)); e != nil || m.switches != 0 {
		t.Fatal("unavailable probe counted as failure")
	}
	m.switchErr = true
	if e := w.Tick(context.Background(), now.Add(270*time.Second)); e == nil || notes != 0 || m.s.Cascades[1]["enabled"] != true {
		t.Fatal("failed apply announced")
	}
	m.switchErr = false
	m.lie = true
	if e := w.Tick(context.Background(), now.Add(360*time.Second)); e == nil || notes != 0 {
		t.Fatal("false switch receipt announced")
	}
	m.lie = false
	m.changeDuringProbe = true
	if e := w.Tick(context.Background(), now.Add(450*time.Second)); e == nil || notes != 0 {
		t.Fatal("stale observed configuration accepted")
	}
}
