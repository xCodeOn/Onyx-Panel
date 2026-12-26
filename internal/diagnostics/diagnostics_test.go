package diagnostics

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

type fixtureRunner struct {
	commands []Command
	lines    []string
	fail     Unit
}

func (r *fixtureRunner) Run(_ context.Context, c Command) (Result, error) {
	r.commands = append(r.commands, c)
	if _, e := c.Plan(); e != nil {
		return Result{}, e
	}
	if c.Unit == r.fail && r.fail != "" {
		return Result{ExitCode: 3}, nil
	}
	if c.Kind == FirewallTable {
		return Result{Stdout: "onyx:one:up onyx:one:down"}, nil
	}
	return Result{}, nil
}
func (r *fixtureRunner) Stream(ctx context.Context, c Command, emit func(string) error) error {
	if c.Kind != LogsFollow {
		return errors.New("bad mode")
	}
	for _, v := range r.lines {
		if e := emit(v); e != nil {
			return e
		}
	}
	return nil
}

type fixtureNet struct{ now time.Time }

func (n fixtureNet) Resolve(context.Context) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("192.0.2.9")}, nil
}
func (n fixtureNet) CertExpiry(context.Context) (time.Time, error) {
	return n.now.Add(30 * 24 * time.Hour), nil
}
func (n fixtureNet) Health(context.Context) (int, string, error) { return 200, "OK", nil }
func TestFixedPlans(t *testing.T) {
	p, e := (Command{Kind: LogsFollow, Unit: AWG}).Plan()
	if e != nil || !reflect.DeepEqual(p.Args, []string{"-n", "250", "-f", "-o", "cat", "--no-pager", "-u", "onyx-panel-awg@*.service"}) {
		t.Fatalf("%+v %v", p, e)
	}
	for _, c := range []Command{{Kind: LogsFollow, Unit: "panel;evil"}, {Kind: ServiceActive, Unit: AWG}, {Kind: XrayValidate, Unit: Panel}, {Kind: 99}} {
		if _, e = c.Plan(); e == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
}
func TestRedactionAndSSE(t *testing.T) {
	var w bytes.Buffer
	r := &fixtureRunner{lines: []string{"ok", "password=foo123 vless://abcd@example.invalid", "Bearer samplebearer", "-----BEGIN PRIVATE KEY-----", "privatebase64", "-----END PRIVATE KEY-----", "session=rawsess\ndata: fake", "token=onx_abcdef", "\x1b[31mred\x1b[0m"}}
	s := NewLogService(r)
	if e := s.Follow(context.Background(), "panel", &w, nil); e != nil {
		t.Fatal(e)
	}
	text := w.String()
	for _, raw := range []string{"foo123", "abcd@example", "samplebearer", "privatebase64", "rawsess", "onx_abcdef", "\x1b", "\ndata: fake"} {
		if strings.Contains(text, raw) {
			t.Fatalf("leak %s", raw)
		}
	}
	if !strings.Contains(text, "data: ok\n\n") || !strings.Contains(text, "data: red\n\n") {
		t.Fatal(text)
	}
}
func TestDiagnostics(t *testing.T) {
	now := time.Unix(1700000000, 0)
	r := &fixtureRunner{fail: Relay}
	service := CheckService{Runner: r, Network: fixtureNet{now}, Now: func() time.Time { return now }, Snapshot: func(context.Context) (Snapshot, error) {
		return Snapshot{TCP: []int{443, 8090}, UDP: []int{8443}, LatestMetrics: now.Add(-time.Minute), LatestTraffic: now.Add(-time.Minute), DiskTotal: 100 << 30, DiskFree: 50 << 30, BackupAt: now.Add(-time.Hour)}, nil
	}}
	var states []State
	final := service.Run(context.Background(), func(s State) { states = append(states, s) })
	if final.Phase != "done" || len(states) != 12 || len(final.Checks) != 10 {
		t.Fatalf("%+v count %d", final, len(states))
	}
	for i, c := range final.Checks {
		if c.OK == nil || *c.OK != (i != 3) {
			t.Fatalf("unexpected %+v", c)
		}
	}
	if !strings.Contains(final.Checks[3].Detail, "relay") || !strings.Contains(final.Checks[5].Detail, "2") {
		t.Fatalf("%+v", final)
	}
	if states[0].Checks[0].Status != "pending" || states[0].Checks[0].OK != nil {
		t.Fatal("snapshot mutated")
	}
	if len(r.commands) != 7 {
		t.Fatalf("commands=%+v", r.commands)
	}
}
func TestCancellationAndMissingInputs(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := CheckService{}
	st := s.Run(ctx, nil)
	if st.Phase != "cancelled" {
		t.Fatalf("%+v", st)
	}
	st = s.Run(context.Background(), nil)
	for _, c := range st.Checks {
		if c.OK == nil || *c.OK {
			t.Fatalf("fake positive %+v", c)
		}
	}
}
func TestProbeValidationAndProcFixtures(t *testing.T) {
	for _, d := range []string{"127.0.0.1:42", "a.invalid/path", "-a.example", "a.example\n"} {
		if _, e := NewHTTPSProbe(d, "/panel"); e == nil {
			t.Fatal(d)
		}
	}
	if _, e := NewHTTPSProbe("panel.example", "/../etc"); e == nil {
		t.Fatal("unsafe path")
	}
	if _, e := NewHTTPSProbe("panel.example", "/safe"); e != nil {
		t.Fatal(e)
	}
	a, e := ProcListening(" sl local_address rem_address st\n0: 00000000:01BB 0:0000 0A\n1: 00000000:1234 0:0000 01\n", true)
	if e != nil || !reflect.DeepEqual(a, []int{443}) {
		t.Fatalf("%v %v", a, e)
	}
	if _, e = ProcListening("invalid", true); e == nil {
		t.Fatal("bad header")
	}
}
