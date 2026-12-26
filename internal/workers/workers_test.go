package workers

import (
	"context"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/metrics"
	"github.com/xCodeOn/Onyx-Panel/next/internal/notify"
	"github.com/xCodeOn/Onyx-Panel/next/internal/openflux"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func TestRunner(t *testing.T) {
	var active, calls, maxActive atomic.Int32
	r, e := New([]Spec{{"job", 0, time.Millisecond, 50 * time.Millisecond, func(ctx context.Context, _ time.Time) error {
		n := active.Add(1)
		if n > maxActive.Load() {
			maxActive.Store(n)
		}
		defer active.Add(-1)
		calls.Add(1)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Millisecond):
		}
		return nil
	}}, {"absent", 0, time.Millisecond, time.Second, nil}})
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Millisecond)
	defer cancel()
	if e = r.Run(ctx); e == nil {
		t.Fatal("missing cancellation")
	}
	st := r.Snapshot()
	if calls.Load() < 2 || maxActive.Load() != 1 || st["job"].Successes < 1 || st["absent"].State != "unavailable" {
		t.Fatal(calls.Load(), maxActive.Load(), st)
	}
}
func TestPanicAndOneShot(t *testing.T) {
	var n atomic.Int32
	r, _ := New([]Spec{{"once", 0, 0, time.Second, func(context.Context, time.Time) error { n.Add(1); return nil }}, {"panic", 0, time.Millisecond, time.Second, func(context.Context, time.Time) error { panic("secret") }}})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	r.Run(ctx)
	s := r.Snapshot()
	if s["once"].State != "complete" || n.Load() != 1 || s["panic"].Failures == 0 {
		t.Fatal(s)
	}
}

type mockClients struct {
	s     ClientState
	calls []bool
	fail  bool
}

func (m *mockClients) Snapshot(context.Context) (ClientState, error) { return m.s, nil }
func (m *mockClients) SetEnabled(_ context.Context, id string, on bool) error {
	m.calls = append(m.calls, on)
	if m.fail {
		return errors.New("fixture failure")
	}
	for _, u := range m.s.Users {
		d := store.Object(u)
		if d["id"] == id {
			d["enabled"] = on
		}
	}
	return nil
}
func TestQuotaDoesNotReportFailedDisable(t *testing.T) {
	paths := store.Under(t.TempDir())
	now := time.Date(2030, 1, 1, 4, 0, 0, 0, time.UTC)
	c := &mockClients{s: ClientState{Users: []any{store.Document{"id": "u", "name": "Name", "enabled": true}}, Traffic: store.Document{"u": store.Document{"up": 2 * metrics.GB}}}, fail: true}
	if e := store.AtomicJSON(paths.Data, store.Document{"traffic_limits": store.Document{"u": 1}, "unrelated": 42}); e != nil {
		t.Fatal(e)
	}
	if e := store.AtomicJSON(paths.TrafficMonth, store.Document{"u": store.Document{"month": metrics.MonthKey(now), "up": 0, "down": 0}}); e != nil {
		t.Fatal(e)
	}
	bells := 0
	w := WorkerSet{Dependencies{Paths: paths, Clients: c, Bell: func(context.Context, string, string, string) error { bells++; return nil }}}
	if e := w.Limits(context.Background(), now); e == nil {
		t.Fatal("failed op not surfaced")
	}
	d, _ := store.ReadObject(paths.Data)
	if len(store.Object(d["limit_disabled"])) != 0 || bells != 0 {
		t.Fatal("false disabled", d, bells)
	}
	c.fail = false
	if e := w.Limits(context.Background(), now.Add(time.Minute)); e != nil {
		t.Fatal(e)
	}
	d, _ = store.ReadObject(paths.Data)
	if len(store.Object(d["limit_disabled"])) != 1 || bells != 1 || store.Integer(d["unrelated"]) != 42 {
		t.Fatal(d, bells)
	}
	if e := w.Traffic(context.Background(), now); e != nil {
		t.Fatal(e)
	}
	d, _ = store.ReadObject(paths.TrafficHistory)
	if len(store.Array(d["points"])) != 1 {
		t.Fatal(d)
	}
}

type fakeHTTP func(*http.Request) (*http.Response, error)

func (f fakeHTTP) Do(r *http.Request) (*http.Response, error) { return f(r) }
func TestExpiryAndNotification(t *testing.T) {
	paths := store.Under(t.TempDir())
	now := time.Date(2030, 1, 1, 4, 0, 0, 0, time.UTC)
	c := &mockClients{s: ClientState{Users: []any{store.Document{"id": "due", "enabled": true}, store.Document{"id": "soon", "enabled": true}}}}
	d := store.Document{"expires": store.Document{"due": now.Unix() - 10, "soon": now.Unix() + 3600}, "telegram": store.Document{"token": "123:ABC", "chat": "456"}}
	if e := store.AtomicJSON(paths.Data, d); e != nil {
		t.Fatal(e)
	}
	tg := notify.NewClient()
	deliver := false
	calls := 0
	tg.HTTP = fakeHTTP(func(*http.Request) (*http.Response, error) {
		calls++
		if !deliver {
			return nil, errors.New("fail")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}, nil
	})
	w := WorkerSet{Dependencies{Paths: paths, Clients: c, Telegram: tg}}
	if e := w.Expiry(context.Background(), now); e == nil || len(c.calls) != 1 {
		t.Fatal(e, c.calls)
	}
	if e := w.ExpiryNotifications(context.Background(), now); e == nil {
		t.Fatal("failure lost")
	}
	d, _ = store.ReadObject(paths.Data)
	if len(store.Object(d["notify_marks"])) != 0 {
		t.Fatal("marked failed")
	}
	deliver = true
	if e := w.ExpiryNotifications(context.Background(), now); e != nil {
		t.Fatal(e)
	}
	if e := w.ExpiryNotifications(context.Background(), now); e != nil {
		t.Fatal(e)
	}
	if calls != 3 {
		t.Fatal(calls)
	}
}

type mockFlux struct {
	profiles []store.Document
	fail     bool
	calls    int
}

func (m *mockFlux) Profiles(context.Context) ([]store.Document, error) { return m.profiles, nil }
func (m *mockFlux) Apply(_ context.Context, _ string, d store.Document) error {
	m.calls++
	if m.fail {
		return errors.New("failed")
	}
	m.profiles[0] = d
	return nil
}
func TestOpenFluxWorker(t *testing.T) {
	root := t.TempDir()
	paths := store.Under(root)
	now := time.Date(2030, 1, 1, 4, 0, 0, 0, time.UTC)
	p, e := openflux.MainConfig(nil, "https://docs.yandex.ru/old", "yandex", false, now)
	if e != nil {
		t.Fatal(e)
	}
	p, e = openflux.SetFallback(p, nil, "https://cloud.mail.ru/public/a/b", "mailru", now)
	if e != nil {
		t.Fatal(e)
	}
	p["active"] = true
	c := &mockFlux{profiles: []store.Document{p}, fail: true}
	health := filepath.Join(root, "health.json")
	events := []string{}
	w := WorkerSet{Dependencies{Paths: paths, OpenFlux: c, OpenFluxHealth: health, Fetch: func(context.Context, string, time.Duration) (int, error) { return 404, nil }, Bell: func(_ context.Context, _, _, text string) error { events = append(events, text); return nil }}}
	if e = w.OpenFluxTick(context.Background(), now); e != nil {
		t.Fatal(e)
	}
	if e = w.OpenFluxTick(context.Background(), now.Add(time.Minute)); e == nil || c.calls != 1 {
		t.Fatal(e, c.calls)
	}
	if len(events) != 2 || events[1] != "swap-failed" {
		t.Fatal(events)
	}
	h, _ := store.ReadObject(health)
	if store.Integer(store.Object(h["main"])["swapped_at"]) != 0 {
		t.Fatal(h)
	}
}
func TestBaselineInventory(t *testing.T) {
	specs := Native(Dependencies{})
	if len(specs) != 14 {
		t.Fatal(len(specs))
	}
	r, e := New(specs)
	if e != nil {
		t.Fatal(e)
	}
	for _, s := range r.Snapshot() {
		if s.State != "unavailable" {
			t.Fatal(s)
		}
	}
}

func TestOptionalTrafficCollectorSchedule(t *testing.T) {
	before := len(Native(Dependencies{}))
	specs := Native(Dependencies{HostJobs: map[string]Task{"traffic_collect": func(context.Context, time.Time) error { return nil }}})
	if len(specs) != before+1 {
		t.Fatal("optional traffic collector count")
	}
	for _, s := range specs {
		if s.Name == "traffic_collect" {
			if s.Initial != 10*time.Second || s.Interval != 30*time.Second || s.Timeout != 25*time.Second || s.Run == nil {
				t.Fatal("incorrect traffic schedule")
			}
			return
		}
	}
	t.Fatal("missing traffic collector")
}
