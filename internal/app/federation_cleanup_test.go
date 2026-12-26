package app

import (
	"context"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type guardedSubFixture struct {
	path      string
	mutations int
}

func (m *guardedSubFixture) Create(context.Context, string, string, int) (store.Document, error) {
	return nil, errors.New("not used")
}
func (m *guardedSubFixture) Delete(context.Context, string) error { return errors.New("not used") }
func (m *guardedSubFixture) Toggle(context.Context, string, bool) error {
	return errors.New("not used")
}
func (m *guardedSubFixture) MutateSubscription(ctx context.Context, r store.Document) (store.Document, error) {
	return m.MutateSubscriptionGuarded(ctx, r, func(store.Document) error { return nil })
}
func (m *guardedSubFixture) MutateSubscriptionGuarded(_ context.Context, r store.Document, guard func(store.Document) error) (store.Document, error) {
	e := store.UpdateObject(m.path, func(d store.Document) error {
		rows := store.Array(d["subscriptions"])
		s := store.Object(rows[0])
		if e := guard(s); e != nil {
			return e
		}
		m.mutations++
		switch r["operation"] {
		case "rotate":
			s["devices"] = []any{}
		case "revoke":
			for _, v := range store.Array(s["devices"]) {
				if store.Object(v)["id"] == r["device_id"] {
					store.Object(v)["revoked"] = true
				}
			}
		case "set-enabled":
			s["enabled"] = r["enabled"]
		case "update":
			s["name"] = r["name"]
		}
		return nil
	})
	return store.Document{"ok": e == nil}, e
}
func TestSubscriptionRemoteCleanupFailureIsDurable(t *testing.T) {
	a, p, _, pw := fixture(t)
	sid, did := "0123456789abcdef", "fedcba9876543210"
	reg, e := store.ReadObject(p.Users)
	if e != nil {
		t.Fatal(e)
	}
	reg["subscriptions"] = []any{store.Document{"id": sid, "enabled": true, "devices": []any{store.Document{"id": did}}}}
	if e = store.AtomicJSON(p.Users, reg); e != nil {
		t.Fatal(e)
	}
	node := nodes.Record{"id": "1234567890abcdef", "url": "https://node.example", "token": strings.Repeat("x", 43), "enabled": true}
	if e = nodes.SaveNodes(filepath.Join(p.StateDir, "nodes.json"), []nodes.Record{node}); e != nil {
		t.Fatal(e)
	}
	m := &guardedSubFixture{path: p.Users}
	a.cfg.Clients = m
	admin := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(admin, "sid="))
	form := url.Values{"csrf": {csrf}, "operation": {"rotate"}, "id": {sid}}
	w := req(a, "POST", "/panel-test/subscription-action", form.Encode(), admin, "", "application/x-www-form-urlencoded")
	if w.Code != 503 || m.mutations != 0 {
		t.Fatalf("missing adapter mutated local: %d %d", w.Code, m.mutations)
	}
	calls := 0
	fail := true
	a.cfg.RemoteCleanup = func(_ context.Context, n nodes.Record, id string) error {
		calls++
		if id != federationDigest(a.cfg.Domain, sid, did) || n["id"] != node["id"] {
			t.Fatal("wrong remote cleanup identity")
		}
		if fail {
			return errors.New("secret transport error")
		}
		return nil
	}
	w = req(a, "POST", "/panel-test/subscription-action", form.Encode(), admin, "", "application/x-www-form-urlencoded")
	if w.Code != 503 || m.mutations != 1 || calls != 1 || !strings.Contains(w.Body.String(), "\"local_applied\":true") || strings.Contains(w.Body.String(), "secret transport error") {
		t.Fatalf("partial success misreported %d %s", w.Code, w.Body.String())
	}
	queue, e := a.queueRead()
	if e != nil || len(queue.Jobs) != 1 || len(queue.Jobs[0].Tasks) != 1 || !queue.Jobs[0].Ready {
		t.Fatalf("lost durable task %v", e)
	}
	blob, e := os.ReadFile(a.cleanupPath())
	if e != nil || strings.Contains(string(blob), node["token"].(string)) {
		t.Fatal("credentials in queue")
	}
	fail = false
	if e = a.drainFederationCleanup(context.Background(), ""); e != nil {
		t.Fatal(e)
	}
	queue, e = a.queueRead()
	if e != nil || len(queue.Jobs) != 0 || calls != 2 {
		t.Fatalf("retry not completed %d %v", calls, e)
	}
}

func TestExpiryRevokesLocalEvenWhenRemoteUnavailable(t *testing.T) {
	a, p, _, _ := fixture(t)
	sid, did := "0123456789abcdef", "fedcba9876543210"
	reg, e := store.ReadObject(p.Users)
	if e != nil {
		t.Fatal(e)
	}
	reg["subscriptions"] = []any{store.Document{"id": sid, "enabled": true, "devices": []any{store.Document{"id": did}}}}
	if e = store.AtomicJSON(p.Users, reg); e != nil {
		t.Fatal(e)
	}
	if e = nodes.SaveNodes(filepath.Join(p.StateDir, "nodes.json"), []nodes.Record{{"id": "1234567890abcdef", "url": "https://node.example", "token": strings.Repeat("x", 43), "enabled": true}}); e != nil {
		t.Fatal(e)
	}
	m := &guardedSubFixture{path: p.Users}
	a.cfg.Clients = m
	if e = (workerClients{a}).SetEnabled(context.Background(), sid, false); e == nil {
		t.Fatal("remote unavailable but worker reported full disable")
	}
	fresh, e := store.ReadObject(p.Users)
	if e != nil || store.Object(store.Array(fresh["subscriptions"])[0])["enabled"] != false || m.mutations != 1 {
		t.Fatal("expired local access not disabled")
	}
	queue, e := a.queueRead()
	if e != nil || len(queue.Jobs) != 1 || !queue.Jobs[0].Ready {
		t.Fatal("lost expiry cleanup intent")
	}
}
