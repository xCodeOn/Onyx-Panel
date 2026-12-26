package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/openflux"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type jobClientManager struct {
	path    string
	mu      sync.Mutex
	deleted []string
}

func (*jobClientManager) Create(context.Context, string, string, int) (store.Document, error) {
	return nil, errors.New("not used")
}
func (*jobClientManager) Toggle(context.Context, string, bool) error { return errors.New("not used") }
func (m *jobClientManager) remove(key, id string) error {
	e := store.UpdateObject(m.path, func(d store.Document) error {
		rows := store.Array(d[key])
		out := []any{}
		found := false
		for _, r := range rows {
			if store.String(store.Object(r)["id"]) == id {
				found = true
				continue
			}
			out = append(out, r)
		}
		if !found {
			return errors.New("missing fixture row")
		}
		d[key] = out
		return nil
	})
	if e == nil {
		m.mu.Lock()
		m.deleted = append(m.deleted, id)
		m.mu.Unlock()
	}
	return e
}
func (m *jobClientManager) Delete(_ context.Context, id string) error { return m.remove("users", id) }
func (m *jobClientManager) MutateSubscription(_ context.Context, d store.Document) (store.Document, error) {
	if d["operation"] != "delete" {
		return nil, errors.New("wrong action")
	}
	if e := m.remove("subscriptions", store.String(d["id"])); e != nil {
		return nil, e
	}
	return store.Document{"ok": true}, nil
}
func postJob(t *testing.T, a *App, cookie, csrf string, items []store.Document, status int) string {
	t.Helper()
	raw, _ := json.Marshal(items)
	w := req(a, "POST", "/panel-test/client-delete-job", url.Values{"csrf": {csrf}, "clients": {string(raw)}}.Encode(), cookie, "", "application/x-www-form-urlencoded")
	assertCode(t, w, status)
	if status != 200 {
		return ""
	}
	return store.String(payload(t, w)["job"])
}
func awaitJob(t *testing.T, a *App, cookie, csrf, id string) store.Document {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		w := req(a, "POST", "/panel-test/client-delete-status", url.Values{"csrf": {csrf}, "job": {id}}.Encode(), cookie, "", "application/x-www-form-urlencoded")
		assertCode(t, w, 200)
		d := store.Object(payload(t, w)["job"])
		if d["status"] != "running" {
			return d
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("job fixture did not finish")
	return nil
}
func setupSub(t *testing.T, p store.Paths, sid, did string) {
	t.Helper()
	if e := store.UpdateObject(p.Users, func(d store.Document) error {
		d["subscriptions"] = []store.Document{{"id": sid, "devices": []store.Document{{"id": did}}}}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if e := nodes.SaveNodes(filepath.Join(p.StateDir, "nodes.json"), []nodes.Record{{"id": "0123456789abcdef", "url": "https://node.example.test", "token": strings.Repeat("A", 43), "enabled": true}}); e != nil {
		t.Fatal(e)
	}
}
func TestClientDeleteJobs(t *testing.T) {
	a, p, _, pw := fixture(t)
	cookie := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	items := []store.Document{{"kind": "user", "id": "0123456789abcdef"}}
	postJob(t, a, cookie, csrf, items, 503)
	a.cfg.Lifetime = context.Background()
	m := &jobClientManager{path: p.Users}
	a.cfg.Clients = m
	postJob(t, a, cookie, csrf, []store.Document{{"kind": "user", "id": "primary"}}, 400)
	assertCode(t, req(a, "POST", "/panel-test/client-delete-status", url.Values{"csrf": {csrf}, "job": {"missing"}}.Encode(), cookie, "", "application/x-www-form-urlencoded"), 404)
	sid, did := "aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"
	setupSub(t, p, sid, did)
	remoteCalls := []string{}
	var mu sync.Mutex
	a.cfg.RemoteCleanup = func(_ context.Context, n nodes.Record, id string) error {
		mu.Lock()
		defer mu.Unlock()
		if n["token"] != strings.Repeat("A", 43) {
			return errors.New("bad fixture")
		}
		remoteCalls = append(remoteCalls, id)
		return nil
	}
	id := postJob(t, a, cookie, csrf, append(items, store.Document{"kind": "subscription", "id": sid}), 200)
	job := awaitJob(t, a, cookie, csrf, id)
	if job["status"] != "done" || store.Integer(job["done"]) != 2 || len(store.Array(job["failed"])) != 0 || len(store.Array(job["deleted"])) != 2 {
		t.Fatal(job)
	}
	steps := store.Array(job["steps"])
	if store.Object(steps[0])["status"] != "done" || store.Object(steps[1])["status"] != "done" || store.Integer(store.Object(steps[1])["done"]) != 1 {
		t.Fatal(steps)
	}
	mu.Lock()
	if len(remoteCalls) != 1 || remoteCalls[0] != federationDigest(a.cfg.Domain, sid, did) {
		t.Fatal(remoteCalls)
	}
	mu.Unlock()
	raw, _ := json.Marshal(job)
	if strings.Contains(string(raw), strings.Repeat("A", 43)) {
		t.Fatal("node token leaked")
	}
	d, e := store.ReadObject(p.Users)
	if e != nil || len(store.Array(d["users"])) != 0 || len(store.Array(d["subscriptions"])) != 0 {
		t.Fatal("actual fixture rows remain")
	}
	// A missing cleanup adapter blocks an affected local subscription removal.
	setupSub(t, p, sid, did)
	a.cfg.RemoteCleanup = nil
	id = postJob(t, a, cookie, csrf, []store.Document{{"kind": "subscription", "id": sid}}, 200)
	job = awaitJob(t, a, cookie, csrf, id)
	if job["status"] != "error" || store.Integer(job["done"]) != 0 || store.Object(store.Array(job["steps"])[1])["status"] != "error" {
		t.Fatal(job)
	}
	d, _ = store.ReadObject(p.Users)
	if len(store.Array(d["subscriptions"])) != 1 {
		t.Fatal("unsafe local revoke")
	}
	// Actual remote failure after local removal must not be presented as complete.
	a.cfg.RemoteCleanup = func(context.Context, nodes.Record, string) error { return errors.New("private token error") }
	id = postJob(t, a, cookie, csrf, []store.Document{{"kind": "subscription", "id": sid}}, 200)
	job = awaitJob(t, a, cookie, csrf, id)
	if job["status"] != "error" || store.Integer(job["done"]) != 1 || store.Object(store.Array(job["steps"])[1])["status"] != "error" {
		t.Fatal(job)
	}
	raw, _ = json.Marshal(job)
	if strings.Contains(string(raw), "private token") {
		t.Fatal("backend error leaked")
	}
}
func TestClientCheckHTTP(t *testing.T) {
	a, p, _, pw := fixture(t)
	cookie := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	uid := "0123456789abcdef"
	start := func(status int) store.Document {
		w := req(a, "POST", "/panel-test/client-check", url.Values{"csrf": {csrf}, "id": {uid}}.Encode(), cookie, "", "application/x-www-form-urlencoded")
		assertCode(t, w, status)
		return payload(t, w)
	}
	status := func() store.Document {
		w := req(a, "GET", "/panel-test/client-check-status?id="+uid, "", cookie, "", "")
		assertCode(t, w, 200)
		return store.Object(payload(t, w)["check"])
	}
	start(503)
	if status()["status"] != "idle" {
		t.Fatal("false running check")
	}
	life, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.cfg.Lifetime = life
	entered, release := make(chan struct{}), make(chan struct{})
	calls := 0
	a.cfg.ClientCheck = func(ctx context.Context, link string) (ClientCheckResult, error) {
		calls++
		if !strings.HasPrefix(link, "vless://") {
			return ClientCheckResult{}, errors.New("wrong link")
		}
		close(entered)
		select {
		case <-release:
			return ClientCheckResult{IP: "8.8.8.8", Delay: 35, Speed: 1000000}, nil
		case <-ctx.Done():
			return ClientCheckResult{}, ctx.Err()
		}
	}
	if store.Object(start(200)["check"])["status"] != "running" {
		t.Fatal("missing running status")
	}
	<-entered
	if store.Object(start(200)["check"])["status"] != "running" || status()["status"] != "running" || calls != 1 {
		t.Fatal("duplicate live probe")
	}
	close(release)
	deadline := time.Now().Add(2 * time.Second)
	var final store.Document
	for time.Now().Before(deadline) {
		final = status()
		if final["status"] != "running" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if final["status"] != "ok" || final["ip"] != "8.8.8.8" || store.Integer(final["delay"]) != 35 || store.Integer(final["speed"]) != 1000000 {
		t.Fatal(final)
	}
	d, e := store.ReadObject(p.ClientChecks)
	if e != nil || store.Object(d[uid])["ip"] != "8.8.8.8" {
		t.Fatal("check result not persisted")
	}
	raw, _ := json.Marshal(d)
	if strings.Contains(string(raw), "vless://") || strings.Contains(string(raw), "aaaaaaaa-bbbb") {
		t.Fatal("check link leaked")
	}
	observer := signin(t, a, "viewer", "test-observer-password")
	obsCSRF := a.sessions.CSRF(strings.TrimPrefix(observer, "sid="))
	assertCode(t, req(a, "POST", "/panel-test/client-check", url.Values{"csrf": {obsCSRF}, "id": {uid}}.Encode(), observer, "", "application/x-www-form-urlencoded"), 403)
	assertCode(t, req(a, "GET", "/panel-test/client-check-status?id="+uid, "", observer, "", ""), 303)
	for _, path := range []string{"/client-check", "/client-delete-job", "/client-delete-status"} {
		assertCode(t, req(a, "POST", "/panel-test"+path, "csrf=bad", cookie, "", "application/x-www-form-urlencoded"), 403)
	}
}

func TestOpenFluxBatchAndCheckCancellation(t *testing.T) {
	a, _, _, pw := fixture(t)
	cookie := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	life, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.cfg.Lifetime = life
	main, e := openflux.MainConfig(nil, "https://disk.yandex.ru/i/fixture", "yandex", true, a.now())
	if e != nil {
		t.Fatal(e)
	}
	controller := &fluxFixture{state: OpenFluxState{Main: main}}
	a.cfg.OpenFlux = controller
	id := postJob(t, a, cookie, csrf, []store.Document{{"kind": "openflux", "id": "main"}}, 200)
	job := awaitJob(t, a, cookie, csrf, id)
	if job["status"] != "done" || controller.calls != 1 || openflux.Configured(controller.state.Main) {
		t.Fatal("OpenFlux profile not deleted", job)
	}
	entered := make(chan struct{})
	a.cfg.ClientCheck = func(ctx context.Context, _ string) (ClientCheckResult, error) {
		close(entered)
		<-ctx.Done()
		return ClientCheckResult{}, ctx.Err()
	}
	uid := "0123456789abcdef"
	w := req(a, "POST", "/panel-test/client-check", url.Values{"csrf": {csrf}, "id": {uid}}.Encode(), cookie, "", "application/x-www-form-urlencoded")
	assertCode(t, w, 200)
	<-entered
	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		w = req(a, "GET", "/panel-test/client-check-status?id="+uid, "", cookie, "", "")
		assertCode(t, w, 200)
		check := store.Object(payload(t, w)["check"])
		if check["status"] == "error" {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("canceled check did not reach explicit error state")
}
