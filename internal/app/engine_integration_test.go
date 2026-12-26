package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/engine"
	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type fixtureServiceRunner struct {
	failHealth bool
	restarts   int
}

func (r *fixtureServiceRunner) Validate(_ context.Context, ff []host.StagedConfig) error {
	for _, f := range ff {
		b, e := os.ReadFile(f.File)
		if e != nil {
			return e
		}
		if !json.Valid(b) {
			return errors.New("bad generated JSON")
		}
	}
	return nil
}
func (r *fixtureServiceRunner) Restart(_ context.Context, _ string) error { r.restarts++; return nil }
func (r *fixtureServiceRunner) Health(_ context.Context, _ string) error {
	if r.failHealth {
		r.failHealth = false
		return errors.New("failed fixture health")
	}
	return nil
}
func TestBrowserNativeClientAndSubscriptionTransactions(t *testing.T) {
	a, p, _, pw := fixture(t)
	root := filepath.Dir(filepath.Dir(p.ConfigDir))
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"etc/tproxy-server", "etc/onyx-panel-xray"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.AtomicJSON(filepath.Join(root, "etc/tproxy-server/profiles.json"), store.Document{"profiles": []any{}}); err != nil {
		t.Fatal(err)
	}
	runner := new(fixtureServiceRunner)
	manager, err := engine.NewFixture(engine.Config{Root: root, Path: "/vless-0123456789abcdef01234567", TLSReady: true, Runner: runner, Clock: a.cfg.Clock})
	if err != nil {
		t.Fatal(err)
	}
	cfg := a.cfg
	cfg.Clients = manager
	a, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(c, "sid="))
	post := func(path string, data url.Values, status int) {
		data.Set("csrf", csrf)
		assertCode(t, req(a, "POST", "/panel-test"+path, data.Encode(), c, "", "application/x-www-form-urlencoded"), status)
	}
	// Real new-account modal path writes expiry, quota and user config atomically.
	beforePanel, _ := os.ReadFile(p.Data)
	beforeRegistry, _ := os.ReadFile(p.Users)
	runner.failHealth = true
	post("/create-account", url.Values{"name": {"Atomic failure"}, "kind": {"vless"}, "limit_gb": {"12"}}, 503)
	dataAfter, _ := os.ReadFile(p.Data)
	usersAfter, _ := os.ReadFile(p.Users)
	if string(beforePanel) != string(dataAfter) || string(beforeRegistry) != string(usersAfter) {
		t.Fatal("modal failure did not restore both files")
	}
	post("/create-account", url.Values{"name": {"Native direct"}, "kind": {"vless"}, "limit_gb": {"12"}, "expires": {"2030-01-01"}}, 200)
	d, e := store.ReadObject(p.Users)
	if e != nil {
		t.Fatal(e)
	}
	rows := store.Array(d["users"])
	if len(rows) != 2 {
		t.Fatal(rows)
	}
	var id string
	for _, v := range rows {
		m := store.Object(v)
		if m["name"] == "Native direct" {
			id = store.String(m["id"])
		}
	}
	panel, e := store.ReadObject(p.Data)
	if e != nil || store.Integer(store.Object(panel["traffic_limits"])[id]) != 12 || store.Integer(store.Object(panel["expires"])[id]) <= a.now().Unix() {
		t.Fatal("account policy missing", e)
	}
	if id == "" || runner.restarts == 0 {
		t.Fatal("missing new profile or service transaction")
	}
	before, _ := os.ReadFile(p.Users)
	runner.failHealth = true
	post("/client-action", url.Values{"id": {id}, "kind": {"direct"}, "operation": {"state"}, "enabled": {"0"}}, 503)
	after, _ := os.ReadFile(p.Users)
	if string(before) != string(after) {
		t.Fatal("failed request changed registry")
	}
	post("/client-action", url.Values{"id": {id}, "kind": {"direct"}, "operation": {"state"}, "enabled": {"0"}}, 200)
	post("/delete-user", url.Values{"id": {id}}, 200)
	post("/subscription-action", url.Values{"operation": {"create"}, "name": {"Native subscription"}, "max_devices": {"2"}, "vless": {"1"}, "hysteria": {"1"}}, 200)
	d, e = store.ReadObject(p.Users)
	if e != nil {
		t.Fatal(e)
	}
	subs := store.Array(d["subscriptions"])
	if len(subs) != 1 {
		t.Fatal(subs)
	}
	sub := store.Object(subs[0])
	if len(store.Array(sub["protocols"])) != 2 {
		t.Fatal("checkbox protocol selection dropped", sub)
	}
	post("/subscription-action", url.Values{"operation": {"delete"}, "id": {store.String(sub["id"])}}, 200)
	d, e = store.ReadObject(p.Users)
	if e != nil || len(store.Array(d["users"])) != 1 || len(store.Array(d["subscriptions"])) != 0 {
		t.Fatal("unexpected final registry", d, e)
	}
}
