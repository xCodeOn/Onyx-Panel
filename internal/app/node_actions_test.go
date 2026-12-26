package app

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type nodeRT func(*http.Request) (*http.Response, error)

func (f nodeRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type nodeFakeCtl struct {
	calls int
	fail  bool
	port  int
}

func (c *nodeFakeCtl) Create(_ context.Context, name, kind string, _ int) (store.Document, error) {
	c.calls++
	if c.fail {
		return nil, errors.New("secret-private-error")
	}
	return store.Document{"id": "0123456789abcdef", "protocol": kind, "name": name}, nil
}
func (c *nodeFakeCtl) CreateWithPort(ctx context.Context, name, kind string, devices, port int) (store.Document, error) {
	c.port = port
	return c.Create(ctx, name, kind, devices)
}
func (c *nodeFakeCtl) Toggle(context.Context, string, bool) error { return nil }
func (c *nodeFakeCtl) Delete(context.Context, string) error       { c.calls++; return nil }
func (c *nodeFakeCtl) SyncFederation(_ context.Context, id, name string, kinds []string) ([]store.Document, error) {
	c.calls++
	if c.fail {
		return nil, errors.New("secret-private-error")
	}
	out := []store.Document{}
	for _, k := range kinds {
		out = append(out, store.Document{"id": "0123456789abcdef", "protocol": k, "name": name, "federation_id": id, "enabled": true, "secret": "secret-raw"})
	}
	return out, nil
}
func (c *nodeFakeCtl) DeleteFederation(context.Context, string) (bool, error) {
	c.calls++
	return true, nil
}
func (c *nodeFakeCtl) PurgeFederation(context.Context) (int, error) { c.calls++; return 2, nil }
func (c *nodeFakeCtl) ApplyNodeRouting(context.Context, store.Document) error {
	c.calls++
	if c.fail {
		return errors.New("secret-private-error")
	}
	return nil
}

type nodeFakeLinks struct{}

func (nodeFakeLinks) Link(context.Context, store.Document, store.Document, []any) (string, error) {
	return "vless://fixture-link", nil
}

type nodeFakeUpdate struct{}

func (nodeFakeUpdate) Check(context.Context) (store.Document, error) {
	return store.Document{"latest": "3.1.6", "releases": []string{"3.1.6"}}, nil
}
func (nodeFakeUpdate) Start(context.Context, string) (store.Document, error) {
	return store.Document{"ok": true}, nil
}
func TestNodeActionBearerGuardsAndReceipts(t *testing.T) {
	a, _, external, _ := fixture(t)
	key := strings.Repeat("a", 43)
	a.nodeKey = key
	c := &nodeFakeCtl{}
	a.cfg.Clients = c
	a.cfg.Links = nodeFakeLinks{}
	a.cfg.Updates = nodeFakeUpdate{}
	a.cfg.Lifetime = context.Background()
	prefix := nodes.APIPrefix
	post := func(path, payload, bearer string) *http.Response {
		return req(a, "POST", prefix+path, payload, "", bearer, "application/json").Result()
	}
	extID := strings.Repeat("b", 32)
	good := `{"external_id":"` + extID + `","name":"Example","protocols":["vless","vless"]}`
	assertCode(t, req(a, "POST", prefix+"/federation/sync", good, "", "", "application/json"), 401)
	assertCode(t, req(a, "POST", prefix+"/federation/sync", good, "", external, "application/json"), 401)
	if c.calls != 0 {
		t.Fatal("unauthorized mutation")
	}
	assertCode(t, req(a, "POST", prefix+"/federation/sync", `{"external_id":"bad","name":"A","protocols":["vless"]}`, "", key, "application/json"), 400)
	w := req(a, "POST", prefix+"/federation/sync", good, "", key, "application/json")
	assertCode(t, w, 200)
	if strings.Contains(w.Body.String(), "secret-raw") || !strings.Contains(w.Body.String(), "fixture-link") {
		t.Fatal("invalid receipt", w.Body.String())
	}
	assertCode(t, req(a, "POST", prefix+"/federation/delete", `{"external_id":"`+extID+`"}`, "", key, "application/json"), 200)
	assertCode(t, req(a, "POST", prefix+"/federation/purge", `{}`, "", key, "application/json"), 200)
	assertCode(t, req(a, "POST", prefix+"/routing", `{"direct_domains":["example.org"],"block_torrents":true}`, "", key, "application/json"), 200)
	assertCode(t, req(a, "POST", prefix+"/routing", `{"direct_domains":"not-list"}`, "", key, "application/json"), 400)
	assertCode(t, req(a, "POST", prefix+"/profiles/create", `{"protocol":"mtproto","name":"P","devices":20,"port":1111}`, "", key, "application/json"), 201)
	if c.port != 1111 {
		t.Fatal(c.port)
	}
	assertCode(t, req(a, "POST", prefix+"/profiles/create", `{"protocol":"tuic","name":"P"}`, "", key, "application/json"), 400)
	assertCode(t, req(a, "POST", prefix+"/profiles/delete", `{"id":"../x"}`, "", key, "application/json"), 400)
	assertCode(t, req(a, "POST", prefix+"/profiles/delete", `{"id":"0123456789abcdef"}`, "", key, "application/json"), 200)
	assertCode(t, req(a, "POST", prefix+"/panel-update", `{"version":"3.1.6"}`, "", key, "application/json"), 200)
	c.fail = true
	w = req(a, "POST", prefix+"/federation/sync", good, "", key, "application/json")
	assertCode(t, w, 503)
	if strings.Contains(w.Body.String(), "secret-private-error") {
		t.Fatal("credential leaked")
	}
	if resp := post("/federation/purge", `{}{}`, key); resp.StatusCode != 400 {
		t.Fatal(resp.StatusCode)
	}
}
func TestNodeRegistryAdminOnly(t *testing.T) {
	a, p, _, pw := fixture(t)
	key := strings.Repeat("c", 43)
	token, _ := nodes.MakeConnectionToken("remote.example", key)
	calls := []string{}
	client := nodes.NewClient(nodeRT(func(r *http.Request) (*http.Response, error) {
		calls = append(calls, r.URL.Path)
		if r.Header.Get("Authorization") != "Bearer "+key || r.URL.Host != "remote.example" {
			t.Fatal("incorrect target/auth")
		}
		data := `{"ok":true}`
		if strings.HasSuffix(r.URL.Path, "/status") {
			data = `{"ok":true,"domain":"remote.example","version":"3.1.5","location":{"country_code":"UN","name":"Remote"}}`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(data))}, nil
	}), func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("8.8.8.8")}, nil })
	a.cfg.NodeActions = &NodeActions{Registry: nodes.NewRegistry(filepath.Join(p.StateDir, "nodes.json"), client)}
	admin := signin(t, a, "admin", pw)
	observer := signin(t, a, "viewer", "test-observer-password")
	csrf := a.sessions.CSRF(strings.TrimPrefix(admin, "sid="))
	form := url.Values{"operation": {"add"}, "connection_token": {token}, "csrf": {csrf}}
	assertCode(t, req(a, "POST", "/panel-test/node-action", form.Encode(), observer, "", "application/x-www-form-urlencoded"), 403)
	form.Set("csrf", "bad")
	assertCode(t, req(a, "POST", "/panel-test/node-action", form.Encode(), admin, "", "application/x-www-form-urlencoded"), 403)
	if len(calls) != 0 {
		t.Fatal("remote call before authorization")
	}
	form.Set("csrf", csrf)
	self, _ := nodes.MakeConnectionToken("example.test", key)
	form.Set("connection_token", self)
	assertCode(t, req(a, "POST", "/panel-test/node-action", form.Encode(), admin, "", "application/x-www-form-urlencoded"), 400)
	if len(calls) != 0 {
		t.Fatal("self allowed")
	}
	form.Set("connection_token", token)
	w := req(a, "POST", "/panel-test/node-action", form.Encode(), admin, "", "application/x-www-form-urlencoded")
	assertCode(t, w, 200)
	if strings.Contains(w.Body.String(), key) || strings.Contains(w.Body.String(), token) {
		t.Fatal("token leaked")
	}
	list, e := a.cfg.NodeActions.Registry.Load()
	if e != nil || len(list) != 1 || len(calls) != 2 {
		t.Fatal(list, e, calls)
	}
	id := store.String(list[0]["id"])
	w = req(a, "POST", "/panel-test/node-action", url.Values{"operation": {"delete"}, "id": {id}, "force": {"1"}, "csrf": {csrf}}.Encode(), admin, "", "application/x-www-form-urlencoded")
	assertCode(t, w, 200)
	if len(calls) != 2 {
		t.Fatal("force deletion made remote request")
	}
}
