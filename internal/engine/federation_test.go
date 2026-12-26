package engine

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/publicsub"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func byProtocol(rows []store.Document, p string) store.Document {
	for _, u := range rows {
		if u["protocol"] == p {
			return u
		}
	}
	return nil
}
func TestNativeFederationLifecycleAndRollback(t *testing.T) {
	m, p, r := fixture(t)
	ctx := context.Background()
	local, e := m.Create(ctx, "Local", "vless", 1)
	if e != nil {
		t.Fatal(e)
	}
	fid := strings.Repeat("a", 64)
	rows, e := m.SyncFederation(ctx, fid, "Remote", []string{"vless", "hysteria", "vless"})
	if e != nil || len(rows) != 2 {
		t.Fatalf("sync failed: %v count %d", e, len(rows))
	}
	v, h := byProtocol(rows, "vless"), byProtocol(rows, "hysteria")
	if v["name"] != "Remote · VLESS" || h["name"] != "Remote · Hysteria2" || !federationUUIDRE.MatchString(store.String(v["secret"])) || !federationUUIDRE.MatchString(store.String(h["secret"])) {
		t.Fatal("incorrect federation draft")
	}
	count := len(r.restarts)
	rows, e = m.SyncFederation(ctx, fid, "Remote", []string{"vless", "hysteria"})
	if e != nil || len(r.restarts) != count || byProtocol(rows, "vless")["secret"] != v["secret"] {
		t.Fatal("idempotent sync changed credential or restarted")
	}
	rows, e = m.SyncFederation(ctx, fid, "Renamed", []string{"vless"})
	if e != nil || len(rows) != 1 || rows[0]["id"] != v["id"] || rows[0]["secret"] != v["secret"] || rows[0]["name"] != "Renamed · VLESS" {
		t.Fatal("update rotated stable credential")
	}
	before, e := os.ReadFile(p.Users)
	if e != nil {
		t.Fatal(e)
	}
	r.fail = true
	if _, e = m.SyncFederation(ctx, fid, "Rejected", []string{"vless", "hysteria"}); e == nil {
		t.Fatal("failed runtime accepted")
	}
	after, e := os.ReadFile(p.Users)
	if e != nil || string(before) != string(after) {
		t.Fatal("rollback lost original federation registry")
	}
	if deleted, e := m.DeleteFederation(ctx, fid); e != nil || !deleted {
		t.Fatalf("delete: %v", e)
	}
	count = len(r.restarts)
	if deleted, e := m.DeleteFederation(ctx, fid); e != nil || deleted || len(r.restarts) != count {
		t.Fatal("idempotent delete")
	}
	for _, id := range []string{strings.Repeat("b", 32), strings.Repeat("c", 64)} {
		if _, e = m.SyncFederation(ctx, id, "Guest", []string{"vless"}); e != nil {
			t.Fatal(e)
		}
	}
	if removed, e := m.PurgeFederation(ctx); e != nil || removed != 2 {
		t.Fatalf("purge removed=%d %v", removed, e)
	}
	reg, e := store.ReadObject(p.Users)
	if e != nil || len(store.Array(reg["users"])) != 1 || store.Object(store.Array(reg["users"])[0])["id"] != local["id"] || reg["untouched"] != "retained" {
		t.Fatal("purge changed unrelated local profile")
	}
}
func TestFederationDraftRejectsCorruptAndInvalidInput(t *testing.T) {
	empty := store.Document{"users": []any{}}
	for _, p := range []string{"tuic", "web", "awg31"} {
		if _, e := draftFederation(empty, "sync", strings.Repeat("a", 32), "Guest", []string{p}, time.Now()); e == nil {
			t.Fatal("invalid protocol")
		}
	}
	if _, e := draftFederation(empty, "delete", "bad", "", nil, time.Now()); e == nil {
		t.Fatal("invalid id")
	}
	bad := store.Document{"users": []any{store.Document{"id": "0123456789abcdef", "protocol": "vless", "federation_id": strings.Repeat("a", 32), "subscription_id": "protected", "secret": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}}}
	if _, e := draftFederation(bad, "purge", "", "", nil, time.Now()); e == nil {
		t.Fatal("mixed subscription/federation ownership removed")
	}
}

type federationTransport func(*http.Request) (*http.Response, error)

func (f federationTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func response(body string) *http.Response {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{"Content-Type": []string{"application/json"}}}
}
func TestRemoteFederationRevisionAndNoStaleCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nodes.json")
	n := nodes.Record{"id": "0123456789abcdef", "url": "https://node.example.com", "token": strings.Repeat("a", 43), "enabled": true, "country_code": "US", "country_name": "United States", "name": "Fixture"}
	if e := nodes.SaveNodes(path, []nodes.Record{n}); e != nil {
		t.Fatal(e)
	}
	rev, e := NodeRevision(n)
	if e != nil {
		t.Fatal(e)
	}
	fid := FederationIdentity("panel.example", "sub", "device")
	if len(fid) != 64 {
		t.Fatal("invalid federation hash")
	}
	calls := 0
	rotate := false
	bad := false
	client := nodes.NewClient(federationTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Host != "node.example.com" || r.Header.Get("Authorization") != "Bearer "+strings.Repeat("a", 43) {
			t.Fatal("incorrect node target or bearer")
		}
		var body store.Document
		if e := json.NewDecoder(r.Body).Decode(&body); e != nil || body["external_id"] != fid {
			t.Fatal("incorrect federation identity")
		}
		if strings.HasSuffix(r.URL.Path, "/delete") {
			return response(`{"ok":true,"deleted":false}`), nil
		}
		if rotate {
			n["token"] = strings.Repeat("b", 43)
			if e := nodes.SaveNodes(path, []nodes.Record{n}); e != nil {
				t.Fatal(e)
			}
		}
		if bad {
			return response(`{"ok":true,"profiles":[{"id":"0123456789abcdef","protocol":"vless","link":"vless://key@node.example.com:443\nmalicious"}]}`), nil
		}
		return response(`{"ok":true,"profiles":[{"id":"0123456789abcdef","protocol":"vless","link":"vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@node.example.com:443"}]}`), nil
	}), func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("8.8.8.8")}, nil })
	usersPath := filepath.Join(filepath.Dir(path), "users.json")
	if e = store.AtomicJSON(usersPath, store.Document{"subscriptions": []any{store.Document{"id": "sub", "enabled": true, "protocols": []string{"vless"}, "devices": []any{store.Document{"id": "device", "revoked": false}}}}, "users": []any{store.Document{"subscription_id": "sub", "device_id": "device", "protocol": "vless", "enabled": true, "secret": "fixture"}}}); e != nil {
		t.Fatal(e)
	}
	adapter := RemoteFederation{Registry: nodes.NewRegistry(path, client), UsersPath: usersPath, Domain: "panel.example"}
	p := publicsub.Node{ID: store.String(n["id"]), Revision: rev}
	links, e := adapter.Links(context.Background(), p, fid, []string{"vless"})
	if e != nil || len(links) != 1 || calls != 1 {
		t.Fatalf("valid sync %v %d", e, calls)
	}
	if e = adapter.Cleanup(context.Background(), n, fid); e != nil || calls != 2 {
		t.Fatalf("cleanup %v", e)
	}
	bad = true
	if links, e = adapter.Links(context.Background(), p, fid, []string{"vless"}); e == nil || links != nil {
		t.Fatal("invalid link accepted")
	}
	bad = false
	rotate = true
	if links, e = adapter.Links(context.Background(), p, fid, []string{"vless"}); e == nil || links != nil {
		t.Fatal("stale receipt accepted")
	}
	before := calls
	if _, e = adapter.Links(context.Background(), p, fid, []string{"vless"}); e == nil || calls != before {
		t.Fatal("stale revision reached transport")
	}
	n["token"] = strings.Repeat("a", 43)
	if e = adapter.Cleanup(context.Background(), n, fid); e == nil || calls != before {
		t.Fatal("stale cleanup reached transport")
	}
}

func TestTypedFederationApplyAndRollback(t *testing.T) {
	m, p, r := typedFixture(t)
	ctx := context.Background()
	id := strings.Repeat("d", 64)
	rows, e := m.SyncFederation(ctx, id, "Guest", []string{"vless", "hysteria"})
	if e != nil || len(rows) != 2 || len(r.steps) == 0 {
		t.Fatalf("typed federation failed: %v", e)
	}
	before, e := os.ReadFile(p.Users)
	if e != nil {
		t.Fatal(e)
	}
	r.fail = protocols.DeployXray
	if _, e = m.SyncFederation(ctx, id, "Rejected", []string{"vless"}); e == nil {
		t.Fatal("typed runtime failure ignored")
	}
	after, e := os.ReadFile(p.Users)
	if e != nil || string(before) != string(after) || r.restores != 1 {
		t.Fatal("typed rollback not exact")
	}
	r.fail = ""
	if n, e := m.PurgeFederation(ctx); e != nil || n != 2 {
		t.Fatalf("typed purge %d %v", n, e)
	}
}
