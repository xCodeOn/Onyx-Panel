package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func TestNativeLiveNodeEndpointsAndClientExpiry(t *testing.T) {
	a, p, _, _ := fixture(t)
	now := a.now()
	var clock atomic.Int64
	clock.Store(now.Unix())
	a.cfg.Clock = func() time.Time { return time.Unix(clock.Load(), 0) }
	sid, did := "abcdabcdabcdabcd", "1234123412341234"
	sum := sha256.Sum256([]byte(a.cfg.Domain + ":" + sid + ":" + did))
	fed := hex.EncodeToString(sum[:])
	put := func(revoked bool) {
		if e := store.AtomicJSON(p.Users, store.Document{"users": []any{}, "subscriptions": []any{store.Document{"id": sid, "name": "Remote client", "enabled": true, "protocols": []any{"vless"}, "devices": []any{store.Document{"id": did, "name": "Remote phone", "revoked": revoked}}}}}); e != nil {
			t.Fatal(e)
		}
	}
	put(false)
	path := filepath.Join(p.StateDir, "nodes.json")
	key := strings.Repeat("x", 43)
	if e := nodes.SaveNodes(path, []nodes.Record{{"id": "remote", "url": "https://remote.example", "token": key, "name": "Remote first", "country_code": "DE", "country_name": "Germany", "version": "3.1.0"}}); e != nil {
		t.Fatal(e)
	}
	var calls atomic.Int32
	client := nodes.NewClient(nodeRT(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(fmt.Sprintf(`{"ok":true,"version":"3.1.5","totals":{"up":111,"down":222,"up_rate":1,"down_rate":2},"profiles":[{"federation_id":"%s","protocol":"vless","active":true,"up":111,"down":222}]}`, fed)))}, nil
	}), func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("8.8.8.8")}, nil })
	a.cfg.NodeActions = &NodeActions{Registry: nodes.NewRegistry(path, client)}
	session, _ := a.sessions.Issue("admin", a.now())
	cookie := "sid=" + session
	if e := a.liveNodes().Refresh(context.Background(), a.now()); e != nil {
		t.Fatal(e)
	}
	w := req(a, "GET", a.cfg.Prefix+"/nodes-state", "", cookie, "", "")
	assertCode(t, w, 200)
	if !strings.Contains(w.Body.String(), "Remote phone") || !strings.Contains(w.Body.String(), `"online":true`) || strings.Contains(w.Body.String(), key) {
		t.Fatal(w.Body.String())
	}
	w = req(a, "GET", a.cfg.Prefix+"/dashboard-data", "", cookie, "", "")
	assertCode(t, w, 200)
	if !strings.Contains(w.Body.String(), "Remote first") || !strings.Contains(w.Body.String(), "Remote phone") {
		t.Fatal("dashboard missing node data")
	}
	row := rowFromResponse(t, cachedClientsRequest(a, session, "ru", "identity"))
	if store.Integer(row["up"]) != 111 || store.Integer(row["down"]) != 222 || !store.Boolean(row["active"]) {
		t.Fatal(row)
	}
	clock.Add(45)
	row = rowFromResponse(t, cachedClientsRequest(a, session, "ru", "identity"))
	if !store.Boolean(row["active"]) {
		t.Fatal("fresh borderline dropped", row)
	}
	clock.Add(1)
	row = rowFromResponse(t, cachedClientsRequest(a, session, "ru", "identity"))
	if store.Boolean(row["active"]) || store.Integer(row["up"]) != 0 {
		t.Fatal("stale cache beyond 46s", row)
	}
	if calls.Load() != 1 {
		t.Fatal("HTTP requests triggered node polling", calls.Load())
	}
	if e := a.liveNodes().Refresh(context.Background(), a.now()); e != nil {
		t.Fatal(e)
	}
	put(true)
	row = rowFromResponse(t, cachedClientsRequest(a, session, "ru", "identity"))
	if store.Boolean(row["active"]) || store.Integer(row["up"]) != 0 {
		t.Fatal("revoked device retained", row)
	}
}
