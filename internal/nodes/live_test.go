package nodes

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type liveTransport func(*http.Request) (*http.Response, error)

func (f liveTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func TestLiveRefreshFixture(t *testing.T) {
	dir := t.TempDir()
	reg := filepath.Join(dir, "nodes.json")
	users := filepath.Join(dir, "users.json")
	now := time.Unix(1700000000, 0)
	key := strings.Repeat("x", 43)
	list := []Record{{"id": "a", "url": "https://one.example", "token": key, "name": "First", "version": "3.1.0"}, {"id": "b", "url": "https://old.example", "token": key, "name": "Second", "version": "3.0.0"}, {"id": "c", "url": "https://disabled.example", "token": key, "enabled": false}, {"id": "d", "url": "https://bad.example", "token": key}}
	if e := SaveNodes(reg, list); e != nil {
		t.Fatal(e)
	}
	sid, did := "sub1", "dev1"
	fed := federationKey("local.example", sid, did)
	saveUsers := func(revoked bool) {
		if e := store.AtomicJSON(users, Record{"subscriptions": []any{Record{"id": sid, "name": "<Client>", "devices": []any{Record{"id": did, "name": "Phone", "revoked": revoked}}}}}); e != nil {
			t.Fatal(e)
		}
	}
	saveUsers(false)
	var calls atomic.Int32
	client := NewClient(liveTransport(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+key {
			t.Error("wrong credential")
		}
		code := 200
		body := ""
		switch r.URL.Hostname() {
		case "one.example":
			body = fmt.Sprintf(`{"ok":true,"version":"3.1.5","totals":{"up":9007199254740993,"down":12,"up_rate":1.25,"down_rate":2},"profiles":[{"federation_id":"%s","protocol":"vless","active":true,"up":100,"down":42},{"federation_id":"%s","protocol":"tuic","active":false,"up":2,"down":3},{"federation_id":"%s","protocol":"vless","active":true,"up":999,"down":999}]}`, fed, fed, strings.Repeat("a", 64))
		case "old.example":
			if strings.HasSuffix(r.URL.Path, "/metrics") {
				code = 404
				body = "not found"
			} else {
				body = `{"ok":true,"version":"3.0.1"}`
			}
		case "bad.example":
			code = 403
			body = "secret foreign error"
		default:
			t.Error("disabled node contacted")
			code = 500
		}
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	}), func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("8.8.8.8")}, nil })
	live := Live{Registry: reg, StateDir: dir, Users: users, Domain: "local.example", Version: "3.1.5", Client: client}
	if e := live.Refresh(context.Background(), now); e != nil {
		t.Fatal(e)
	}
	view, e := live.Read(now.Add(time.Second), 1)
	if e != nil {
		t.Fatal(e)
	}
	if len(view.Nodes) != 4 || view.Nodes[0]["online"] != true || view.Nodes[1]["outdated"] != true || view.Nodes[1]["online"] != false || view.Nodes[1]["version"] != "3.0.1" || view.Nodes[2]["online"] != false || view.Nodes[3]["online"] != false {
		t.Fatal(view.Nodes)
	}
	if counter(store.Object(view.Nodes[0]["totals"])["up"]) != 9007199254740993 {
		t.Fatal("counter precision lost")
	}
	summary := view.Summary[sid]
	if counter(summary["up"]) != 102 || counter(summary["down"]) != 45 || summary["active"] != true || len(store.Array(summary["nodes"])) != 1 {
		t.Fatal(summary)
	}
	if len(view.Series) != 1 || view.Uptime["a"] != 100 || view.Age != int64(1) {
		t.Fatal(view)
	}
	raw, e := os.ReadFile(live.livePath())
	if e != nil || strings.Contains(string(raw), key) || strings.Contains(string(raw), "<Client>") || strings.Contains(string(raw), "secret foreign error") {
		t.Fatal("cache contains secret or remote error", e)
	}
	count := calls.Load()
	for i := 0; i < 5; i++ {
		_, _ = live.Read(now, 1)
	}
	if calls.Load() != count {
		t.Fatal("read called remote")
	}
	saveUsers(true)
	view, _ = live.Read(now, 1)
	if len(view.Summary) != 0 || len(store.Array(view.Nodes[0]["users"])) != 0 {
		t.Fatal("revocation not respected")
	}
	saveUsers(false)
	view, _ = live.Read(now.Add(46*time.Second), 1)
	if view.Nodes[0]["online"] != false || len(view.Summary) != 0 {
		t.Fatal("stale live state shown")
	}
	list[0]["token"] = strings.Repeat("y", 43)
	if e = SaveNodes(reg, list); e != nil {
		t.Fatal(e)
	}
	view, _ = live.Read(now, 1)
	if view.Nodes[0]["online"] != false || len(view.Summary) != 0 {
		t.Fatal("rotated credential reused cache")
	}
}
func TestLiveHistoryBound(t *testing.T) {
	now := time.Unix(1700000000, 0)
	d := Record{"points": []any{Record{"time": now.Unix() - 86400}, Record{"time": now.Unix() + 1}, Record{"time": now.Unix() - 2}}}
	if p := history(d, now); len(p) != 1 {
		t.Fatal(p)
	}
	points := []any{}
	for i := 0; i < 3000; i++ {
		points = append(points, Record{"time": now.Unix() - int64(i)})
	}
	if p := history(Record{"points": points}, now); len(p) != 2880 || store.Integer(store.Object(p[len(p)-1])["time"]) != now.Unix() {
		t.Fatal("history limit/order")
	}
}
