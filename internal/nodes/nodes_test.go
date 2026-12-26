package nodes

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func response(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}
}
func testResolve(context.Context, string) ([]net.IP, error) {
	return []net.IP{net.ParseIP("8.8.8.8")}, nil
}
func fixture(t *testing.T) Record {
	t.Helper()
	raw, e := os.ReadFile("testdata/baseline.json")
	if e != nil {
		t.Fatal(e)
	}
	var m Record
	if e = json.Unmarshal(raw, &m); e != nil {
		t.Fatal(e)
	}
	return m
}
func TestGolden(t *testing.T) {
	data := fixture(t)
	for _, v := range data["urls"].([]any) {
		r := v.(Record)
		got, e := NormalizeURL(str(r["input"]))
		if x := str(r["error"]); x != "" {
			if e == nil || e.Error() != x {
				t.Errorf("%v got %v want %v", r["input"], e, x)
			}
		} else if e != nil || got != r["expected"] {
			t.Errorf("got %v %v", got, e)
		}
	}
	for _, v := range data["locations"].([]any) {
		r := v.(Record)
		got, e := Location(r["input"].(Record))
		if x := str(r["error"]); x != "" {
			if e == nil || e.Error() != x {
				t.Errorf("got %v want %v", e, x)
			}
		} else {
			if e != nil || !reflect.DeepEqual(got, r["expected"]) {
				t.Errorf("got %v %v", got, e)
			}
			prefix, e := LocationPrefix(r["input"].(Record))
			if e != nil || prefix != r["prefix"] {
				t.Errorf("prefix %s %v", prefix, e)
			}
		}
	}
	key, token := str(data["key"]), str(data["token"])
	got, e := MakeConnectionToken("node.example.com", key)
	if e != nil || got != token {
		t.Fatalf("token mismatch %v", e)
	}
	if v, e := ParseConnectionToken(got); e != nil || v["url"] != "https://node.example.com" || v["token"] != key {
		t.Fatal("parse mismatch")
	}
	if !BearerValid("Bearer "+token, key) || !BearerValid("Bearer "+key, key) || BearerValid("Bearer "+token, "bad") || BearerValid("bearer "+key, key) || BearerValid("Bearer ", "") {
		t.Fatal("bearer mismatch")
	}
}
func TestRegistry(t *testing.T) {
	key := strings.Repeat("A", 43)
	client := NewClient(testTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/onyx-api/v1/status" || req.Header.Get("Authorization") != "Bearer "+key {
			t.Fatal("request contract mismatch")
		}
		return response(200, `{"ok":true,"domain":"a.example.com","location":{"country_code":"DE","country_name":"Германия","name":"Берлин"},"version":"3.1.5"}`), nil
	}), testResolve)
	path := filepath.Join(t.TempDir(), "nodes.json")
	r := NewRegistry(path, client)
	node, e := r.Add(context.Background(), Record{"url": "https://a.example.com", "token": key})
	if e != nil || node["token"] != nil {
		t.Fatalf("add failed %v", e)
	}
	if len(str(node["id"])) != 16 {
		t.Fatal("invalid id")
	}
	if _, e = r.Add(context.Background(), Record{"url": "https://a.example.com", "token": key}); e == nil {
		t.Fatal("duplicate")
	}
	records, e := r.Load()
	if e != nil {
		t.Fatal(e)
	}
	if records[0]["token"] != key {
		t.Fatal("lost credential")
	}
	records[0]["enabled"] = false
	records[0]["version"] = "2"
	if e = r.Save(records); e != nil {
		t.Fatal(e)
	}
	stale := records
	changed, e := r.Sync(stale, []Record{{"enabled": true, "version": "3"}})
	if e != nil || !changed {
		t.Fatal("sync")
	}
	fresh, _ := r.Load()
	if fresh[0]["version"] != "3" || fresh[0]["enabled"] != true {
		t.Fatal("merge")
	}
	if deleted, e := r.Delete(str(node["id"])); !deleted || e != nil {
		t.Fatal("delete")
	}
	if changed, e = r.Sync(stale, []Record{{"enabled": true, "version": "4"}}); e != nil || changed {
		t.Fatal("resurrection")
	}
	if info, e := os.Stat(path); e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("permissions")
	}
}
func TestNetworkGuards(t *testing.T) {
	calls := 0
	transport := testTransport(func(*http.Request) (*http.Response, error) { calls++; return response(302, "{}"), nil })
	node := Record{"url": "https://a.example.com", "token": strings.Repeat("A", 43)}
	deny := NewClient(transport, func(context.Context, string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("8.8.8.8"), net.ParseIP("127.0.0.1")}, nil
	})
	if _, e := deny.Status(context.Background(), node); e == nil || calls != 0 {
		t.Fatal("SSRF guard bypass")
	}
	client := NewClient(transport, testResolve)
	if _, e := client.Status(context.Background(), node); e == nil || calls != 1 {
		t.Fatal("redirect followed/accepted")
	}
	large := NewClient(testTransport(func(*http.Request) (*http.Response, error) {
		return response(200, strings.Repeat("x", MaxResponse+1)), nil
	}), testResolve)
	if _, e := large.Request(context.Background(), node, "GET", APIPrefix+"/status", nil, time.Second); e == nil || !strings.Contains(e.Error(), "слишком большой") {
		t.Fatal("oversized response accepted")
	}
	if _, e := client.SyncProfile(context.Background(), node, "bad", "name", nil); e == nil {
		t.Fatal("invalid external ID")
	}
}
func TestLocationDetection(t *testing.T) {
	r := DetectLocation(context.Background(), nil, testTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != "https://ipapi.co/json/" {
			t.Fatal("wrong endpoint")
		}
		return response(200, `{"country_code":"FI","country_name":"Finland","city":"Helsinki"}`), nil
	}))
	if r["name"] != "Хельсинки" || r["country_name"] != "Финляндия" {
		t.Fatal("localization mismatch")
	}
	if next := DetectLocation(context.Background(), r, testTransport(func(*http.Request) (*http.Response, error) { return nil, errors.New("mock unavailable") })); !reflect.DeepEqual(next, r) {
		t.Fatal("fallback mismatch")
	}
}

// A delayed status request cannot overwrite a concurrent registry mutation.
func TestRegistryConcurrentAddAndDelete(t *testing.T) {
	key := strings.Repeat("B", 43)
	entered := make(chan struct{})
	release := make(chan struct{})
	client := NewClient(testTransport(func(req *http.Request) (*http.Response, error) {
		close(entered)
		<-release
		return response(200, `{"ok":true,"domain":"new.example.com","location":{},"version":"3.1.5"}`), nil
	}), testResolve)
	r := NewRegistry(filepath.Join(t.TempDir(), "nodes.json"), client)
	if e := r.Save([]Record{{"id": "old", "url": "https://old.example.com", "token": key}}); e != nil {
		t.Fatal(e)
	}
	result := make(chan error, 1)
	go func() {
		_, e := r.Add(context.Background(), Record{"url": "https://new.example.com", "token": key})
		result <- e
	}()
	<-entered
	if ok, e := r.Delete("old"); e != nil || !ok {
		close(release)
		t.Fatal("concurrent delete", e)
	}
	if e := r.Save([]Record{{"id": "other", "url": "https://other.example.com", "token": key}}); e != nil {
		close(release)
		t.Fatal(e)
	}
	close(release)
	if e := <-result; e != nil {
		t.Fatal(e)
	}
	rows, e := r.Load()
	if e != nil || len(rows) != 2 || rows[0]["id"] != "other" || rows[1]["url"] != "https://new.example.com" {
		t.Fatal("concurrent state overwritten", rows, e)
	}
}

func TestTranslatedAndSpecialUseIPRejectedBeforeTransport(t *testing.T) {
	for _, raw := range []string{"64:ff9b::a9fe:a9fe", "::127.0.0.1", "::ffff:127.0.0.1", "fec0::1", "0.1.2.3", "2001::1", "100::1", "3fff::1"} {
		ip := net.ParseIP(raw)
		if ip == nil || PublicIP(ip) {
			t.Errorf("special address accepted: %s", raw)
		}
		calls := 0
		c := NewClient(testTransport(func(*http.Request) (*http.Response, error) { calls++; return response(200, `{"ok":true}`), nil }), func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("8.8.8.8"), ip}, nil })
		if _, e := c.Status(context.Background(), Record{"url": "https://node.example.com", "token": strings.Repeat("a", 43)}); e == nil || calls != 0 {
			t.Errorf("transport reached for %s", raw)
		}
	}
	for _, raw := range []string{"8.8.8.8", "2606:4700:4700::1111"} {
		if !PublicIP(net.ParseIP(raw)) {
			t.Errorf("public address rejected: %s", raw)
		}
	}
}
