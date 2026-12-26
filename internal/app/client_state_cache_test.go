package app

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/ui"
)

func cachedClientsRequest(a *App, sid, lang, enc string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", a.cfg.Prefix+"/clients-state", nil)
	r.Header.Set("X-Onyx-Async", "1")
	r.Header.Set("Accept-Language", lang)
	r.Header.Set("Accept-Encoding", enc)
	if sid != "" {
		r.Header.Set("Cookie", "sid="+sid)
	}
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	return w
}
func cacheEntry(a *App, index int) *clientStateResponse {
	a.clientStateCache.mu.Lock()
	defer a.clientStateCache.mu.Unlock()
	return a.clientStateCache.entries[index]
}
func rowFromResponse(t *testing.T, w *httptest.ResponseRecorder) store.Document {
	t.Helper()
	assertCode(t, w, 200)
	var d store.Document
	if e := json.Unmarshal(w.Body.Bytes(), &d); e != nil {
		t.Fatal(e)
	}
	rows := store.Array(d["clients"])
	if len(rows) != 1 {
		t.Fatal(rows)
	}
	return store.Object(rows[0])
}
func TestClientStateCacheExactPayloadAndAuth(t *testing.T) {
	a, p, _, _ := fixture(t)
	sid, e := a.sessions.Issue("admin", a.now())
	if e != nil {
		t.Fatal(e)
	}
	// Add enough accounts to exercise the exact normal compression threshold.
	if e = store.UpdateObject(p.Users, func(d store.Document) error {
		u := store.Array(d["users"])
		for i := 0; i < 20; i++ {
			u = append(u, store.Document{"id": fmt.Sprintf("100000000000%04x", i), "name": fmt.Sprintf("Тестовый клиент %d", i), "protocol": "vless", "enabled": true})
		}
		d["users"] = u
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	for _, lang := range []string{"ru", "en"} {
		doc, _, _, e := a.buildClientsState(a.now())
		if e != nil {
			t.Fatal(e)
		}
		expected, e := json.Marshal(ui.TranslateJSON(lang, doc))
		if e != nil {
			t.Fatal(e)
		}
		w := cachedClientsRequest(a, sid, lang, "identity")
		assertCode(t, w, 200)
		if w.Body.String() != string(expected) {
			t.Fatal("cache payload differs from original builder")
		}
		idx := clientCacheSlot(lang, httpcore.Admin)
		first := cacheEntry(a, idx)
		if first == nil {
			t.Fatal("missing cache")
		}
		w = cachedClientsRequest(a, sid, lang, "gzip")
		assertCode(t, w, 200)
		if w.Header().Get("Content-Encoding") != "gzip" || w.Header().Get("Cache-Control") != "no-store, private" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal(w.Header())
		}
		z, e := gzip.NewReader(w.Body)
		if e != nil {
			t.Fatal(e)
		}
		b, e := io.ReadAll(z)
		z.Close()
		if e != nil || string(b) != string(expected) {
			t.Fatal("compressed payload difference")
		}
		if cacheEntry(a, idx) != first {
			t.Fatal("warm cache did not reuse representation")
		}
		w = cachedClientsRequest(a, sid, lang, "gzip;q=0")
		if w.Header().Get("Content-Encoding") != "" || w.Body.String() != string(expected) {
			t.Fatal("encoding negotiation")
		}
	}
	observer := strings.TrimPrefix(signin(t, a, "viewer", "test-observer-password"), "sid=")
	assertCode(t, cachedClientsRequest(a, observer, "ru", "identity"), 200)
	if cacheEntry(a, clientCacheSlot("ru", httpcore.Observer)) == nil {
		t.Fatal("observer slot missing")
	}
	assertCode(t, cachedClientsRequest(a, "", "ru", "identity"), 401)
	if e = a.sessions.Rotate(p.SessionKey); e != nil {
		t.Fatal(e)
	}
	assertCode(t, cachedClientsRequest(a, sid, "ru", "identity"), 401)
}
func TestClientStateCacheRevisionAndQuotaInvalidation(t *testing.T) {
	a, p, _, _ := fixture(t)
	sid, _ := a.sessions.Issue("admin", a.now())
	req := func() store.Document { return rowFromResponse(t, cachedClientsRequest(a, sid, "ru", "identity")) }
	row := req()
	if row["name"] != "Fixture" {
		t.Fatal(row)
	}
	initial := cacheEntry(a, 0)
	old, _ := os.Stat(p.Users)
	if e := store.UpdateObject(p.Users, func(d store.Document) error {
		u := store.Object(store.Array(d["users"])[0])
		u["name"] = "Renamed"
		u["enabled"] = false
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	// Preserve old mtime; inode and ctime must still invalidate the cache.
	if e := os.Chtimes(p.Users, old.ModTime(), old.ModTime()); e != nil {
		t.Fatal(e)
	}
	row = req()
	if row["name"] != "Renamed" || store.Boolean(row["enabled"]) || initial == cacheEntry(a, 0) {
		t.Fatal("stale profile", row)
	}
	prev := cacheEntry(a, 0)
	if e := store.AtomicJSON(filepath.Join(p.StateDir, "nodes-traffic.json"), store.Document{"nodes": []any{}}); e != nil {
		t.Fatal(e)
	}
	_ = req()
	if prev == cacheEntry(a, 0) {
		t.Fatal("node revision ignored")
	}
	id := "0123456789abcdef"
	if e := store.UpdateObject(p.Data, func(d store.Document) error { d["traffic_limits"] = store.Document{id: 1}; return nil }); e != nil {
		t.Fatal(e)
	}
	if e := store.AtomicJSON(p.TrafficMonth, store.Document{id: store.Document{"month": a.now().UTC().Format("2006-01"), "up": 25, "down": 50}}); e != nil {
		t.Fatal(e)
	}
	row = req()
	if store.Integer(row["limit_gb"]) != 1 || store.Integer(row["month_used"]) != 225 {
		t.Fatal("quota stale", row)
	}
	if e := store.UpdateObject(p.Traffic, func(d store.Document) error { store.Object(d[id])["up"] = 200; return nil }); e != nil {
		t.Fatal(e)
	}
	row = req()
	if store.Integer(row["month_used"]) != 325 {
		t.Fatal("traffic revision ignored", row)
	}
	// Corrupt mandatory state must fail even while an otherwise valid cache
	// entry exists. Optional malformed JSON must never be retained.
	if e := os.WriteFile(p.Users, []byte("{"), 0600); e != nil {
		t.Fatal(e)
	}
	assertCode(t, cachedClientsRequest(a, sid, "ru", "identity"), 503)
}
func TestClientStateCacheTimeBoundary(t *testing.T) {
	a, p, _, _ := fixture(t)
	var seconds atomic.Int64
	now := time.Date(2026, 12, 31, 23, 59, 58, 0, time.UTC)
	seconds.Store(now.Unix())
	a.cfg.Clock = func() time.Time { return time.Unix(seconds.Load(), 0).UTC() }
	sid, _ := a.sessions.Issue("admin", a.now())
	id := "0123456789abcdef"
	if e := store.AtomicJSON(p.Traffic, store.Document{id: store.Document{"up": 100, "down": 200, "last_change": now.Unix() - 89, "service_active": true}}); e != nil {
		t.Fatal(e)
	}
	if e := store.UpdateObject(p.Data, func(d store.Document) error {
		d["traffic_limits"] = store.Document{id: 1}
		d["expires"] = store.Document{id: now.Unix() + 1}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if e := store.AtomicJSON(p.TrafficMonth, store.Document{id: store.Document{"month": "2026-12", "up": 50, "down": 50}}); e != nil {
		t.Fatal(e)
	}
	req := func() store.Document { return rowFromResponse(t, cachedClientsRequest(a, sid, "ru", "identity")) }
	row := req()
	if !store.Boolean(row["active"]) || store.Integer(row["month_used"]) != 200 {
		t.Fatal(row)
	}
	first := cacheEntry(a, 0)
	if !first.deadline.Equal(now.Add(time.Second)) {
		t.Fatal(first.deadline)
	}
	seconds.Add(1)
	row = req()
	second := cacheEntry(a, 0)
	if second == first || !store.Boolean(row["active"]) {
		t.Fatal("expiry boundary was not invalidated")
	}
	seconds.Add(1)
	row = req()
	third := cacheEntry(a, 0)
	if third == second || store.Boolean(row["active"]) || store.Integer(row["month_used"]) != 300 {
		t.Fatal("active/month time stale", row)
	}
	seconds.Add(6)
	_ = req()
	if cacheEntry(a, 0) == third {
		t.Fatal("5-second TTL stale")
	}
}
func TestClientStateCacheConcurrentCommit(t *testing.T) {
	a, p, _, _ := fixture(t)
	sid, _ := a.sessions.Issue("admin", a.now())
	rowFromResponse(t, cachedClientsRequest(a, sid, "ru", "identity"))
	writeName := func(name string) error {
		return store.UpdateObject(p.Users, func(d store.Document) error { store.Object(store.Array(d["users"])[0])["name"] = name; return nil })
	}
	// Parallel readers may see either committed version while a writer races.
	// Requests starting after a committed replacement must never return the old
	// cache. This is stronger than a wall-clock-only five-second cache.
	var wg sync.WaitGroup
	errCh := make(chan error, 128)
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				w := cachedClientsRequest(a, sid, "ru", "identity")
				if w.Code != 200 || !json.Valid(w.Body.Bytes()) {
					errCh <- fmt.Errorf("response %d %q", w.Code, w.Body.String())
					return
				}
			}
		}()
	}
	for i := 0; i < 12; i++ {
		if e := writeName(fmt.Sprintf("State-%02d", i)); e != nil {
			t.Fatal(e)
		}
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}
	if e := writeName("Final"); e != nil {
		t.Fatal(e)
	}
	errCh = make(chan error, 64)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := cachedClientsRequest(a, sid, "ru", "identity")
			if w.Code != 200 || !strings.Contains(w.Body.String(), `"name":"Final"`) {
				errCh <- fmt.Errorf("stale response %s", w.Body.String())
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}
}
func TestClientStateCacheOptionalCorruptionAndSizeBound(t *testing.T) {
	a, p, _, _ := fixture(t)
	sid, _ := a.sessions.Issue("admin", a.now())
	rowFromResponse(t, cachedClientsRequest(a, sid, "ru", "identity"))
	if e := os.WriteFile(p.TrafficHistory, []byte("{"), 0600); e != nil {
		t.Fatal(e)
	}
	rowFromResponse(t, cachedClientsRequest(a, sid, "ru", "identity"))
	if cacheEntry(a, 0) != nil {
		t.Fatal("corrupt optional state cached")
	}
	if e := os.Remove(p.TrafficHistory); e != nil {
		t.Fatal(e)
	}
	if e := store.UpdateObject(p.Users, func(d store.Document) error {
		store.Object(store.Array(d["users"])[0])["name"] = strings.Repeat("x", clientStateMaxRaw+1)
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	w := cachedClientsRequest(a, sid, "ru", "identity")
	assertCode(t, w, 200)
	if cacheEntry(a, 0) != nil {
		t.Fatal("oversized payload retained")
	}
}
