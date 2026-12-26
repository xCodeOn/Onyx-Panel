package httpcore

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type testAuth struct{}

func (testAuth) Session(r *http.Request) (Principal, bool) {
	switch r.Header.Get("Cookie") {
	case "sid=admin":
		return Principal{Admin, "admin"}, true
	case "sid=observer":
		return Principal{Observer, "observer"}, true
	}
	return Principal{}, false
}
func (testAuth) CSRF(p Principal, t string) bool { return t == "x-"+p.Session }
func (testAuth) External(r *http.Request) bool   { return r.Header.Get("Authorization") == "Bearer ext" }
func (testAuth) Node(r *http.Request) bool       { return r.Header.Get("Authorization") == "Bearer node" }
func TestRouteAccessAndSecurity(t *testing.T) {
	s, e := New(Config{Prefix: "/panel-test", Auth: testAuth{}})
	if e != nil {
		t.Fatal(e)
	}
	f := func(q *Request) { WriteJSON(q.Writer, q.HTTP, 200, map[string]any{"ok": true}) }
	for _, r := range []struct {
		m, p string
		a    Access
		l    int64
	}{{"GET", "/dashboard", Session, 0}, {"GET", "/settings", AdminOnly, 0}, {"POST", "/mutate", AdminOnly, 120}, {"GET", "/api/v1/ping", ExternalBearer, 0}} {
		if e = s.Add(r.m, r.p, r.a, r.l, f); e != nil {
			t.Fatal(e)
		}
	}
	if e = s.AddGlobal("GET", "/onyx-node/status", NodeBearer, f); e != nil {
		t.Fatal(e)
	}
	if e = s.AddPattern("GET", "/api/v1/clients/", "/link", ExternalBearer, 0, f); e != nil {
		t.Fatal(e)
	}
	s.Seal()
	if e = s.Add("GET", "/new", Public, 0, f); e == nil {
		t.Fatal("sealed route accepted")
	}
	type tc struct {
		m, p, c, a, body string
		status           int
	}
	for _, x := range []tc{
		{"GET", "/panel-test/__health", "", "", "", 200}, {"GET", "/wrong/__health", "", "", "", 404}, {"GET", "/dashboard", "sid=admin", "", "", 404},
		{"GET", "/panel-test/dashboard", "", "", "", 303}, {"GET", "/panel-test/dashboard", "sid=observer", "", "", 200},
		{"GET", "/panel-test/settings", "sid=observer", "", "", 303}, {"GET", "/panel-test/settings", "sid=admin", "", "", 200},
		{"POST", "/panel-test/mutate", "sid=observer", "", "csrf=x-observer", 403}, {"POST", "/panel-test/mutate", "sid=admin", "", "csrf=bad", 403}, {"POST", "/panel-test/mutate", "sid=admin", "", "csrf=x-admin", 200},
		{"GET", "/panel-test/api/v1/ping", "", "Bearer ext", "", 200}, {"GET", "/panel-test/api/v1/ping", "", "Bearer node", "", 401},
		{"GET", "/onyx-node/status", "", "Bearer node", "", 200}, {"GET", "/onyx-node/status", "", "Bearer ext", "", 401},
		{"GET", "/panel-test/api/v1/clients/a/link", "", "Bearer ext", "", 200}, {"GET", "/panel-test/api/v1/clients/a/b/link", "", "Bearer ext", "", 404},
		{"GET", "/panel-test/%2e%2e/dashboard", "sid=admin", "", "", 400}, {"GET", "/panel-test%2fdashboard", "sid=admin", "", "", 400},
	} {
		r := httptest.NewRequest(x.m, x.p, strings.NewReader(x.body))
		r.Header.Set("Cookie", x.c)
		r.Header.Set("Authorization", x.a)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != x.status {
			t.Errorf("%s %s got %d expected %d", x.m, x.p, w.Code, x.status)
		}
		if w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Error("missing security header")
		}
	}
}
func TestFormLimitAndDuplicateSemantics(t *testing.T) {
	r := httptest.NewRequest("POST", "/", strings.NewReader("a=old&a=new"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	v, e := Form(w, r, 64)
	if e != nil || v.Get("a") != "new" {
		t.Fatal(v, e)
	}
	r = httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("x", 130)))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, e = Form(w, r, 64); e == nil {
		t.Fatal("oversized accepted")
	}
	r = httptest.NewRequest("POST", "/", strings.NewReader(`{"a":1} {"b":2}`))
	if _, e = ReadObject(w, r, 64); e == nil {
		t.Fatal("trailing JSON accepted")
	}
}
func TestGzip(t *testing.T) {
	payload := strings.Repeat("onyx", 1000)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Accept-Encoding", "gzip;q=1")
	w := httptest.NewRecorder()
	WriteText(w, r, 200, "text/html", payload)
	if w.Header().Get("Content-Encoding") != "gzip" {
		t.Fatal("missing gzip")
	}
	z, e := gzip.NewReader(w.Body)
	if e != nil {
		t.Fatal(e)
	}
	b, e := io.ReadAll(z)
	z.Close()
	if e != nil || string(b) != payload {
		t.Fatal("invalid gzip")
	}
	r.Header.Set("Accept-Encoding", "gzip;q=0")
	w = httptest.NewRecorder()
	WriteText(w, r, 200, "text/plain", payload)
	if w.Header().Get("Content-Encoding") != "" || w.Body.String() != payload {
		t.Fatal("q=0 ignored")
	}
}
func TestLoopback(t *testing.T) {
	if _, e := LocalHTTP("0.0.0.0:8090", nil); e == nil {
		t.Fatal("public port accepted")
	}
	if _, e := LocalHTTP("127.0.0.1:8090", nil); e != nil {
		t.Fatal(e)
	}
}
func BenchmarkHTTPHealth(b *testing.B) {
	s, e := New(Config{Prefix: "/panel-test", Auth: testAuth{}})
	if e != nil {
		b.Fatal(e)
	}
	r := httptest.NewRequest("GET", "/panel-test/__health", nil)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 200 {
			b.Fatal(w.Code)
		}
	}
}

func TestUnsafeRegistrationFailsClosed(t *testing.T) {
	f := func(*Request) {}
	s, e := New(Config{Prefix: "/safe-panel", Auth: testAuth{}})
	if e != nil {
		t.Fatal(e)
	}
	for _, x := range []struct {
		method, path string
		access       Access
		limit        int64
	}{
		{"POST", "/admin-change", AdminOnly, 0},
		{"DELETE", "/admin-delete", AdminOnly, 0},
		{"POST", "/observer-change", Session, 100},
		{"POST", "/logout", Session, 0},
	} {
		if e = s.Add(x.method, x.path, x.access, x.limit, f); e == nil {
			t.Fatalf("unsafe route accepted: %+v", x)
		}
	}
	if e = s.AddPattern("POST", "/users/", "/change", AdminOnly, 0, f); e == nil {
		t.Fatal("unsafe dynamic route accepted")
	}
	if e = s.Add("POST", "/logout", Session, 8192, f); e != nil {
		t.Fatal(e)
	}
	for _, p := range []string{"/onyx-sub", "/onyx-invite", "/onyx-api", "/wpp-sub"} {
		if _, e = New(Config{Prefix: p, Auth: testAuth{}}); e == nil {
			t.Fatal("reserved path " + p)
		}
	}
}
func TestRejectControlPathAndFieldFlood(t *testing.T) {
	s, e := New(Config{Prefix: "/safe-panel", Auth: testAuth{}})
	if e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequest("GET", "/safe-panel/%0a", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 400 {
		t.Fatalf("control path %d", w.Code)
	}
	r = httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("x=y&", 32)+"x=z"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, e = Form(w, r, 1<<20); e == nil {
		t.Fatal("field flood accepted")
	}
}
func TestExplicitPrivateRoutePrecedesPublicAsset(t *testing.T) {
	assetCalls := 0
	s, e := New(Config{Prefix: "/safe-panel", Auth: testAuth{}, PublicAsset: func(w http.ResponseWriter, r *http.Request) bool { assetCalls++; w.WriteHeader(404); return true }})
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Add("GET", "/__qr", AdminOnly, 0, func(q *Request) { q.Writer.WriteHeader(200) }); e != nil {
		t.Fatal(e)
	}
	for _, x := range []struct {
		cookie   string
		expected int
	}{{"", 303}, {"sid=observer", 303}, {"sid=admin", 200}} {
		r := httptest.NewRequest("GET", "/safe-panel/__qr", nil)
		r.Header.Set("Cookie", x.cookie)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != x.expected || assetCalls != 0 {
			t.Fatalf("explicit handler shadowed: %d / %d", w.Code, assetCalls)
		}
	}
	r := httptest.NewRequest("GET", "/safe-panel/__static/app.js", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 404 || assetCalls != 1 {
		t.Fatal("public fallback failed")
	}
}
func TestPublicFaviconCompatibility(t *testing.T) {
	s, e := New(Config{Prefix: "/safe-panel", Auth: testAuth{}, PublicAsset: func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/favicon.ico" {
			return false
		}
		w.WriteHeader(200)
		return true
	}})
	if e != nil {
		t.Fatal(e)
	}
	for _, x := range []struct {
		m, p string
		code int
	}{{"GET", "/favicon.ico", 200}, {"HEAD", "/favicon.ico", 200}, {"POST", "/favicon.ico", 404}, {"GET", "/other", 404}} {
		r := httptest.NewRequest(x.m, x.p, nil)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != x.code {
			t.Fatal(x, w.Code)
		}
	}
}
