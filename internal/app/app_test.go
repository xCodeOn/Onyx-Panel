package app

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/auth"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func fixture(t *testing.T) (*App, store.Paths, string, string) {
	t.Helper()
	root := t.TempDir()
	stageFixtureDashboardFonts(t, root)
	p := store.Under(root)
	for _, dir := range []string{p.StateDir, p.ConfigDir} {
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	h, e := auth.HashPassword("test-admin-password")
	if e != nil {
		t.Fatal(e)
	}
	ob, e := auth.HashPassword("test-observer-password")
	if e != nil {
		t.Fatal(e)
	}
	now := time.Unix(1798160400, 0)
	key, token, e := auth.NewKey("fixture", "", now)
	if e != nil {
		t.Fatal(e)
	}
	state := store.Document{"admin": store.Document{"user": "admin", "hash": h}, "observer": store.Document{"user": "viewer", "hash": ob}, "api_keys": []any{key}, "expires": store.Document{}, "unknown-field": "preserved"}
	for _, x := range []struct {
		p string
		d store.Document
	}{{p.Data, state}, {p.Users, store.Document{"users": []any{store.Document{"id": "0123456789abcdef", "name": "Fixture", "protocol": "vless", "secret": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "enabled": true, "backend_port": 443}}}}, {p.Traffic, store.Document{"0123456789abcdef": store.Document{"up": 100, "down": 200, "last_change": now.Unix(), "service_active": true}}}} {
		if e = store.AtomicJSON(x.p, x.d); e != nil {
			t.Fatal(e)
		}
	}
	if _, e = auth.LoadOrCreateSessionKey(p.SessionKey); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(p.ConfigDir+"/xray-path", []byte("/vless-0123456789abcdef01234567"), 0600); e != nil {
		t.Fatal(e)
	}
	a, e := New(Config{Paths: p, Root: root, Prefix: "/panel-test", Domain: "example.test", Version: "3.1.5-go-dev", Clock: func() time.Time { return now }, Links: NativeLinks{Paths: p, Domain: "example.test", Clock: func() time.Time { return now }}})
	if e != nil {
		t.Fatal(e)
	}
	return a, p, token, "test-admin-password"
}
func req(a *App, method, path, body, cookie, bearer, ctype string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("X-Onyx-Async", "1")
	r.Header.Set("Content-Type", ctype)
	if cookie != "" {
		r.Header.Set("Cookie", cookie)
	}
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	return w
}
func signin(t *testing.T, a *App, user, pw string) string {
	t.Helper()
	w := req(a, "POST", "/panel-test/login", url.Values{"user": {user}, "password": {pw}}.Encode(), "", "", "application/x-www-form-urlencoded")
	if w.Code != 200 {
		t.Fatalf("login: %d %s", w.Code, w.Body.String())
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].Path != "/panel-test" {
		t.Fatal("wrong session cookie")
	}
	return "sid=" + cookies[0].Value
}
func assertCode(t *testing.T, w *httptest.ResponseRecorder, status int) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("got %d expected %d: %s", w.Code, status, w.Body.String())
	}
}
func TestNativeLegacySessionAndREST(t *testing.T) {
	a, p, token, pw := fixture(t)
	assertCode(t, req(a, "GET", "/panel-test/dashboard", "", "", "", ""), 401)
	cookie := signin(t, a, "admin", pw)
	for _, path := range []string{"/dashboard", "/dashboard-data", "/updates", "/diagnostics", "/restart-status", "/logs"} {
		assertCode(t, req(a, "GET", "/panel-test"+path, "", cookie, "", ""), 200)
	}
	observer := signin(t, a, "viewer", "test-observer-password")
	assertCode(t, req(a, "GET", "/panel-test/dashboard", "", observer, "", ""), 200)
	assertCode(t, req(a, "GET", "/panel-test/diagnostics", "", observer, "", ""), 303)
	assertCode(t, req(a, "POST", "/panel-test/api-keys-create", "csrf=bad", observer, "", "application/x-www-form-urlencoded"), 403)
	assertCode(t, req(a, "GET", "/panel-test/api/v1/ping", "", "", "bad", ""), 401)
	assertCode(t, req(a, "GET", "/panel-test/api/v1/ping", "", "", token, ""), 200)
	w := req(a, "GET", "/panel-test/api/v1/clients", "", "", token, "")
	assertCode(t, w, 200)
	var r map[string]any
	if e := json.Unmarshal(w.Body.Bytes(), &r); e != nil {
		t.Fatal(e)
	}
	clients := r["clients"].([]any)
	m := clients[0].(map[string]any)
	if m["name"] != "Fixture" || !strings.HasPrefix(m["link"].(string), "vless://") {
		t.Fatal("missing real link")
	}
	assertCode(t, req(a, "GET", "/panel-test/api/v1/clients/0123456789abcdef/link", "", "", token, ""), 200)
	w = req(a, "POST", "/panel-test/api/v1/clients/0123456789abcdef/renew", `{"days":30}`, "", token, "application/json")
	assertCode(t, w, 200)
	d, e := store.ReadObject(p.Data)
	if e != nil {
		t.Fatal(e)
	}
	if store.Integer(store.Object(d["expires"])["0123456789abcdef"]) <= a.now().Unix() || d["unknown-field"] != "preserved" {
		t.Fatal("persistence broken")
	}
	// An incomplete production apply engine must not simulate success.
	assertCode(t, req(a, "POST", "/panel-test/api/v1/clients", `{"name":"new","protocol":"vless"}`, "", token, "application/json"), 503)
}
func TestNativeCSRFAndTOTP(t *testing.T) {
	a, _, _, pw := fixture(t)
	cookie := signin(t, a, "admin", pw)
	assertCode(t, req(a, "POST", "/panel-test/totp-setup", "csrf=bad", cookie, "", "application/x-www-form-urlencoded"), 403)
	csrf := a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	w := req(a, "POST", "/panel-test/totp-setup", "csrf="+csrf, cookie, "", "application/x-www-form-urlencoded")
	assertCode(t, w, 200)
	var data map[string]any
	if e := json.Unmarshal(w.Body.Bytes(), &data); e != nil {
		t.Fatal(e)
	}
	code, e := auth.TOTPAt(data["secret"].(string), a.now())
	if e != nil {
		t.Fatal(e)
	}
	w = req(a, "POST", "/panel-test/totp-enable", url.Values{"csrf": {csrf}, "code": {code}}.Encode(), cookie, "", "application/x-www-form-urlencoded")
	assertCode(t, w, 200)
	assertCode(t, req(a, "POST", "/panel-test/login", url.Values{"user": {"admin"}, "password": {pw}}.Encode(), "", "", "application/x-www-form-urlencoded"), 401)
}
func TestNativeLinkProvider(t *testing.T) {
	a, _, _, _ := fixture(t)
	users, e := a.readClients()
	if e != nil {
		t.Fatal(e)
	}
	state, e := store.ReadObject(a.state.Data)
	if e != nil {
		t.Fatal(e)
	}
	link, e := a.cfg.Links.Link(context.Background(), store.Object(users[0]), state, users)
	if e != nil || !strings.Contains(link, "example.test:443?") {
		t.Fatal(link, e)
	}
}
