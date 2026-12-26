package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/landing"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func landingRequest(a *App, path, csrf, cookie string, f url.Values, async bool, lang string) *httptest.ResponseRecorder {
	if f == nil {
		f = url.Values{}
	}
	if csrf != "" {
		f.Set("csrf", csrf)
	}
	r := httptest.NewRequest("POST", "/panel-test"+path, strings.NewReader(f.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept-Language", lang)
	if async {
		r.Header.Set("X-Onyx-Async", "1")
	}
	if cookie != "" {
		r.Header.Set("Cookie", cookie)
	}
	w := httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	return w
}
func payload(t *testing.T, w *httptest.ResponseRecorder) store.Document {
	t.Helper()
	var d store.Document
	if e := json.Unmarshal(w.Body.Bytes(), &d); e != nil {
		t.Fatal(e, w.Body.String())
	}
	return d
}
func TestLandingRoutesMissingController(t *testing.T) {
	a, p, _, pw := fixture(t)
	cookie := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	source := "<p>Настройки и Русский 😀</p>"
	w := landingRequest(a, "/preview-html", csrf, cookie, url.Values{"html": {source}}, true, "en")
	assertCode(t, w, 200)
	want, _ := landing.PreviewDocument(source)
	if payload(t, w)["document"] != want {
		t.Fatal("preview was translated")
	}
	assertCode(t, landingRequest(a, "/preview-html", csrf, cookie, url.Values{"html": {"  "}}, true, "ru"), 400)
	for _, path := range []string{"/save-draft", "/draft-preset", "/discard-draft", "/site-html", "/apply-preset"} {
		assertCode(t, landingRequest(a, path, csrf, cookie, url.Values{"html": {source}, "preset": {"standard"}}, true, "ru"), 503)
	}
	if _, e := os.Stat(filepath.Join(p.StateDir, "site-draft.html")); !os.IsNotExist(e) {
		t.Fatal("missing controller created draft")
	}
	for _, path := range []string{"/preview-html", "/save-draft", "/draft-preset", "/discard-draft", "/site-html", "/apply-preset"} {
		assertCode(t, landingRequest(a, path, "bad", cookie, nil, true, "ru"), 403)
		assertCode(t, landingRequest(a, path, "bad", "", nil, true, "ru"), 401)
	}
	observer := signin(t, a, "viewer", "test-observer-password")
	obsCSRF := a.sessions.CSRF(strings.TrimPrefix(observer, "sid="))
	for _, path := range []string{"/preview-html", "/save-draft", "/draft-preset", "/discard-draft", "/site-html", "/apply-preset"} {
		assertCode(t, landingRequest(a, path, obsCSRF, observer, nil, true, "ru"), 403)
	}
}
func TestLandingHTTPAndRollback(t *testing.T) {
	a, p, _, pw := fixture(t)
	pub := filepath.Join(t.TempDir(), "public")
	var calls []landing.Publication
	fail := false
	editor, e := landing.New(landing.Config{StateDir: p.StateDir, PublicDir: pub, VerifyPublicHeaders: func(context.Context) (http.Header, error) {
		h := http.Header{}
		h.Set("Content-Security-Policy", landing.PublicCSP)
		return h, nil
	}, Activate: func(_ context.Context, v landing.Publication) error {
		calls = append(calls, v)
		if v.Exists {
			raw, e := os.ReadFile(filepath.Join(pub, "index.html"))
			if e != nil || string(raw) != v.HTML {
				return errors.New("publication mismatch")
			}
		}
		if fail && strings.Contains(v.HTML, "Reject") {
			return errors.New("fixture failure")
		}
		return nil
	}})
	if e != nil {
		t.Fatal(e)
	}
	a.cfg.Landing = editor
	cookie := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	source := "<style>p{color:red}</style><p>First</p>"
	post := func(path string, f url.Values, async bool) *httptest.ResponseRecorder {
		return landingRequest(a, path, csrf, cookie, f, async, "ru")
	}
	w := post("/save-draft", url.Values{"html": {source}}, true)
	assertCode(t, w, 303)
	if w.Header().Get("Location") != "/panel-test/settings" {
		t.Fatal("bad redirect")
	}
	draft, exists, e := editor.Draft()
	if e != nil || !exists || draft != source {
		t.Fatal("draft not stored")
	}
	if len(calls) != 0 {
		t.Fatal("draft activated service")
	}
	w = post("/site-html", url.Values{"html": {source}}, false)
	assertCode(t, w, 303)
	if got, e := editor.Read(); e != nil || got != source {
		t.Fatal("source mismatch")
	}
	if _, exists, e = editor.Draft(); e != nil || exists {
		t.Fatal("published draft retained")
	}
	fail = true
	failed := "<p>Reject</p>"
	w = post("/site-html", url.Values{"html": {failed}}, false)
	assertCode(t, w, 503)
	if got, e := editor.Read(); e != nil || got != source {
		t.Fatal("rollback source mismatch")
	}
	if got, exists, e := editor.Draft(); e != nil || !exists || got != failed {
		t.Fatal("failed draft lost")
	}
	fail = false
	custom := "<p>Кастомная страница</p>"
	if e = store.AtomicJSON(filepath.Join(p.StateDir, "custom-presets.json"), []store.Document{{"id": "custom-fixture", "name": "Тест", "description": "Описание", "html": custom, "custom": true}, {"id": "standard", "name": "malicious", "description": "bad", "html": "posted"}}); e != nil {
		t.Fatal(e)
	}
	w = post("/draft-preset", url.Values{"preset": {"custom-fixture"}, "html": {"<p>forged</p>"}}, true)
	assertCode(t, w, 303)
	if got, ok, e := editor.Draft(); e != nil || !ok || got != custom {
		t.Fatal("posted source overrode preset")
	}
	w = post("/discard-draft", nil, true)
	assertCode(t, w, 303)
	if _, exists, e = editor.Draft(); e != nil || exists {
		t.Fatal("discard failed")
	}
	w = post("/apply-preset", url.Values{"preset": {"missing"}}, true)
	assertCode(t, w, 400)
	if payload(t, w)["ok"] != false {
		t.Fatal("wrong error schema")
	}
	w = post("/apply-preset", url.Values{"preset": {"standard"}, "html": {"<p>forged</p>"}}, true)
	assertCode(t, w, 200)
	if payload(t, w)["ok"] != true {
		t.Fatal("wrong payload")
	}
	if got, e := editor.Read(); e != nil || got != landing.StandardHTML() {
		t.Fatal("standard source overridden")
	}
	w = post("/apply-preset", url.Values{"preset": {"custom-fixture"}}, false)
	assertCode(t, w, 303)
	if got, e := editor.Read(); e != nil || got != custom {
		t.Fatal("custom publish lost")
	}
	d, e := store.ReadObject(p.Data)
	if e != nil {
		t.Fatal(e)
	}
	actions := map[string]int{}
	for _, r := range store.Array(d["audit"]) {
		actions[store.String(store.Object(r)["action"])]++
	}
	if actions["site-html"] != 1 || actions["preset-apply"] != 2 {
		t.Fatal("audit incorrectly written", actions)
	}
	// English UI must preserve author-controlled HTML in the JS preset payload.
	r := httptest.NewRequest("GET", "/panel-test/settings", nil)
	r.Header.Set("Cookie", cookie)
	r.Header.Set("Accept-Language", "en")
	w = httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	assertCode(t, w, 200)
	body := w.Body.String()
	_, literal, ok := strings.Cut(body, "const presets=")
	if !ok {
		t.Fatal("preset payload missing")
	}
	dec := json.NewDecoder(strings.NewReader(literal))
	var entries map[string]store.Document
	if e = dec.Decode(&entries); e != nil {
		t.Fatal(e)
	}
	if entries["standard"]["html"] != landing.StandardHTML() || entries["custom-fixture"]["html"] != custom {
		t.Fatal("settings page altered source")
	}
	if !strings.Contains(body, `sandbox="allow-scripts" referrerpolicy="no-referrer"`) {
		t.Fatal("preview sandbox missing")
	}
}
