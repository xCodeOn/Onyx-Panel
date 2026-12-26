package app

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/auth"
	"github.com/xCodeOn/Onyx-Panel/next/internal/backup"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type cloudMock struct {
	mu          sync.Mutex
	requests    []string
	uploads     [][]byte
	googleCalls int
	failUpload  bool
}

func (m *cloudMock) Do(r *http.Request) (*http.Response, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests = append(m.requests, r.Method+" "+r.URL.Hostname()+r.URL.Path)
	body := "{}"
	status := 200
	switch {
	case r.URL.Hostname() == "cloud-api.yandex.net" && r.URL.Path == "/v1/disk/":
		if r.Header.Get("Authorization") != "OAuth fixture-yandex-token-1234567890" {
			status = 401
		} else {
			body = `{"user":{"login":"fixture"}}`
		}
	case r.URL.Hostname() == "cloud-api.yandex.net" && r.URL.Path == "/v1/disk/resources/upload":
		body = `{"href":"https://upload.yandex.net/fixture"}`
	case r.URL.Hostname() == "cloud-api.yandex.net" && r.URL.Path == "/v1/disk/resources":
		if r.Method == "GET" {
			body = `{"_embedded":{"items":[]}}`
		} else {
			status = 201
		}
	case r.URL.Hostname() == "upload.yandex.net" && r.URL.Path == "/fixture":
		if m.failUpload {
			status = 503
		} else {
			blob, e := io.ReadAll(r.Body)
			if e != nil {
				return nil, e
			}
			m.uploads = append(m.uploads, blob)
			status = 201
		}
	case r.URL.Hostname() == "o2.mail.ru" && r.URL.Path == "/token":
		b, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(b))
		if form.Get("username") != "fixture@example.test" || form.Get("password") != "fixture-mail-password" {
			status = 401
		} else {
			body = `{"access_token":"fake-access","refresh_token":"fake-refresh","expires_in":3600}`
		}
	case r.URL.Hostname() == "oauth2.googleapis.com" && r.URL.Path == "/token":
		m.googleCalls++
		b, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(b))
		if form.Get("grant_type") != "authorization_code" || form.Get("redirect_uri") != "https://example.test/panel-test/gdrive-callback" || form.Get("code") != "fixture-code" || form.Get("client_id") != "fixture-client" || form.Get("client_secret") != "fixture-secret" {
			status = 400
		} else {
			body = `{"refresh_token":"fixture-google-refresh"}`
		}
	default:
		return nil, fmt.Errorf("unexpected mock request %s %s", r.Method, r.URL.Hostname())
	}
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
}
func cloudBackupFixture(t *testing.T, enableCloud bool) (*App, *cloudMock, *time.Time, string, string) {
	t.Helper()
	root := t.TempDir()
	stageFixtureDashboardFonts(t, root)
	paths := store.Under(root)
	for _, dir := range []string{paths.StateDir, paths.ConfigDir} {
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	hash, e := auth.HashPassword("fixture-password")
	if e != nil {
		t.Fatal(e)
	}
	state := store.Document{"admin": store.Document{"user": "admin", "hash": hash}, "backups": store.Document{"keep": 3, "cloud": store.Document{"yandex": store.Document{"enabled": true, "other": "preserve"}}}}
	if e = store.AtomicJSON(paths.Data, state); e != nil {
		t.Fatal(e)
	}
	if e = store.AtomicJSON(paths.Users, store.Document{"users": []any{}, "subscriptions": []any{}}); e != nil {
		t.Fatal(e)
	}
	if _, e = auth.LoadOrCreateSessionKey(paths.SessionKey); e != nil {
		t.Fatal(e)
	}
	now := time.Unix(1700000000, 0).UTC()
	mock := &cloudMock{}
	var cloud *backup.Cloud
	if enableCloud {
		cloud = backup.NewCloud(filepath.Join(paths.StateDir, "cloud-backup.json"))
		cloud.HTTP = mock
		cloud.Now = func() time.Time { return now }
	}
	a, e := New(Config{Paths: paths, Root: root, Prefix: "/panel-test", Domain: "example.test", Version: "3.1.5-go-dev", Clock: func() time.Time { return now }, Cloud: cloud})
	if e != nil {
		t.Fatal(e)
	}
	cookie1, e := a.sessions.Issue("admin", now)
	if e != nil {
		t.Fatal(e)
	}
	cookie2, e := a.sessions.Issue("admin", now)
	if e != nil {
		t.Fatal(e)
	}
	return a, mock, &now, cookie1, cookie2
}
func cloudPost(a *App, sid, endpoint string, form url.Values) *httptest.ResponseRecorder {
	if form == nil {
		form = url.Values{}
	}
	form.Set("csrf", a.sessions.CSRF(sid))
	return req(a, "POST", "/panel-test"+endpoint, form.Encode(), "sid="+sid, "", "application/x-www-form-urlencoded")
}
func decodeCloud(t *testing.T, w *httptest.ResponseRecorder) store.Document {
	t.Helper()
	var d store.Document
	if e := json.Unmarshal(w.Body.Bytes(), &d); e != nil {
		t.Fatal(e, w.Body.String())
	}
	return d
}
func TestManualBackupStagedSessionAndRetention(t *testing.T) {
	a, mock, _, sid, other := cloudBackupFixture(t, true)
	assertCode(t, cloudPost(a, sid, "/yandex-connect", url.Values{"token": {"fixture-yandex-token-1234567890"}}), 200)
	started := cloudPost(a, sid, "/backup-now", url.Values{"stage": {"build"}})
	assertCode(t, started, 200)
	d := decodeCloud(t, started)
	job := store.String(d["job"])
	if len(job) != 32 || len(store.Array(d["targets"])) != 1 {
		t.Fatal(d)
	}
	local := func(s string) *httptest.ResponseRecorder {
		return cloudPost(a, s, "/backup-now", url.Values{"stage": {"local"}, "job": {job}})
	}
	stage := func(s, target string) *httptest.ResponseRecorder {
		return cloudPost(a, sid, "/backup-now", url.Values{"stage": {s}, "job": {job}, "target": {target}})
	}
	assertCode(t, local(other), 409)
	assertCode(t, stage("cloud", "yandex"), 409)
	assertCode(t, stage("finish", ""), 409)
	assertCode(t, local(sid), 200)
	assertCode(t, local(sid), 200)
	assertCode(t, stage("cloud", "gdrive"), 409)
	uploaded := stage("cloud", "yandex")
	assertCode(t, uploaded, 200)
	if !store.Boolean(decodeCloud(t, uploaded)["ok"]) {
		t.Fatal(uploaded.Body.String())
	}
	assertCode(t, stage("cloud", "yandex"), 200)
	assertCode(t, stage("finish", ""), 200)
	assertCode(t, stage("finish", ""), 409)
	if len(mock.uploads) != 1 {
		t.Fatal("duplicate/incorrect uploads", len(mock.uploads))
	}
	if _, e := backup.Parse(mock.uploads[0]); e != nil {
		t.Fatal(e)
	}
	state, _ := store.ReadObject(a.state.Data)
	b := store.Object(state["backups"])
	entry := store.Object(store.Object(b["cloud"])["yandex"])
	if !store.Boolean(entry["enabled"]) || !store.Boolean(entry["ok"]) || entry["other"] != "preserve" || !store.Boolean(store.Object(b["last"])["ok"]) {
		t.Fatal(b)
	}
	if strings.Contains(fmt.Sprint(state), "fixture-yandex-token") {
		t.Fatal("credential leaked in state/audit")
	}
	// Disable cloud and create five backups in the same simulated second. No
	// overwrite, newest three survive, and retained archives parse.
	assertCode(t, cloudPost(a, sid, "/backup-cloud-save", url.Values{"targets": {"1"}}), 200)
	for i := 0; i < 5; i++ {
		assertCode(t, cloudPost(a, sid, "/backup-now", nil), 200)
	}
	entries, e := os.ReadDir(filepath.Join(a.state.StateDir, "backups"))
	if e != nil {
		t.Fatal(e)
	}
	count := 0
	for _, f := range entries {
		if !strings.HasSuffix(f.Name(), ".tar.gz") {
			continue
		}
		count++
		p := filepath.Join(a.state.StateDir, "backups", f.Name())
		b, e := os.ReadFile(p)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = backup.Parse(b); e != nil {
			t.Fatal(e)
		}
		st, _ := os.Stat(p)
		if st.Mode().Perm() != 0600 {
			t.Fatal("backup permission", st.Mode())
		}
	}
	if count != 3 {
		t.Fatal("retained", count)
	}
}
func TestManualBackupExpiryCapacityAndFailure(t *testing.T) {
	a, mock, now, sid, _ := cloudBackupFixture(t, true)
	assertCode(t, cloudPost(a, sid, "/yandex-connect", url.Values{"token": {"fixture-yandex-token-1234567890"}}), 200)
	start := func() *httptest.ResponseRecorder {
		return cloudPost(a, sid, "/backup-now", url.Values{"stage": {"build"}})
	}
	b1 := start()
	assertCode(t, b1, 200)
	b2 := start()
	assertCode(t, b2, 200)
	assertCode(t, start(), 429)
	old := store.String(decodeCloud(t, b1)["job"])
	*now = now.Add(31 * time.Minute) // admin sessions retain validity for hours
	assertCode(t, cloudPost(a, sid, "/backup-now", url.Values{"stage": {"local"}, "job": {old}}), 409)
	b := start()
	assertCode(t, b, 200)
	job := store.String(decodeCloud(t, b)["job"])
	stage := func(s string) *httptest.ResponseRecorder {
		return cloudPost(a, sid, "/backup-now", url.Values{"stage": {s}, "job": {job}, "target": {"yandex"}})
	}
	assertCode(t, stage("local"), 200)
	mock.failUpload = true
	w := stage("cloud")
	assertCode(t, w, 200)
	if store.Boolean(decodeCloud(t, w)["ok"]) {
		t.Fatal("failed upload reported success")
	}
	assertCode(t, stage("finish"), 200)
	state, _ := store.ReadObject(a.state.Data)
	bState := store.Object(state["backups"])
	if store.Boolean(store.Object(bState["last"])["ok"]) {
		t.Fatal("failed backup marked successful")
	}
	// Missing cloud stage is recorded as skipped, never silently successful.
	b = start()
	assertCode(t, b, 200)
	job = store.String(decodeCloud(t, b)["job"])
	assertCode(t, stage("local"), 200)
	assertCode(t, stage("finish"), 200)
	state, _ = store.ReadObject(a.state.Data)
	if store.Boolean(store.Object(store.Object(state["backups"])["last"])["ok"]) {
		t.Fatal("skipped cloud marked successful")
	}
}
func TestGoogleOAuthOneUseAndCloudMutations(t *testing.T) {
	a, mock, now, sid, other := cloudBackupFixture(t, true)
	// CSRF and role restrictions handled by registered AdminOnly routes.
	assertCode(t, req(a, "POST", "/panel-test/gdrive-start", "csrf=bad", "sid="+sid, "", "application/x-www-form-urlencoded"), 403)
	assertCode(t, cloudPost(a, sid, "/observer-save", url.Values{"user": {"viewer"}, "password": {"test-observer-password"}}), 200)
	observer := strings.TrimPrefix(signin(t, a, "viewer", "test-observer-password"), "sid=")
	assertCode(t, cloudPost(a, observer, "/gdrive-start", url.Values{"client_id": {"fixture-client"}, "client_secret": {"fixture-secret"}}), 403)
	start := func() string {
		w := cloudPost(a, sid, "/gdrive-start", url.Values{"client_id": {"fixture-client"}, "client_secret": {"fixture-secret"}})
		assertCode(t, w, 200)
		target := store.String(decodeCloud(t, w)["redirect"])
		u, e := url.Parse(target)
		if e != nil || u.Host != "accounts.google.com" || u.Query().Get("redirect_uri") != "https://example.test/panel-test/gdrive-callback" || len(u.Query().Get("state")) != 64 || strings.Contains(target, "fixture-secret") {
			t.Fatal(target)
		}
		return u.Query().Get("state")
	}
	callback := func(s, state string) *httptest.ResponseRecorder {
		return req(a, "GET", "/panel-test/gdrive-callback?"+url.Values{"state": {state}, "code": {"fixture-code"}}.Encode(), "", "sid="+s, "", "")
	}
	state := start()
	assertCode(t, callback(other, state), 400)
	assertCode(t, callback(sid, strings.Repeat("a", 64)), 400)
	assertCode(t, callback(sid, state), 200)
	assertCode(t, callback(sid, state), 400)
	if mock.googleCalls != 1 {
		t.Fatal("replay", mock.googleCalls)
	}
	cfg, _ := store.ReadObject(a.cfg.Cloud.Path)
	if store.String(store.Object(cfg["gdrive"])["refresh_token"]) != "fixture-google-refresh" {
		t.Fatal(cfg)
	}
	state = start()
	*now = now.Add(11 * time.Minute)
	assertCode(t, callback(sid, state), 400)
	state = start()
	assertCode(t, cloudPost(a, sid, "/gdrive-disconnect", nil), 200)
	assertCode(t, callback(sid, state), 400)
	if mock.googleCalls != 1 {
		t.Fatal("expired/disconnected exchange")
	}
	assertCode(t, cloudPost(a, sid, "/mailru-connect", url.Values{"email": {"fixture@example.test"}, "password": {"fixture-mail-password"}}), 200)
	assertCode(t, cloudPost(a, sid, "/mailru-disconnect", nil), 200)
	assertCode(t, cloudPost(a, sid, "/yandex-connect", url.Values{"token": {"fixture-yandex-token-1234567890"}}), 200)
	assertCode(t, cloudPost(a, sid, "/yandex-disconnect", nil), 200)
	cfg, _ = store.ReadObject(a.cfg.Cloud.Path)
	if cfg["gdrive"] != nil || cfg["mailru"] != nil || cfg["yandex"] != nil {
		t.Fatal("disconnect did not delete credentials")
	}
	d, _ := store.ReadObject(a.state.Data)
	if strings.Contains(fmt.Sprint(d), "fixture-secret") || strings.Contains(fmt.Sprint(d), "fixture-mail-password") {
		t.Fatal("credential leaked to audit")
	}
}
func TestManualBackupNoCloudProvider(t *testing.T) {
	a, _, _, sid, _ := cloudBackupFixture(t, false)
	assertCode(t, cloudPost(a, sid, "/yandex-connect", url.Values{"token": {"fixture-token"}}), 503)
	assertCode(t, cloudPost(a, sid, "/backup-cloud-save", nil), 200)
	assertCode(t, cloudPost(a, sid, "/backup-now", nil), 200)
}
func TestManualBackupRejectsChangedCloudIdentity(t *testing.T) {
	a, mock, _, sid, _ := cloudBackupFixture(t, true)
	assertCode(t, cloudPost(a, sid, "/yandex-connect", url.Values{"token": {"fixture-yandex-token-1234567890"}}), 200)
	w := cloudPost(a, sid, "/backup-now", url.Values{"stage": {"build"}})
	assertCode(t, w, 200)
	job := store.String(decodeCloud(t, w)["job"])
	stage := func(s string) *httptest.ResponseRecorder {
		return cloudPost(a, sid, "/backup-now", url.Values{"stage": {s}, "job": {job}, "target": {"yandex"}})
	}
	assertCode(t, stage("local"), 200)
	if e := store.UpdateObject(a.cfg.Cloud.Path, func(d store.Document) error {
		store.Object(d["yandex"])["token"] = "fixture-different-account"
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	w = stage("cloud")
	assertCode(t, w, 200)
	if store.Boolean(decodeCloud(t, w)["ok"]) || len(mock.uploads) != 0 {
		t.Fatal("backup uploaded after cloud account changed")
	}
	assertCode(t, stage("finish"), 200)
}
