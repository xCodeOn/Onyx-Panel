package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/auth"
	"github.com/xCodeOn/Onyx-Panel/next/internal/backup"
	"github.com/xCodeOn/Onyx-Panel/next/internal/cascade"
	"github.com/xCodeOn/Onyx-Panel/next/internal/diagnostics"
	"github.com/xCodeOn/Onyx-Panel/next/internal/engine"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func TestNativeUILocalSettingsWorkflow(t *testing.T) {
	a, p, _, pw := fixture(t)
	cookie := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	post := func(path string, data url.Values, status int) []byte {
		t.Helper()
		if data == nil {
			data = url.Values{}
		}
		data.Set("csrf", csrf)
		w := req(a, "POST", "/panel-test"+path, data.Encode(), cookie, "", "application/x-www-form-urlencoded")
		assertCode(t, w, status)
		return w.Body.Bytes()
	}
	read := func() store.Document {
		t.Helper()
		d, e := store.ReadObject(p.Data)
		if e != nil {
			t.Fatal(e)
		}
		return d
	}
	post("/alerts-save", url.Values{"enabled": {"1"}, "cpu": {"88"}, "ram": {"90"}, "disk": {"85"}, "load": {"0.5"}, "cooldown": {"600"}}, 200)
	if d := store.Object(read()["alerts"]); d["enabled"] != true || store.Integer(d["cpu"]) != 88 {
		t.Fatal("alert settings not persisted")
	}
	post("/alerts-save", url.Values{"cpu": {"101"}}, 400)
	if store.Integer(store.Object(read()["alerts"])["cpu"]) != 88 {
		t.Fatal("invalid alert changed state")
	}
	post("/backups-save", url.Values{"mode": {"off"}, "hour": {"5"}, "keep": {"10"}}, 200)
	if d := store.Object(read()["backups"]); d["mode"] != "off" || store.Integer(d["keep"]) != 10 {
		t.Fatal("backup schedule not persisted")
	}
	post("/plans-save", url.Values{"operation": {"create"}, "name": {"Fixture plan"}, "days": {"30"}, "max_devices": {"2"}, "vless": {"1"}}, 303)
	plans := store.Array(read()["plans"])
	if len(plans) != 1 {
		t.Fatal("plan not created")
	}
	id := store.String(store.Object(plans[0])["id"])
	if id == "" {
		t.Fatal("missing plan ID")
	}
	post("/plans-save", url.Values{"operation": {"trial"}, "enabled": {"1"}, "days": {"7"}, "max_devices": {"1"}}, 303)
	if d := store.Object(read()["trial"]); d["enabled"] != true || store.Integer(d["days"]) != 7 {
		t.Fatal("trial not saved")
	}
	post("/plans-save", url.Values{"operation": {"delete"}, "id": {id}}, 303)
	if len(store.Array(read()["plans"])) != 0 {
		t.Fatal("plan not deleted")
	}
	post("/promo-create", url.Values{"code": {"FIXTURE"}, "bonus_days": {"7"}, "max_uses": {"2"}}, 200)
	if len(store.Object(store.Object(read()["promo"])["codes"])) != 1 {
		t.Fatal("promo not created")
	}
	post("/promo-delete", url.Values{"code": {"FIXTURE"}}, 200)
	if len(store.Object(store.Object(read()["promo"])["codes"])) != 0 {
		t.Fatal("promo not deleted")
	}
	post("/invite-action", url.Values{"operation": {"create"}, "name": {"Fixture invitation"}, "max_devices": {"2"}, "ttl_days": {"7"}, "max_uses": {"2"}}, 200)
	inv := store.Array(read()["invites"])
	if len(inv) != 1 {
		t.Fatal("invite not created")
	}
	item := store.Object(inv[0])
	iid, token := store.String(item["id"]), store.String(item["token"])
	if iid == "" || token == "" {
		t.Fatal("missing invitation token")
	}
	w := req(a, "GET", "/onyx-invite/"+token, "", "", "", "")
	assertCode(t, w, 200)
	if !strings.Contains(w.Body.String(), "Fixture invitation") {
		t.Fatal("invite page missing name")
	}
	qr := req(a, "GET", "/panel-test/invite-qr?id="+iid, "", cookie, "", "")
	assertCode(t, qr, 200)
	if qr.Header().Get("Content-Type") != "image/png" || !strings.HasPrefix(qr.Body.String(), "\x89PNG") {
		t.Fatal("not real PNG")
	}
	profileQR := req(a, "GET", "/panel-test/__qr?secret=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee&protocol=vless&port=443", "", cookie, "", "")
	assertCode(t, profileQR, 200)
	if !strings.HasPrefix(profileQR.Body.String(), "\x89PNG") {
		t.Fatal("profile QR not PNG")
	}
	post("/invite-action", url.Values{"operation": {"toggle"}, "id": {iid}}, 200)
	if store.Object(store.Array(read()["invites"])[0])["enabled"] != false {
		t.Fatal("invite not disabled")
	}
	post("/invite-action", url.Values{"operation": {"delete"}, "id": {iid}}, 200)
	dead := req(a, "GET", "/onyx-invite/"+token, "", "", "", "")
	assertCode(t, dead, 200)
	if !strings.Contains(dead.Body.String(), "Приглашение не найдено") || strings.Contains(dead.Body.String(), "Fixture invitation") {
		t.Fatal("deleted invitation remains usable")
	}
	post("/audit-clear", nil, 200)
	if len(store.Array(read()["audit"])) != 0 {
		t.Fatal("audit not cleared")
	}
	if read()["unknown-field"] != "preserved" {
		t.Fatal("unknown state lost")
	}
}
func TestNativeUIAuthLocalWorkflow(t *testing.T) {
	a, p, _, pw := fixture(t)
	cookie := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	post := func(path string, data url.Values, status int) []byte {
		t.Helper()
		data.Set("csrf", csrf)
		w := req(a, "POST", "/panel-test"+path, data.Encode(), cookie, "", "application/x-www-form-urlencoded")
		assertCode(t, w, status)
		return w.Body.Bytes()
	}
	raw := post("/api-keys-create", url.Values{"name": {"fixture-created"}}, 200)
	var data store.Document
	if e := json.Unmarshal(raw, &data); e != nil {
		t.Fatal(e)
	}
	token := store.String(data["token"])
	if token == "" {
		t.Fatal("new key missing")
	}
	assertCode(t, req(a, "GET", "/panel-test/api/v1/ping", "", "", token, ""), 200)
	d, e := store.ReadObject(p.Data)
	if e != nil {
		t.Fatal(e)
	}
	var id string
	for _, k := range store.Array(d["api_keys"]) {
		m := store.Object(k)
		if m["name"] == "fixture-created" {
			id = store.String(m["id"])
		}
	}
	if id == "" {
		t.Fatal("key not persisted")
	}
	post("/api-keys-delete", url.Values{"id": {id}}, 200)
	assertCode(t, req(a, "GET", "/panel-test/api/v1/ping", "", "", token, ""), 401)
	post("/observer-save", url.Values{"user": {"second-viewer"}, "password": {"fixture-observer-123"}}, 200)
	observer := signin(t, a, "second-viewer", "fixture-observer-123")
	assertCode(t, req(a, "GET", "/panel-test/dashboard", "", observer, "", ""), 200)
	assertCode(t, req(a, "POST", "/panel-test/api-keys-create", "csrf="+a.sessions.CSRF(strings.TrimPrefix(observer, "sid=")), observer, "", "application/x-www-form-urlencoded"), 403)
	post("/observer-save", url.Values{"user": {""}, "password": {""}}, 200)
	if w := req(a, "GET", "/panel-test/dashboard", "", observer, "", ""); w.Code != 401 {
		t.Fatalf("removed observer retained cookie access: HTTP %d", w.Code)
	}
	assertCode(t, req(a, "POST", "/panel-test/login", url.Values{"user": {"second-viewer"}, "password": {"fixture-observer-123"}}.Encode(), "", "", "application/x-www-form-urlencoded"), 401)
	raw = post("/totp-setup", url.Values{}, 200)
	if e := json.Unmarshal(raw, &data); e != nil {
		t.Fatal(e)
	}
	code, e := auth.TOTPAt(store.String(data["secret"]), a.now())
	if e != nil {
		t.Fatal(e)
	}
	post("/totp-enable", url.Values{"code": {code}}, 200)
	post("/totp-disable", url.Values{"code": {code}}, 200)
	post("/panel-login", url.Values{"user": {"fixture-admin-new"}}, 200)
	assertCode(t, req(a, "POST", "/panel-test/login", url.Values{"user": {"admin"}, "password": {pw}}.Encode(), "", "", "application/x-www-form-urlencoded"), 401)
	cookie = signin(t, a, "fixture-admin-new", pw)
	csrf = a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	post("/panel-password", url.Values{"a": {"fixture-new-password-123"}}, 200)
	assertCode(t, req(a, "GET", "/panel-test/dashboard", "", cookie, "", ""), 401)
	cookie = signin(t, a, "fixture-admin-new", "fixture-new-password-123")
	assertCode(t, req(a, "GET", "/panel-test/logout", "", cookie, "", ""), 303)
}

func TestNativeUIObserverRevisionRevocation(t *testing.T) {
	a, p, _, pw := fixture(t)
	admin := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(admin, "sid="))
	save := func(user, password string) {
		t.Helper()
		assertCode(t, req(a, "POST", "/panel-test/observer-save", url.Values{"csrf": {csrf}, "user": {user}, "password": {password}}.Encode(), admin, "", "application/x-www-form-urlencoded"), 200)
	}
	get := func(cookie string, status int) {
		t.Helper()
		assertCode(t, req(a, "GET", "/panel-test/dashboard", "", cookie, "", ""), status)
	}
	legacy, _ := a.sessions.Issue(auth.RoleObserver, a.now())
	get("sid="+legacy, 401)
	first := signin(t, a, "viewer", "test-observer-password")
	get(first, 200)
	// Same exact timestamp in fixture: changing just the login must revoke old
	// sessions, even when changing back without changing the existing hash.
	save("new-viewer", "")
	get(first, 401)
	second := signin(t, a, "new-viewer", "test-observer-password")
	get(second, 200)
	save("viewer", "")
	get(first, 401)
	get(second, 401)
	third := signin(t, a, "viewer", "test-observer-password")
	get(third, 200)
	save("viewer", "fixture-observer-updated")
	get(third, 401)
	fourth := signin(t, a, "viewer", "fixture-observer-updated")
	get(fourth, 200)
	save("", "")
	get(fourth, 401)
	save("viewer", "fixture-observer-updated")
	get(fourth, 401)
	fifth := signin(t, a, "viewer", "fixture-observer-updated")
	get(fifth, 200)
	// Admin session survives all observer changes. Persisted state and fresh
	// application instance use the same cookie binding, not in-memory cache.
	get(admin, 200)
	newApp, e := New(a.cfg)
	if e != nil {
		t.Fatal(e)
	}
	assertCode(t, req(newApp, "GET", "/panel-test/dashboard", "", fifth, "", ""), 200)
	assertCode(t, req(newApp, "GET", "/panel-test/dashboard", "", fourth, "", ""), 401)
	d, e := store.ReadObject(p.Data)
	if e != nil {
		t.Fatal(e)
	}
	if store.String(store.Object(d["observer"])["session_revision"]) == "" {
		t.Fatal("missing durable observer revision")
	}
}

func TestNativeUIReadRoutesAndArchivePreview(t *testing.T) {
	a, p, _, pw := fixture(t)
	cookie := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	a.nodeKey = strings.Repeat("x", 43)
	for _, path := range []string{"/onyx-api/v1/profiles", "/onyx-api/v1/metrics"} {
		assertCode(t, req(a, "GET", path, "", "", "", ""), 401)
		w := req(a, "GET", path, "", "", a.nodeKey, "")
		assertCode(t, w, 200)
		var d store.Document
		if e := json.Unmarshal(w.Body.Bytes(), &d); e != nil {
			t.Fatal(e)
		}
		rows := store.Array(d["profiles"])
		if len(rows) != 1 {
			t.Fatal("missing fixture profile")
		}
		m := store.Object(rows[0])
		if m["id"] != "0123456789abcdef" {
			t.Fatal("unexpected profile ID")
		}
		if path == "/onyx-api/v1/profiles" && !strings.HasPrefix(store.String(m["link"]), "vless://") {
			t.Fatal("missing actual link")
		}
		if path == "/onyx-api/v1/metrics" && (store.Integer(m["up"]) != 100 || store.Integer(m["down"]) != 200 || m["active"] != true) {
			t.Fatal("metrics not persisted")
		}
	}
	if e := store.UpdateObject(p.Users, func(d store.Document) error {
		d["subscriptions"] = []any{store.Document{"id": "fakesub", "token": strings.Repeat("b", 32), "name": "Fixture subscription", "enabled": true, "protocols": []any{"vless"}, "profile_ids": []any{"0123456789abcdef"}}}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	qr := req(a, "GET", "/panel-test/subscription-qr?id=fakesub", "", cookie, "", "")
	assertCode(t, qr, 200)
	if !strings.HasPrefix(qr.Body.String(), "\x89PNG") {
		t.Fatal("subscription QR not PNG")
	}
	for _, path := range []string{"/onyx-status", "/onyx-status/"} {
		w := req(a, "GET", path, "", "", "", "")
		assertCode(t, w, 200)
		if strings.Contains(w.Body.String(), strings.Repeat("b", 32)) {
			t.Fatal("public status exposed private token")
		}
	}
	a.cfg.Root = filepath.Dir(filepath.Dir(p.ConfigDir))
	w := req(a, "GET", "/panel-test/export", "", cookie, "", "")
	assertCode(t, w, 200)
	if _, e := backup.Parse(w.Body.Bytes()); e != nil {
		t.Fatal(e)
	}
	form := url.Values{"csrf": {csrf}, "backup": {base64.StdEncoding.EncodeToString(w.Body.Bytes())}}
	preview := req(a, "POST", "/panel-test/import-preview", form.Encode(), cookie, "", "application/x-www-form-urlencoded")
	assertCode(t, preview, 200)
	var d store.Document
	if e := json.Unmarshal(preview.Body.Bytes(), &d); e != nil || d["ok"] != true || len(store.Object(d["preview"])) == 0 {
		t.Fatal("missing preview", e)
	}
	form.Set("backup", "corrupt")
	assertCode(t, req(a, "POST", "/panel-test/import-preview", form.Encode(), cookie, "", "application/x-www-form-urlencoded"), 400)
}

func TestNativeUIInviteClaimAndSubscription(t *testing.T) {
	a, p, api, pw := fixture(t)
	root := filepath.Dir(filepath.Dir(p.ConfigDir))
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	for _, dir := range []string{"etc/tproxy-server", "etc/onyx-panel-xray"} {
		if e := os.MkdirAll(filepath.Join(root, dir), 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e := store.AtomicJSON(filepath.Join(root, "etc/tproxy-server/profiles.json"), store.Document{"profiles": []any{}}); e != nil {
		t.Fatal(e)
	}
	runner := new(fixtureServiceRunner)
	manager, e := engine.NewFixture(engine.Config{Root: root, Path: "/vless-0123456789abcdef01234567", TLSReady: true, Runner: runner, Clock: a.cfg.Clock})
	if e != nil {
		t.Fatal(e)
	}
	cfg := a.cfg
	cfg.Clients = manager
	a, e = New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	// Test real external bearer REST client lifecycle against native engine.
	wCreate := req(a, "POST", "/panel-test/api/v1/clients", `{"name":"Native API fixture","protocol":"vless"}`, "", api, "application/json")
	assertCode(t, wCreate, 201)
	var created store.Document
	if e = json.Unmarshal(wCreate.Body.Bytes(), &created); e != nil {
		t.Fatal(e)
	}
	apiID := store.String(store.Object(created["client"])["id"])
	if apiID == "" {
		t.Fatal("missing API-created ID")
	}
	apiPath := "/panel-test/api/v1/clients/" + apiID
	runner.failHealth = true
	assertCode(t, req(a, "POST", apiPath+"/toggle", `{"enabled":false}`, "", api, "application/json"), 503)
	u, e := a.findClient(apiID)
	if e != nil || !enabled(u) {
		t.Fatal("failed toggle changed state", e)
	}
	assertCode(t, req(a, "POST", apiPath+"/toggle", `{"enabled":false}`, "", api, "application/json"), 200)
	u, e = a.findClient(apiID)
	if e != nil || enabled(u) {
		t.Fatal("toggle did not persist", e)
	}
	assertCode(t, req(a, "POST", apiPath+"/renew", `{"days":7}`, "", api, "application/json"), 200)
	assertCode(t, req(a, "POST", apiPath+"/delete", "{}", "", api, "application/json"), 200)
	if _, e = a.findClient(apiID); e == nil {
		t.Fatal("client not deleted")
	}
	dAPI, e := store.ReadObject(p.Data)
	if e != nil || store.Object(dAPI["expires"])[apiID] != nil {
		t.Fatal("expiry not cleared", e)
	}
	cookie := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	form := url.Values{"csrf": {csrf}, "operation": {"create"}, "name": {"Native invitation"}, "max_devices": {"1"}, "ttl_days": {"7"}, "max_uses": {"1"}, "vless": {"1"}}
	assertCode(t, req(a, "POST", "/panel-test/invite-action", form.Encode(), cookie, "", "application/x-www-form-urlencoded"), 200)
	d, e := store.ReadObject(p.Data)
	if e != nil {
		t.Fatal(e)
	}
	token := store.String(store.Object(store.Array(d["invites"])[0])["token"])
	if token == "" {
		t.Fatal("missing invite token")
	}
	w := req(a, "POST", "/onyx-invite/"+token+"/claim", "", "", "", "application/x-www-form-urlencoded")
	assertCode(t, w, 303)
	location := w.Header().Get("Location")
	if !strings.HasPrefix(location, "/onyx-invite/"+token+"?sub=") {
		t.Fatalf("unexpected claim redirect %q", location)
	}
	parsed, e := url.Parse(location)
	if e != nil {
		t.Fatal(e)
	}
	sub := parsed.Query().Get("sub")
	if sub == "" {
		t.Fatal("no claimed subscription")
	}
	d, e = store.ReadObject(p.Data)
	if e != nil {
		t.Fatal(e)
	}
	reg, e := store.ReadObject(p.Users)
	if e != nil {
		t.Fatal(e)
	}
	if store.Integer(store.Object(store.Array(d["invites"])[0])["uses"]) != 1 || len(store.Array(reg["subscriptions"])) != 1 {
		t.Fatal("invite claim did not commit")
	}
	w = req(a, "POST", "/onyx-invite/"+token+"/claim", "", "", "", "application/x-www-form-urlencoded")
	if w.Code == 303 {
		t.Fatal("invitation usage limit bypassed")
	}
	path := "/onyx-sub/" + sub
	r := httptest.NewRequest("GET", path, nil)
	r.Header.Set("Accept", "text/html")
	w = httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	assertCode(t, w, 200)
	if !strings.Contains(w.Body.String(), "Native invitation") {
		t.Fatal("subscription page missing")
	}
	fetch := func(hwid string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("X-HWID", hwid)
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		return w
	}
	assertCode(t, fetch(""), 403)
	w = fetch("fixture-device-one")
	assertCode(t, w, 200)
	links, e := base64.StdEncoding.DecodeString(w.Body.String())
	if e != nil || !strings.Contains(string(links), "vless://") {
		t.Fatal("no native subscription link", e)
	}
	if runner.restarts == 0 {
		t.Fatal("no native config transaction")
	}
	assertCode(t, fetch("fixture-device-two"), 403)
}

func TestNativeUIAssetsRedirectsAndDashboardStream(t *testing.T) {
	a, p, _, pw := fixture(t)
	cookie := signin(t, a, "admin", pw)
	for _, path := range []string{"/panel-test", "/panel-test/", "/panel-test/subscriptions"} {
		w := req(a, "GET", path, "", cookie, "", "")
		assertCode(t, w, 303)
		if !strings.HasPrefix(w.Header().Get("Location"), "/panel-test/") {
			t.Fatal("unexpected redirect", path)
		}
	}
	for _, path := range []string{"/panel-test/__favicon", "/panel-test/__flag/de.svg"} {
		w := req(a, "GET", path, "", cookie, "", "")
		assertCode(t, w, 200)
		if w.Body.Len() == 0 {
			t.Fatal("empty asset", path)
		}
	}
	record, e := cascade.Prepare("vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@upstream.example.test:443?security=tls&type=tcp", "Fixture cascade", "example.test", nil)
	if e != nil {
		t.Fatal(e)
	}
	record["speed"] = store.Document{"ok": true, "mbps": 42.5, "seconds": 2.5, "checked_at": a.now().Unix()}
	record["future_config"] = store.Document{"preserved": true}
	if e := cascade.Save(filepath.Join(p.StateDir, "cascades.json"), []cascade.Record{record}); e != nil {
		t.Fatal(e)
	}
	w := req(a, "GET", "/panel-test/cascade-state", "", cookie, "", "")
	assertCode(t, w, 200)
	var data store.Document
	if e := json.Unmarshal(w.Body.Bytes(), &data); e != nil {
		t.Fatal(e)
	}
	rows := store.Array(data["cascades"])
	if len(rows) != 1 || store.Object(rows[0])["id"] != record["id"] || strings.Contains(w.Body.String(), "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee") {
		t.Fatal("bad cascade state/missing redaction")
	}
	if !strings.Contains(store.String(store.Object(rows[0])["speed_html"]), "42.5") {
		t.Fatal("valid cascade speed receipt lost on reload")
	}
	if old := cascade.Load(filepath.Join(p.StateDir, "cascades.json")); len(old) != 1 || store.Object(old[0]["future_config"])["preserved"] != true {
		t.Fatal("unknown cascade config lost")
	}
	w = req(a, "GET", "/panel-test/cascade", "", cookie, "", "")
	assertCode(t, w, 200)
	if !strings.Contains(w.Body.String(), "TCP · TLS") {
		t.Fatal("actual cascade transport label missing")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	r := httptest.NewRequest("GET", "/panel-test/dashboard-stream?hours=1", nil).WithContext(ctx)
	r.Header.Set("Cookie", cookie)
	w = httptest.NewRecorder()
	a.Handler().ServeHTTP(w, r)
	assertCode(t, w, 200)
	if !strings.HasPrefix(w.Header().Get("Content-Type"), "text/event-stream") || !strings.Contains(w.Body.String(), "data: ") {
		t.Fatal("missing native dashboard data frame")
	}
}

func TestNativeUICascadeActionsAndReceiptReload(t *testing.T) {
	a, p, _, pw := fixture(t)
	root := filepath.Dir(filepath.Dir(p.ConfigDir))
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	for _, dir := range []string{"etc/onyx-panel-xray", "usr/local/sbin"} {
		if e := os.MkdirAll(filepath.Join(root, dir), 0700); e != nil {
			t.Fatal(e)
		}
	}
	record, e := cascade.Prepare("vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@upstream.example.test:443?security=tls&type=tcp", "Fixture cascade", "example.test", nil)
	if e != nil {
		t.Fatal(e)
	}
	record["future_config"] = store.Document{"preserved": true}
	path := filepath.Join(p.StateDir, "cascades.json")
	if e = cascade.Save(path, []cascade.Record{record}); e != nil {
		t.Fatal(e)
	}
	id := store.String(record["id"])
	runtime := &fixtureNetworkRuntime{}
	partial := false
	prober := NativeNetworkProber{AllowExternalProbe: true, Resolver: fixturePublicDNS, Tunnel: tunnelFixture(func(_ context.Context, r NetworkTunnelRequest) (NetworkTunnelReceipt, error) {
		if r.Kind == "cascade-speed" {
			n := 15_000_000
			if partial {
				n = 100
			}
			return NetworkTunnelReceipt{Status: 200, Duration: 2 * time.Second, Bytes: int64(n)}, nil
		}
		return NetworkTunnelReceipt{Status: 204, Duration: 125 * time.Millisecond}, nil
	})}
	a.cfg.Network = &FixtureNetwork{Root: root, Runtime: runtime, Xray: protocols.XrayRenderConfig{Path: "/vless-0123456789abcdef01234567"}, Prober: prober}
	cookie := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	post := func(path, operation string, status int) {
		t.Helper()
		form := url.Values{"csrf": {csrf}, "id": {id}, "operation": {operation}}
		assertCode(t, req(a, "POST", "/panel-test"+path, form.Encode(), cookie, "", "application/x-www-form-urlencoded"), status)
	}
	post("/cascade-toggle", "disable", 200)
	if rows := cascade.Load(path); len(rows) != 1 || rows[0]["enabled"] != false {
		t.Fatal("disable not persisted")
	}
	post("/cascade-toggle", "enable", 200)
	post("/cascade-ping", "", 200)
	post("/cascade-speed", "", 200)
	rows := cascade.Load(path)
	if len(rows) != 1 || !cascade.ValidSpeedReceipt(store.Object(rows[0]["speed"])) || store.Object(rows[0]["future_config"])["preserved"] != true {
		t.Fatal("valid speed/future state not persisted")
	}
	if store.Integer(store.Object(rows[0]["speed"])["mbps"]) != 60 {
		t.Fatal("incorrect measured fixture speed")
	}
	partial = true
	before, _ := os.ReadFile(path)
	post("/cascade-speed", "", 502)
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("incomplete sample changed existing receipt")
	}
	w := req(a, "GET", "/panel-test/cascade-state", "", cookie, "", "")
	assertCode(t, w, 200)
	if !strings.Contains(w.Body.String(), "60 Мбит/с") {
		t.Fatal("successful speed not visible after reload")
	}
}

func TestNativeUIDiagnosticsControllerFailClosed(t *testing.T) {
	a, _, _, pw := fixture(t)
	cookie := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	form := url.Values{"csrf": {csrf}}.Encode()
	assertCode(t, req(a, "POST", "/panel-test/diagnostics-run", form, cookie, "", "application/x-www-form-urlencoded"), 503)
	life, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.cfg.Lifetime = life
	// The native diagnostic manager has no OS or network adapter: all actual
	// checks must fail accurately, never display synthetic healthy services.
	a.cfg.Diagnostics = diagnostics.NewManager(diagnostics.CheckService{Now: a.cfg.Clock})
	assertCode(t, req(a, "POST", "/panel-test/diagnostics-run", form, cookie, "", "application/x-www-form-urlencoded"), 200)
	deadline := time.Now().Add(2 * time.Second)
	for {
		w := req(a, "GET", "/panel-test/diagnostics-status", "", cookie, "", "")
		assertCode(t, w, 200)
		var d diagnostics.State
		if e := json.Unmarshal(w.Body.Bytes(), &d); e != nil {
			t.Fatal(e)
		}
		if d.Phase == "done" {
			if len(d.Checks) == 0 {
				t.Fatal("no real check results")
			}
			for _, check := range d.Checks {
				if check.OK == nil || *check.OK {
					t.Fatal("unconfigured diagnostic reported success")
				}
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("diagnostics did not finish")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
