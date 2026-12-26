package ui

import (
	"compress/gzip"
	"io"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func golden(t *testing.T, name, actual string) {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if actual != string(b) {
		i := 0
		for i < len(b) && i < len(actual) && b[i] == actual[i] {
			i++
		}
		end := i + 100
		if end > len(b) {
			end = len(b)
		}
		e2 := i + 100
		if e2 > len(actual) {
			e2 = len(actual)
		}
		t.Fatalf("first mismatch %d, want %q got %q", i, b[i:end], actual[i:e2])
	}
}
func TestGoldenRendering(t *testing.T) {
	r, err := newFixtureRenderer(t, "/panel-test-1234", "3.1.5")
	if err != nil {
		t.Fatal(err)
	}
	csrf := "a123b456"
	cases := map[string]string{
		"login": r.Login(false), "login-totp": r.Login(true), "layout-admin": r.Layout("Дашборд", "<div>test</div>", "dashboard", "local.test", csrf, "admin"),
		"layout-observer":   r.Layout("Клиенты", "<div>observer</div>", "users", "local.test", csrf, "observer"),
		"layout-empty-csrf": r.Layout("Диагностика", "<p>empty</p>", "diagnostics", "local.test", "", "admin"),
		"updates":           r.Updates(csrf, "3.1.5"), "logs": r.Logs(csrf), "diagnostics-empty": r.Diagnostics(csrf, nil),
		"dashboard-shell": r.DashboardPage("<div>server content</div>", csrf),
	}
	for name, html := range cases {
		t.Run(name, func(t *testing.T) { golden(t, name+".html", html) })
	}
	for _, name := range []string{"login", "login-totp", "layout-admin", "updates", "logs"} {
		t.Run(name+"-en", func(t *testing.T) { golden(t, name+".en.html", TranslateHTML("en", cases[name])) })
	}
}
func TestAssets(t *testing.T) {
	r, _ := newFixtureRenderer(t, "/panel-test-1234", "3.1.5")
	for _, route := range []string{"__logo", "__granny", "__icon/192", "__static/app.css", "__static/app.js", "__font/dashboard-sans-normal.woff2", "__/manifest.webmanifest", "__/sw.js"} {
		t.Run(route, func(t *testing.T) {
			req := httptest.NewRequest("GET", r.path+"/"+route, nil)
			w := httptest.NewRecorder()
			if !r.ServeAsset(w, req) || w.Code != 200 || w.Body.Len() == 0 {
				t.Fatal(w.Code)
			}
		})
	}
	req := httptest.NewRequest("GET", r.path+"/__font/../translation.json", nil)
	w := httptest.NewRecorder()
	if !r.ServeAsset(w, req) || w.Code != 404 {
		t.Fatal(w.Code)
	}
}
func TestSafeTemplate(t *testing.T) {
	if _, err := newFixtureRenderer(t, "/x'", "v1"); err == nil {
		t.Fatal("unsafe path")
	}
	r, _ := newFixtureRenderer(t, "/x", "v1")
	html := r.Layout("<script>bad</script>", "ZZONYXCSRFzz", "x", "", "evil'", "observer")
	if strings.Contains(html, "<script>bad</script>") || strings.Contains(html, "evil'") || !strings.Contains(html, "ZZONYXCSRFzz") {
		t.Fatal("failed context escaping or recursive replacement")
	}
}
func TestDashboardEmptyGolden(t *testing.T) {
	r, _ := newFixtureRenderer(t, "/panel-test-1234", "3.1.5")
	golden(t, "dashboard-empty.html", r.DashboardBody(DashboardData{Domain: "local.test", Current: "3.1.5"}))
}
func TestDashboardData(t *testing.T) {
	r, _ := newFixtureRenderer(t, "/panel-test-1234", "3.1.5")
	now := time.Unix(1700000000, 0)
	d := DashboardData{Now: now, Domain: "example.test", Hours: 6, Metrics: map[string]any{"latest": map[string]any{"time": now.Unix(), "up_rate": 1024, "down_rate": 512, "cpu": 36, "ram_used": 1024, "ram_total": 4096, "services": map[string]any{"xray": map[string]any{"state": "active"}}}, "history": []map[string]any{{"time": now.Unix() - 10, "up_rate": 1024, "down_rate": 1024}, {"time": now.Unix(), "up_rate": 1024, "down_rate": 512}}}, Profiles: []map[string]any{{"id": "u", "name": "Unsafe <b>", "protocol": "vless"}}, Traffic: map[string]map[string]any{"u": {"up": 2048, "down": 1024, "last_change": now.Unix(), "service_active": true}}}
	html := r.DashboardBody(d)
	for _, want := range []string{"1.0 КБ", "512 Б", "3.0 КБ", "36%", "25%", "1 передают · 1 всего", "1 из 6 активны", "Unsafe &lt;b&gt;", "<svg viewBox=\"0 0 810 220\"", "data-range=\"6\" class=\"selected\""} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(html, "Нет свежих измерений") {
		t.Fatal("fresh data not rendered")
	}
	d.Now = now.Add(130 * time.Second)
	if !strings.Contains(r.DashboardBody(d), "Нет свежих измерений") {
		t.Fatal("stale data rendered as live")
	}
}
func TestTranslationCapture(t *testing.T) {
	if got := Translate("en", "Удалено клиентов: 12."); got != "Deleted: 12." {
		t.Fatalf("capture: %s", got)
	}
	if got := Translate("en", "активна до 1.1.2027"); got != "active until 1.1.2027" {
		t.Fatalf("lookaround: %s", got)
	}
}
func TestUsersEmptyGolden(t *testing.T) {
	r, _ := newFixtureRenderer(t, "/panel-test-1234", "3.1.5")
	golden(t, "users-empty.html", r.Users(UsersData{DashboardData: DashboardData{Domain: "local.test"}, CSRF: "a123b456"}))
}
func TestUsersDynamic(t *testing.T) {
	r, _ := newFixtureRenderer(t, "/panel-test-1234", "3.1.5")
	d := UsersData{DashboardData: DashboardData{Domain: "local.test", Profiles: []map[string]any{{"id": "id1", "name": "Real <name>", "protocol": "vless", "secret": "abcd"}}, Subscriptions: []map[string]any{{"id": "sub1", "name": "Subscriber", "protocols": []string{"vless", "tuic"}, "token": "tok", "max_devices": 2, "devices": []map[string]any{{"id": "dev1", "name": "Phone"}}}}, Traffic: map[string]map[string]any{"id1": {"up": 2048}}}, CSRF: "a123b456", Links: map[string]string{"id1": "vless://abcd@local.test:443"}}
	html := r.Users(d)
	for _, want := range []string{"2 клиентов", "Real &lt;name&gt;", "Subscriber", "2.0 КБ", "1 / 2", "https://local.test/onyx-sub/tok", "data-open-client=\"id1\"", "operation\" value=\"rename", "device_id\" value=\"dev1\"", "data-client-check=\"id1\""} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(html, "ZZONYX") {
		t.Fatal("unsubstituted placeholder")
	}
}
func TestSettingsEmptyGolden(t *testing.T) {
	r, _ := newFixtureRenderer(t, "/panel-test-1234", "3.1.5")
	golden(t, "settings-empty.html", r.Settings(SettingsData{Domain: "local.test", CSRF: "a123b456"}))
}
func TestSettingsData(t *testing.T) {
	r, _ := newFixtureRenderer(t, "/panel-test-1234", "3.1.5")
	d := SettingsData{CSRF: "a123b456", Domain: "local.test", State: map[string]any{"admin": map[string]any{"user": "admin<"}, "totp": map[string]any{"enabled": true}, "telegram": map[string]any{"token": "abc", "chat": "123"}, "alerts": map[string]any{"cpu": 71}}, Extra: map[string]any{"fw_enabled": true, "cloud": map[string]any{"yandex": map[string]any{"connected": true}}, "fw_owned": []string{"443/tcp"}}, Presets: []map[string]any{{"id": "standard", "name": "Landing", "html": "<script>alert(1)</script>"}}}
	html := r.Settings(d)
	for _, want := range []string{"admin&lt;", "2FA включена", "value=\"71\"", "UFW активен", "Подключено", "Landing", "data-preset-id=\"standard\"", "id=\"totpDisableBtn\""} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(html, "ZZONYX") || strings.Contains(html, "<script>alert(1)</script>") {
		t.Fatal("unsubstituted placeholder or script injection")
	}
}
func TestNetworkEmptyGolden(t *testing.T) {
	r, _ := newFixtureRenderer(t, "/panel-test-1234", "3.1.5")
	golden(t, "nodes-empty.html", r.Nodes(nil, nil, "", "a123b456"))
	golden(t, "routing-empty.html", r.Routing(nil, nil, nil, "local.test", "a123b456"))
	golden(t, "cascade-empty.html", r.Cascade(nil, nil, "a123b456", "local.test", false))
}
func TestNetworkData(t *testing.T) {
	r, _ := newFixtureRenderer(t, "/panel-test-1234", "3.1.5")
	tests := map[string]struct {
		html  string
		wants []string
	}{
		"nodes":   {r.Nodes([]map[string]any{{"id": "node1", "name": "Server <2>", "country_code": "DE", "enabled": false}}, map[string]any{"country_code": "JP", "name": "Tokyo"}, "test-token", "a123b456"), []string{"data-node-id=\"node1\"", "Server &lt;2&gt;", "Tokyo", "test-token", "Отключена"}},
		"routing": {r.Routing(map[string]any{"direct_ips": []string{"1.2.3.4"}, "block_torrents": true}, map[string]any{"private_key": "not-output", "exit_ip": "192.0.2.2"}, map[string]any{"enabled": true, "dest": "mask.test:443"}, "local.test", "a123b456"), []string{"data-initial=\"1.2.3.4\"", "Выходной IP: 192.0.2.2", "mask.test:443", "Проверить подключение"}},
		"cascade": {r.Cascade([]map[string]any{{"id": "c1", "name": "Tunnel", "address": "host.test", "enabled": true, "carries": true, "users": []string{"u1"}, "mode": "users"}}, []map[string]any{{"id": "u1", "name": "Client", "protocol": "vless"}}, "a123b456", "local.test", true), []string{"data-cascade=\"c1\"", "Передаёт трафик", "host.test", "Client", "value=\"u1\" checked"}},
	}
	for name, v := range tests {
		t.Run(name, func(t *testing.T) {
			for _, w := range v.wants {
				if !strings.Contains(v.html, w) {
					t.Errorf("missing %s", w)
				}
			}
			if strings.Contains(v.html, "ZZONYX") || strings.Contains(v.html, "not-output") {
				t.Fatal("unsubstituted placeholder or secret leakage")
			}
		})
	}
}
func TestGzipAssets(t *testing.T) {
	r, _ := newFixtureRenderer(t, "/panel-test-1234", "3.1.5")
	req := httptest.NewRequest("GET", r.path+"/__static/app.css", nil)
	req.Header.Set("Accept-Encoding", "gzip;q=0.5")
	w := httptest.NewRecorder()
	r.ServeAsset(w, req)
	if w.Header().Get("Content-Encoding") != "gzip" || w.Body.Len() >= 139112 {
		t.Fatal("missing compression")
	}
	req.Header.Set("If-None-Match", w.Header().Get("ETag"))
	w = httptest.NewRecorder()
	r.ServeAsset(w, req)
	if w.Code != 304 {
		t.Fatal(w.Code)
	}
	req.Header.Set("Accept-Encoding", "gzip;q=0")
	w = httptest.NewRecorder()
	r.ServeAsset(w, req)
	if w.Header().Get("Content-Encoding") != "" || w.Body.Len() != len(r.css.raw) {
		t.Fatal("encoding negotiation")
	}
}
func BenchmarkLayout(b *testing.B) {
	r, _ := newFixtureRenderer(b, "/panel-test-1234", "3.1.5")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.Layout("Дашборд", "<p>Metrics</p>", "dashboard", "local.test", "a123b456", "admin")
	}
}
func BenchmarkDashboard(b *testing.B) {
	r, _ := newFixtureRenderer(b, "/panel-test-1234", "3.1.5")
	d := DashboardData{Domain: "local.test", Current: "3.1.5"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.DashboardBody(d)
	}
}
func BenchmarkUsersEmpty(b *testing.B) {
	r, _ := newFixtureRenderer(b, "/panel-test-1234", "3.1.5")
	d := UsersData{DashboardData: DashboardData{Domain: "local.test"}, CSRF: "a123b456"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r.Users(d)
	}
}
func TestDiagnosticsChecksGolden(t *testing.T) {
	r, _ := newFixtureRenderer(t, "/panel-test-1234", "3.1.5")
	body := r.Diagnostics("a123b456", map[string]any{"checks": []map[string]any{{"key": "cpu", "label": "Нагрузка"}}})
	golden(t, "diagnostics-checks.html", body)
	golden(t, "diagnostics-checks.en.html", TranslateHTML("en", body))
}
func TestPublicPages(t *testing.T) {
	r, _ := newFixtureRenderer(t, "/panel-test-1234", "3.1.5")
	body := r.Subscription(map[string]any{"name": "Private <user>"}, 1024, 10, 1700000000, nil)
	for _, want := range []string{"Private &lt;user&gt;", "1.0 КБ", "из 10 ГБ", "активна до"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(body, "ZZONYX") {
		t.Fatal("unsubstituted placeholder")
	}
	body = r.Invite(map[string]any{"name": "Guest <x>", "protocols": []string{"vless"}, "max_uses": 2}, nil, "local.test", "/onyx-invite/testToken", "")
	for _, want := range []string{"Guest &lt;x&gt;", "VLESS XHTTP", "Осталось активаций: 2.", "/onyx-invite/testToken/claim"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(body, "ZZONYX") {
		t.Fatal("unsubstituted placeholder")
	}
}

func TestStylesheetPrefixAndETag(t *testing.T) {
	var prev string
	for _, prefix := range []string{"/panel-alpha-1", "/panel-beta-2", "/nested/panel-test"} {
		r, err := newFixtureRenderer(t, prefix, "3.1.5")
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest("GET", prefix+"/__static/app.css", nil)
		w := httptest.NewRecorder()
		if !r.ServeAsset(w, req) || w.Code != 200 {
			t.Fatal(w.Code)
		}
		body := w.Body.String()
		if strings.Contains(body, `url("/__font/`) || strings.Count(body, `url("`+prefix+`/__font/`) != 6 {
			t.Fatal("font URL prefix mismatch")
		}
		etag := w.Header().Get("ETag")
		if etag == "" || etag == prev {
			t.Fatal("stylesheet ETag must identify prefix")
		}
		prev = etag
		req.Header.Set("Accept-Encoding", "gzip")
		w = httptest.NewRecorder()
		r.ServeAsset(w, req)
		if w.Header().Get("Content-Encoding") != "gzip" || w.Header().Get("ETag") == etag {
			t.Fatal("gzip variant must have its own ETag")
		}
		z, err := gzip.NewReader(w.Body)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := io.ReadAll(z)
		z.Close()
		if err != nil || string(decoded) != body {
			t.Fatal("gzip CSS differs from uncompressed prefix")
		}
		req.Header.Set("If-None-Match", w.Header().Get("ETag"))
		w = httptest.NewRecorder()
		r.ServeAsset(w, req)
		if w.Code != 304 {
			t.Fatal("conditional gzip request")
		}
		fw := httptest.NewRecorder()
		if !r.ServeAsset(fw, httptest.NewRequest("GET", prefix+"/__font/manrope-latin-wght-normal.woff2", nil)) || fw.Code != 200 {
			t.Fatal("font missing")
		}
	}
}

func TestAuditFilterEscapedActionKeys(t *testing.T) {
	r, _ := newFixtureRenderer(t, "/panel-test", "4.0.0-test")
	hostile := `future-<img src=x onerror="alert(1)">`
	rendered := r.Settings(SettingsData{Domain: "example.test", CSRF: "fixture", Extra: map[string]any{"audit": []any{
		map[string]any{"action": "login", "target": "fixture login", "ts": 1700000000},
		map[string]any{"action": "client-create", "target": "fixture create", "ts": 1700000001},
		map[string]any{"action": hostile, "target": "fixture unknown", "ts": 1700000002},
	}}})
	for _, want := range []string{
		`data-audit-action="login"`, `data-audit-action="client-create"`,
		`data-audit-action="` + Escape(hostile) + `"`,
		`<option value="` + Escape(hostile) + `">` + Escape(hostile) + `</option>`,
		`tr.dataset.auditAction===selected`,
		`auditSnapshot=[]`,
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("missing audit filter contract %s", want)
		}
	}
	if strings.Contains(rendered, hostile) || strings.Contains(rendered, `<img src=x onerror=`) {
		t.Fatal("unescaped hostile action")
	}
}
