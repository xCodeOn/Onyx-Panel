package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func TestUIRealMonthUsageSparkAndSubscriptionCount(t *testing.T) {
	a, p, _, _ := fixture(t)
	sid, _ := a.sessions.Issue("admin", a.now())
	cookie := "sid=" + sid
	id := "0123456789abcdef"
	sub := "1234123412341234"
	now := a.now()
	if e := store.UpdateObject(p.Data, func(d store.Document) error { d["traffic_limits"] = store.Document{id: 1}; return nil }); e != nil {
		t.Fatal(e)
	}
	if e := store.AtomicJSON(p.Traffic, store.Document{id: store.Document{"up": int64(1 << 30), "down": int64(1 << 29), "service_active": true, "last_change": now.Unix()}}); e != nil {
		t.Fatal(e)
	}
	if e := store.AtomicJSON(p.TrafficMonth, store.Document{id: store.Document{"month": now.UTC().Format("2006-01"), "up": int64(1 << 29), "down": 0}}); e != nil {
		t.Fatal(e)
	}
	if e := store.AtomicJSON(p.TrafficHistory, store.Document{"points": []any{
		store.Document{"ts": now.Unix() - 7200, "totals": store.Document{id: 0}},
		store.Document{"ts": now.Unix() - 3600, "totals": store.Document{id: 100}},
		store.Document{"ts": now.Unix(), "totals": store.Document{id: 200}},
	}}); e != nil {
		t.Fatal(e)
	}
	if e := store.UpdateObject(p.Users, func(d store.Document) error {
		d["subscriptions"] = []any{store.Document{"id": sub, "name": "Sub fixture", "max_devices": 7, "protocols": []any{"vless"}, "devices": []any{store.Document{"id": "device1", "revoked": false}, store.Document{"id": "device2", "revoked": true}}}}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	w := req(a, "GET", a.cfg.Prefix+"/users", "", cookie, "", "")
	assertCode(t, w, 200)
	body := w.Body.String()
	if !strings.Contains(body, "limit-bar-over") || !strings.Contains(body, `class="spark"`) {
		t.Fatal("initial UI did not use real quota/history")
	}
	w = cachedClientsRequest(a, sid, "ru", "identity")
	assertCode(t, w, 200)
	var d store.Document
	if e := json.Unmarshal(w.Body.Bytes(), &d); e != nil {
		t.Fatal(e)
	}
	found := false
	for _, v := range store.Array(d["clients"]) {
		r := store.Object(v)
		if r["id"] == sub {
			found = true
			if store.Integer(r["devices"]) != 1 || store.Integer(r["limit"]) != 7 {
				t.Fatal(r)
			}
		}
	}
	if !found {
		t.Fatal("missing subscription")
	}
}
func TestUISettingsDraftBadge(t *testing.T) {
	a, p, _, _ := fixture(t)
	sid, _ := a.sessions.Issue("admin", a.now())
	cookie := "sid=" + sid
	path := filepath.Join(p.StateDir, "site-draft.html")
	if e := os.WriteFile(path, []byte("<script>private-draft-author-text</script>"), 0600); e != nil {
		t.Fatal(e)
	}
	w := req(a, "GET", a.cfg.Prefix+"/settings", "", cookie, "", "")
	assertCode(t, w, 200)
	if !strings.Contains(w.Body.String(), "Черновик не опубликован") || strings.Contains(w.Body.String(), "private-draft-author-text") {
		t.Fatal("draft marker missing or author text leaked")
	}
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	w = req(a, "GET", a.cfg.Prefix+"/settings", "", cookie, "", "")
	assertCode(t, w, 200)
	if strings.Contains(w.Body.String(), `<span class="pill">Черновик не опубликован</span>`) {
		t.Fatal("stale draft marker")
	}
}
func TestUIOpenFluxRowsEvidenceAndSafeSettings(t *testing.T) {
	a, p, _, _ := fixture(t)
	sid, _ := a.sessions.Issue("admin", a.now())
	cookie := "sid=" + sid
	now := a.now()
	ctrl := &fluxFixture{state: OpenFluxState{Main: store.Document{"id": "main", "name": "Flux fixture", "url": "https://disk.yandex.ru/d/testdoc", "key": "private-key-never-render", "enabled": true, "updated_at": now.Unix() - 10}}}
	a.cfg.OpenFlux = ctrl
	if e := store.AtomicJSON(p.Metrics, store.Document{"latest": store.Document{"time": now.Unix() - 5, "services": store.Document{"openflux_profiles": store.Document{"main": store.Document{"state": "active"}}}}}); e != nil {
		t.Fatal(e)
	}
	w := req(a, "GET", a.cfg.Prefix+"/users", "", cookie, "", "")
	assertCode(t, w, 200)
	body := w.Body.String()
	if !strings.Contains(body, `data-id="openflux-main"`) || !strings.Contains(body, `class="badge on">Работает`) || strings.Contains(body, "private-key-never-render") {
		t.Fatal("OpenFlux row missing activity or secret leaked")
	}
	checkFlux := func(active, known bool) {
		w := cachedClientsRequest(a, sid, "ru", "identity")
		assertCode(t, w, 200)
		var d store.Document
		if e := json.Unmarshal(w.Body.Bytes(), &d); e != nil {
			t.Fatal(e)
		}
		for _, v := range store.Array(d["clients"]) {
			r := store.Object(v)
			if r["id"] == "openflux-main" {
				if r["active"] != active || r["activity_known"] != known || r["url"] != nil {
					t.Fatal(r)
				}
				return
			}
		}
		t.Fatal("OpenFlux absent from poll")
	}
	checkFlux(true, true)
	ctrl.state.Main["updated_at"] = now.Unix()
	checkFlux(false, false)
	w = req(a, "GET", a.cfg.Prefix+"/users", "", cookie, "", "")
	assertCode(t, w, 200)
	if !strings.Contains(w.Body.String(), `class="badge">Нет данных`) || !strings.Contains(w.Body.String(), "c.activity_known===false") {
		t.Fatal("unknown state not preserved across poll")
	}
	ctrl.state.Main["enabled"] = false
	checkFlux(false, true)
	// Saved settings reflect local configuration, no cloud/provider lookup.
	for _, name := range []string{"unbound.enabled", "adblock.enabled"} {
		if e := os.WriteFile(filepath.Join(p.ConfigDir, name), []byte("1"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e := store.AtomicJSON(filepath.Join(p.ConfigDir, "ufw-owned.json"), store.Document{"rules": []any{"443/tcp"}}); e != nil {
		t.Fatal(e)
	}
	if e := store.AtomicJSON(filepath.Join(p.StateDir, "cloud-backup.json"), store.Document{"yandex": store.Document{"token": "never-expose-cloud-secret"}}); e != nil {
		t.Fatal(e)
	}
	if e := store.UpdateObject(p.Data, func(d store.Document) error {
		d["backups"] = store.Document{"cloud": store.Document{"yandex": store.Document{"enabled": true, "ts": now.Unix(), "ok": true, "message": "never-render-secret-message"}}}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	w = req(a, "GET", a.cfg.Prefix+"/settings", "", cookie, "", "")
	assertCode(t, w, 200)
	body = w.Body.String()
	for _, want := range []string{"Настроено · связь не проверена", `data-cloud-disconnect="yandex"`, `name="enable_yandex" value="1" checked`, "Антиреклама включена", "UFW: состояние неизвестно", ">443<"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q", want)
		}
	}
	if strings.Contains(body, "never-expose-cloud-secret") || strings.Contains(body, "never-render-secret-message") {
		t.Fatal("credentials or provider error leaked")
	}
}

type qualifiedNodeFixture struct{ nodeFakeCtl }

func (*qualifiedNodeFixture) NodeCapabilities() []string {
	return []string{"vless", "awg31", "vless", "unknown-secret"}
}
func TestUINodeStatusCapabilityEvidence(t *testing.T) {
	a, _, _, _ := fixture(t)
	if a.nodeKey == "" {
		a.nodeKey = strings.Repeat("x", 43)
	}
	check := func(expected []string) {
		w := req(a, "GET", "/onyx-api/v1/status", "", "", a.nodeKey, "")
		assertCode(t, w, 200)
		var d store.Document
		if e := json.Unmarshal(w.Body.Bytes(), &d); e != nil {
			t.Fatal(e)
		}
		if d["migration_preview"] != nil {
			t.Fatal("preview-only response flag")
		}
		values := store.Array(d["capabilities"])
		if len(values) != len(expected) {
			t.Fatal(values)
		}
		for i, v := range expected {
			if values[i] != v {
				t.Fatal(values)
			}
		}
	}
	check(nil)
	ctl := &qualifiedNodeFixture{}
	a.cfg.Clients = ctl
	a.cfg.NodeActions = &NodeActions{Federation: ctl}
	check([]string{"vless", "awg31", "federation"})
}
