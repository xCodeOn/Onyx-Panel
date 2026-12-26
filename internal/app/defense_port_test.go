package app

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func TestNativeDefensePortCollisionAndPendingToggle(t *testing.T) {
	a, p, _, pw := fixture(t)
	root := filepath.Dir(filepath.Dir(p.ConfigDir))
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	for _, d := range []string{"etc/onyx-panel-xray", "usr/local/sbin"} {
		if e := os.MkdirAll(filepath.Join(root, d), 0700); e != nil {
			t.Fatal(e)
		}
	}
	n := &FixtureNetwork{Root: root, Runtime: &fixtureNetworkRuntime{}, Xray: protocols.XrayRenderConfig{Path: "/vless-0123456789abcdef01234567"}, DefensePort: 8081}
	a.cfg.Network = n
	cookie := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	toggle := func(on bool) (int, string) {
		form := url.Values{"csrf": {csrf}, "fragment": {"off"}, "fp_pool": {"chrome,firefox"}}
		if on {
			form.Set("honeypot", "1")
		}
		w := req(a, "POST", "/panel-test/security-save", form.Encode(), cookie, "", "application/x-www-form-urlencoded")
		return w.Code, w.Body.String()
	}
	if code, msg := toggle(true); code != 400 || !strings.Contains(msg, "зарезервирован") {
		t.Fatal(code, msg)
	}
	d, e := store.ReadObject(p.Data)
	if e != nil || store.Boolean(store.Object(d["bypass"])["honeypot"]) || configuredDefensePort(d) != 8081 {
		t.Fatal("legacy default silently modified", e)
	}
	if e = store.UpdateObject(p.Data, func(d store.Document) error { d["defense"] = store.Document{"port": 18081}; return nil }); e != nil {
		t.Fatal(e)
	}
	// Direct drift without requalification is rejected before any config apply.
	if code, _ := toggle(true); code != 400 {
		t.Fatal("port drift accepted", code)
	}
	n.DefensePort = 18081 // explicit provisioned fixture readiness, not a bind
	if code, msg := toggle(true); code != 200 {
		t.Fatal(code, msg)
	} else {
		var r store.Document
		if e = json.Unmarshal([]byte(msg), &r); e != nil || r["defense_status"] != "pending" {
			t.Fatal(r, e)
		}
	}
	d, e = store.ReadObject(p.Data)
	defense := store.Object(d["defense"])
	rt := store.Object(defense["runtime"])
	if e != nil || !store.Boolean(store.Object(d["bypass"])["honeypot"]) || configuredDefensePort(d) != 18081 || rt["status"] != "pending" || store.Boolean(rt["running_known"]) {
		t.Fatal("desired state not pending", defense, e)
	}
	if e = n.validateDefenseListener(context.Background(), 18081); e != nil {
		t.Fatal("valid fixture policy rejected", e)
	}
	// Collision with configured direct profile (even a disabled client) fails
	// listener policy and never promotes pending to a confirmed bind.
	if e = store.UpdateObject(p.Users, func(d store.Document) error {
		d["users"] = append(store.Array(d["users"]), store.Document{"id": "abcdef0123456789", "protocol": "mtproto", "enabled": false, "backend_port": 18081})
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if e = n.validateDefenseListener(context.Background(), 18081); e == nil {
		t.Fatal("configured collision ignored")
	}
	if code, msg := toggle(false); code != 200 {
		t.Fatal("disable blocked by collision", code, msg)
	}
	d, _ = store.ReadObject(p.Data)
	if store.Boolean(store.Object(d["bypass"])["honeypot"]) || store.Object(store.Object(d["defense"])["runtime"])["status"] != "pending" {
		t.Fatal("disable desired state not persisted")
	}
}
func TestDefensePortCollisionCoversKnownServiceAndPolicy(t *testing.T) {
	if !defensePortCollision(8081, NetworkState{}, protocols.XrayRenderConfig{}) {
		t.Fatal("relay admin collision missed")
	}
	if defensePortCollision(18081, NetworkState{}, protocols.XrayRenderConfig{}) {
		t.Fatal("nonconflicting port rejected")
	}
	for _, s := range []NetworkState{{Reality: store.Document{"port": 18081}}, {Bypass: store.Document{"hopping_ports": []int{18081}}}, {Users: []store.Document{{"backend_port": 18081, "enabled": false}}}} {
		if !defensePortCollision(18081, s, protocols.XrayRenderConfig{}) {
			t.Fatal("configured conflict accepted", s)
		}
	}
	if !defensePortCollision(18081, NetworkState{}, protocols.XrayRenderConfig{APIAddress: "127.0.0.1:18081"}) {
		t.Fatal("API port conflict")
	}
}
