package publicsub

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

var now = time.Unix(1700000000, 0)
var token = strings.Repeat("a", 64)
var invtoken = strings.Repeat("b", 32)

func fixture() Snapshot {
	u := Object{"id": "u", "secret": "fake-secret", "device_id": "d", "subscription_id": "s", "protocol": "vless", "enabled": true}
	return Snapshot{State: Object{}, Registry: Object{"subscriptions": []Object{{"id": "s", "token": token, "name": "Fixture", "enabled": true, "max_devices": 1}}, "users": []Object{u}}, Traffic: Object{"u": Object{"up": 100, "down": 200}}}
}
func deps(s *Snapshot) Dependencies {
	return Dependencies{Clock: func() time.Time { return now }, Domain: "panel.example", Load: func(context.Context) (Snapshot, error) { return *s, nil }, Issue: func(context.Context, Object) (Object, error) {
		return Object{"ok": true, "name": "Fixture", "limited": true, "users": s.Registry["users"]}, nil
	}, Link: func(context.Context, Object, Snapshot) (string, error) { return "vless://test@panel.example:443", nil }, Usage: func(Snapshot, string) (uint64, uint64, error) { return 300, 10, nil }}
}
func call(h *Handler, method, path, accept string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	if accept != "" {
		r.Header.Set("Accept", accept)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func TestSubscriptionResponse(t *testing.T) {
	s := fixture()
	h := New(deps(&s))
	w := call(h, "GET", "/onyx-sub/"+token, "")
	if w.Code != 200 || w.Header().Get("profile-title") != "base64:Rml4dHVyZQ==" || w.Header().Get("subscription-userinfo") != "upload=100; download=200; total=10737418240; expire=0" || w.Header().Get("X-Hwid-Active") != "true" {
		t.Fatalf("%d %v %s", w.Code, w.Header(), w.Body.String())
	}
	b, e := base64.StdEncoding.DecodeString(w.Body.String())
	if e != nil || string(b) != "vless://test@panel.example:443\n" {
		t.Fatalf("%q %v", b, e)
	}
	if w.Header().Get("Cache-Control") != "no-store, private" || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("cache/referrer")
	}
}
func TestFailClosedAndHwid(t *testing.T) {
	s := fixture()
	d := deps(&s)
	calls := 0
	d.Issue = func(context.Context, Object) (Object, error) {
		calls++
		return nil, &protocols.SubscriptionError{Message: "opaque", Status: 403, Code: "hwid_required"}
	}
	h := New(d)
	w := call(h, "GET", "/onyx-sub/"+strings.Repeat("c", 64), "")
	if w.Code != 404 || calls != 0 {
		t.Fatal("unknown token called issuer")
	}
	w = call(h, "GET", "/onyx-sub/"+token, "")
	if w.Code != 403 || w.Header().Get("X-Hwid-Not-Supported") != "true" || calls != 1 {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	d.Issue = nil
	if w = call(New(d), "GET", "/onyx-sub/"+token, ""); w.Code != 503 {
		t.Fatal("missing issue dependency")
	}
	d = deps(&s)
	d.Usage = func(Snapshot, string) (uint64, uint64, error) { return 1 << 30, 1, nil }
	if w = call(New(d), "GET", "/onyx-sub/"+token, ""); w.Code != 403 {
		t.Fatal("quota exceeded")
	}
	d = deps(&s)
	s.State["expires"] = Object{"s": now.Unix() - 1}
	if w = call(New(d), "GET", "/onyx-sub/"+token, ""); w.Code != 403 {
		t.Fatal("expired")
	}
}
func TestRemoteCacheAndRate(t *testing.T) {
	s := fixture()
	d := deps(&s)
	lat := int64(44)
	s.Nodes = []Node{{ID: "n", Revision: "r1", LatencyMS: &lat}}
	calls := 0
	d.Remote = func(_ context.Context, n Node, fed string, p []string) ([]string, error) {
		calls++
		if len(fed) != 64 || n.ID != "n" || len(p) != 1 || p[0] != "vless" {
			t.Fatal("bad remote request")
		}
		return []string{"vless://remote@panel.example:443"}, nil
	}
	h := New(d)
	for i := 0; i < 2; i++ {
		w := call(h, "GET", "/onyx-sub/"+token, "")
		if w.Code != 200 {
			t.Fatal(w.Code)
		}
	}
	if calls != 1 {
		t.Fatal(calls)
	}
	h.InvalidateRemote()
	if w := call(h, "GET", "/onyx-sub/"+token, ""); w.Code != 200 || calls != 2 {
		t.Fatal(w.Code, calls)
	}
	for i := 3; i < 30; i++ {
		if w := call(h, "GET", "/onyx-sub/"+token, ""); w.Code != 200 {
			t.Fatal(i, w.Code)
		}
	}
	if w := call(h, "GET", "/onyx-sub/"+token, ""); w.Code != 429 || w.Header().Get("Retry-After") != "60" {
		t.Fatal(w.Code)
	}
	d.Remote = nil
	if w := call(New(d), "GET", "/onyx-sub/"+token, ""); w.Code != 503 {
		t.Fatal("remote missing")
	}
}
func TestInviteDraftAndBinding(t *testing.T) {
	registry := Object{"subscriptions": []any{}, "users": []any{}}
	state := Object{"invites": []any{Object{"id": "invite", "token": invtoken, "enabled": true, "name": "Guest", "max_uses": 1, "uses": 0, "max_devices": 1, "protocols": []any{"vless"}}}}
	draft, e := DraftClaim(state, registry, invtoken, now)
	if e != nil {
		t.Fatal(e)
	}
	if len(registry["subscriptions"].([]any)) != 0 || draft.Subscription["name"] != "Guest" || !subToken.MatchString(str(draft.Subscription["token"])) {
		t.Fatalf("%+v", draft.Subscription)
	}
	if _, e = DraftClaim(draft.State, draft.Registry, invtoken, now); e == nil {
		t.Fatal("max uses bypass")
	}
	s := Snapshot{State: draft.State, Registry: draft.Registry}
	d := deps(&s)
	d.RenderInvite = func(_ context.Context, p PageData) (string, error) {
		if p.ClaimedSubscription == nil {
			return "not bound", nil
		}
		return "claimed", nil
	}
	h := New(d)
	w := call(h, "GET", "/onyx-invite/"+invtoken+"?sub="+str(draft.Subscription["token"]), "")
	if w.Code != 200 || w.Body.String() != "claimed" {
		t.Fatalf("%d %q", w.Code, w.Body.String())
	}
	w = call(h, "GET", "/onyx-invite/"+strings.Repeat("c", 32)+"?sub="+str(draft.Subscription["token"]), "")
	if w.Body.String() != "not bound" {
		t.Fatal("unbound sub")
	}
	d.Claim = func(context.Context, string, time.Time) (Object, error) { return nil, errors.New("commit failed") }
	if w = call(New(d), "POST", "/onyx-invite/"+invtoken+"/claim", ""); w.Code != 503 || w.Header().Get("Location") != "" {
		t.Fatal("claim failed but redirected")
	}
	d.Claim = func(context.Context, string, time.Time) (Object, error) { return draft.Subscription, nil }
	if w = call(New(d), "POST", "/onyx-invite/"+invtoken+"/claim", ""); w.Code != 303 || !strings.HasSuffix(w.Header().Get("Location"), str(draft.Subscription["token"])) {
		t.Fatal(w.Code)
	}
}
func TestHTMLNoDeviceSecrets(t *testing.T) {
	s := fixture()
	d := deps(&s)
	d.RenderSubscription = func(_ context.Context, p PageData) (string, error) {
		if p.Subscription["devices"] != nil || p.Subscription["secret"] != nil || p.Subscription["profile_ids"] != nil {
			t.Fatal("per-device data leaked")
		}
		return "safe page", nil
	}
	d.Issue = func(context.Context, Object) (Object, error) { t.Fatal("HTML provisioned device"); return nil, nil }
	if w := call(New(d), http.MethodGet, "/onyx-sub/"+token, "text/html"); w.Code != 200 || w.Body.String() != "safe page" {
		t.Fatal(w.Code)
	}
}
