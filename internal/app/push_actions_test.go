package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

func TestNativePushRouteAccessAndPersistence(t *testing.T) {
	a, _, _, pw := fixture(t)
	assertCode(t, req(a, "GET", "/panel-test/push-config", "", "", "", ""), 401)
	observer := signin(t, a, "viewer", "test-observer-password")
	assertCode(t, req(a, "GET", "/panel-test/push-config", "", observer, "", ""), 303)
	admin := signin(t, a, "admin", pw)
	cfg := req(a, "GET", "/panel-test/push-config", "", admin, "", "")
	assertCode(t, cfg, 200)
	var v map[string]any
	if e := json.Unmarshal(cfg.Body.Bytes(), &v); e != nil {
		t.Fatal(e)
	}
	pub, e := base64.RawURLEncoding.DecodeString(v["publicKey"].(string))
	if e != nil || len(pub) != 65 || pub[0] != 4 {
		t.Fatal("invalid public key")
	}
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	enc := base64.RawURLEncoding.EncodeToString
	keys, _ := json.Marshal(map[string]string{"p256dh": enc(elliptic.Marshal(elliptic.P256(), k.X, k.Y)), "auth": enc([]byte("0123456789abcdef"))})
	endpoint := "https://fcm.googleapis.com/push-fixture"
	form := url.Values{"csrf": {"wrong"}, "endpoint": {endpoint}, "keys": {string(keys)}}
	assertCode(t, req(a, "POST", "/panel-test/push-subscribe", form.Encode(), admin, "", "application/x-www-form-urlencoded"), 403)
	form.Set("csrf", a.sessions.CSRF(strings.TrimPrefix(admin, "sid=")))
	assertCode(t, req(a, "POST", "/panel-test/push-subscribe", form.Encode(), admin, "", "application/x-www-form-urlencoded"), 200)
	if subs, e := a.pushStore().Subscriptions(); e != nil || len(subs) != 1 {
		t.Fatalf("persisted count=%d, error=%v", len(subs), e)
	}
	assertCode(t, req(a, "POST", "/panel-test/push-unsubscribe", form.Encode(), admin, "", "application/x-www-form-urlencoded"), 200)
	if subs, e := a.pushStore().Subscriptions(); e != nil || len(subs) != 0 {
		t.Fatalf("persisted count=%d, error=%v", len(subs), e)
	}
}
