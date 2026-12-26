package webpush

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

var fixedNow = time.Unix(1700000000, 0)

func keys(t *testing.T) Keys {
	t.Helper()
	k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return Keys{encode(elliptic.Marshal(elliptic.P256(), k.X, k.Y)), encode([]byte("0123456789abcdef"))}
}
func TestLegacyVAPIDAndJWT(t *testing.T) {
	dir := t.TempDir()
	s := New(dir, func() time.Time { return fixedNow })
	x, y := elliptic.P256().ScalarBaseMult([]byte{1})
	k := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, D: big.NewInt(1)}
	der, e := x509.MarshalECPrivateKey(k)
	if e != nil {
		t.Fatal(e)
	}
	pemPath := filepath.Join(dir, "push-vapid.pem")
	if e = os.WriteFile(pemPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0644); e != nil {
		t.Fatal(e)
	}
	p, e := s.PublicKey()
	want := encode(elliptic.Marshal(elliptic.P256(), x, y))
	if e != nil || p != want {
		t.Fatalf("public mismatch %v", e)
	}
	st, _ := os.Stat(pemPath)
	if st.Mode().Perm() != 0600 {
		t.Fatal("PEM permissions")
	}
	req, e := s.PingRequest(context.Background(), Subscription{"https://fcm.googleapis.com:443/fcm/send/fixture", keys(t), fixedNow.Unix()})
	if e != nil || req.Method != "POST" || req.ContentLength != 0 || req.Header.Get("TTL") != "120" || req.Header.Get("Urgency") != "normal" {
		t.Fatalf("invalid request %v", e)
	}
	auth := req.Header.Get("Authorization")
	jwt, key, ok := strings.Cut(strings.TrimPrefix(auth, "vapid t="), ", k=")
	if !ok || key != p {
		t.Fatal("vapid header")
	}
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		t.Fatal("JWT syntax")
	}
	b, e := base64.RawURLEncoding.DecodeString(parts[1])
	var claims jwtClaims
	if e != nil || json.Unmarshal(b, &claims) != nil || claims.Audience != "https://fcm.googleapis.com" || claims.Expires != fixedNow.Add(12*time.Hour).Unix() || claims.Subject != Contact {
		t.Fatalf("claims %+v", claims)
	}
	raw, e := base64.RawURLEncoding.DecodeString(parts[2])
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if e != nil || len(raw) != 64 || !ecdsa.Verify(&k.PublicKey, digest[:], new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])) {
		t.Fatal("ES256 signature invalid")
	}
	if e = store.AtomicJSON(s.path("push-vapid.json"), filePublic{"other", 0}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.PublicKey(); e == nil {
		t.Fatal("mismatched public record accepted")
	}
}
func TestSubscriptionValidationAndConcurrentPersistence(t *testing.T) {
	s := New(t.TempDir(), func() time.Time { return fixedNow })
	k := keys(t)
	for _, v := range []string{"http://fcm.googleapis.com/path", "https://127.0.0.1/path", "https://[::1]/path", "https://user:pass@fcm.googleapis.com/path", "https://fcm.googleapis.com:8443/path", "https://fcm.googleapis.com/path#secret", "https://node.local/path"} {
		if _, e := Validate(v, k); e == nil {
			t.Errorf("accepted invalid %q", v)
		}
	}
	if _, e := Validate("https://fcm.googleapis.com/path", Keys{k.P256DH, "abc"}); e == nil {
		t.Fatal("invalid auth accepted")
	}
	if _, e := Validate("https://fcm.googleapis.com/path", Keys{encode(make([]byte, 65)), k.Auth}); e == nil {
		t.Fatal("invalid p256dh accepted")
	}
	var wg sync.WaitGroup
	for _, p := range []string{"a", "b", "c", "d", "e"} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e := s.Subscribe("https://fcm.googleapis.com/"+p, k); e != nil {
				t.Error(e)
			}
		}()
	}
	wg.Wait()
	a, e := s.Subscriptions()
	if e != nil || len(a) != 5 {
		t.Fatalf("lost subscription: %d %v", len(a), e)
	}
	if e = s.Subscribe("https://fcm.googleapis.com/a", keys(t)); e != nil {
		t.Fatal(e)
	}
	a, e = s.Subscriptions()
	if e != nil || len(a) != 5 {
		t.Fatal("duplicate")
	}
	if e = s.Unsubscribe("https://fcm.googleapis.com/a"); e != nil {
		t.Fatal(e)
	}
	a, e = s.Subscriptions()
	if e != nil || len(a) != 4 {
		t.Fatal("unsubscribe")
	}
	info, _ := os.Stat(s.path("push-subscriptions.json"))
	if info.Mode().Perm() != 0600 {
		t.Fatal("registry permissions")
	}
}

type fakeDoer struct {
	code    map[string]int
	errPath string
}

func (f fakeDoer) Do(r *http.Request) (*http.Response, error) {
	if r.URL.Path == f.errPath {
		return nil, errors.New("endpoint secret: do not surface")
	}
	return &http.Response{StatusCode: f.code[r.URL.Path], Body: http.NoBody}, nil
}
func TestDeliveryOnlyPrunesGone(t *testing.T) {
	s := New(t.TempDir(), func() time.Time { return fixedNow })
	for _, p := range []string{"/ok", "/gone", "/retry", "/err"} {
		if e := s.Subscribe("https://fcm.googleapis.com"+p, keys(t)); e != nil {
			t.Fatal(e)
		}
	}
	r, e := s.Notify(context.Background(), fakeDoer{map[string]int{"/ok": 201, "/gone": 410, "/retry": 429}, "/err"})
	if e != nil || r.Sent != 1 || r.Gone != 1 || r.Failed != 2 {
		t.Fatalf("%+v %v", r, e)
	}
	a, e := s.Subscriptions()
	if e != nil || len(a) != 3 {
		t.Fatal("pruning")
	}
	if _, e = s.Notify(context.Background(), nil); e == nil {
		t.Fatal("fabricated send")
	}
}

type privateResolver struct{}

func (privateResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
}
func TestNativeEgressRejectsPrivateDNSWithoutDial(t *testing.T) {
	client := NewHTTPClient(privateResolver{})
	req, _ := http.NewRequest("POST", "https://fcm.googleapis.com/fixture", nil)
	if resp, e := client.Do(req); e == nil || resp != nil || !strings.Contains(e.Error(), "non-public address") {
		t.Fatalf("private DNS should fail before dial: %v", e)
	}
}
func TestCorruptStateFailsClosed(t *testing.T) {
	s := New(t.TempDir(), func() time.Time { return fixedNow })
	if _, e := s.PublicKey(); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(s.path("push-subscriptions.json"), []byte("malformed"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := s.Subscribe("https://fcm.googleapis.com/fixture", keys(t)); e == nil {
		t.Fatal("overwrote corrupt registry")
	}
	if b, e := os.ReadFile(s.path("push-subscriptions.json")); e != nil || string(b) != "malformed" {
		t.Fatal("state modified")
	}
	if e := os.Remove(s.path("push-vapid.pem")); e != nil {
		t.Fatal(e)
	}
	if _, e := s.PublicKey(); e == nil {
		t.Fatal("silently regenerated key")
	}
}
