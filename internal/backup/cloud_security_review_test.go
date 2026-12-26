package backup

import (
	"context"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

func TestCloudNativePrivateDNSRejectedWithoutDial(t *testing.T) {
	for _, raw := range []string{"127.0.0.1", "10.0.0.1", "64:ff9b::a9fe:a9fe"} {
		calls := 0
		c := cloudHTTPClient(func(context.Context, string) ([]net.IP, error) {
			calls++
			return []net.IP{net.ParseIP("8.8.8.8"), net.ParseIP(raw)}, nil
		})
		r, _ := http.NewRequest("GET", "https://upload.cloud.mail.ru/u", nil)
		if resp, e := c.Do(r); e == nil || resp != nil || !strings.Contains(e.Error(), "DNS rejected") || calls != 1 {
			t.Fatalf("DNS not blocked: %s %v", raw, e)
		}
	}
}
func TestCloudProviderAllowlistAndNoProxy(t *testing.T) {
	c := cloudHTTPClient(nil)
	if tr, ok := c.Transport.(*http.Transport); !ok || tr.Proxy != nil || tr.TLSClientConfig == nil {
		t.Fatal("unsafe default transport")
	}
	for _, v := range []string{"cloud-api.yandex.net", "upload.cloud.mail.ru", "oauth2.googleapis.com", "www.googleapis.com"} {
		if !cloudHostAllowed(v) {
			t.Fatal(v)
		}
	}
	for _, v := range []string{"mail.ru.evil.example", "evil.example", "127.0.0.1", "googleapis.com"} {
		if cloudHostAllowed(v) {
			t.Fatal(v)
		}
	}
}

func TestCloudCredentialChangesCannotCommitOldGrant(t *testing.T) {
	c := NewCloud(filepath.Join(t.TempDir(), "cloud.json"))
	if e := c.SaveGoogleClient("client", "secret-old"); e != nil {
		t.Fatal(e)
	}
	c.HTTP = fake(func(*http.Request) (*http.Response, error) {
		if e := c.SaveGoogleClient("client", "secret-new"); e != nil {
			t.Fatal(e)
		}
		return response(200, `{"access_token":"access","refresh_token":"old-refresh"}`), nil
	})
	if e := c.GoogleExchange(context.Background(), "https://panel.example/cb", "fixture"); e == nil {
		t.Fatal("old Google grant falsely accepted")
	}
	g, e := c.cfg("gdrive")
	if e != nil || store.String(g["client_secret"]) != "secret-new" || store.String(g["refresh_token"]) != "" {
		t.Fatalf("new config corrupted %v", e)
	}
	if e = store.AtomicJSON(c.Path, store.Document{"mailru": store.Document{"email": "old@example.com", "password": "oldpass", "refresh_token": "old-refresh", "expires_at": 1}}); e != nil {
		t.Fatal(e)
	}
	d, e := c.cfg("mailru")
	if e != nil {
		t.Fatal(e)
	}
	c.HTTP = fake(func(*http.Request) (*http.Response, error) {
		if e := c.Disconnect("mailru"); e != nil {
			t.Fatal(e)
		}
		return response(200, `{"access_token":"obsolete","refresh_token":"old-refresh"}`), nil
	})
	token, e := c.mailToken(context.Background(), d, false)
	if e == nil || token != "" {
		t.Fatal("old Mail access token returned after disconnect")
	}
	v, e := c.cfg("mailru")
	if e != nil || v != nil {
		t.Fatal("mail config resurrected")
	}
}
