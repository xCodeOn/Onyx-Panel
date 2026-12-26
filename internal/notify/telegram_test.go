package notify

import (
	"context"
	"errors"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

type fake func(*http.Request) (*http.Response, error)

func (f fake) Do(r *http.Request) (*http.Response, error) { return f(r) }
func TestTelegram(t *testing.T) {
	d := store.Document{"token": "123:ABC", "chat": "456", "quiet": store.Document{"enabled": true, "from": 23, "to": 7, "extra": 1}, "other": 42}
	cfg := Normalize(d)
	now := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC)
	c := NewClient()
	calls := 0
	c.HTTP = fake(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Host != "api.telegram.org" {
			t.Fatal(r.URL.Host)
		}
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(r.URL.Path, "sendMessage") && !strings.Contains(string(b), "disable_web_page_preview=true") {
			t.Fatal("wrong API")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}, nil
	})
	if ok, e := c.Notify(context.Background(), cfg, "expiry", "test", now); e != nil || ok {
		t.Fatal(ok, e)
	}
	if ok, e := c.Notify(context.Background(), cfg, "alerts", "test", now); e != nil || !ok {
		t.Fatal(ok, e)
	}
	if e := c.SendDocument(context.Background(), cfg.Token, cfg.Chat, "onyx-backup-20260101-040000.tar.gz", []byte("backup")); e != nil {
		t.Fatal(e)
	}
	if calls != 2 || cfg.Merge(d)["other"] != 42 {
		t.Fatal(calls, d)
	}
	c.HTTP = fake(func(*http.Request) (*http.Response, error) { return nil, errors.New(cfg.Token) })
	if e := c.SendMessage(context.Background(), cfg.Token, cfg.Chat, "test"); e == nil || strings.Contains(e.Error(), cfg.Token) {
		t.Fatal("secret leaked")
	}
}

func TestTelegramTransportPinsAndRejectsMixedDNS(t *testing.T) {
	ctx := context.Background()
	calls := 0
	dial := func(_ context.Context, network, addr string) (net.Conn, error) {
		calls++
		if network != "tcp" || addr != "8.8.8.8:443" {
			t.Fatal(network, addr)
		}
		return nil, errors.New("fixture")
	}
	tr := telegramTransport(func(_ context.Context, h string) ([]net.IP, error) {
		if h != "api.telegram.org" {
			t.Fatal(h)
		}
		return []net.IP{net.ParseIP("8.8.8.8"), net.ParseIP("127.0.0.1")}, nil
	}, dial)
	if tr.Proxy != nil || tr.TLSClientConfig.InsecureSkipVerify || tr.TLSClientConfig.ServerName != "api.telegram.org" {
		t.Fatal("unsafe default transport")
	}
	if _, e := tr.DialContext(ctx, "tcp", "api.telegram.org:443"); e == nil || calls != 0 {
		t.Fatal("mixed DNS accepted")
	}
	tr = telegramTransport(func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("8.8.8.8")}, nil }, dial)
	if _, e := tr.DialContext(ctx, "tcp", "evil.example:443"); e == nil || calls != 0 {
		t.Fatal("other host accepted")
	}
	if _, e := tr.DialContext(ctx, "tcp", "api.telegram.org:443"); e == nil || calls != 1 {
		t.Fatal("expected pinned dial")
	}
	c := NewClient()
	c.HTTP = fake(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"ok":"false"}`))}, nil
	})
	if _, e := c.GetMe(ctx, "123:ABC"); e == nil {
		t.Fatal("false response accepted")
	}
}
