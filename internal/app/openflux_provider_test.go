package app

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type fluxRoundTrip func(*http.Request) (*http.Response, error)

func (f fluxRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func fluxResponse(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
}
func TestNativeFluxHealth(t *testing.T) {
	p := NewNativeOpenFluxProvider(t.TempDir())
	seen := 0
	p.Transport = fluxRoundTrip(func(r *http.Request) (*http.Response, error) {
		seen++
		if r.Header.Get("Authorization") != "" {
			t.Fatal("credential on public check")
		}
		if r.URL.Host == "cloud-api.yandex.net" {
			return fluxResponse(403, ""), nil
		}
		return fluxResponse(410, ""), nil
	})
	res, e := p.OpenFluxOperation(context.Background(), OpenFluxProviderRequest{Operation: "check-document", Provider: "yandex", URL: "https://disk.yandex.ru/d/id"})
	if e != nil || res.Status != "dead" || seen != 2 {
		t.Fatalf("%+v %v %d", res, e, seen)
	}
	seen = 0
	p.Transport = fluxRoundTrip(func(r *http.Request) (*http.Response, error) {
		seen++
		x := fluxResponse(302, "")
		x.Header.Set("Location", "https://127.0.0.1/private")
		return x, nil
	})
	res, e = p.OpenFluxOperation(context.Background(), OpenFluxProviderRequest{Operation: "check-document", Provider: "mailru", URL: "https://cloud.mail.ru/public/a/b"})
	if e != nil || res.Status != "unknown" || seen != 1 {
		t.Fatalf("%+v %v %d", res, e, seen)
	}
	p.Transport = nil
	p.Resolve = func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("127.0.0.1")}, nil }
	res, e = p.OpenFluxOperation(context.Background(), OpenFluxProviderRequest{Operation: "check-document", Provider: "mailru", URL: "https://cloud.mail.ru/public/a/b"})
	if e != nil || res.Status != "unknown" {
		t.Fatalf("private DNS should fail closed: %+v %v", res, e)
	}
}
func TestNativeFluxYandexWorkflow(t *testing.T) {
	p := NewNativeOpenFluxProvider(t.TempDir())
	p.Clock = func() time.Time { return time.Unix(0, 0) }
	p.Sleep = func(context.Context, time.Duration) error { return nil }
	const token = "test_yandex_token_1234567890"
	calls := 0
	var path string
	p.Transport = fluxRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		q := r.URL.Query()
		if r.URL.Host == "upload.yandex.net" {
			if r.Header.Get("Authorization") != "" || r.Method != "PUT" {
				t.Fatal("upload credential leak")
			}
			b, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(b), "Created 1970-01-01 00:00 UTC") {
				t.Fatal("payload")
			}
			return fluxResponse(201, ""), nil
		}
		if r.URL.Host != "cloud-api.yandex.net" || r.Header.Get("Authorization") != "OAuth "+token {
			t.Fatal("API host or auth")
		}
		switch calls {
		case 1:
			return fluxResponse(200, "{}"), nil
		case 2:
			if q.Get("path") != "disk:/OnyxPanel-OpenFlux" {
				t.Fatal("folder")
			}
			return fluxResponse(409, ""), nil
		case 3:
			path = q.Get("path")
			if !strings.HasPrefix(path, "disk:/OnyxPanel-OpenFlux/my-file-") || !strings.HasSuffix(path, ".txt") {
				t.Fatal("name")
			}
			return fluxResponse(200, `{"href":"https://upload.yandex.net/upload?temp=x"}`), nil
		case 5:
			if q.Get("path") != path || r.Method != "PUT" {
				t.Fatal("publish")
			}
			return fluxResponse(200, "{}"), nil
		case 6:
			return fluxResponse(200, "{}"), nil
		case 7:
			return fluxResponse(200, `{"public_url":"https://yadi.sk/d/id"}`), nil
		}
		t.Fatal("unexpected step")
		return nil, nil
	})
	res, e := p.OpenFluxOperation(context.Background(), OpenFluxProviderRequest{Operation: "create-document", Provider: "yandex", Name: "My File", Token: token})
	if e != nil || res.URL != "https://disk.yandex.ru/d/id" || calls != 7 {
		t.Fatalf("%+v %v %d", res, e, calls)
	}
	f := filepath.Join(p.Dir, "yandex-token")
	st, e := os.Stat(f)
	if e != nil || st.Mode().Perm() != 0600 {
		t.Fatal("token mode")
	}
	calls = 0
	p.Transport = fluxRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			return fluxResponse(200, "{}"), nil
		}
		return fluxResponse(200, `{"href":"https://evil.example/upload"}`), nil
	})
	_, e = p.OpenFluxOperation(context.Background(), OpenFluxProviderRequest{Operation: "create-document", Name: "test"})
	if e == nil || calls != 2 {
		t.Fatal("unsafe upload accepted")
	}
}
func TestNativeFluxMailWorkflow(t *testing.T) {
	p := NewNativeOpenFluxProvider(t.TempDir())
	calls := 0
	const digest = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
	var home string
	p.Transport = fluxRoundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		b, _ := io.ReadAll(r.Body)
		switch r.URL.Host {
		case "o2.mail.ru":
			if r.Method != "POST" || !strings.Contains(string(b), "password=my-app-password") {
				t.Fatal("OAuth form")
			}
			return fluxResponse(200, `{"access_token":"TOKEN","refresh_token":"REFRESH","expires_in":3600}`), nil
		case "dispatcher.cloud.mail.ru":
			return fluxResponse(200, "https://cloclo.cloud.mail.ru/upload"), nil
		case "cloclo.cloud.mail.ru":
			if r.Method != "PUT" || r.URL.Query().Get("token") != "TOKEN" {
				t.Fatal("upload parameters")
			}
			z, e := zip.NewReader(bytes.NewReader(b), int64(len(b)))
			if e != nil || len(z.File) != 3 {
				t.Fatal("DOCX payload")
			}
			return fluxResponse(200, digest), nil
		case "cloud.mail.ru":
			if r.URL.Query().Get("access_token") != "TOKEN" {
				t.Fatal("API token")
			}
			switch r.URL.Path {
			case "/api/v2/folder/add":
				return fluxResponse(200, `{"status":409}`), nil
			case "/api/v2/file/add":
				f, e := http.NewRequest("POST", "https://fixture.invalid", bytes.NewReader(b))
				if e != nil {
					t.Fatal(e)
				}
				f.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				_ = f.ParseForm()
				home = f.Form.Get("home")
				if !strings.HasSuffix(home, ".docx") || f.Form.Get("hash") != digest {
					t.Fatal("file/add form")
				}
				return fluxResponse(200, `{"status":200}`), nil
			case "/api/v2/file/publish":
				if home == "" {
					t.Fatal("publish before add")
				}
				return fluxResponse(200, `{"status":200,"body":"id/name"}`), nil
			}
		}
		t.Fatal("unexpected request")
		return nil, nil
	})
	res, e := p.OpenFluxOperation(context.Background(), OpenFluxProviderRequest{Operation: "mailru-connect", Provider: "mailru", Email: "fixture@mail.ru", Password: "my-app-password"})
	if e != nil || !res.Connected {
		t.Fatalf("%+v %v", res, e)
	}
	res, e = p.OpenFluxOperation(context.Background(), OpenFluxProviderRequest{Operation: "create-document", Provider: "mailru", Name: "Fixture"})
	if e != nil || res.URL != "https://cloud.mail.ru/public/id/name" || calls != 6 {
		t.Fatalf("%+v %v %d", res, e, calls)
	}
	res, e = p.OpenFluxOperation(context.Background(), OpenFluxProviderRequest{Operation: "mailru-status", Provider: "mailru"})
	if e != nil || !res.Connected || calls != 6 {
		t.Fatal("status should reuse token")
	}
	_, e = p.OpenFluxOperation(context.Background(), OpenFluxProviderRequest{Operation: "mailru-disconnect", Provider: "mailru"})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(p.Dir, "mailru-credentials")); !os.IsNotExist(e) {
		t.Fatal("credential retained")
	}
}
func TestNativeFluxChallengeAndErrors(t *testing.T) {
	p := NewNativeOpenFluxProvider(t.TempDir())
	img := base64.StdEncoding.EncodeToString([]byte{255, 216, 255, 217})
	p.Transport = fluxRoundTrip(func(*http.Request) (*http.Response, error) {
		return fluxResponse(200, `{"captcha_token":"fixture","captcha_image":"`+img+`"}`), nil
	})
	r := OpenFluxProviderRequest{Operation: "mailru-connect", Provider: "mailru", Email: "fixture@mail.ru", Password: "secret"}
	res, e := p.OpenFluxOperation(context.Background(), r)
	if e != nil || !res.NeedCaptcha || res.Connected {
		t.Fatalf("%+v %v", res, e)
	}
	if _, e = os.Stat(filepath.Join(p.Dir, "mailru-credentials")); !os.IsNotExist(e) {
		t.Fatal("unverified account persisted")
	}
	p.Transport = fluxRoundTrip(func(*http.Request) (*http.Response, error) { return nil, errors.New("secret including credential") })
	_, e = p.OpenFluxOperation(context.Background(), r)
	if e == nil || strings.Contains(e.Error(), "secret") {
		t.Fatal("error not scrubbed")
	}
}
