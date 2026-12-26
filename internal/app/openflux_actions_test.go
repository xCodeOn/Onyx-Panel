package app

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type fluxFixture struct {
	state                             OpenFluxState
	fail, providerFail, dead, captcha bool
	connected                         bool
	requests                          []OpenFluxProviderRequest
	calls                             int
}

func (m *fluxFixture) ReadOpenFlux(context.Context) (OpenFluxState, error) { return cloneFlux(m.state) }
func (m *fluxFixture) ApplyOpenFlux(_ context.Context, f func(OpenFluxState) (OpenFluxState, error)) error {
	m.calls++
	candidate, e := f(m.state)
	if e != nil {
		return e
	}
	if m.fail {
		return errors.New("runtime failed SECRET")
	}
	m.state = candidate
	return nil
}
func (m *fluxFixture) OpenFluxOperation(_ context.Context, p OpenFluxProviderRequest) (OpenFluxProviderResult, error) {
	m.requests = append(m.requests, p)
	if m.providerFail {
		return OpenFluxProviderResult{}, errors.New("provider failed SECRET")
	}
	switch p.Operation {
	case "check-document":
		status := "ok"
		if m.dead {
			status = "dead"
		}
		return OpenFluxProviderResult{Status: status}, nil
	case "mailru-status":
		return OpenFluxProviderResult{Connected: m.connected, Email: "fixture@example.test"}, nil
	case "mailru-connect":
		if m.captcha {
			return OpenFluxProviderResult{NeedCaptcha: true, CaptchaImage: []byte{0xff, 0xd8, 0xff, 0xd9}, CaptchaToken: "fixture-challenge"}, nil
		}
		m.connected = true
		return OpenFluxProviderResult{Connected: true, Email: p.Email}, nil
	case "mailru-disconnect":
		m.connected = false
		return OpenFluxProviderResult{}, nil
	case "create-document":
		link := "https://disk.yandex.ru/i/fixture"
		if p.Provider == "mailru" {
			link = "https://cloud.mail.ru/public/a/b"
		}
		return OpenFluxProviderResult{URL: link}, nil
	default:
		return OpenFluxProviderResult{}, errors.New("unknown fixture operation")
	}
}
func TestOpenFluxHTTP(t *testing.T) {
	a, _, _, pw := fixture(t)
	cookie := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	form := func(path string, data url.Values, status int) string {
		if data == nil {
			data = url.Values{}
		}
		data.Set("csrf", csrf)
		w := req(a, "POST", "/panel-test"+path, data.Encode(), cookie, "", "application/x-www-form-urlencoded")
		assertCode(t, w, status)
		if strings.Contains(w.Body.String(), "SECRET") {
			t.Fatal("secret leaked")
		}
		return w.Body.String()
	}
	form("/openflux-profile", url.Values{"operation": {"create"}}, 503)
	m := &fluxFixture{}
	a.cfg.OpenFlux = m
	form("/openflux", url.Values{"operation": {"save"}, "url": {"https://disk.yandex.ru/i/main"}}, 503)
	a.cfg.OpenFluxProvider = m
	form("/openflux", url.Values{"operation": {"save"}, "url": {"https://disk.yandex.ru/i/main"}, "ios_compatible": {"1"}}, 303)
	mainKey := store.String(m.state.Main["key"])
	if mainKey == "" || !store.Boolean(m.state.Main["ios_compatible"]) {
		t.Fatal("missing main config")
	}
	form("/openflux", url.Values{"operation": {"save"}, "url": {"https://evil.example/secret"}}, 400)
	form("/openflux-profile", url.Values{"operation": {"create"}, "name": {"One"}, "url": {"https://disk.yandex.ru/i/one"}, "platform": {"android"}}, 200)
	if len(m.state.Profiles) != 1 {
		t.Fatal("profile missing")
	}
	id := store.String(m.state.Profiles[0]["id"])
	key := store.String(m.state.Profiles[0]["key"])
	form("/openflux-profile", url.Values{"operation": {"create"}, "name": {"Dup"}, "url": {"https://disk.yandex.ru/i/one"}, "platform": {"android"}}, 400)
	form("/openflux-profile", url.Values{"operation": {"disable"}, "id": {id}}, 200)
	if store.Boolean(m.state.Profiles[0]["enabled"]) {
		t.Fatal("disable not applied")
	}
	m.fail = true
	form("/openflux-profile", url.Values{"operation": {"rotate"}, "id": {id}}, 503)
	if store.String(m.state.Profiles[0]["key"]) != key {
		t.Fatal("failed apply changed key")
	}
	m.fail = false
	form("/openflux-profile", url.Values{"operation": {"rotate"}, "id": {id}}, 200)
	if store.String(m.state.Profiles[0]["key"]) == key || !store.Boolean(m.state.Profiles[0]["enabled"]) {
		t.Fatal("rotate not applied")
	}
	m.dead = true
	form("/openflux-profile", url.Values{"operation": {"set-fallback"}, "id": {id}, "fallback_transport": {"mailru"}, "fallback_url": {"https://cloud.mail.ru/public/a/b"}}, 400)
	if store.String(m.state.Profiles[0]["fallback_url"]) != "" {
		t.Fatal("dead fallback persisted")
	}
	m.dead = false
	form("/openflux-profile", url.Values{"operation": {"set-fallback"}, "id": {id}, "fallback_transport": {"mailru"}, "fallback_url": {"https://cloud.mail.ru/public/a/b"}}, 200)
	form("/openflux-profile", url.Values{"operation": {"clear-fallback"}, "id": {id}}, 200)
	if store.String(m.state.Profiles[0]["fallback_url"]) != "" {
		t.Fatal("fallback not cleared")
	}
	w := req(a, "GET", "/panel-test/openflux-qr?id="+id, "", cookie, "", "")
	assertCode(t, w, 200)
	if w.Header().Get("Content-Type") != "image/png" || len(w.Body.Bytes()) < 10 {
		t.Fatal("QR missing")
	}
	assertCode(t, req(a, "GET", "/panel-test/openflux-qr?id=../../etc/passwd", "", cookie, "", ""), 404)
	form("/openflux-profile", url.Values{"operation": {"delete"}, "id": {id}}, 200)
	if len(m.state.Profiles) != 0 {
		t.Fatal("profile not removed")
	}
	assertCode(t, req(a, "GET", "/panel-test/openflux-qr?id="+id, "", cookie, "", ""), 404)
	m.providerFail = true
	form("/openflux-document", url.Values{"provider": {"yandex"}, "token": {"fixture-secret"}, "name": {"Doc"}}, 502)
	m.providerFail = false
	body := form("/openflux-document", url.Values{"provider": {"yandex"}, "token": {"fixture-secret"}, "name": {"Doc"}}, 200)
	if !strings.Contains(body, "https://disk.yandex.ru/i/fixture") {
		t.Fatal(body)
	}
	m.captcha = true
	body = form("/openflux-document", url.Values{"provider": {"mailru"}, "action": {"connect"}, "mailru_email": {"fixture@example.test"}, "mailru_password": {"fixture-pass"}}, 400)
	if !strings.Contains(body, "need_captcha") || !strings.Contains(body, "fixture-challenge") || strings.Contains(body, "fixture-pass") {
		t.Fatal(body)
	}
	m.captcha = false
	form("/openflux-document", url.Values{"provider": {"mailru"}, "action": {"connect"}, "mailru_email": {"fixture@example.test"}, "mailru_password": {"fixture-pass"}, "mailru_captcha": {"answer"}, "mailru_captcha_token": {"fixture-challenge"}}, 200)
	w = req(a, "GET", "/panel-test/openflux-mailru-status", "", cookie, "", "")
	assertCode(t, w, 200)
	if !strings.Contains(w.Body.String(), "fixture@example.test") {
		t.Fatal("connected account not returned")
	}
	form("/openflux-mailru-disconnect", nil, 200)
	if m.connected {
		t.Fatal("disconnect not invoked")
	}
	viewer := signin(t, a, "viewer", "test-observer-password")
	viewerCSRF := a.sessions.CSRF(strings.TrimPrefix(viewer, "sid="))
	calls := m.calls
	assertCode(t, req(a, "POST", "/panel-test/openflux-profile", url.Values{"csrf": {viewerCSRF}, "id": {"main"}, "operation": {"delete"}}.Encode(), viewer, "", "application/x-www-form-urlencoded"), 403)
	if m.calls != calls {
		t.Fatal("observer mutation accepted")
	}
	assertCode(t, req(a, "POST", "/panel-test/openflux-profile", "csrf=bad", cookie, "", "application/x-www-form-urlencoded"), 403)
}
