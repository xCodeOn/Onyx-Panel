package app

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func TestConcurrentPasswordChangeInvalidatesOldCredentialLogin(t *testing.T) {
	a, _, _, pw := fixture(t)
	// A valid administrator request may already have passed session/CSRF
	// checks when the concurrent old-credential sign-in starts.
	for _, next := range []string{"fixture-password-B", "fixture-password-C", "fixture-password-D", "fixture-password-E"} {
		admin := signin(t, a, "admin", pw)
		csrf := a.sessions.CSRF(strings.TrimPrefix(admin, "sid="))
		var wg sync.WaitGroup
		var login, rotation *httptest.ResponseRecorder
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			login = req(a, "POST", "/panel-test/login", url.Values{"user": {"admin"}, "password": {pw}}.Encode(), "", "", "application/x-www-form-urlencoded")
		}()
		go func() {
			defer wg.Done()
			<-start
			rotation = req(a, "POST", "/panel-test/panel-password", url.Values{"csrf": {csrf}, "a": {next}}.Encode(), admin, "", "application/x-www-form-urlencoded")
		}()
		close(start)
		wg.Wait()
		if rotation.Code != 200 {
			t.Fatalf("rotation failed %d %s", rotation.Code, rotation.Body.String())
		}
		if login.Code == 200 {
			cookies := login.Result().Cookies()
			if len(cookies) != 1 {
				t.Fatal("missing issued session")
			}
			if _, ok := a.sessions.Verify(cookies[0].Value, a.now()); ok {
				t.Fatal("old credential issued a session valid after password rotation")
			}
		} else if login.Code != 401 {
			t.Fatalf("unexpected login status %d", login.Code)
		}
		pw = next
	}
}

func TestProfileQRIsAuthenticatedAndReachable(t *testing.T) {
	a, _, _, pw := fixture(t)
	path := "/panel-test/__qr?secret=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee&protocol=vless&port=443"
	if w := req(a, "GET", path, "", "", "", ""); w.Code != 401 {
		t.Fatalf("anonymous QR got %d", w.Code)
	}
	observer := signin(t, a, "viewer", "test-observer-password")
	if w := req(a, "GET", path, "", observer, "", ""); w.Code != 303 {
		t.Fatalf("observer QR got %d", w.Code)
	}
	admin := signin(t, a, "admin", pw)
	w := req(a, "GET", path, "", admin, "", "")
	if w.Code != 200 || w.Header().Get("Content-Type") != "image/png" || !strings.HasPrefix(w.Body.String(), "\x89PNG\r\n\x1a\n") {
		t.Fatalf("admin QR got %d (%s)", w.Code, w.Header().Get("Content-Type"))
	}
}
