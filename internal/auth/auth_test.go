package auth

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// These are deterministic synthetic cross-language fixtures generated using
// Python's standard-library hashlib.scrypt and hmac, not deployed credentials.
const fixturePassword = "fixture пароль 123"
const fixtureHash = "AAECAwQFBgcICQoLDA0OD4O+8x9vPaBwCIF1T1jQGrCK/miYSoSArLhWVqd4csM8"

var fixtureTime = time.Unix(1700000000, 0)

const fixtureSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

func sampleState() map[string]any {
	return map[string]any{"admin": map[string]any{"user": "admin", "hash": fixtureHash}, "observer": map[string]any{"user": "observer", "hash": fixtureHash}, "unknown": map[string]any{"test": 42}}
}

func TestPasswordCompatibility(t *testing.T) {
	if !CheckPassword(fixturePassword, fixtureHash) {
		t.Fatal("legacy scrypt hash rejected")
	}
	for _, h := range []string{"", "!", "AA==", fixtureHash + "a"} {
		if CheckPassword(fixturePassword, h) {
			t.Fatal("malformed hash accepted")
		}
	}
	if CheckPassword("wrong", fixtureHash) {
		t.Fatal("wrong password accepted")
	}
	h1, err := HashPassword(fixturePassword)
	if err != nil {
		t.Fatal(err)
	}
	h2, err := HashPassword(fixturePassword)
	if err != nil {
		t.Fatal(err)
	}
	if h1 == h2 || len(h1) != 64 || !CheckPassword(fixturePassword, h1) {
		t.Fatal("invalid randomized hash")
	}
	raw, _ := base64.StdEncoding.DecodeString(h1)
	if len(raw) != 48 {
		t.Fatal("unexpected hash format")
	}
}
func TestLegacySessionCSRF(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	s, err := NewSessions(key)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct{ sid, role, csrf string }{
		{"1700000000-0123456789abcdef0123456789abcdef-admin.61d8ba58ffd0ce06e2353e08571f9d296b04f1fc48da125bfd138eebfdf89099", RoleAdmin, "27b2a5d810fcb576ad586fddf77e3f26d9002f115f504554bfbc7d30ab535f8c"},
		{"1700000000-0123456789abcdef0123456789abcdef-observer.c9e0795a230e49eee9d2580618179435bdbbc507f7f6eef61a6d65b658c438e8", RoleObserver, "72979307fb315cc48c77a912e3bbe5d1d1476ab2c223882cabcc47412b6db77c"},
		{"1700000000-0123456789abcdef0123456789abcdef.16b6b5d1faaaace1c6b0ddfee54e7ed8d2f912c4e40c81b59c31286cd33e2f5b", RoleAdmin, "511c5a03216923101de0c2ed76521d0877cf3c2c521c4e62655631b48ccd8bdd"},
	}
	for _, c := range cases {
		if role, ok := s.Verify(c.sid, fixtureTime); !ok || role != c.role {
			t.Fatal("legacy signed session rejected")
		}
		if s.CSRF(c.sid) != c.csrf || !s.ValidateCSRF(c.sid, c.csrf) {
			t.Fatal("legacy CSRF mismatch")
		}
		for _, now := range []time.Time{fixtureTime.Add(-time.Second), fixtureTime.Add(SessionTTL)} {
			if _, ok := s.Verify(c.sid, now); ok {
				t.Fatal("future or expired session accepted")
			}
		}
		if _, ok := s.Verify(c.sid+"0", fixtureTime); ok {
			t.Fatal("tampered session accepted")
		}
	}
	if s.ValidateCSRF("", "") {
		t.Fatal("empty CSRF accepted")
	}
	if s.ValidateCSRF(cases[0].sid, cases[1].csrf) {
		t.Fatal("cross-session CSRF accepted")
	}
	sid, err := s.Issue(RoleObserver, fixtureTime)
	if err != nil {
		t.Fatal(err)
	}
	if role, ok := s.Verify(sid, fixtureTime.Add(SessionTTL-time.Second)); !ok || role != RoleObserver {
		t.Fatal("new session rejected")
	}
	if _, err := s.Issue("root", fixtureTime); err == nil {
		t.Fatal("invalid role")
	}
	c := Cookie("/panel", sid, 86400, true)
	if !c.Secure || !c.HttpOnly || c.Path != "/panel" || !strings.Contains(c.String(), "SameSite=Lax") {
		t.Fatalf("bad cookie: %s", c)
	}
	if !strings.Contains(Cookie("/panel", "", 0, true).String(), "Max-Age=0") {
		t.Fatal("cookie not cleared")
	}
	if err := s.Rotate(filepath.Join(t.TempDir(), "session.key")); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Verify(sid, fixtureTime); ok {
		t.Fatal("rotation did not invalidate")
	}
}
func TestProxyAndObserver(t *testing.T) {
	r := httptest.NewRequest("GET", "http://localhost/panel", nil)
	r.RemoteAddr = "127.0.0.1:8080"
	r.Header.Set("X-Forwarded-For", "192.0.2.1, 2001:db8::1")
	r.Header.Set("X-Forwarded-Proto", "HTTPS")
	if ClientID(r, true) != "2001:db8::1" || ClientID(r, false) != "127.0.0.1" {
		t.Fatal("trusted proxy extraction mismatch")
	}
	if !SecureRequest(r, true) || SecureRequest(r, false) {
		t.Fatal("untrusted HTTPS accepted")
	}
	for _, p := range []string{"/", "/dashboard", "/dashboard-data", "/clients-state", "/users", "/nodes", "/nodes-state", "/cascade", "/cascade-state", "/routing", "/updates", "/restart-status", "/logout"} {
		if !ObserverCanGet(p) {
			t.Fatal("observer page missing", p)
		}
	}
	for _, p := range []string{"/settings", "/users/delete", "/diagnostics", "/api-keys-create", "/export", "/logout/"} {
		if ObserverCanGet(p) || ObserverCanPost(p) {
			t.Fatal("unexpected observer permission", p)
		}
	}
	if !ObserverCanPost("/logout") || ObserverCanPost("/users") {
		t.Fatal("observer POST protection")
	}
}
func TestTOTPCompatibility(t *testing.T) {
	// RFC 6238 SHA1 vector truncated to the legacy 6 digits.
	expected := map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"}
	for ts, code := range expected {
		got, err := TOTPAt(fixtureSecret, time.Unix(ts, 0))
		if err != nil || got != code {
			t.Fatalf("RFC vector %d: %s (%v)", ts, got, err)
		}
	}
	now := fixtureTime
	code, _ := TOTPAt(fixtureSecret, now.Add(-TOTPPeriod))
	counter, ok := VerifyTOTPCounter(fixtureSecret, code, now, 1)
	if !ok || counter != now.Add(-TOTPPeriod).Unix()/30 {
		t.Fatal("skew not accepted")
	}
	if VerifyTOTP("bad!!", code, now, 1) || VerifyTOTP(fixtureSecret, "abc123", now, 1) {
		t.Fatal("invalid TOTP accepted")
	}
	secret, err := GenerateTOTPSecret()
	if err != nil || len(secret) != 32 {
		t.Fatal("invalid new secret")
	}
	if uri := ProvisioningURI(fixtureSecret, "Иван", "Onyx Panel"); !strings.HasPrefix(uri, "otpauth://totp/Onyx%20Panel:%D0%98%D0%B2%D0%B0%D0%BD?secret=") || !strings.HasSuffix(uri, "&issuer=Onyx+Panel&algorithm=SHA1&digits=6&period=30") {
		t.Fatal(uri)
	}
}
func TestJournalAndLoginReplay(t *testing.T) {
	state := sampleState()
	resp, err := Login(state, "admin", fixturePassword, "", "192.0.2.1", "fixture UA", fixtureTime)
	if err != nil || !resp.OK || resp.Role != RoleAdmin || !resp.NewDevice {
		t.Fatal(resp, err)
	}
	resp, err = Login(state, "observer", fixturePassword, "", "192.0.2.1", "fixture UA", fixtureTime)
	if err != nil || !resp.OK || resp.Role != RoleObserver || resp.NewDevice {
		t.Fatal(resp, err)
	}
	resp, err = Login(state, "admin", "wrong", "", "192.0.2.1", "fixture UA", fixtureTime)
	if err != nil || resp.OK || resp.Status != 401 || resp.Field != "password" {
		t.Fatal(resp, err)
	}
	off := false
	on := true
	if len(LastLogins(state, 100, &off)) != 1 || len(LastLogins(state, 100, &on)) != 2 {
		t.Fatal("journal filter")
	}
	state["totp"] = map[string]any{"secret": fixtureSecret, "enabled": true}
	code, _ := TOTPAt(fixtureSecret, fixtureTime)
	resp, _ = Login(state, "admin", fixturePassword, code, "192.0.2.1", "fixture UA", fixtureTime)
	if !resp.OK {
		t.Fatal(resp)
	}
	// Existing state must survive a serialize/reload and disallow replay,
	// across roles as both accounts use the same enrolled factor.
	b, _ := json.Marshal(state)
	var restored map[string]any
	if err := json.Unmarshal(b, &restored); err != nil {
		t.Fatal(err)
	}
	resp, _ = Login(restored, "observer", fixturePassword, code, "192.0.2.1", "fixture UA", fixtureTime)
	if resp.OK || resp.Field != "code" || resp.Status != 401 {
		t.Fatal("TOTP replay accepted", resp)
	}
	if _, _, err := SetupTOTP(restored, code, fixtureTime); err == nil {
		t.Fatal("replayed TOTP accepted to reset factor")
	}
	code2, _ := TOTPAt(fixtureSecret, fixtureTime.Add(TOTPPeriod))
	if _, _, err := SetupTOTP(restored, code2, fixtureTime.Add(TOTPPeriod)); err != nil {
		t.Fatal(err)
	}
	restored["totp"] = map[string]any{"enabled": true, "secret": ""}
	resp, _ = Login(restored, "admin", fixturePassword, "", "192.0.2.1", "fixture UA", fixtureTime)
	if resp.OK {
		t.Fatal("damaged enabled TOTP bypassed")
	}
	for i := 0; i < 120; i++ {
		RecordLogin(state, "a", "x", "ip", fmt.Sprint(i), true, fixtureTime)
	}
	if len(listOf(state["logins"])) != MaxLogins || len(listOf(state["seen_devices"])) != MaxDevices {
		t.Fatal("journal cap")
	}
	for i := 0; i < 520; i++ {
		RecordAudit(state, "fixture", "target", "details", "admin", fixtureTime)
	}
	if len(AuditEntries(state, 1000, "")) != MaxAudit {
		t.Fatal("audit cap")
	}
	if _, ok := state["unknown"]; !ok {
		t.Fatal("other state discarded")
	}
}
func TestKeysAndValidation(t *testing.T) {
	state := sampleState()
	token, err := AddAPIKey(state, "CI", fixtureTime)
	if err != nil || len(token) != 44 || !strings.HasPrefix(token, "onx_") {
		t.Fatal(err)
	}
	if !AuthenticateAPIKey(state, "Bearer "+token, fixtureTime.Add(time.Second)) || AuthenticateAPIKey(state, "Basic "+token, fixtureTime) {
		t.Fatal("bearer validation")
	}
	b, _ := json.Marshal(state)
	if bytes.Contains(b, []byte(token)) {
		t.Fatal("plaintext key persisted")
	}
	pub := PublicKeys(state["api_keys"])
	if len(pub) != 1 || pub[0]["last_used"] != fixtureTime.Unix()+1 {
		t.Fatal("last_used")
	}
	if _, ok := pub[0]["hash"]; ok {
		t.Fatal("hash disclosed")
	}
	DeleteAPIKey(state, stringOf(pub[0]["id"]), fixtureTime)
	if AuthenticateAPIKey(state, "Bearer "+token, fixtureTime) {
		t.Fatal("deleted key accepted")
	}
	for i := 0; i < MaxKeys; i++ {
		if _, err := AddAPIKey(state, fmt.Sprint(i), fixtureTime); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := AddAPIKey(state, "too many", fixtureTime); err == nil {
		t.Fatal("limit not enforced")
	}
	n, p, d, err := CheckCreate(map[string]any{"name": " Иван ", "protocol": " VLESS ", "devices": float64(3)})
	if err != nil || n != "Иван" || p != "vless" || d != 3 {
		t.Fatal(n, p, d, err)
	}
	if _, _, _, err := CheckCreate(map[string]any{"name": "X", "protocol": "awg31", "devices": 9}); err == nil {
		t.Fatal("devices limit")
	}
	if days, err := CheckRenew(map[string]any{"days": json.Number("3650")}); err != nil || days != 3650 {
		t.Fatal(days, err)
	}
	if _, err := NormalizeUID("абв-123"); err != nil {
		t.Fatal(err)
	}
	for _, uid := range []string{"", "../evil", "a_", "foo/1"} {
		if _, err := NormalizeUID(uid); err == nil {
			t.Fatal("bad uid", uid)
		}
	}
}
func TestNodeBearer(t *testing.T) {
	path := filepath.Join(t.TempDir(), "api.key")
	key, err := EnsureNodeAPIKey(path)
	if err != nil || len(key) != 43 {
		t.Fatal(err)
	}
	key2, err := EnsureNodeAPIKey(path)
	if err != nil || key2 != key {
		t.Fatal("node key changed")
	}
	token, err := MakeConnectionToken("NODE.example.com", key)
	if err != nil {
		t.Fatal(err)
	}
	v, err := ParseConnectionToken(token)
	if err != nil || v.Token != key || v.URL != "https://node.example.com" {
		t.Fatal(v, err)
	}
	if !NodeBearerValid("Bearer "+key, key) || !NodeBearerValid("Bearer "+token, key) || NodeBearerValid("Bearer wrong", key) {
		t.Fatal("node bearer")
	}
	for _, url := range []string{"http://example.com", "https://127.0.0.1", "https://localhost", "https://a.example.com:8443", "https://a.example.com/path", "https://u@a.example.com", "https://a.example.com?key=x"} {
		if _, err := NormalizeNodeURL(url); err == nil {
			t.Fatal("invalid URL accepted", url)
		}
	}
}
func TestPrivateFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session.key")
	key, err := LoadOrCreateSessionKey(path)
	if err != nil || len(key) != 32 {
		t.Fatal(err)
	}
	st, _ := os.Stat(path)
	if st.Mode().Perm() != 0600 {
		t.Fatal("unsafe key mode")
	}
	k2, err := LoadOrCreateSessionKey(path)
	if err != nil || !bytes.Equal(key, k2) {
		t.Fatal("legacy key replaced")
	}
	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte("short"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateSessionKey(bad); err == nil {
		t.Fatal("bad key silently accepted")
	}
	if err := os.Symlink(path, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateSessionKey(filepath.Join(dir, "link")); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestRateLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "login-bans.json")
	l, err := NewLoginLimiter(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < LoginLimit; i++ {
		finish, ok := l.Begin("fixture", fixtureTime)
		if !ok {
			t.Fatal("early denial")
		}
		if err := finish(LoginFailed, fixtureTime); err != nil {
			t.Fatal(err)
		}
	}
	if !l.Blocked("fixture", fixtureTime.Add(12*time.Minute)) {
		t.Fatal("persistent ban missing")
	}
	restarted, err := NewLoginLimiter(path)
	if err != nil || !restarted.Blocked("fixture", fixtureTime.Add(12*time.Minute)) {
		t.Fatal("ban lost on restart", err)
	}
	if restarted.Blocked("fixture", fixtureTime.Add(LoginBanTime+time.Second)) {
		t.Fatal("ban not expired")
	}
	fresh, _ := NewLoginLimiter("")
	var wg sync.WaitGroup
	finishes := make(chan func(LoginOutcome, time.Time) error, 30)
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if f, ok := fresh.Begin("parallel", fixtureTime); ok {
				finishes <- f
			}
		}()
	}
	wg.Wait()
	close(finishes)
	if len(finishes) != LoginLimit {
		t.Fatal("parallel cap", len(finishes))
	}
	for finish := range finishes {
		if err := finish(LoginAborted, fixtureTime); err != nil {
			t.Fatal(err)
		}
		_ = finish(LoginFailed, fixtureTime)
	}
	if fresh.Blocked("parallel", fixtureTime) {
		t.Fatal("aborted requests leaked reservations")
	}
	var sub SubscriptionLimiter
	for i := 0; i < SubscriptionLimit; i++ {
		if !sub.Allow("ip", fixtureTime) {
			t.Fatal("early subscription denial")
		}
	}
	if sub.Allow("ip", fixtureTime) || !sub.Allow("ip", fixtureTime.Add(61*time.Second)) {
		t.Fatal("subscription limiter")
	}
}
