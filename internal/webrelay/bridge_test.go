package webrelay

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/landing"
)

func TestBridgeCapabilityVectors(t *testing.T) {
	for _, tc := range []struct{ s, w string }{{"000102030405060708090a0b0c0d0e0f", "MHLEY5PmW1GWqJkSrlmJpvJUiLhBH_QKy6yKg8a0JPk"}, {"dd000102030405060708090a0b0c0d0e0f", "IpJrt3e7sKtzPyoXy6w-Zj6GGEvsvclN66JzQEfPYLA"}} {
		raw, _ := hex.DecodeString(tc.s)
		if got := BridgeCapability("proxy.example.com", raw); got != tc.w {
			t.Fatal("vector mismatch")
		}
	}
	for _, host := range []string{"Proxy.example.com", "proxy.example.com:443", "proxy.example.com/", "foo.1", "127.1", "127.0.0.1", "a..x", "localhost", "proxy.example.com\n", "proxy.example.com."} {
		if BridgeCapability(host, make([]byte, 16)) != "" {
			t.Errorf("host accepted %q", host)
		}
	}
}

func TestBridgeHeaderSeparation(t *testing.T) {
	token := strings.Repeat("A", 43)
	seen := map[string]bool{}
	for _, mode := range []string{"https", "https-lanes", "websocket", "websocket-lanes"} {
		w := httptest.NewRecorder()
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		if e := ServeBridgePage(w, "proxy.example.com", mode, token); e != nil {
			t.Fatal(e)
		}
		h := w.Result().Header
		if h.Get("Content-Security-Policy") == landing.PublicCSP || !strings.Contains(h.Get("Content-Security-Policy"), "sandbox allow-same-origin allow-scripts") || !strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors http://127.0.0.1:*") || h.Get("X-Frame-Options") != "" || h.Get("Cross-Origin-Opener-Policy") != "" || h.Get("Cache-Control") != "no-store" || h.Get("Referrer-Policy") != "no-referrer" {
			t.Fatal("bridge header policy")
		}
		nonce := regexp.MustCompile("script-src 'nonce-([^']+)'").FindStringSubmatch(h.Get("Content-Security-Policy"))
		if len(nonce) != 2 || seen[nonce[1]] || !strings.Contains(w.Body.String(), "<script nonce=\""+nonce[1]+"\">") {
			t.Fatal("nonce mismatch")
		}
		seen[nonce[1]] = true
		if strings.Count(w.Body.String(), "<script") != 1 || strings.Count(w.Body.String(), "</script>") != 1 || !strings.Contains(w.Body.String(), "mode=\""+mode+"\"") {
			t.Fatal("bridge content")
		}
	}
	for _, bad := range []struct{ host, mode, token string }{
		{"proxy.example.com<script>", "https", token},
		{"proxy.example.com", "bad", token},
		{"proxy.example.com", "https", strings.Repeat("A", 42) + "B"},
	} {
		w := httptest.NewRecorder()
		if ServeBridgePage(w, bad.host, bad.mode, bad.token) == nil || w.Body.Len() != 0 {
			t.Fatal("unsafe input accepted")
		}
	}
}

func TestBridgePublicSite(t *testing.T) {
	root := t.TempDir()
	if e := os.WriteFile(filepath.Join(root, "index.html"), []byte("ordinary"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(root, "app.js"), []byte("ok"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(root, "nested"), 0700); e != nil {
		t.Fatal(e)
	}
	other := t.TempDir()
	outside := filepath.Join(other, "private")
	if e := os.WriteFile(outside, []byte("private"), 0600); e != nil {
		t.Fatal(e)
	}
	for name, data := range map[string]string{"about.html": "About", "favicon.svg": "<svg/>", "404.html": "Missing"} {
		if e := os.WriteFile(filepath.Join(root, name), []byte(data), 0600); e != nil {
			t.Fatal(e)
		}
	}
	h, e := NewPublicSiteHandler(root)
	if e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(outside, filepath.Join(root, "escape")); e != nil {
		t.Fatal(e)
	}
	if _, e := NewPublicSiteHandler(root); e == nil {
		t.Fatal("unsafe startup admitted")
	}

	for _, tc := range []struct {
		method, path string
		status       int
		body         string
	}{
		{"GET", "/", 200, "ordinary"},
		{"GET", "/?bridge=random", 200, "ordinary"},
		{"GET", "/app.js", 200, "ok"},
		{"GET", "/about", 200, "About"}, {"GET", "/favicon.ico", 200, "<svg/>"},
		{"HEAD", "/", 200, ""},
		{"POST", "/", 404, ""},
		{"GET", "/nested", 404, ""},
		{"GET", "/escape", 404, ""},
		{"GET", "/%2e%2e/private", 404, ""},
		{"GET", "/metrics", 404, ""},
		{"GET", "/healthz", 404, ""},
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.status || (tc.status == 200 && w.Body.String() != tc.body) || (tc.status == 404 && w.Body.String() != "Missing") || strings.Contains(w.Body.String(), "private") || w.Header().Get("Content-Security-Policy") != landing.PublicCSP || w.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatalf("public request mismatch: %s %s => %d", tc.method, tc.path, w.Code)
		}
	}
}

func TestBridgePublicUpstream(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		if r.Host != "ordinary.example.test" || r.URL.RawQuery != "x=%zz" || r.Header.Get("Authorization") != "Bearer ordinary" || string(b) != "payload" {
			t.Error("ordinary request changed")
		}
		w.Header().Set("Content-Security-Policy", "default-src *")
		w.Write([]byte("ordinary upstream"))
	}))
	defer server.Close()
	handler := PublicUpstreamHandler(server.URL)
	w := httptest.NewRecorder()
	r := httptest.NewRequest("POST", "/some?x=%zz", strings.NewReader("payload"))
	r.Header.Set("Authorization", "Bearer ordinary")
	r.Host = "ordinary.example.test"
	handler.ServeHTTP(w, r)
	if calls.Load() != 1 || w.Code != 200 || w.Body.String() != "ordinary upstream" || w.Header().Get("Content-Security-Policy") != "default-src *" {
		t.Fatal("upstream fallback")
	}
	for _, path := range []string{"/metrics", "/admin/healthz"} {
		w = httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 404 || calls.Load() != 1 {
			t.Fatal("private path forwarded")
		}
	}
	for _, up := range []string{"http://example.org:9000", "http://127.0.0.1:8081", "http://127.0.0.1:8080", "http://127.0.0.1:1234/a", "http://127.0.0.1:1234?x=y", "https://127.0.0.1:1234"} {
		w = httptest.NewRecorder()
		PublicUpstreamHandler(up).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		if w.Code != 404 {
			t.Error("upstream validation")
		}
	}
}

func TestBridgePublicAtomicRefresh(t *testing.T) {
	root := t.TempDir()
	publish := func(v string) {
		t.Helper()
		temp := filepath.Join(root, "staged")
		if e := os.WriteFile(temp, []byte(v), 0600); e != nil {
			t.Fatal(e)
		}
		if e := os.Rename(temp, filepath.Join(root, "index.html")); e != nil {
			t.Fatal(e)
		}
	}
	publish("old")
	h, e := NewPublicSiteHandler(root)
	if e != nil {
		t.Fatal(e)
	}
	check := func(expected string) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		if w.Code != 200 || w.Body.String() != expected {
			t.Fatalf("generation not verified: status %d", w.Code)
		}
	}
	check("old")
	publish("new")
	check("new")
	// An internal symlink is just as inadmissible as an escape. New data
	// must not replace the proven snapshot if any file in the tree is unsafe.
	if e := os.Symlink("index.html", filepath.Join(root, "bad")); e != nil {
		t.Fatal(e)
	}
	publish("invalid")
	check("new")
	if e := os.Remove(filepath.Join(root, "bad")); e != nil {
		t.Fatal(e)
	}
	publish("recovered")
	check("recovered")
	// Standard conditional/range support still works using immutable bytes.
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Range", "bytes=0-2")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 206 || w.Body.String() != "rec" {
		t.Fatal("range mismatch")
	}
}

// Optional local browser validation with network intercepted. Real Telegram
// platform adapters are separate external qualification, not this mock.
func TestBridgeChromiumOptIn(t *testing.T) {
	if os.Getenv("ONYX_BRIDGE_BROWSER_TEST") != "1" {
		t.Skip("explicit Chromium fixture opt-in")
	}
	type fixture struct {
		HTML    string            `json:"html"`
		Headers map[string]string `json:"headers"`
	}
	docs := map[string]fixture{}
	for _, mode := range []string{"https", "https-lanes"} {
		w := httptest.NewRecorder()
		if e := ServeBridgePage(w, "proxy.example.com", mode, strings.Repeat("A", 43)); e != nil {
			t.Fatal(e)
		}
		headers := map[string]string{}
		for k, v := range w.Result().Header {
			headers[k] = strings.Join(v, ",")
		}
		docs[mode] = fixture{w.Body.String(), headers}
	}
	b, e := json.Marshal(docs)
	if e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(t.TempDir(), "pages.json")
	if e = os.WriteFile(p, b, 0600); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	script := "bridge_assets/carrier.browser.cjs"
	// Named-file go test runs from repository root; package test from package dir.
	if _, e = os.Stat(script); e != nil {
		script = "internal/webrelay/bridge_assets/carrier.browser.cjs"
	}
	cmd := exec.CommandContext(ctx, "node", script, p)
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("Chromium fixture failed: %v\n%s", e, out)
	} else {
		t.Logf("%s", out)
	}
}

func TestBridgePublicUpstreamStreams(t *testing.T) {
	finish := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/events":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: first\n\n")
			w.(http.Flusher).Flush()
			<-finish
			fmt.Fprint(w, "data: second\n\n")
		case "/socket":
			c, rw, e := w.(http.Hijacker).Hijack()
			if e != nil {
				return
			}
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			fmt.Fprint(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			rw.Flush()
			// Raw tunnel fixture proves opaque full-duplex forwarding; browser
			// handshake/parser belongs to the ordinary application itself.
			b := make([]byte, 4)
			if _, e = io.ReadFull(rw, b); e == nil {
				_, _ = rw.Write(b)
				_ = rw.Flush()
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	proxy := httptest.NewServer(PublicUpstreamHandler(upstream.URL))
	defer proxy.Close()
	client := &http.Client{Timeout: 2 * time.Second}
	response, e := client.Get(proxy.URL + "/events")
	if e != nil {
		close(finish)
		t.Fatal(e)
	}
	scanner := bufio.NewReader(response.Body)
	line, e := scanner.ReadString('\n')
	close(finish)
	if e != nil || line != "data: first\n" {
		response.Body.Close()
		t.Fatal("SSE did not stream")
	}
	remaining, e := io.ReadAll(scanner)
	response.Body.Close()
	if e != nil || !strings.Contains(string(remaining), "data: second") {
		t.Fatal("SSE second event")
	}
	u, _ := url.Parse(proxy.URL)
	conn, e := net.DialTimeout("tcp", u.Host, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprintf(conn, "GET /socket HTTP/1.1\r\nHost: ordinary.example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	reader := bufio.NewReader(conn)
	upgrade, e := http.ReadResponse(reader, nil)
	if e != nil || upgrade.StatusCode != 101 {
		t.Fatal("ordinary app WS upgrade not preserved")
	}
	if _, e = conn.Write([]byte("ping")); e != nil {
		t.Fatal(e)
	}
	msg := make([]byte, 4)
	if _, e = io.ReadFull(reader, msg); e != nil || string(msg) != "ping" {
		t.Fatal("ordinary app tunnel did not echo")
	}
}
