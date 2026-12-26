// SPDX-License-Identifier: MIT
package webrelay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRelayTokenPersistenceAndMetadata(t *testing.T) {
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "key")
	key, e := loadOrCreateTokenKey(path)
	if e != nil {
		t.Fatal(e)
	}
	again, e := loadOrCreateTokenKey(path)
	if e != nil || !hmac.Equal(key[:], again[:]) {
		t.Fatal("key not persistent", e)
	}
	s, e := newTokenSigner(key)
	if e != nil {
		t.Fatal(e)
	}
	other, e := newTokenSigner(again)
	if e != nil {
		t.Fatal(e)
	}
	for _, kind := range []byte{1, 2} {
		tok, e := s.mint(kind)
		if e != nil || len(tok) != 43 || other.kind(tok, true) != kind {
			t.Fatal("invalid signed token", e)
		}
		for _, v := range []string{tok + "=", tok[:20] + "!" + tok[21:], tok[:42] + "?"} {
			if s.kind(v, false) != 0 {
				t.Fatal("malformed token accepted")
			}
		}
		h := &RelayHandler{signer: s, caps: map[string]Profile{}}
		for _, v := range []string{tok, "pre-" + tok + "-post"} {
			if !h.authInText(v) {
				t.Fatal("authentic token not recognized")
			}
		}
		if h.authInText(strings.Repeat("a", 43)) {
			t.Fatal("random token authenticated")
		}
		r := httptest.NewRequest("GET", "http://example.test/", nil)
		r.Header.Add("X-Attempt", tok)
		if !h.hasSecretMetadata(r) {
			t.Fatal("authentic header token missed")
		}
	}
	if e = os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = loadOrCreateTokenKey(path); e == nil {
		t.Fatal("open token key accepted")
	}
}
func TestRelayTokenRejectSymlinkAndBadState(t *testing.T) {
	dir := t.TempDir()
	_ = os.Chmod(dir, 0700)
	target := filepath.Join(dir, "target")
	if e := os.WriteFile(target, bytes.Repeat([]byte{1}, 32), 0600); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "key")
	if e := os.Symlink(target, path); e != nil {
		t.Fatal(e)
	}
	if _, e := loadOrCreateTokenKey(path); e == nil {
		t.Fatal("symlink accepted")
	}
	if _, e := loadOrCreateTokenKey(""); e == nil {
		t.Fatal("missing path accepted")
	}
	_ = os.Remove(path)
	if e := os.WriteFile(path, make([]byte, 32), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := loadOrCreateTokenKey(path); e == nil {
		t.Fatal("zero key accepted")
	}
}
func TestRelayCanonicalHeaders(t *testing.T) {
	for _, v := range []string{"01", "+1", "-1", "1 ", " 1", "1,2", "1000000000000000000000", ""} {
		if _, ok := canonicalNumber(v, 64, false); ok {
			t.Fatalf("noncanonical %q", v)
		}
	}
	if n, ok := canonicalNumber("16777215", 24, false); !ok || n != 16777215 {
		t.Fatal("valid max")
	}
	if _, ok := canonicalNumber("16777216", 24, false); ok {
		t.Fatal("overflow accepted")
	}
	for _, v := range []string{"tproxy-lane-v1.foo.0", "tproxy-lane-v1.foo.01", "tproxy-v1.foo.1", "tproxy-lane-v1.foo.16777216"} {
		if _, _, ok := websocketProtocol(v); ok {
			t.Fatal("bad subprotocol", v)
		}
	}
	if tok, lane, ok := websocketProtocol("tproxy-lane-v1.foo.7"); !ok || tok != "foo" || lane != 7 {
		t.Fatal("valid lane")
	}
}
func maskedWS(op byte, fin bool, payload []byte) []byte {
	a := op
	if fin {
		a |= 128
	}
	out := []byte{a}
	n := len(payload)
	if n < 126 {
		out = append(out, 128|byte(n))
	} else if n <= 65535 {
		out = append(out, 128|126, byte(n>>8), byte(n))
	} else {
		var x [8]byte
		binary.BigEndian.PutUint64(x[:], uint64(n))
		out = append(append(out, 255), x[:]...)
	}
	mask := []byte{2, 5, 7, 9}
	out = append(out, mask...)
	for i, v := range payload {
		out = append(out, v^mask[i&3])
	}
	return out
}
func TestRelayWSMaskAndLengths(t *testing.T) {
	for _, n := range []int{1, 125, 126, 65535, 65536} {
		p := bytes.Repeat([]byte{42}, n)
		ws := wsCarrier{maxBody: 2 << 20, r: bufio.NewReader(bytes.NewReader(maskedWS(2, true, p)))}
		op, fin, b, e := ws.readFrame()
		if e != nil || op != 2 || !fin || !bytes.Equal(b, p) {
			t.Fatalf("masked frame %d: %v", n, e)
		}
	}
	for _, p := range [][]byte{{0x82, 1, 1}, {0xC2, 128, 0, 0, 0, 0}, {0x82, 254, 0, 1}, {0x82, 255, 0, 0, 0, 0, 0, 0, 0, 1}, {0x09, 128}, {0x89, 254, 0, 126}} {
		ws := wsCarrier{maxBody: 1 << 20, r: bufio.NewReader(bytes.NewReader(p))}
		if _, _, _, e := ws.readFrame(); e == nil {
			t.Fatalf("invalid frame accepted %x", p)
		}
	}
}
func TestRelayWSWriterUnmasked(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ws := wsCarrier{maxBody: 1 << 20, c: a, w: bufio.NewWriter(a)}
	done := make(chan error, 1)
	go func() { done <- ws.send(2, []byte{1, 2, 3}) }()
	_ = b.SetReadDeadline(time.Now().Add(time.Second))
	raw := make([]byte, 5)
	if _, e := io.ReadFull(b, raw); e != nil || !bytes.Equal(raw, []byte{0x82, 3, 1, 2, 3}) {
		t.Fatal("bad server frame", e, raw)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
}
func TestRelayRateBound(t *testing.T) {
	var b rateBucket
	now := time.Now()
	for i := 0; i < 3; i++ {
		if !b.allow(now, 60, 3) {
			t.Fatal("initial burst")
		}
	}
	if b.allow(now, 60, 3) {
		t.Fatal("burst overflow")
	}
	if !b.allow(now.Add(time.Second), 60, 3) || b.allow(now.Add(time.Second), 60, 3) {
		t.Fatal("refill wrong")
	}
}
func TestRelayReadBodyLimits(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://proxy.test/api", strings.NewReader("abcd"))
	if _, e := readBody(httptest.NewRecorder(), req, 3); e == nil {
		t.Fatal("declared oversize accepted")
	}
	req = httptest.NewRequest(http.MethodPost, "http://proxy.test/api", strings.NewReader("abcd"))
	req.ContentLength = -1
	if _, e := readBody(httptest.NewRecorder(), req, 3); e == nil {
		t.Fatal("streamed oversize accepted")
	}
}

func transportFixture(t *testing.T, mode string) (*RelayHandler, *Config) {
	t.Helper()
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	site := filepath.Join(dir, "site")
	if e := os.Mkdir(state, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(site, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(site, "index.html"), []byte("ordinary public site"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(site, "404.html"), []byte("operator custom missing"), 0600); e != nil {
		t.Fatal(e)
	}
	ln, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, e := ln.Accept()
			if e != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	cfg := &Config{PublicHostname: "proxy.example.com", PublicDir: site, TokenKeyFile: "", Limits: defaultRelayLimits(), Timeouts: RelayTimeouts{ReconnectGrace: time.Minute, LongPoll: 80 * time.Millisecond, BackendDial: time.Second}, Profiles: []Profile{{Name: "test", SecretBytes: []byte("0123456789abcdef"), Backend: ln.Addr().String(), CarrierMode: mode}}}
	h, e := NewHandler(cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(h.Close)
	return h, cfg
}
func transportCall(h *RelayHandler, method, path, token string, body []byte, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://proxy.example.com"+path, bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}
func transportOpen(t *testing.T, h *RelayHandler, cfg *Config) (string, string) {
	t.Helper()
	cap := BridgeCapability(cfg.PublicHostname, cfg.Profiles[0].SecretBytes)
	w := transportCall(h, "GET", "/?bridge="+cap, "", nil, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "bootstrap=") {
		t.Fatalf("bridge status %d", w.Code)
	}
	h.mu.Lock()
	var boot string
	for v := range h.boot {
		boot = v
	}
	h.mu.Unlock()
	if boot == "" || !strings.Contains(w.Body.String(), boot) {
		t.Fatal("bootstrap not issued")
	}
	w = transportCall(h, "POST", "/api/v1/session", boot, helloFrame, nil)
	if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), welcomeFrame) {
		t.Fatalf("create status %d", w.Code)
	}
	tok := w.Header().Get("X-Session-Token")
	if len(tok) != 43 || w.Header().Get("X-Carrier-Mode") != cfg.Profiles[0].CarrierMode {
		t.Fatal("wrong negotiated response")
	}
	retry := transportCall(h, "POST", "/api/v1/session", boot, helloFrame, nil)
	if retry.Code != 200 || retry.Header().Get("X-Session-Token") != tok {
		t.Fatal("creation was not idempotent")
	}
	return boot, tok
}
func TestRelayHTTPTransportEchoReplayAndStale(t *testing.T) {
	for _, mode := range []string{"https", "https-lanes"} {
		t.Run(mode, func(t *testing.T) {
			h, cfg := transportFixture(t, mode)
			boot, tok := transportOpen(t, h, cfg)
			cap := BridgeCapability(cfg.PublicHostname, cfg.Profiles[0].SecretBytes)
			// Authenticated but noncanonical query or wrong authority never reaches public site.
			for _, path := range []string{"/?x=" + tok, "/other?bridge=" + cap} {
				w := transportCall(h, "GET", path, "", nil, nil)
				if w.Code != 404 || w.Body.String() != "operator custom missing" {
					t.Fatal("auth metadata escaped")
				}
			}
			wrong := transportCall(h, "GET", "/", strings.Repeat("a", 43), nil, nil)
			if wrong.Code != 200 || wrong.Body.String() != "ordinary public site" {
				t.Fatal("random bearer did not use public site")
			}
			headers := map[string]string{"X-Up-Seq": "1"}
			downHeaders := map[string]string{"X-Down-Cursor": "0"}
			if mode == "https-lanes" {
				headers["X-Lane-ID"] = "1"
				downHeaders["X-Lane-ID"] = "1"
			}
			body := append(encodedRelayFrame(1, 1, nil), encodedRelayFrame(2, 1, []byte("abc"))...)
			w := transportCall(h, "POST", "/api/v1/up", tok, body, headers)
			if w.Code != 204 || w.Header().Get("X-Up-Ack") != "1" {
				t.Fatalf("up status %d", w.Code)
			}
			w = transportCall(h, "POST", "/api/v1/up", tok, body, headers)
			if w.Code != 204 {
				t.Fatal("exact duplicate not acknowledged")
			}
			var got []byte
			credit := uint64(0)
			cursor := "0"
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) && (len(got) < 3 || credit < 3) {
				downHeaders["X-Down-Cursor"] = cursor
				w = transportCall(h, "POST", "/api/v1/down", tok, nil, downHeaders)
				if w.Code == 204 {
					continue
				}
				if w.Code != 200 {
					t.Fatalf("down status %d", w.Code)
				}
				replay := transportCall(h, "POST", "/api/v1/down", tok, nil, downHeaders)
				if replay.Code != 200 || !bytes.Equal(w.Body.Bytes(), replay.Body.Bytes()) || replay.Header().Get("X-Down-Cursor") != w.Header().Get("X-Down-Cursor") {
					t.Fatal("lost replay bytes")
				}
				cursor = w.Header().Get("X-Down-Cursor")
				raw := w.Body.Bytes()
				for len(raw) >= 8 {
					n := int(binary.BigEndian.Uint32(raw[4:8]))
					if n > len(raw)-8 {
						t.Fatal("invalid output frame")
					}
					switch raw[0] {
					case 2:
						got = append(got, raw[8:8+n]...)
					case 4:
						if n != 4 {
							t.Fatal("malformed WINDOW")
						}
						credit += uint64(binary.BigEndian.Uint32(raw[8:12]))
					default:
						t.Fatalf("unexpected relay frame %d", raw[0])
					}
					raw = raw[8+n:]
				}
				if len(raw) != 0 {
					t.Fatal("partial output frame")
				}
			}
			if string(got) != "abc" || credit != 3 {
				t.Fatalf("relay transfer mismatch payload %q credit %d", got, credit)
			}
			st := h.Stats()
			if st.BackendRxBytes != 3 || st.BackendTxBytes != 3 {
				t.Fatal("missing actual byte metrics", st)
			}
			w = transportCall(h, "POST", "/api/v1/up", tok, body, map[string]string{"X-Up-Seq": "2", "Cookie": "x=y"})
			if w.Code != 404 {
				t.Fatal("cookie API accepted")
			}
			w = transportCall(h, "DELETE", "/api/v1/session", tok, nil, nil)
			if w.Code != 204 {
				t.Fatalf("delete status %d", w.Code)
			}
			w = transportCall(h, "POST", "/api/v1/session", boot, helloFrame, nil)
			if w.Code != 404 {
				t.Fatal("consumed bootstrap resurrected deleted session")
			}
			h.Close()
			newH, e := NewHandler(cfg)
			if e != nil {
				t.Fatal(e)
			}
			defer newH.Close()
			w = transportCall(newH, "POST", "/api/v1/up", tok, nil, nil)
			if w.Code != 404 {
				t.Fatal("stale token on reserved carrier endpoint forwarded after restart")
			}
		})
	}
}

func transportWSConnect(t *testing.T, addr, token string, lane uint32) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, e := net.DialTimeout("tcp", addr, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	protocol := "tproxy-v1." + token
	if lane > 0 {
		protocol = "tproxy-lane-v1." + token + "." + strconv.FormatUint(uint64(lane), 10)
	}
	_, e = fmt.Fprintf(c, "GET /api/v1/ws HTTP/1.1\r\nHost: proxy.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAECAwQFBgcICQoLDA0ODw==\r\nSec-WebSocket-Protocol: %s\r\nCookie: site=yes\r\n\r\n", protocol)
	if e != nil {
		t.Fatal(e)
	}
	r := bufio.NewReader(c)
	response, e := http.ReadResponse(r, &http.Request{Method: "GET"})
	if e != nil || response.StatusCode != 101 || response.Header.Get("Sec-WebSocket-Protocol") != protocol {
		t.Fatalf("handshake failed %v %v", response, e)
	}
	return c, r
}
func readTestWS(r *bufio.Reader) (byte, []byte, error) {
	a, e := r.ReadByte()
	if e != nil {
		return 0, nil, e
	}
	c, e := r.ReadByte()
	if e != nil {
		return 0, nil, e
	}
	if c&128 != 0 || a&128 == 0 {
		return 0, nil, fmt.Errorf("invalid server frame header")
	}
	n := uint64(c & 127)
	if n == 126 {
		var x [2]byte
		if _, e = io.ReadFull(r, x[:]); e != nil {
			return 0, nil, e
		}
		n = uint64(binary.BigEndian.Uint16(x[:]))
	} else if n == 127 {
		var x [8]byte
		if _, e = io.ReadFull(r, x[:]); e != nil {
			return 0, nil, e
		}
		n = binary.BigEndian.Uint64(x[:])
	}
	if n > 2<<20 {
		return 0, nil, fmt.Errorf("server frame oversize")
	}
	p := make([]byte, n)
	_, e = io.ReadFull(r, p)
	return a & 15, p, e
}
func wsEcho(t *testing.T, c net.Conn, r *bufio.Reader, id uint32, payload []byte, open bool) {
	t.Helper()
	body := encodedRelayFrame(2, id, payload)
	if open {
		body = append(encodedRelayFrame(1, id, nil), body...)
	}
	if _, e := c.Write(maskedWS(2, true, body)); e != nil {
		t.Fatal(e)
	}
	var got []byte
	credit := uint64(0)
	// DATA can return before the writer goroutine resumes from the successful
	// socket Write. WINDOW is the explicit backend write-completion barrier.
	for len(got) < len(payload) || credit < uint64(len(payload)) {
		op, b, e := readTestWS(r)
		if e != nil {
			t.Fatal(e)
		}
		if op == 9 {
			_, _ = c.Write(maskedWS(10, true, b))
			continue
		}
		if op != 2 {
			t.Fatalf("unexpected WS opcode %d", op)
		}
		for len(b) >= 8 {
			n := int(binary.BigEndian.Uint32(b[4:8]))
			if n > len(b)-8 {
				t.Fatal("bad batch")
			}
			fid := uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
			if fid != id {
				t.Fatalf("unexpected stream %d", fid)
			}
			switch b[0] {
			case 2:
				got = append(got, b[8:8+n]...)
			case 4:
				if n != 4 {
					t.Fatal("malformed WINDOW")
				}
				credit += uint64(binary.BigEndian.Uint32(b[8:12]))
			default:
				t.Fatalf("unexpected relay frame %d", b[0])
			}
			b = b[8+n:]
		}
		if len(b) != 0 {
			t.Fatal("partial batch")
		}
	}
	if !bytes.Equal(got, payload) || credit != uint64(len(payload)) {
		t.Fatalf("WS echo/credit mismatch %q %q credit=%d", got, payload, credit)
	}
}
func TestRelayWSActualCarriers(t *testing.T) {
	for _, mode := range []string{"websocket", "websocket-lanes"} {
		t.Run(mode, func(t *testing.T) {
			h, cfg := transportFixture(t, mode)
			_, tok := transportOpen(t, h, cfg)
			srv := httptest.NewServer(h)
			defer srv.Close()
			lane := uint32(0)
			if mode == "websocket-lanes" {
				lane = 1
			}
			a, ar := transportWSConnect(t, srv.Listener.Addr().String(), tok, lane)
			defer a.Close()
			wsEcho(t, a, ar, 1, []byte("first"), true)
			if mode == "websocket-lanes" {
				b, br := transportWSConnect(t, srv.Listener.Addr().String(), tok, 2)
				defer b.Close()
				wsEcho(t, b, br, 2, []byte("second"), true)
				_ = a.Close()
				wsEcho(t, b, br, 2, []byte("survived"), false)
			} else {
				wsEcho(t, a, ar, 2, []byte("second"), true)
			}
			st := h.Stats()
			want := uint64(11)
			if mode == "websocket-lanes" {
				want += uint64(len("survived"))
			}
			if st.BackendRxBytes != want || st.BackendTxBytes != want {
				t.Fatalf("backend byte accounting mismatch want=%d got=%+v", want, st)
			}
		})
	}
}

func TestRelayTrustedForwardedIP(t *testing.T) {
	r := httptest.NewRequest("GET", "http://example.test/", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("X-Forwarded-For", "192.0.2.4")
	if got, ok := requestIP(r); !ok || got != "192.0.2.4" {
		t.Fatal(got, ok)
	}
	for _, v := range []string{"192.0.2.4, 192.0.2.5", " 192.0.2.4", "192.000.2.4", "2001:0db8::1", "bad"} {
		r.Header.Set("X-Forwarded-For", v)
		if _, ok := requestIP(r); ok {
			t.Fatalf("malformed forwarding accepted %q", v)
		}
	}
	r.Header.Set("X-Forwarded-For", "2001:db8::1")
	if got, ok := requestIP(r); !ok || got != "2001:db8::1" {
		t.Fatal(got, ok)
	}
	r.Header.Add("X-Forwarded-For", "192.0.2.4")
	if _, ok := requestIP(r); ok {
		t.Fatal("duplicate forwarded address accepted")
	}
	r.RemoteAddr = "192.0.2.8:1234"
	if got, ok := requestIP(r); !ok || got != "192.0.2.8" {
		t.Fatal("untrusted proxy spoof", got, ok)
	}
}
func TestRelayUploadAdmissionBeforeBody(t *testing.T) {
	h, cfg := transportFixture(t, "https-lanes")
	_, tok := transportOpen(t, h, cfg)
	if !h.acquireUpload(tok, 1) {
		t.Fatal("could not reserve upload")
	}
	defer h.releaseUpload(tok, 1)
	if h.acquireUpload(tok, 1) {
		t.Fatal("overlapping upload admitted")
	}
	if !h.acquireUpload(tok, 2) {
		t.Fatal("independent lane not admitted")
	}
	h.releaseUpload(tok, 2)
	r := httptest.NewRequest("POST", "http://proxy.example.com/api/v1/up", nil)
	r.Body = failReadCloser{t}
	r.Header.Set("Authorization", "Bearer "+tok)
	r.Header.Set("Content-Type", "application/octet-stream")
	r.Header.Set("X-Up-Seq", "1")
	r.Header.Set("X-Lane-ID", "1")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 503 || w.Header().Get("Retry-After") != "1" {
		t.Fatalf("overlap status %d", w.Code)
	}
}

type failReadCloser struct{ t *testing.T }

func (f failReadCloser) Read([]byte) (int, error) {
	f.t.Error("body must not be read before admission")
	return 0, io.EOF
}
func (f failReadCloser) Close() error { return nil }
func TestRelayFatalConflictingRetry(t *testing.T) {
	h, cfg := transportFixture(t, "https")
	_, tok := transportOpen(t, h, cfg)
	headers := map[string]string{"X-Up-Seq": "1"}
	body := encodedRelayFrame(1, 1, nil)
	if w := transportCall(h, "POST", "/api/v1/up", tok, body, headers); w.Code != 204 {
		t.Fatal(w.Code)
	}
	if w := transportCall(h, "POST", "/api/v1/up", tok, encodedRelayFrame(1, 2, nil), headers); w.Code != 404 {
		t.Fatal(w.Code)
	}
	if w := transportCall(h, "POST", "/api/v1/up", tok, body, headers); w.Code != 404 {
		t.Fatal("fatal retry did not close parent")
	}
	if h.Stats().Sessions != 0 {
		t.Fatal("fatal state retained")
	}
}
func TestRelayEmptyDownWithoutMime(t *testing.T) {
	h, cfg := transportFixture(t, "https")
	_, tok := transportOpen(t, h, cfg)
	r := httptest.NewRequest("POST", "http://proxy.example.com/api/v1/down", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	r.Header.Set("X-Down-Cursor", "0")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 204 || w.Header().Get("X-Down-Cursor") != "0" {
		t.Fatal("empty down rejected", w.Code)
	}
}
func TestRelayPublicUpstreamNeverReceivesAuthenticCarrier(t *testing.T) {
	h, cfg := transportFixture(t, "https")
	h.Close()
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); fmt.Fprint(w, "upstream") }))
	defer up.Close()
	cfg.PublicDir = ""
	cfg.PublicUpstream = up.URL
	h, e := NewHandler(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	boot, tok := transportOpen(t, h, cfg)
	for _, path := range []string{"/api/v1/up", "/api/v1/unknown", "/ordinary?q=" + tok, "/?x=" + boot} {
		r := transportCall(h, "POST", path, strings.Repeat("d", 43), []byte("private data"), nil)
		if r.Code != 404 {
			t.Fatalf("carrier escaped %d", r.Code)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("carrier reached public upstream")
	}
	if w := transportCall(h, "GET", "/ordinary", "", nil, nil); w.Code != 200 || w.Body.String() != "upstream" {
		t.Fatal("ordinary upstream unavailable", w.Code)
	}
	if calls.Load() != 1 {
		t.Fatal("public upstream count")
	}
}

func TestRelayWSHealthyIdlePeerSurvivesGrace(t *testing.T) {
	old, cfg := transportFixture(t, "websocket")
	old.Close()
	cfg.Timeouts.ReconnectGrace = 240 * time.Millisecond
	cfg.Timeouts.LongPoll = 60 * time.Millisecond
	h, e := NewHandler(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	_, tok := transportOpen(t, h, cfg)
	srv := httptest.NewServer(h)
	defer srv.Close()
	c, r := transportWSConnect(t, srv.Listener.Addr().String(), tok, 0)
	defer c.Close()
	deadline := time.Now().Add(550 * time.Millisecond)
	pings := 0
	for time.Now().Before(deadline) {
		op, b, e := readTestWS(r)
		if e != nil {
			t.Fatal("healthy peer lost", e)
		}
		if op != 9 {
			t.Fatalf("unexpected idle opcode %d", op)
		}
		pings++
		if _, e = c.Write(maskedWS(10, true, b)); e != nil {
			t.Fatal(e)
		}
	}
	if pings < 3 {
		t.Fatal("insufficient ping coverage")
	}
	wsEcho(t, c, r, 1, []byte("after-idle"), true)
	if h.Stats().Sessions != 1 {
		t.Fatal("healthy session vanished")
	}
}

func TestRelayRejectedStaticMatchesOrdinaryCustom404(t *testing.T) {
	h, cfg := transportFixture(t, "https")
	_, tok := transportOpen(t, h, cfg)
	for _, method := range []string{"GET", "HEAD", "POST"} {
		ordinary := transportCall(h, method, "/not-present", "", nil, nil)
		for _, path := range []string{"/api/v1/up", "/private?q=" + tok} {
			got := transportCall(h, method, path, tok, nil, nil)
			if got.Code != ordinary.Code || got.Code != 404 || got.Body.String() != ordinary.Body.String() || !reflect.DeepEqual(got.Header(), ordinary.Header()) {
				t.Fatalf("auth oracle for %s: status=%d/%d body=%q/%q headers=%v/%v", method, got.Code, ordinary.Code, got.Body.String(), ordinary.Body.String(), got.Header(), ordinary.Header())
			}
		}
	}
}
func TestRelayMalformedRootBridgeMatchesOrdinaryIndex(t *testing.T) {
	h, cfg := transportFixture(t, "https")
	_, tok := transportOpen(t, h, cfg)
	cap := BridgeCapability(cfg.PublicHostname, cfg.Profiles[0].SecretBytes)
	ordinary := transportCall(h, "GET", "/", "", nil, nil)
	for _, capability := range []string{cap, strings.Repeat("a", 43), "garbage"} {
		for _, raw := range []string{"?bridge=" + capability + "&x=1", "?bridge=" + capability + "&bridge=duplicate", "?x=1&bridge=" + capability, "?%62ridge=" + capability, "?bridge=" + capability + ";extra=%ZZ"} {
			got := transportCall(h, "GET", "/"+raw, tok, nil, map[string]string{"Cookie": "test=private", "X-Other": tok})
			if got.Code != ordinary.Code || got.Body.String() != ordinary.Body.String() || !reflect.DeepEqual(got.Header(), ordinary.Header()) {
				t.Fatalf("root oracle: status=%d/%d body=%q/%q", got.Code, ordinary.Code, got.Body.String(), ordinary.Body.String())
			}
		}
	}
}
func TestRelayMalformedRootBridgeSanitizedUpstream(t *testing.T) {
	old, cfg := transportFixture(t, "https")
	old.Close()
	type observation struct{ path, query, auth, cookie, meta, host, body string }
	seen := make(chan observation, 4)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		seen <- observation{r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization"), r.Header.Get("Cookie"), r.Header.Get("X-Carry-Metadata"), r.Host, string(b)}
		fmt.Fprint(w, "upstream index")
	}))
	defer up.Close()
	cfg.PublicDir = ""
	cfg.PublicUpstream = up.URL
	h, e := NewHandler(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	boot, tok := transportOpen(t, h, cfg)
	cap := BridgeCapability(cfg.PublicHostname, cfg.Profiles[0].SecretBytes)
	for _, v := range []string{cap, "not-valid"} {
		req := httptest.NewRequest("GET", "http://proxy.example.com/?bridge="+v+"&private="+boot, strings.NewReader("hidden body"))
		req.Host = "invalid-host-" + tok
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Cookie", "secret="+boot)
		req.Header.Set("X-Carry-Metadata", cap)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 200 || w.Body.String() != "upstream index" {
			t.Fatal("sanitized index unavailable", w.Code)
		}
		got := <-seen
		if got != (observation{path: "/", host: cfg.PublicHostname}) {
			t.Fatalf("private metadata forwarded: %+v", got)
		}
	}
	// The optional upstream does not receive a synthetic missing request either.
	w := transportCall(h, "GET", "/api/v1/up", tok, nil, nil)
	if w.Code != 404 || w.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("local rejection missing privacy headers")
	}
	select {
	case <-seen:
		t.Fatal("rejected request reached upstream")
	default:
	}
	// Ordinary non-reserved query remains untouched.
	w = transportCall(h, "GET", "/ordinary?q=keep", "", nil, nil)
	if w.Code != 200 {
		t.Fatal(w.Code)
	}
	got := <-seen
	if got.path != "/ordinary" || got.query != "q=keep" {
		t.Fatalf("ordinary query changed %+v", got)
	}
}

type heldResponse struct {
	*httptest.ResponseRecorder
	entered chan struct{}
	release chan struct{}
	fail    bool
}

func (w *heldResponse) Write(b []byte) (int, error) {
	close(w.entered)
	<-w.release
	if w.fail {
		return 0, io.ErrClosedPipe
	}
	return w.ResponseRecorder.Write(b)
}
func TestRelayHTTPReplayStagingBoundedSlowWriter(t *testing.T) {
	h, cfg := transportFixture(t, "https")
	_, tok := transportOpen(t, h, cfg)
	raw := append(encodedRelayFrame(1, 1, nil), encodedRelayFrame(2, 1, []byte("bounded replay"))...)
	headers := map[string]string{"X-Up-Seq": "1"}
	if w := transportCall(h, "POST", "/api/v1/up", tok, raw, headers); w.Code != 204 {
		t.Fatal(w.Code)
	}
	dh := map[string]string{"X-Down-Cursor": "0"}
	original := transportCall(h, "POST", "/api/v1/down", tok, nil, dh)
	if original.Code != 200 || original.Body.Len() == 0 {
		t.Fatal("no original replay", original.Code)
	}
	for _, fail := range []bool{false, true} {
		req := httptest.NewRequest("POST", "http://proxy.example.com/api/v1/down", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("X-Down-Cursor", "0")
		w := &heldResponse{ResponseRecorder: httptest.NewRecorder(), entered: make(chan struct{}), release: make(chan struct{}), fail: fail}
		finished := make(chan struct{})
		go func() { h.ServeHTTP(w, req); close(finished) }()
		select {
		case <-w.entered:
		case <-time.After(time.Second):
			t.Fatal("slow response not held")
		}
		h.downloadMu.Lock()
		active := len(h.downloads)
		charged := h.downloadBytes
		h.downloadMu.Unlock()
		if active != 1 || charged != original.Body.Len()+256 {
			t.Fatalf("unexpected staging %d/%d", active, charged)
		}
		var wg sync.WaitGroup
		results := make(chan bool, 64)
		for i := 0; i < 64; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				dup := transportCall(h, "POST", "/api/v1/down", tok, nil, dh)
				results <- dup.Code == 204 && dup.Body.Len() == 0 && dup.Header().Get("X-Down-Cursor") == "0"
			}()
		}
		wg.Wait()
		close(results)
		for ok := range results {
			if !ok {
				t.Error("duplicate replay allocated or advanced cursor")
			}
		}
		h.downloadMu.Lock()
		if len(h.downloads) != 1 || h.downloadBytes != charged {
			t.Error("concurrent replay staging grew")
		}
		h.downloadMu.Unlock()
		close(w.release)
		select {
		case <-finished:
		case <-time.After(time.Second):
			t.Fatal("slow writer did not terminate")
		}
		h.downloadMu.Lock()
		if len(h.downloads) != 0 || h.downloadBytes != 0 || len(h.downloadPerSession) != 0 {
			t.Error("lease retained after completion/failure")
		}
		h.downloadMu.Unlock()
		again := transportCall(h, "POST", "/api/v1/down", tok, nil, dh)
		if again.Code != 200 || !bytes.Equal(again.Body.Bytes(), original.Body.Bytes()) || again.Header().Get("X-Down-Cursor") != original.Header().Get("X-Down-Cursor") {
			t.Fatal("suppressed replay was consumed")
		}
	}
}
func TestRelayNewestParkedPollNoStaging(t *testing.T) {
	h, cfg := transportFixture(t, "https")
	_, tok := transportOpen(t, h, cfg)
	h.mu.Lock()
	s := h.sessions[tok].session
	h.mu.Unlock()
	headers := map[string]string{"X-Down-Cursor": "0"}
	first := make(chan *httptest.ResponseRecorder, 1)
	go func() { first <- transportCall(h, "POST", "/api/v1/down", tok, nil, headers) }()
	deadline := time.Now().Add(50 * time.Millisecond)
	for {
		s.mu.Lock()
		poll := s.lanes[0].poll
		s.mu.Unlock()
		if poll > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("first poll did not park")
		}
		time.Sleep(time.Millisecond)
	}
	h.downloadMu.Lock()
	if len(h.downloads) != 0 {
		t.Error("parked poll reserved bytes")
	}
	h.downloadMu.Unlock()
	second := make(chan *httptest.ResponseRecorder, 1)
	go func() { second <- transportCall(h, "POST", "/api/v1/down", tok, nil, headers) }()
	select {
	case w := <-first:
		if w.Code != 204 || w.Header().Get("X-Down-Cursor") != "0" {
			t.Fatal("superseded poll changed cursor")
		}
	case <-time.After(60 * time.Millisecond):
		t.Fatal("newest poll did not supersede parked request")
	}
	select {
	case w := <-second:
		if w.Code != 204 || w.Header().Get("X-Down-Cursor") != "0" {
			t.Fatal("latest poll changed cursor")
		}
	case <-time.After(time.Second):
		t.Fatal("latest poll did not timeout")
	}
	if h.Stats().Sessions != 1 {
		t.Fatal("concurrent polling closed parent")
	}
}
func TestRelayUploadMalformedFatalVersusTruncationRetry(t *testing.T) {
	for _, kind := range []string{"empty", "declared oversize", "streamed oversize", "truncation"} {
		t.Run(kind, func(t *testing.T) {
			h, cfg := transportFixture(t, "https")
			_, tok := transportOpen(t, h, cfg)
			req := httptest.NewRequest("POST", "http://proxy.example.com/api/v1/up", nil)
			req.Header.Set("Authorization", "Bearer "+tok)
			req.Header.Set("Content-Type", "application/octet-stream")
			req.Header.Set("X-Up-Seq", "1")
			switch kind {
			case "declared oversize":
				req.Body = failReadCloser{t}
				req.ContentLength = int64(cfg.Limits.CarrierBatchBytes + 1)
			case "streamed oversize":
				req.Body = io.NopCloser(io.LimitReader(zeroReader{}, int64(cfg.Limits.CarrierBatchBytes+1)))
				req.ContentLength = -1
			case "truncation":
				req.Body = io.NopCloser(bytes.NewReader([]byte{1, 2}))
				req.ContentLength = 8
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if kind == "truncation" {
				if w.Code != 503 || w.Header().Get("Retry-After") != "1" || h.Stats().Sessions != 1 {
					t.Fatal("ambiguous truncation treated as fatal", w.Code)
				}
				retry := transportCall(h, "POST", "/api/v1/up", tok, encodedRelayFrame(1, 1, nil), map[string]string{"X-Up-Seq": "1"})
				if retry.Code != 204 || retry.Header().Get("X-Up-Ack") != "1" {
					t.Fatal("sequence retry lost", retry.Code)
				}
			} else {
				if w.Code != 404 || h.Stats().Sessions != 0 {
					t.Fatal("complete malformed input not fatal", kind, w.Code)
				}
			}
		})
	}
}

type zeroReader struct{}

func (zeroReader) Read(b []byte) (int, error) { clear(b); return len(b), nil }

func TestRelayPollAdmissionAndMinimumStaging(t *testing.T) {
	cfg := &Config{Limits: RelayLimits{MaxSessionsGlobal: 1, MaxStreamsGlobal: 2, MaxStreamsPerSession: 1, CarrierBatchBytes: 2048, MaxPendingGlobal: 3000, MaxPendingPerSession: 3000}}
	h := &RelayHandler{cfg: cfg, downloads: make(map[uploadKey]int), downloadPerSession: make(map[string]int), downloadChanged: make(chan struct{}), polls: make(map[uploadKey]*pollAdmission), pollsPerSession: make(map[string]int)}
	p := Profile{}
	ctx := context.Background()
	first, ok := h.beginPoll(ctx, "a", 1, p)
	if !ok {
		t.Fatal("first poll")
	}
	same, ok := h.beginPoll(ctx, "a", 1, p)
	if !ok || first.ctx.Err() == nil {
		t.Fatal("latest poll did not cancel predecessor")
	}
	h.endPoll("a", 1, first)
	if h.polls[uploadKey{"a", 1}] != same {
		t.Fatal("old completion deleted newest poll")
	}
	second, ok := h.beginPoll(ctx, "a", 2, p)
	if !ok {
		t.Fatal("second permitted poll")
	}
	if _, ok = h.beginPoll(ctx, "a", 3, p); ok {
		t.Fatal("per-session poll count exceeded")
	}
	third, ok := h.beginPoll(ctx, "b", 1, p)
	if !ok {
		t.Fatal("third permitted global poll")
	}
	if _, ok = h.beginPoll(ctx, "c", 1, p); ok {
		t.Fatal("global poll count exceeded")
	}
	h.endPoll("a", 1, same)
	h.endPoll("a", 2, second)
	h.endPoll("b", 1, third)
	if len(h.polls) != 0 || len(h.pollsPerSession) != 0 {
		t.Fatal("poll admission not released")
	}
	// The global half-budget (1500) cannot fit one batch; floor to configured
	// maximum batch + allowance (2304), still within the configured cap (3000).
	if !h.reserveDownload("a", 1, 2048, p) {
		t.Fatal("minimum config permanent starvation")
	}
	if h.reserveDownload("b", 1, 100, p) {
		t.Fatal("global staging floor exceeded")
	}
	h.releaseDownload("a", 1)
	if !h.reserveDownload("b", 1, 2048, p) {
		t.Fatal("lease did not release")
	}
	h.releaseDownload("b", 1)
}
