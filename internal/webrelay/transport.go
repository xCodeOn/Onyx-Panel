// SPDX-License-Identifier: MIT
package webrelay

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // protocol-required WebSocket handshake, not authentication
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const (
	bootstrapTTL = 2 * time.Minute
)

var b64 = base64.RawURLEncoding.Strict()
var helloFrame = []byte{0x10, 0, 0, 0, 0, 0, 0, 1, 1}
var welcomeFrame = []byte{0x11, 0, 0, 0, 0, 0, 0, 0}

type tokenSigner struct {
	key    [32]byte
	filter cipher.Block
}

func newTokenSigner(key [32]byte) (*tokenSigner, error) {
	m := hmac.New(sha256.New, key[:])
	m.Write([]byte("onyx-web-relay-token-filter-v1\x00"))
	b, e := aes.NewCipher(m.Sum(nil)[:16])
	if e != nil {
		return nil, e
	}
	return &tokenSigner{key: key, filter: b}, nil
}
func (s *tokenSigner) mac(kind byte, nonce []byte) []byte {
	m := hmac.New(sha256.New, s.key[:])
	m.Write([]byte("onyx-web-relay-token-v1\x00"))
	m.Write([]byte{kind})
	m.Write(nonce)
	return m.Sum(nil)[:16]
}
func (s *tokenSigner) mint(kind byte) (string, error) {
	var token [32]byte
	if _, e := io.ReadFull(rand.Reader, token[:12]); e != nil {
		return "", e
	}
	var src, dst [16]byte
	copy(src[:12], token[:12])
	s.filter.Encrypt(dst[:], src[:])
	copy(token[12:16], dst[:4])
	copy(token[16:], s.mac(kind, token[:16]))
	return b64.EncodeToString(token[:]), nil
}
func (s *tokenSigner) kind(v string, tagRequired bool) byte {
	if len(v) != 43 {
		return 0
	}
	var raw [32]byte
	n, e := b64.Decode(raw[:], []byte(v))
	if e != nil || n != 32 {
		return 0
	}
	if tagRequired {
		var src, dst [16]byte
		copy(src[:12], raw[:12])
		s.filter.Encrypt(dst[:], src[:])
		if subtle.ConstantTimeCompare(dst[:4], raw[12:16]) != 1 {
			return 0
		}
	}
	if hmac.Equal(raw[16:], s.mac(1, raw[:16])) {
		return 1
	}
	if hmac.Equal(raw[16:], s.mac(2, raw[:16])) {
		return 2
	}
	return 0
}

// Token key must be explicitly installed into a private state directory. No
// manufactured fallback is permitted: losing provenance would expose stale URLs.
func loadOrCreateTokenKey(path string) (key [32]byte, err error) {
	if path == "" || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return key, errors.New("private token key path required")
	}
	parent := filepath.Dir(path)
	resolved, e := filepath.EvalSymlinks(parent)
	if e != nil || resolved != parent {
		return key, errors.New("token state path must not use symlinks")
	}
	fi, e := os.Lstat(parent)
	if e != nil || !fi.IsDir() || fi.Mode().Perm() != 0700 {
		return key, errors.New("token state directory must be private mode 0700")
	}
	read := func() ([32]byte, error) {
		var k [32]byte
		fd, e := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if e != nil {
			return k, e
		}
		f := os.NewFile(uintptr(fd), path)
		defer f.Close()
		var stat unix.Stat_t
		if e = unix.Fstat(fd, &stat); e != nil || stat.Nlink != 1 || stat.Uid != uint32(os.Geteuid()) {
			return k, errors.New("invalid token key ownership or hardlink")
		}
		st, e := f.Stat()
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() != 32 {
			return k, errors.New("invalid token key file")
		}
		_, e = io.ReadFull(f, k[:])
		if e == nil {
			var zero [32]byte
			if hmac.Equal(k[:], zero[:]) {
				e = errors.New("zero token key")
			}
		}
		return k, e
	}
	if k, e := read(); e == nil {
		return k, nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return key, e
	}
	if _, e = io.ReadFull(rand.Reader, key[:]); e != nil {
		return key, e
	}
	f, e := os.CreateTemp(parent, ".key-")
	if e != nil {
		return key, e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, e = f.Write(key[:]); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return key, e
	}
	if e = unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, path, unix.RENAME_NOREPLACE); e != nil {
		if errors.Is(e, os.ErrExist) {
			return read()
		}
		return key, e
	}
	d, e := os.Open(parent)
	if e != nil {
		return key, e
	}
	defer d.Close()
	return key, d.Sync()
}

type bootstrapState struct {
	issuer       string
	profile      Profile
	until        time.Time
	sessionToken string
	session      *Session
}
type relaySession struct {
	submitter string
	profile   Profile
	session   *Session
	touched   time.Time
}
type RelayStats struct {
	Bootstraps     int    `json:"bootstraps"`
	Sessions       int    `json:"sessions"`
	Requests       uint64 `json:"requests"`
	Rejected       uint64 `json:"rejected"`
	BackendTxBytes uint64 `json:"backend_tx_bytes"`
	BackendRxBytes uint64 `json:"backend_rx_bytes"`
	Streams        uint64 `json:"streams"`
}
type RelayHandler struct {
	cfg                            *Config
	signer                         *tokenSigner
	mgr                            *SessionManager
	site                           http.Handler
	mu                             sync.Mutex
	boot                           map[string]*bootstrapState
	sessions                       map[string]*relaySession
	retired                        map[string]time.Time
	caps                           map[string]Profile
	uploads                        map[uploadKey]struct{}
	downloadMu                     sync.Mutex
	downloads                      map[uploadKey]int
	downloadPerSession             map[string]int
	downloadBytes                  int
	downloadChanged                chan struct{}
	pollMu                         sync.Mutex
	polls                          map[uploadKey]*pollAdmission
	pollsPerSession                map[string]int
	done                           chan struct{}
	closeOnce                      sync.Once
	requests, rejected             atomic.Uint64
	wsInputBytes                   atomic.Int64
	bootstrapBucket, sessionBucket rateBucket
}

func NewHandler(cfg *Config) (*RelayHandler, error) {
	if cfg == nil {
		return nil, errors.New("nil relay config")
	}
	var s *tokenSigner
	if cfg.TokenKeyFile != "" {
		key, e := loadOrCreateTokenKey(cfg.TokenKeyFile)
		if e != nil {
			return nil, e
		}
		s, e = newTokenSigner(key)
		if e != nil {
			return nil, e
		}
	}
	mgr, e := NewConfiguredSessionManager(cfg)
	if e != nil {
		return nil, e
	}
	h := &RelayHandler{cfg: cfg, signer: s, mgr: mgr, boot: make(map[string]*bootstrapState), sessions: make(map[string]*relaySession), retired: make(map[string]time.Time), uploads: make(map[uploadKey]struct{}), downloads: make(map[uploadKey]int), downloadPerSession: make(map[string]int), downloadChanged: make(chan struct{}), polls: make(map[uploadKey]*pollAdmission), pollsPerSession: make(map[string]int), caps: make(map[string]Profile), done: make(chan struct{})}
	if cfg.PublicUpstream != "" {
		h.site = PublicUpstreamHandler(cfg.PublicUpstream)
	} else {
		site, e := NewPublicSiteHandler(cfg.PublicDir)
		if e != nil {
			_ = mgr.Close()
			return nil, e
		}
		h.site = site
	}
	for _, p := range cfg.Profiles {
		cap := BridgeCapability(cfg.PublicHostname, p.SecretBytes)
		if _, ok := h.caps[cap]; ok || cap == "" {
			_ = mgr.Close()
			return nil, errors.New("duplicate bridge capability")
		}
		h.caps[cap] = p
	}
	go h.sweep()
	return h, nil
}
func (h *RelayHandler) sweep() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-h.done:
			return
		case now := <-t.C:
			h.mu.Lock()
			h.expireLocked(now)
			h.mu.Unlock()
		}
	}
}
func (h *RelayHandler) expireLocked(now time.Time) {
	for k, until := range h.retired {
		if !now.Before(until) {
			delete(h.retired, k)
		}
	}
	for k, b := range h.boot {
		if !now.Before(b.until) {
			delete(h.boot, k)
			h.retireLocked(k, now)
		}
	}
	for k, s := range h.sessions {
		if _, err := h.mgr.Lookup(s.session.ID(), s.profile.Name); err != nil {
			delete(h.sessions, k)
			h.retireLocked(k, now)
			s.session.Close()
		}
	}
}
func (h *RelayHandler) Close() {
	h.closeOnce.Do(func() {
		close(h.done)
		h.mu.Lock()
		defer h.mu.Unlock()
		for k, s := range h.sessions {
			s.session.Close()
			delete(h.sessions, k)
		}
		clear(h.boot)
		_ = h.mgr.Close()
	})
}
func (h *RelayHandler) Stats() RelayStats {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := h.mgr.Snapshot()
	return RelayStats{Bootstraps: len(h.boot), Sessions: int(st.ActiveSessions), Requests: h.requests.Load(), Rejected: h.rejected.Load(), BackendTxBytes: st.BackendTxBytes, BackendRxBytes: st.BackendRxBytes, Streams: st.ActiveStreams}
}

// A failed local carrier request is never forwarded to an operator upstream.
// Static trees can use their exact ordinary missing-page snapshot; arbitrary
// upstream response semantics cannot be reproduced without exposing the
// credential, so that mode deliberately returns a fixed private-safe 404.
func (h *RelayHandler) reject(w http.ResponseWriter, r *http.Request) {
	h.rejected.Add(1)
	setPublicHeaders(w.Header())
	for _, k := range []string{"X-Session-Token", "X-Carrier-Mode", "X-Down-Cursor", "X-Up-Ack", "X-Lane-Closed", "Retry-After"} {
		w.Header().Del(k)
	}
	if tree, ok := h.site.(*publicTree); ok {
		tree.snapshot().missing(w, sanitizedPublicRequest(r, "/api/v1/unknown"))
		return
	}
	const missing = "404 page not found\n"
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(missing)))
	w.WriteHeader(http.StatusNotFound)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, missing)
	}
}

// Do not clone the request's headers, query, body, raw URL, auth or cookies:
// root queries reserved for bridge selection must never expose even malformed
// capability/other credentials to a public application.
func sanitizedPublicRequest(r *http.Request, path string) *http.Request {
	return (&http.Request{Method: r.Method, URL: &url.URL{Path: path}, RequestURI: path, Host: r.Host, Header: make(http.Header), Body: http.NoBody, ContentLength: 0, RemoteAddr: r.RemoteAddr, Proto: r.Proto, ProtoMajor: r.ProtoMajor, ProtoMinor: r.ProtoMinor}).WithContext(r.Context())
}
func hasBridgeQuery(raw string) bool {
	for _, part := range strings.FieldsFunc(raw, func(c rune) bool { return c == '&' || c == ';' }) {
		key, _, _ := strings.Cut(part, "=")
		decoded, e := url.QueryUnescape(key)
		if key == "bridge" || (e == nil && decoded == "bridge") {
			return true
		}
	}
	return false
}

func retry(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Retry-After", "1")
	w.WriteHeader(503)
}
func (h *RelayHandler) authInText(v string) bool {
	if h.signer == nil {
		h.mu.Lock()
		defer h.mu.Unlock()
		for i := 0; i+43 <= len(v); i++ {
			needle := v[i : i+43]
			if _, ok := h.caps[needle]; ok {
				return true
			}
			if _, ok := h.boot[needle]; ok {
				return true
			}
			if _, ok := h.sessions[needle]; ok {
				return true
			}
			if _, ok := h.retired[needle]; ok {
				return true
			}
		}
		return false
	}
	for i := 0; i+43 <= len(v); i++ {
		needle := v[i : i+43]
		if _, ok := h.caps[needle]; ok || h.signer.kind(needle, true) != 0 {
			return true
		}
	}
	return false
}

func (h *RelayHandler) hasSecretMetadata(r *http.Request) bool {
	check := func(s string) bool {
		if h.authInText(s) {
			return true
		}
		decoded, e := url.QueryUnescape(s)
		return e == nil && decoded != s && h.authInText(decoded)
	}
	if check(r.RequestURI) || check(r.URL.Path) || check(r.URL.RawQuery) || check(r.Host) {
		return true
	}
	for k, vs := range r.Header {
		if check(k) {
			return true
		}
		for _, v := range vs {
			if h.signer != nil && (strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Sec-WebSocket-Protocol")) {
				for i := 0; i+43 <= len(v); i++ {
					if h.tokenKind(v[i:i+43]) != 0 {
						return true
					}
				}
			}
			if check(v) {
				return true
			}
		}
	}
	return false
}
func singleHeader(r *http.Request, k string) (string, bool) {
	vs := r.Header.Values(k)
	if len(vs) != 1 {
		return "", false
	}
	return vs[0], true
}
func canonicalNumber(v string, bits int, allowZero bool) (uint64, bool) {
	if v == "" || len(v) > 20 || (len(v) > 1 && v[0] == '0') {
		return 0, false
	}
	for i := range v {
		if v[i] < '0' || v[i] > '9' {
			return 0, false
		}
	}
	n, e := strconv.ParseUint(v, 10, bits)
	return n, e == nil && (allowZero || n > 0)
}
func websocketProtocol(v string) (token string, lane uint32, ok bool) {
	parts := strings.Split(v, ".")
	if len(parts) == 2 && parts[0] == "tproxy-v1" {
		return parts[1], 0, true
	}
	if len(parts) == 3 && parts[0] == "tproxy-lane-v1" {
		n, yes := canonicalNumber(parts[2], 24, false)
		return parts[1], uint32(n), yes
	}
	return "", 0, false
}
func (h *RelayHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.requests.Add(1)
	select {
	case <-h.done:
		h.reject(w, r)
		return
	default:
	}
	// Only the canonical route receives a valid bootstrap. A malformed URL with
	// authentic capability is detected by metadata scanning and rejected locally.
	if r.Method == "GET" && r.URL.Path == "/" && r.URL.RawPath == "" && strings.HasPrefix(r.URL.RawQuery, "bridge=") {
		v := strings.TrimPrefix(r.URL.RawQuery, "bridge=")
		if p, ok := h.capProfile(v); ok {
			if _, ok := requestIP(r); r.Host != h.cfg.PublicHostname || !ok {
				h.reject(w, r)
				return
			}
			h.bridge(w, r, p)
			return
		}
	}
	// The frozen public root contract does not distinguish an invalid bridge
	// capability from an authentic capability in a malformed root query.
	// Serve the ordinary root after discarding all private request metadata.
	if r.Method == http.MethodGet && r.URL.Path == "/" && hasBridgeQuery(r.URL.RawQuery) {
		safe := sanitizedPublicRequest(r, "/")
		safe.Host = h.cfg.PublicHostname
		h.site.ServeHTTP(w, safe)
		return
	}
	auth, one := singleHeader(r, "Authorization")
	if one && strings.HasPrefix(auth, "Bearer ") {
		tok := strings.TrimPrefix(auth, "Bearer ")
		if kind := h.tokenKind(tok); kind != 0 {
			if _, ok := requestIP(r); r.Host != h.cfg.PublicHostname || !ok {
				h.reject(w, r)
				return
			}
			if kind == 3 {
				h.reject(w, r)
				return
			}
			h.handleBearer(w, r, tok, kind)
			return
		}
	}
	sp, one := singleHeader(r, "Sec-WebSocket-Protocol")
	if one {
		if tok, lane, ok := websocketProtocol(sp); ok && h.tokenKind(tok) == 2 {
			if _, ok := requestIP(r); r.Host != h.cfg.PublicHostname || !ok {
				h.reject(w, r)
				return
			}
			h.handleWS(w, r, tok, lane, sp)
			return
		}
	}
	if r.URL.Path == "/api/v1" || strings.HasPrefix(r.URL.Path, "/api/v1/") || h.hasSecretMetadata(r) {
		h.reject(w, r)
		return
	}
	h.site.ServeHTTP(w, r)
}
func (h *RelayHandler) bridge(w http.ResponseWriter, r *http.Request, p Profile) {
	h.mu.Lock()
	h.expireLocked(time.Now())
	issuer, ok := requestIP(r)
	if !ok {
		h.mu.Unlock()
		h.reject(w, r)
		return
	}
	ipCount := 0
	for _, b := range h.boot {
		if b.issuer == issuer {
			ipCount++
		}
	}
	if len(h.boot) >= h.cfg.Limits.MaxBootstrapsGlobal || (h.cfg.Limits.MaxBootstrapsPerIP > 0 && ipCount >= h.cfg.Limits.MaxBootstrapsPerIP) || !h.bootstrapBucket.allow(time.Now(), h.cfg.Limits.NewBootstrapsPerMinute, h.cfg.Limits.NewBootstrapsBurst) {
		h.mu.Unlock()
		retry(w)
		return
	}
	token, e := h.mintToken(1)
	if e == nil {
		h.boot[token] = &bootstrapState{issuer: issuer, profile: p, until: time.Now().Add(bootstrapTTL)}
	}
	h.mu.Unlock()
	if e != nil {
		retry(w)
		return
	}
	if e = ServeBridgePageWithLimit(w, h.cfg.PublicHostname, p.CarrierMode, token, h.cfg.Limits.CarrierBatchBytes, h.cfg.Limits.MaxFramePayload); e != nil {
		h.mu.Lock()
		delete(h.boot, token)
		h.mu.Unlock()
		h.reject(w, r)
	}
}

var errBodyTooLarge = errors.New("carrier body too large")

func readBody(w http.ResponseWriter, r *http.Request, max int) ([]byte, error) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(15 * time.Second))
	defer rc.SetReadDeadline(time.Time{})
	if r.ContentLength > int64(max) {
		return nil, errBodyTooLarge
	}
	b, e := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(max)))
	if e != nil {
		var oversized *http.MaxBytesError
		if errors.As(e, &oversized) {
			return nil, errBodyTooLarge
		}
		return nil, e
	}
	if r.ContentLength >= 0 && int64(len(b)) != r.ContentLength {
		return nil, io.ErrUnexpectedEOF
	}
	return b, nil
}
func contentBinary(r *http.Request) bool {
	ct, ok := singleHeader(r, "Content-Type")
	return ok && ct == "application/octet-stream"
}
func (h *RelayHandler) handleBearer(w http.ResponseWriter, r *http.Request, tok string, kind byte) {
	if len(r.Header.Values("Cookie")) != 0 || r.URL.RawQuery != "" || r.URL.RawPath != "" {
		h.reject(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if kind == 1 {
		if r.Method != "POST" || r.URL.Path != "/api/v1/session" || !contentBinary(r) {
			h.reject(w, r)
			return
		}
		h.mu.Lock()
		b := h.boot[tok]
		valid := b != nil && time.Now().Before(b.until)
		h.mu.Unlock()
		if !valid {
			h.reject(w, r)
			return
		}
		body, e := readBody(w, r, 64)
		if e != nil || !bytes.Equal(body, helloFrame) {
			h.reject(w, r)
			return
		}
		h.create(w, r, tok)
		return
	}
	h.mu.Lock()
	s := h.sessions[tok]
	if s != nil {
		s.touched = time.Now()
	}
	h.mu.Unlock()
	if s == nil {
		h.reject(w, r)
		return
	}
	if r.Method == "DELETE" && r.URL.Path == "/api/v1/session" {
		body, e := readBody(w, r, 0)
		if e != nil || len(body) != 0 {
			h.reject(w, r)
			return
		}
		h.remove(tok, s)
		w.WriteHeader(204)
		return
	}
	if r.Method != "POST" || (s.profile.CarrierMode != "https" && s.profile.CarrierMode != "https-lanes") {
		h.reject(w, r)
		return
	}
	lane := uint32(0)
	if s.profile.CarrierMode == "https-lanes" {
		v, ok := singleHeader(r, "X-Lane-ID")
		n, ok2 := canonicalNumber(v, 24, true)
		if !ok || !ok2 {
			h.reject(w, r)
			return
		}
		lane = uint32(n)
	} else if len(r.Header.Values("X-Lane-ID")) != 0 {
		h.reject(w, r)
		return
	}
	switch r.URL.Path {
	case "/api/v1/up":
		if !contentBinary(r) {
			h.reject(w, r)
			return
		}
		v, ok := singleHeader(r, "X-Up-Seq")
		seq, yes := canonicalNumber(v, 64, false)
		if !ok || !yes {
			h.reject(w, r)
			return
		}
		if !h.acquireUpload(tok, lane) {
			retry(w)
			return
		}
		defer h.releaseUpload(tok, lane)
		body, e := readBody(w, r, h.cfg.Limits.CarrierBatchBytes)
		if errors.Is(e, errBodyTooLarge) || (e == nil && len(body) == 0) {
			h.remove(tok, s)
			h.reject(w, r)
			return
		}
		// A truncated request, timeout or disconnected client may have sent
		// only part of its next sequence. No frames have been applied; leave
		// the parent and sequence unchanged so an identical retry is safe.
		if e != nil {
			retry(w)
			return
		}
		if e = s.session.Up(r.Context(), lane, seq, body); e != nil {
			if errors.Is(e, ErrRetry) {
				retry(w)
			} else {
				if errors.Is(e, ErrInvalid) || errors.Is(e, ErrConflict) || errors.Is(e, ErrLimit) || errors.Is(e, ErrNotFound) || errors.Is(e, ErrClosed) {
					h.remove(tok, s)
				}
				h.reject(w, r)
			}
			return
		}
		w.Header().Set("X-Up-Ack", v)
		w.WriteHeader(204)
	case "/api/v1/down":
		if len(r.Header.Values("Content-Type")) > 0 && !contentBinary(r) {
			h.reject(w, r)
			return
		}
		v, ok := singleHeader(r, "X-Down-Cursor")
		cur, yes := canonicalNumber(v, 64, true)
		if !ok || !yes {
			h.reject(w, r)
			return
		}
		body, e := readBody(w, r, 0)
		if e != nil || len(body) != 0 {
			h.reject(w, r)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), h.cfg.Timeouts.LongPoll)
		defer cancel()
		poll, accepted := h.beginPoll(ctx, tok, lane, s.profile)
		if !accepted {
			boundedPollPause(ctx, nil)
			w.Header().Set("X-Down-Cursor", v)
			w.WriteHeader(204)
			return
		}
		defer h.endPoll(tok, lane, poll)
		ctx = poll.ctx
		leased := false
		busy := false
		defer func() {
			if leased {
				h.releaseDownload(tok, lane)
			}
		}()
		b, next, closed, e := s.session.downWithLease(ctx, lane, cur, func(n int) bool {
			if ctx.Err() != nil {
				return false
			}
			leased = h.reserveDownload(tok, lane, n, s.profile)
			busy = !leased
			return leased
		})
		if busy {
			boundedPollPause(ctx, h.downloadWait())
		}
		if e != nil {
			if errors.Is(e, context.DeadlineExceeded) || errors.Is(e, context.Canceled) {
				next = cur
				b = nil
			} else if errors.Is(e, ErrRetry) {
				retry(w)
				return
			} else {
				if errors.Is(e, ErrInvalid) || errors.Is(e, ErrConflict) || errors.Is(e, ErrLimit) || errors.Is(e, ErrNotFound) || errors.Is(e, ErrClosed) {
					h.remove(tok, s)
				}
				h.reject(w, r)
				return
			}
		}
		w.Header().Set("X-Down-Cursor", strconv.FormatUint(next, 10))
		if closed {
			w.Header().Set("X-Lane-Closed", "1")
		}
		if len(b) == 0 {
			w.WriteHeader(204)
		} else {
			rc := http.NewResponseController(w)
			_ = rc.SetWriteDeadline(time.Now().Add(30 * time.Second))
			defer rc.SetWriteDeadline(time.Time{})
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.Itoa(len(b)))
			w.WriteHeader(200)
			_, _ = w.Write(b)
		}
	default:
		h.reject(w, r)
	}
}
func (h *RelayHandler) create(w http.ResponseWriter, r *http.Request, tok string) {
	// The immutable response metadata are copied while owning the state lock;
	// no network response write is done under it.
	sessionToken, mode, status := h.exchange(r, tok)
	if status == 503 {
		retry(w)
		return
	}
	if status != 200 {
		h.reject(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Session-Token", sessionToken)
	w.Header().Set("X-Down-Cursor", "0")
	w.Header().Set("X-Carrier-Mode", mode)
	w.WriteHeader(200)
	_, _ = w.Write(welcomeFrame)
}
func (h *RelayHandler) exchange(r *http.Request, tok string) (string, string, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.expireLocked(time.Now())
	b := h.boot[tok]
	if b == nil {
		return "", "", 404
	}
	if b.session == nil {
		submitter, ok := requestIP(r)
		if !ok {
			return "", "", 404
		}
		ipCount := 0
		for _, s := range h.sessions {
			if s.submitter == submitter {
				ipCount++
			}
		}
		if len(h.sessions) >= h.cfg.Limits.MaxSessionsGlobal || (h.cfg.Limits.MaxSessionsPerIP > 0 && ipCount >= h.cfg.Limits.MaxSessionsPerIP) || !h.sessionBucket.allow(time.Now(), h.cfg.Limits.NewSessionsPerMinute, h.cfg.Limits.NewSessionsBurst) {
			return "", "", 503
		}
		newToken, e := h.mintToken(2)
		if e != nil {
			return "", "", 503
		}
		sess, e := h.mgr.Open(r.Context(), b.profile.Name, b.profile.Backend, b.profile.CarrierMode)
		if e != nil {
			return "", "", 503
		}
		b.sessionToken = newToken
		b.session = sess
		h.sessions[newToken] = &relaySession{submitter: submitter, profile: b.profile, session: sess, touched: time.Now()}
	} else if h.sessions[b.sessionToken] == nil {
		return "", "", 404
	}
	return b.sessionToken, b.profile.CarrierMode, 200
}

func (h *RelayHandler) remove(tok string, s *relaySession) {
	h.mu.Lock()
	if h.sessions[tok] == s {
		delete(h.sessions, tok)
		h.retireLocked(tok, time.Now())
	}
	h.mu.Unlock()
	s.session.Close()
}

// RFC6455 frame implementation limited to required binary/control frames.
// Client frames must be masked; lengths must use their shortest encoding.
type wsCarrier struct {
	maxBody int
	reserve func(int) bool
	release func(int)
	c       net.Conn
	r       *bufio.Reader
	w       *bufio.Writer
	mu      sync.Mutex
}

func (w *wsCarrier) send(op byte, b []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if e := w.c.SetWriteDeadline(time.Now().Add(30 * time.Second)); e != nil {
		return e
	}
	header := []byte{0x80 | op}
	n := len(b)
	switch {
	case n < 126:
		header = append(header, byte(n))
	case n <= 65535:
		header = append(header, 126, byte(n>>8), byte(n))
	default:
		var x [8]byte
		binary.BigEndian.PutUint64(x[:], uint64(n))
		header = append(append(header, 127), x[:]...)
	}
	if _, e := w.w.Write(header); e != nil {
		return e
	}
	if _, e := w.w.Write(b); e != nil {
		return e
	}
	return w.w.Flush()
}
func (w *wsCarrier) readFrame() (op byte, fin bool, b []byte, err error) {
	a, e := w.r.ReadByte()
	if e != nil {
		return 0, false, nil, e
	}
	c, e := w.r.ReadByte()
	if e != nil {
		return 0, false, nil, e
	}
	op = a & 15
	fin = a&128 != 0
	if a&0x70 != 0 || c&128 == 0 {
		return 0, false, nil, ErrInvalid
	}
	n := uint64(c & 127)
	if n == 126 {
		var x [2]byte
		if _, e = io.ReadFull(w.r, x[:]); e != nil {
			return 0, false, nil, e
		}
		n = uint64(binary.BigEndian.Uint16(x[:]))
		if n < 126 {
			return 0, false, nil, ErrInvalid
		}
	} else if n == 127 {
		var x [8]byte
		if _, e = io.ReadFull(w.r, x[:]); e != nil {
			return 0, false, nil, e
		}
		n = binary.BigEndian.Uint64(x[:])
		if n <= 65535 {
			return 0, false, nil, ErrInvalid
		}
	}
	if n > uint64(w.maxBody) || (op >= 8 && (!fin || n > 125)) {
		return 0, false, nil, ErrInvalid
	}
	var mask [4]byte
	if _, e = io.ReadFull(w.r, mask[:]); e != nil {
		return 0, false, nil, e
	}
	if w.reserve != nil && !w.reserve(int(n)) {
		return 0, false, nil, ErrRetry
	}
	b = make([]byte, int(n))
	if _, e = io.ReadFull(w.r, b); e != nil {
		if w.release != nil {
			w.release(int(n))
		}
		return 0, false, nil, e
	}
	for i := range b {
		b[i] ^= mask[i&3]
	}
	return op, fin, b, nil
}
func hasHeaderToken(v, name string) bool {
	for _, part := range strings.Split(v, ",") {
		if strings.EqualFold(strings.TrimSpace(part), name) {
			return true
		}
	}
	return false
}
func (h *RelayHandler) handleWS(w http.ResponseWriter, r *http.Request, tok string, lane uint32, protocol string) {
	if r.Method != "GET" || r.URL.Path != "/api/v1/ws" || r.URL.RawQuery != "" || r.URL.RawPath != "" || !hasHeaderToken(r.Header.Get("Connection"), "upgrade") || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || r.Header.Get("Sec-WebSocket-Version") != "13" {
		h.reject(w, r)
		return
	}
	key, ok := singleHeader(r, "Sec-WebSocket-Key")
	raw, e := base64.StdEncoding.Strict().DecodeString(key)
	if !ok || e != nil || len(raw) != 16 {
		h.reject(w, r)
		return
	}
	h.mu.Lock()
	s := h.sessions[tok]
	if s != nil {
		s.touched = time.Now()
	}
	h.mu.Unlock()
	if s == nil || (lane == 0 && s.profile.CarrierMode != "websocket") || (lane != 0 && s.profile.CarrierMode != "websocket-lanes") {
		h.reject(w, r)
		return
	}
	if e = s.session.AttachWS(lane); e != nil {
		h.reject(w, r)
		return
	}
	defer func() {
		s.session.DetachWS(lane)
		if lane == 0 {
			h.remove(tok, s)
		}
	}()
	hij, ok := w.(http.Hijacker)
	if !ok {
		h.reject(w, r)
		return
	}
	c, rw, e := hij.Hijack()
	if e != nil {
		return
	}
	defer c.Close()
	_ = c.SetDeadline(time.Time{})
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	_, e = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: %s\r\nCache-Control: no-store\r\n\r\n", base64.StdEncoding.EncodeToString(sum[:]), protocol)
	if e != nil || rw.Flush() != nil {
		return
	}
	ws := &wsCarrier{maxBody: h.cfg.Limits.CarrierBatchBytes, c: c, r: rw.Reader, w: rw.Writer, reserve: h.reserveWSInput, release: h.releaseWSInput}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		defer cancel()
		var accum []byte
		reserved := 0
		defer func() { h.releaseWSInput(reserved) }()
		fragmented := false
		for {
			if c.SetReadDeadline(time.Now().Add(2*h.cfg.Timeouts.LongPoll)) != nil {
				return
			}
			op, fin, b, e := ws.readFrame()
			if e != nil {
				return
			}
			reserved += len(b)
			switch op {
			case 8:
				_ = ws.send(8, []byte{3, 232})
				return
			case 9:
				s.session.WSPeerActivity(lane)
				if ws.send(10, b) != nil {
					return
				}
				h.releaseWSInput(len(b))
				reserved -= len(b)
				continue
			case 10:
				s.session.WSPeerActivity(lane)
				h.releaseWSInput(len(b))
				reserved -= len(b)
				continue
			case 2:
				if fragmented {
					return
				}
				accum = b
				fragmented = !fin
			case 0:
				if !fragmented || len(accum)+len(b) > h.cfg.Limits.CarrierBatchBytes {
					return
				}
				accum = append(accum, b...)
				fragmented = !fin
			default:
				return
			}
			if fragmented {
				continue
			}
			if len(accum) == 0 {
				return
			}
			writeCtx, stop := context.WithTimeout(ctx, 30*time.Second)
			for {
				e = s.session.WSUp(writeCtx, lane, accum)
				if !errors.Is(e, ErrRetry) {
					break
				}
				select {
				case <-writeCtx.Done():
					e = writeCtx.Err()
				case <-time.After(20 * time.Millisecond):
					continue
				}
				break
			}
			stop()
			if e != nil {
				return
			}
			accum = nil
			h.releaseWSInput(reserved)
			reserved = 0
			h.mu.Lock()
			s.touched = time.Now()
			h.mu.Unlock()
		}
	}()
	defer func() { cancel(); _ = c.Close(); <-readerDone }()
	for {
		poll, stop := context.WithTimeout(ctx, h.cfg.Timeouts.LongPoll)
		b, closed, e := s.session.WSDown(poll, lane)
		stop()
		if ctx.Err() != nil {
			return
		}
		if errors.Is(e, context.DeadlineExceeded) || (e == nil && len(b) == 0 && !closed) {
			if ws.send(9, nil) != nil {
				return
			}
			continue
		}
		if e != nil {
			return
		}
		if len(b) > 0 {
			if ws.send(2, b) != nil {
				return
			}
			s.session.WSDelivered(lane)
			h.mu.Lock()
			s.touched = time.Now()
			h.mu.Unlock()
		}
		if closed {
			_ = ws.send(8, []byte{3, 232})
			return
		}
	}
}

// One bucket per process-wide admission class. RemoteAddr is intentionally used
// rather than trusting spoofable client forwarding headers.
type rateBucket struct {
	at     time.Time
	credit float64
}

func (b *rateBucket) allow(now time.Time, perMinute, burst int) bool {
	if perMinute <= 0 || burst <= 0 {
		return false
	}
	if b.at.IsZero() {
		b.credit = float64(burst)
	} else {
		b.credit += now.Sub(b.at).Seconds() * float64(perMinute) / 60
		if b.credit > float64(burst) {
			b.credit = float64(burst)
		}
	}
	b.at = now
	if b.credit < 1 {
		return false
	}
	b.credit--
	return true
}
func requestIP(r *http.Request) (string, bool) {
	host, _, e := net.SplitHostPort(r.RemoteAddr)
	if e != nil {
		return "", false
	}
	addr, e := netip.ParseAddr(host)
	if e != nil || addr.Zone() != "" {
		return "", false
	}
	addr = addr.Unmap()
	vals := r.Header.Values("X-Forwarded-For")
	if !addr.IsLoopback() {
		return addr.String(), true
	}
	if len(vals) == 0 {
		return addr.String(), true
	}
	if len(vals) != 1 {
		return "", false
	}
	v := vals[0]
	forward, e := netip.ParseAddr(v)
	if e != nil || forward.Zone() != "" || forward.String() != v {
		return "", false
	}
	return forward.Unmap().String(), true
}

// Frozen-v1 default: uniformly random opaque 32-byte tokens. A separately
// configured private key opts into independently domain-separated provenance.
// That extension recognizes authentic stale tokens on non-carrier paths after
// restart; no legacy key or token format is adopted or promised.
func (h *RelayHandler) mintToken(kind byte) (string, error) {
	if h.signer != nil {
		return h.signer.mint(kind)
	}
	var raw [32]byte
	if _, e := io.ReadFull(rand.Reader, raw[:]); e != nil {
		return "", e
	}
	return b64.EncodeToString(raw[:]), nil
}
func (h *RelayHandler) tokenKind(v string) byte {
	if !bridgeTokenOK(v) {
		return 0
	}
	if h.signer != nil {
		return h.signer.kind(v, false)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, ok := h.boot[v]; ok {
		return 1
	}
	if _, ok := h.sessions[v]; ok {
		return 2
	}
	if _, ok := h.retired[v]; ok {
		return 3
	}
	return 0
}
func (h *RelayHandler) metadataToken(v string) bool {
	if h.signer != nil {
		return h.signer.kind(v, true) != 0
	}
	return h.tokenKind(v) != 0
}
func (h *RelayHandler) retireLocked(token string, now time.Time) {
	if h.retired == nil {
		return
	}
	if len(h.retired) >= 4096 {
		var oldest string
		var until time.Time
		for k, t := range h.retired {
			if oldest == "" || t.Before(until) {
				oldest = k
				until = t
			}
		}
		delete(h.retired, oldest)
	}
	h.retired[token] = now.Add(bootstrapTTL)
}
func (h *RelayHandler) capProfile(raw string) (profile Profile, ok bool) {
	if !bridgeTokenOK(raw) {
		return
	}
	for cap, p := range h.caps {
		match := subtle.ConstantTimeCompare([]byte(raw), []byte(cap))
		if match == 1 {
			profile = p
			ok = true
		}
	}
	return
}

type uploadKey struct {
	token string
	lane  uint32
}

func (h *RelayHandler) acquireUpload(token string, lane uint32) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := uploadKey{token, lane}
	if _, ok := h.uploads[k]; ok {
		return false
	}
	limit := h.cfg.Limits.MaxPendingGlobal / h.cfg.Limits.CarrierBatchBytes
	if limit < 1 {
		return false
	}
	if limit > 128 {
		limit = 128
	}
	if len(h.uploads) >= limit {
		return false
	}
	h.uploads[k] = struct{}{}
	return true
}
func (h *RelayHandler) releaseUpload(token string, lane uint32) {
	h.mu.Lock()
	delete(h.uploads, uploadKey{token, lane})
	h.mu.Unlock()
}

// Transport staging is separately bounded in addition to the session manager's
// authenticated pending-queue budget. Charge twice the input size plus a
// conservative frame allowance for fragments and concatenation buffers.
func (h *RelayHandler) reserveWSInput(n int) bool {
	charge := int64(n) * 2
	limit := int64(h.cfg.Limits.MaxPendingGlobal) / 2
	if charge > limit {
		return false
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		old := h.wsInputBytes.Load()
		if old+charge <= limit && h.wsInputBytes.CompareAndSwap(old, old+charge) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		select {
		case <-h.done:
			return false
		case <-time.After(10 * time.Millisecond):
		}
	}
}
func (h *RelayHandler) releaseWSInput(n int) { h.wsInputBytes.Add(-int64(n) * 2) }

// HTTP response staging is separate from pending/replay queues: the session
// owns its one replay buffer until acknowledged; at most one copied response
// per session/lane may be writing concurrently. Parked polls reserve nothing.
// A global and per-session byte budget bounds independent lanes' copies, with
// a fixed conservative object allowance per active response. Never hold this
// mutex while invoking Session methods (reservation runs under Session.mu).
func (h *RelayHandler) reserveDownload(token string, lane uint32, n int, p Profile) bool {
	if n <= 0 || n > h.cfg.Limits.CarrierBatchBytes {
		return false
	}
	charge := n + 256
	global := h.cfg.Limits.MaxPendingGlobal / 2
	minimum := h.cfg.Limits.CarrierBatchBytes + 256
	if global < minimum && h.cfg.Limits.MaxPendingGlobal >= minimum {
		global = minimum
	}
	perSession := h.cfg.Limits.MaxPendingPerSession
	if p.Limits.MaxPendingPerSession > 0 && p.Limits.MaxPendingPerSession < perSession {
		perSession = p.Limits.MaxPendingPerSession
	}
	if global < charge || perSession < charge {
		return false
	}
	h.downloadMu.Lock()
	defer h.downloadMu.Unlock()
	k := uploadKey{token, lane}
	if _, ok := h.downloads[k]; ok {
		return false
	}
	if h.downloadBytes > global-charge || h.downloadPerSession[token] > perSession-charge {
		return false
	}
	h.downloads[k] = charge
	h.downloadBytes += charge
	h.downloadPerSession[token] += charge
	return true
}
func (h *RelayHandler) releaseDownload(token string, lane uint32) {
	h.downloadMu.Lock()
	defer h.downloadMu.Unlock()
	k := uploadKey{token, lane}
	n := h.downloads[k]
	if n == 0 {
		return
	}
	delete(h.downloads, k)
	h.downloadBytes -= n
	h.downloadPerSession[token] -= n
	if h.downloadPerSession[token] == 0 {
		delete(h.downloadPerSession, token)
	}
	close(h.downloadChanged)
	h.downloadChanged = make(chan struct{})
}

// A parked poll holds no payload lease. Only the newest admitted poll per
// session/lane is tracked; replacing it cancels its predecessor before the
// new poll enters the session. Global and per-session counts follow configured
// stream/session ceilings, so bogus lane IDs cannot park unbounded requests.
type pollAdmission struct {
	ctx    context.Context
	cancel context.CancelFunc
}

func (h *RelayHandler) beginPoll(parent context.Context, token string, lane uint32, p Profile) (*pollAdmission, bool) {
	h.pollMu.Lock()
	defer h.pollMu.Unlock()
	k := uploadKey{token, lane}
	old := h.polls[k]
	if old == nil {
		limit := h.cfg.Limits.MaxStreamsPerSession
		if p.Limits.MaxStreamsPerSession > 0 && p.Limits.MaxStreamsPerSession < limit {
			limit = p.Limits.MaxStreamsPerSession
		}
		if len(h.polls) >= h.cfg.Limits.MaxStreamsGlobal+h.cfg.Limits.MaxSessionsGlobal || h.pollsPerSession[token] >= limit+1 {
			return nil, false
		}
		h.pollsPerSession[token]++
	} else {
		old.cancel()
	}
	ctx, cancel := context.WithCancel(parent)
	a := &pollAdmission{ctx, cancel}
	h.polls[k] = a
	return a, true
}
func (h *RelayHandler) endPoll(token string, lane uint32, a *pollAdmission) {
	a.cancel()
	h.pollMu.Lock()
	defer h.pollMu.Unlock()
	k := uploadKey{token, lane}
	if h.polls[k] != a {
		return
	}
	delete(h.polls, k)
	h.pollsPerSession[token]--
	if h.pollsPerSession[token] == 0 {
		delete(h.pollsPerSession, token)
	}
}
func (h *RelayHandler) downloadWait() <-chan struct{} {
	h.downloadMu.Lock()
	defer h.downloadMu.Unlock()
	return h.downloadChanged
}
func boundedPollPause(ctx context.Context, changed <-chan struct{}) {
	timer := time.NewTimer(25 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-changed:
	case <-timer.C:
	}
}
