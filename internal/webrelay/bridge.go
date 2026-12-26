// SPDX-License-Identifier: MIT
package webrelay

// Original bridge implementation based solely on publicly documented
// telegramdesktop/tproxy-server/PROTOCOL.md and Onyx's own landing contract.

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/landing"
)

//go:embed bridge_assets/carrier.js
var bridgeScript string

func canonicalBridgeHost(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return false
	}
	for _, l := range strings.Split(host, ".") {
		if len(l) == 0 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	last := host[strings.LastIndexByte(host, '.')+1:]
	return last[0] < '0' || last[0] > '9' // excludes alternate IPv4 spellings
}

func bridgeTokenOK(token string) bool {
	if len(token) != 43 {
		return false
	}
	val, err := base64.RawURLEncoding.Strict().DecodeString(token)
	return err == nil && len(val) == 32
}

// BridgeCapability derives only the public document-selection capability,
// never the independent relay session authentication token.
func BridgeCapability(host string, secret []byte) string {
	if !canonicalBridgeHost(host) || !(len(secret) == 16 || (len(secret) == 17 && secret[0] == 0xdd)) {
		return ""
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("tdesktop-web-proxy-bridge-v1\n" + host))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

const bridgePermissions = "accelerometer=(), ambient-light-sensor=(), autoplay=(), camera=(), clipboard-read=(), clipboard-write=(), display-capture=(), encrypted-media=(), fullscreen=(), gamepad=(), geolocation=(), gyroscope=(), hid=(), magnetometer=(), microphone=(), midi=(), payment=(), picture-in-picture=(), publickey-credentials-get=(), screen-wake-lock=(), serial=(), usb=(), xr-spatial-tracking=()"

func ServeBridgePage(w http.ResponseWriter, host, mode, bootstrap string) error {
	return ServeBridgePageWithLimit(w, host, mode, bootstrap, 2<<20, 1<<20)
}
func ServeBridgePageWithLimit(w http.ResponseWriter, host, mode, bootstrap string, batchLimit, frameLimit int) error {
	if !canonicalBridgeHost(host) || !bridgeTokenOK(bootstrap) || frameLimit < 4 || frameLimit > 1<<20 || batchLimit < frameLimit+8 || batchLimit > 2<<20 {
		return errors.New("invalid bridge settings")
	}
	switch mode {
	case "https", "https-lanes", "websocket", "websocket-lanes":
	default:
		return errors.New("invalid bridge carrier")
	}
	var random [24]byte
	if _, e := rand.Read(random[:]); e != nil {
		return errors.New("bridge nonce generation failed")
	}
	nonce := base64.StdEncoding.EncodeToString(random[:])
	h := w.Header()
	// Front proxy must preserve the separate relay/ordinary-site CSP. An
	// opaque-origin sandbox makes the same-origin carrier unusable.
	for _, k := range []string{"X-Frame-Options", "Cross-Origin-Opener-Policy", "Cross-Origin-Embedder-Policy", "Content-Security-Policy-Report-Only"} {
		h.Del(k)
	}
	h.Set("Content-Security-Policy", fmt.Sprintf("default-src 'none'; base-uri 'none'; child-src 'none'; connect-src 'self' wss://%s; font-src 'none'; form-action 'none'; frame-ancestors http://127.0.0.1:*; frame-src 'none'; img-src 'none'; manifest-src 'none'; media-src 'none'; object-src 'none'; script-src 'nonce-%s'; style-src 'none'; worker-src 'none'; sandbox allow-same-origin allow-scripts", host, nonce))
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-DNS-Prefetch-Control", "off")
	h.Set("Permissions-Policy", bridgePermissions)
	h.Set("Content-Type", "text/html; charset=utf-8")
	// All interpolated values are strictly validated ASCII without quotes or
	// angle brackets. The source asset is self-contained and not user input.
	_, e := fmt.Fprintf(w, "<!doctype html><html><head><meta charset=utf-8><title></title></head><body><script nonce=\"%s\">(()=>{const mode=%q,bootstrap=%q,expectedHost=%q,batchLimit=%d,frameLimit=%d;\n%s\n})();</script></body></html>", nonce, mode, bootstrap, host, batchLimit, frameLimit, bridgeScript)
	return e
}

// PublicSiteHandler serves only operator-controlled static files, with no
// request reflection, auth-dependent behavior, or directory listing. Rooted
// file handles prevent symlink escapes during concurrent publication.
func setPublicHeaders(h http.Header) {
	h.Set("Content-Security-Policy", landing.PublicCSP)
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-DNS-Prefetch-Control", "off")
	h.Set("Permissions-Policy", bridgePermissions)
}

const (
	publicMaxEntries = 4096
	publicMaxDepth   = 32
	publicMaxFile    = 16 << 20
	publicMaxBytes   = 128 << 20
)

type publicAsset struct {
	data     []byte
	modified time.Time
}
type publicSnapshot struct {
	generation os.FileInfo
	files      map[string]publicAsset
}
type publicTree struct {
	root      string
	mu        sync.Mutex
	current   *publicSnapshot
	attempted os.FileInfo
}

func publicSameGeneration(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Mode() != b.Mode() || a.Size() != b.Size() || !a.ModTime().Equal(b.ModTime()) {
		return false
	}
	as, aok := a.Sys().(*syscall.Stat_t)
	bs, bok := b.Sys().(*syscall.Stat_t)
	return aok && bok && as.Ctim == bs.Ctim
}
func loadPublicSnapshot(root string) (*publicSnapshot, error) {
	unsafe := errors.New("invalid or changing public site")
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return nil, unsafe
	}
	// The configured tree root is trusted operator input; reject symbolic paths
	// and keep all descendant operations descriptor-relative with O_NOFOLLOW.
	real, e := filepath.EvalSymlinks(root)
	if e != nil || real != root {
		return nil, unsafe
	}
	fd, e := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return nil, unsafe
	}
	dir := os.NewFile(uintptr(fd), "public-root")
	defer dir.Close()
	generation, e := dir.Stat()
	if e != nil || !generation.IsDir() {
		return nil, unsafe
	}
	s := &publicSnapshot{generation: generation, files: make(map[string]publicAsset)}
	count, total := 0, 0
	var visit func(*os.File, string, int) error
	visit = func(d *os.File, prefix string, depth int) error {
		if depth > publicMaxDepth {
			return unsafe
		}
		before, e := d.Stat()
		if e != nil || !before.IsDir() {
			return unsafe
		}
		for {
			entries, e := d.ReadDir(64)
			if e != nil && e != io.EOF {
				return unsafe
			}
			for _, entry := range entries {
				count++
				if count > publicMaxEntries {
					return unsafe
				}
				name := entry.Name()
				if !fs.ValidPath(name) || strings.ContainsAny(name, "\\\x00") || entry.Type()&os.ModeSymlink != 0 {
					return unsafe
				}
				child, err := syscall.Openat(int(d.Fd()), name, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
				if err != nil {
					return unsafe
				}
				f := os.NewFile(uintptr(child), name)
				fi, err := f.Stat()
				if err != nil {
					f.Close()
					return unsafe
				}
				key := prefix + name
				if fi.IsDir() {
					err = visit(f, key+"/", depth+1)
					f.Close()
					if err != nil {
						return err
					}
					continue
				}
				st, ok := fi.Sys().(*syscall.Stat_t)
				if !fi.Mode().IsRegular() || !ok || st.Nlink != 1 || fi.Size() > publicMaxFile || fi.Size() < 0 || int(fi.Size()) > publicMaxBytes-total {
					f.Close()
					return unsafe
				}
				data, err := io.ReadAll(io.LimitReader(f, int64(publicMaxFile)+1))
				after, aerr := f.Stat()
				f.Close()
				if err != nil || aerr != nil || !publicSameGeneration(fi, after) || int64(len(data)) != fi.Size() || len(data) > publicMaxFile || len(data) > publicMaxBytes-total {
					return unsafe
				}
				total += len(data)
				s.files[key] = publicAsset{data, fi.ModTime()}
			}
			if e == io.EOF {
				break
			}
		}
		after, e := d.Stat()
		if e != nil || !publicSameGeneration(before, after) {
			return unsafe
		}
		return nil
	}
	if e = visit(dir, "", 0); e != nil {
		return nil, e
	}
	after, e := os.Lstat(root)
	if e != nil || !publicSameGeneration(generation, after) {
		return nil, unsafe
	}
	if _, ok := s.files["index.html"]; !ok {
		return nil, unsafe
	}
	return s, nil
}

// NewPublicSiteHandler validates and loads the complete static tree before
// activation. Onyx's own landing editor atomically replaces files in the root
// directory and immediately verifies publication by GET; to support it without
// restarting active streams, generation changes trigger whole-tree validation
// and atomic in-memory snapshot replacement. Invalid changes keep the last
// good image. In-place/nested edits still require normal operator reload.
func NewPublicSiteHandler(root string) (http.Handler, error) {
	s, e := loadPublicSnapshot(root)
	if e != nil {
		return nil, e
	}
	return &publicTree{root: root, current: s, attempted: s.generation}, nil
}

func PublicSiteHandler(root string) http.Handler {
	h, e := NewPublicSiteHandler(root)
	if e == nil {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { setPublicHeaders(w.Header()); http.NotFound(w, r) })
}
func (p *publicTree) snapshot() *publicSnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	gen, e := os.Lstat(p.root)
	if e != nil || !gen.IsDir() || publicSameGeneration(gen, p.attempted) {
		return p.current
	}
	p.attempted = gen
	if next, e := loadPublicSnapshot(p.root); e == nil {
		p.current = next
		p.attempted = next.generation
	}
	return p.current
}
func (s *publicSnapshot) missing(w http.ResponseWriter, r *http.Request) {
	asset, ok := s.files["404.html"]
	if !ok {
		asset = s.files["index.html"]
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", fmt.Sprint(len(asset.data)))
	w.WriteHeader(http.StatusNotFound)
	if r.Method != http.MethodHead {
		_, _ = w.Write(asset.data)
	}
}
func (p *publicTree) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setPublicHeaders(w.Header())
	s := p.snapshot()
	if blockedPublicPath(r.URL.Path) || r.Method != http.MethodGet && r.Method != http.MethodHead ||
		!strings.HasPrefix(r.URL.Path, "/") || strings.ContainsAny(r.URL.Path, "\\\x00") {
		s.missing(w, r)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/")
	if name == "" {
		name = "index.html"
	}
	if !fs.ValidPath(name) || name == "." {
		s.missing(w, r)
		return
	}
	asset, ok := s.files[name]
	if !ok && filepath.Ext(name) == "" {
		name += ".html"
		asset, ok = s.files[name]
	}
	if !ok && name == "favicon.ico" {
		name = "favicon.svg"
		asset, ok = s.files[name]
	}
	if !ok {
		s.missing(w, r)
		return
	}
	http.ServeContent(w, r, filepath.Base(name), asset.modified, bytes.NewReader(asset.data))
}

// The local admin listener is never mirrored on the public origin.
func blockedPublicPath(path string) bool {
	for _, name := range []string{"/metrics", "/healthz", "/readyz", "/admin/metrics", "/admin/healthz", "/admin/readyz", "/debug/pprof", "/admin/debug/pprof", "/api/v1"} {
		if path == name || strings.HasPrefix(path, name+"/") {
			return true
		}
	}
	return false
}

// PublicUpstreamHandler is only the ordinary website fallback. Its caller has
// already isolated authenticated carrier requests. Forward ordinary request
// bodies intact to an explicitly configured local HTTP origin.
func PublicUpstreamHandler(upstream string) http.Handler {
	notFound := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { setPublicHeaders(w.Header()); http.NotFound(w, r) })
	target, e := url.Parse(upstream)
	if e != nil || target.Scheme != "http" || target.User != nil || target.RawQuery != "" || target.ForceQuery || target.RawPath != "" || target.Fragment != "" || (target.Path != "" && target.Path != "/") {
		return notFound
	}
	ep, e := netip.ParseAddrPort(target.Host)
	if e != nil || !ep.Addr().IsLoopback() || ep.Addr().Zone() != "" || ep.Port() == 0 || ep.Port() == 8080 || ep.Port() == 8081 {
		return notFound
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	reverse := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			raw := r.In.URL.RawQuery
			r.SetURL(target)
			r.Out.Host = r.In.Host
			// Keep an ordinary request's raw query (even malformed values) rather
			// than interpreting any public site parameter in the relay.
			r.Out.URL.RawQuery = raw
		},
		Transport: &http.Transport{Proxy: nil, DialContext: dialer.DialContext, ResponseHeaderTimeout: 30 * time.Second, MaxIdleConns: 16, MaxIdleConnsPerHost: 16, IdleConnTimeout: 60 * time.Second},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, _ error) {
			setPublicHeaders(w.Header())
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		},
		// Never send operator request metadata into an error log.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if blockedPublicPath(r.URL.Path) && !strings.HasPrefix(r.URL.Path, "/api/v1/") {
			notFound.ServeHTTP(w, r)
			return
		}
		// Do not allow arbitrary CONNECT tunnels. Ordinary public app WS/SSE
		// are intentionally supported; caller sanitizes reserved API requests.
		if r.Method == http.MethodConnect {
			notFound.ServeHTTP(w, r)
			return
		}
		reverse.ServeHTTP(w, r)
	})
}
