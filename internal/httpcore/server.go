// MIT — compatible transport for Onyx-Panel Next.
package httpcore

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Role string

const (
	Admin    Role = "admin"
	Observer Role = "observer"
	External Role = "external"
	Node     Role = "node"
)

type Principal struct {
	Role    Role
	Session string
}
type Access uint8

const (
	Public Access = iota
	Session
	AdminOnly
	ExternalBearer
	NodeBearer
)

type Authorizer interface {
	Session(*http.Request) (Principal, bool)
	CSRF(Principal, string) bool
	External(*http.Request) bool
	Node(*http.Request) bool
}
type Request struct {
	Writer    http.ResponseWriter
	HTTP      *http.Request
	Principal Principal
	Path      string
	Form      url.Values
}
type Handler func(*Request)
type route struct {
	access    Access
	handler   Handler
	formLimit int64
}
type routeKey struct{ method, path string }
type Config struct {
	Prefix      string
	Auth        Authorizer
	Translate   func(string, string) string
	PublicAsset func(http.ResponseWriter, *http.Request) bool
	// Admission runs before bearer authentication (which may write an audit timestamp),
	// or after session/CSRF checks. It may terminate a request by writing its response.
	Admission func(*Request, Access) (release func(), accepted bool)
}
type Router struct {
	config  Config
	routes  map[routeKey]route
	globals map[routeKey]route
	dynamic []struct {
		method, prefix, suffix string
		route                  route
	}
	started       bool
	globalDynamic []struct {
		method, prefix, suffix string
		route                  route
	}
	mu sync.RWMutex
}

var prefixRE = regexp.MustCompile(`^/[a-z0-9][a-z0-9-]{2,58}[a-z0-9]$`)

func New(c Config) (*Router, error) {
	if !prefixRE.MatchString(c.Prefix) || reservedPrefix(c.Prefix) {
		return nil, errors.New("invalid panel path")
	}
	if c.Auth == nil {
		return nil, errors.New("missing authorizer")
	}
	return &Router{config: c, routes: make(map[routeKey]route), globals: make(map[routeKey]route)}, nil
}
func reservedPrefix(path string) bool {
	switch path {
	case "/onyx-sub", "/onyx-invite", "/onyx-status", "/onyx-api", "/wpp-api", "/wpp-sub":
		return true
	}
	return false
}

// Cookie-authenticated mutations always require an explicit bounded form
// and CSRF verification; adding a new route cannot accidentally bypass it.
func safeRoute(method, path string, access Access, formLimit int64) bool {
	if access != Session && access != AdminOnly {
		return true
	}
	if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
		return true
	}
	return formLimit > 0 && (access == AdminOnly || method == http.MethodPost && path == "/logout")
}
func (s *Router) Prefix() string { return s.config.Prefix }
func (s *Router) Add(method, path string, access Access, formLimit int64, h Handler) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return errors.New("router sealed")
	}
	if h == nil || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#") || !safeRoute(method, path, access, formLimit) {
		return errors.New("invalid route")
	}
	key := routeKey{method, path}
	if _, ok := s.routes[key]; ok {
		return fmt.Errorf("duplicate route %s %s", method, path)
	}
	s.routes[key] = route{access, h, formLimit}
	return nil
}

// AddGlobal registers an explicitly public or node-token protected full URI.
// It never exposes a panel-relative admin route outside the secret prefix.
func (s *Router) AddGlobal(method, path string, access Access, h Handler) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started || h == nil || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#") || (access != Public && access != NodeBearer) {
		return errors.New("invalid global route")
	}
	k := routeKey{method, path}
	if _, ok := s.globals[k]; ok {
		return errors.New("duplicate global route")
	}
	s.globals[k] = route{access, h, 0}
	return nil
}
func (s *Router) AddGlobalPattern(method, prefix, suffix string, access Access, h Handler) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started || h == nil || !strings.HasPrefix(prefix, "/") || !strings.HasSuffix(prefix, "/") || (access != Public && access != NodeBearer) {
		return errors.New("invalid global pattern")
	}
	for _, p := range s.globalDynamic {
		if p.method == method && p.prefix == prefix && p.suffix == suffix {
			return errors.New("duplicate global pattern")
		}
	}
	s.globalDynamic = append(s.globalDynamic, struct {
		method, prefix, suffix string
		route                  route
	}{method, prefix, suffix, route{access, h, 0}})
	return nil
}
func (s *Router) global(method, path string) (route, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.globals[routeKey{method, path}]
	if ok {
		return d, true
	}
	for _, p := range s.globalDynamic {
		if p.method != method || !strings.HasPrefix(path, p.prefix) || !strings.HasSuffix(path, p.suffix) || len(path) <= len(p.prefix)+len(p.suffix) {
			continue
		}
		middle := path[len(p.prefix) : len(path)-len(p.suffix)]
		if middle != "" && !strings.Contains(middle, "/") {
			return p.route, true
		}
	}
	return route{}, false
}

// AddPattern matches only one nonempty path segment between fixed prefix and suffix.
// Use distinct, explicit patterns; no broad prefix wildcard for admin actions.
func (s *Router) AddPattern(method, prefix, suffix string, access Access, formLimit int64, h Handler) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return errors.New("router sealed")
	}
	if h == nil || !strings.HasPrefix(prefix, "/") || !strings.HasSuffix(prefix, "/") || !safeRoute(method, prefix+suffix, access, formLimit) {
		return errors.New("invalid pattern")
	}
	for _, p := range s.dynamic {
		if p.method == method && p.prefix == prefix && p.suffix == suffix {
			return errors.New("duplicate pattern")
		}
	}
	s.dynamic = append(s.dynamic, struct {
		method, prefix, suffix string
		route                  route
	}{method, prefix, suffix, route{access, h, formLimit}})
	return nil
}
func (s *Router) Seal() { s.mu.Lock(); s.started = true; s.mu.Unlock() }
func (s *Router) lookup(method, path string) (route, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.routes[routeKey{method, path}]
	if ok {
		return d, true
	}
	for _, p := range s.dynamic {
		if p.method != method || !strings.HasPrefix(path, p.prefix) || !strings.HasSuffix(path, p.suffix) || len(path) <= len(p.prefix)+len(p.suffix) {
			continue
		}
		middle := path[len(p.prefix) : len(path)-len(p.suffix)]
		if middle != "" && !strings.Contains(middle, "/") {
			return p.route, true
		}
	}
	return route{}, false
}
func security(h http.Header) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; manifest-src 'self'; worker-src 'self'")
	h.Set("Cache-Control", "no-store, private")
}
func async(r *http.Request) bool {
	return r.Header.Get("X-Onyx-Async") == "1" || strings.EqualFold(r.Header.Get("Sec-Fetch-Dest"), "empty")
}
func validRawPath(r *http.Request) bool {
	raw := strings.ToLower(r.URL.EscapedPath())
	for _, runeValue := range r.URL.Path {
		if runeValue < 32 || runeValue == 127 {
			return false
		}
	}
	if strings.ContainsAny(r.URL.Path, "\\\x00") || strings.Contains(raw, "%2f") || strings.Contains(raw, "%5c") || strings.Contains(raw, "%00") {
		return false
	}
	for _, part := range strings.Split(r.URL.Path, "/") {
		if part == "." || part == ".." {
			return false
		}
	}
	return !strings.Contains(r.URL.Path, "//")
}
func (s *Router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	security(w.Header())
	if !validRawPath(r) {
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}
	// Local health is not a public root endpoint.
	if r.URL.Path == s.config.Prefix+"/__health" && r.Method == "GET" {
		WriteText(w, r, 200, "text/plain; charset=utf-8", "OK")
		return
	}
	if !strings.HasPrefix(r.URL.Path, s.config.Prefix+"/") && r.URL.Path != s.config.Prefix {
		// Explicit public subscription/node endpoints registered by full path only.
		if d, ok := s.global(r.Method, r.URL.Path); ok {
			s.dispatch(w, r, r.URL.Path, d)
			return
		}
		// Browser automatic favicon fetch has a legacy public route.
		if r.URL.Path == "/favicon.ico" && (r.Method == http.MethodGet || r.Method == http.MethodHead) && s.config.PublicAsset != nil && s.config.PublicAsset(w, r) {
			return
		}
		http.NotFound(w, r)
		return
	}
	rel := strings.TrimPrefix(r.URL.Path, s.config.Prefix)
	if rel == "" {
		rel = "/"
	}
	// Explicit registered routes (notably admin /__qr) take precedence over
	// the public asset provider, which may claim all /__ paths including 404.
	if d, ok := s.lookup(r.Method, rel); ok {
		s.dispatch(w, r, rel, d)
		return
	}
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && s.config.PublicAsset != nil && strings.HasPrefix(rel, "/__") && s.config.PublicAsset(w, r) {
		return
	}
	http.NotFound(w, r)
}
func (s *Router) dispatch(w http.ResponseWriter, r *http.Request, path string, d route) {
	if !safeRoute(r.Method, path, d.access, d.formLimit) {
		http.Error(w, "Forbidden", 403)
		return
	}
	q := &Request{Writer: w, HTTP: r, Path: path}
	if d.access == ExternalBearer && s.config.Admission != nil {
		release, accepted := s.config.Admission(q, d.access)
		if !accepted {
			return
		}
		if release != nil {
			defer release()
		}
	}
	switch d.access {
	case Session, AdminOnly:
		p, ok := s.config.Auth.Session(r)
		if !ok {
			if async(r) {
				WriteJSON(w, r, 401, map[string]any{"ok": false, "message": "Требуется вход."})
			} else {
				Redirect(w, s.config.Prefix+"/login")
			}
			return
		}
		if p.Role != Admin && p.Role != Observer {
			http.Error(w, "Forbidden", 403)
			return
		}
		q.Principal = p
		if d.access == AdminOnly && p.Role != Admin {
			if r.Method == "GET" {
				Redirect(w, s.config.Prefix+"/dashboard")
				return
			}
			WriteJSON(w, r, 403, map[string]any{"ok": false, "message": "Режим наблюдателя: доступ только для чтения."})
			return
		}
	case ExternalBearer:
		if !s.config.Auth.External(r) {
			WriteJSON(w, r, 401, map[string]any{"ok": false, "message": "Unauthorized"})
			return
		}
		q.Principal = Principal{Role: External}
	case NodeBearer:
		if !s.config.Auth.Node(r) {
			w.Header().Set("WWW-Authenticate", `Bearer realm="Onyx Panel API"`)
			WriteJSON(w, r, 401, map[string]any{"ok": false, "message": "Unauthorized"})
			return
		}
		q.Principal = Principal{Role: Node}
	case Public:
	default:
		http.Error(w, "Forbidden", 403)
		return
	}
	if d.formLimit > 0 {
		v, err := Form(w, r, d.formLimit)
		if err != nil {
			WriteJSON(w, r, 400, map[string]any{"ok": false, "message": "Некорректный запрос."})
			return
		}
		q.Form = v
		if d.access == AdminOnly || d.access == Session {
			if !s.config.Auth.CSRF(q.Principal, v.Get("csrf")) {
				WriteJSON(w, r, 403, map[string]any{"ok": false, "message": "Недействительный запрос. Обновите страницу и попробуйте снова."})
				return
			}
		}
	}
	if d.access != ExternalBearer && s.config.Admission != nil {
		release, accepted := s.config.Admission(q, d.access)
		if !accepted {
			return
		}
		if release != nil {
			defer release()
			// Credential rotation or observer revocation may have completed
			// while this request awaited admission.
			if d.access == Session || d.access == AdminOnly {
				current, ok := s.config.Auth.Session(r)
				if !ok || current != q.Principal {
					WriteJSON(w, r, 401, map[string]any{"ok": false, "message": "Требуется вход."})
					return
				}
			}
		}
	}
	d.handler(q)
}
func Form(w http.ResponseWriter, r *http.Request, maximum int64) (url.Values, error) {
	if maximum <= 0 || r.ContentLength > maximum {
		return nil, errors.New("form too large")
	}
	// Only parse an URL-encoded body. No query-value merging or multipart.
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "application/x-www-form-urlencoded" {
		return nil, errors.New("invalid form content type")
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maximum))
	if err != nil {
		return nil, err
	}
	// Reject field floods before ParseQuery allocates strings and maps for
	// every field (import forms deliberately permit large encoded payloads).
	if bytes.Count(b, []byte("&")) >= 32 {
		return nil, errors.New("too many form fields")
	}
	v, err := url.ParseQuery(string(b))
	if err != nil {
		return nil, err
	}
	n := 0
	for k, a := range v {
		n += len(a)
		if len(a) > 1 {
			v[k] = a[len(a)-1:]
		}
	}
	if n > 32 {
		return nil, errors.New("too many form fields")
	}
	return v, nil
}
func ReadObject(w http.ResponseWriter, r *http.Request, maximum int64) (map[string]any, error) {
	if maximum <= 0 || r.ContentLength > maximum {
		return nil, errors.New("invalid JSON size")
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maximum))
	dec.UseNumber()
	var v map[string]any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if v == nil {
		return nil, errors.New("JSON object required")
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	return v, nil
}
func Redirect(w http.ResponseWriter, location string) {
	w.Header().Set("Location", location)
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(303)
}
func WriteJSON(w http.ResponseWriter, r *http.Request, status int, v any) {
	b, e := json.Marshal(v)
	if e != nil {
		http.Error(w, "Internal error", 500)
		return
	}
	write(w, r, status, "application/json; charset=utf-8", b)
}
func WriteText(w http.ResponseWriter, r *http.Request, status int, typ, body string) {
	write(w, r, status, typ, []byte(body))
}

var gzPool = sync.Pool{New: func() any { z, _ := gzip.NewWriterLevel(io.Discard, gzip.DefaultCompression); return z }}

func acceptsGzip(h string) bool {
	for _, part := range strings.Split(h, ",") {
		parts := strings.Split(part, ";")
		if strings.ToLower(strings.TrimSpace(parts[0])) != "gzip" {
			continue
		}
		q := 1.0
		for _, p := range parts[1:] {
			k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
			if ok && strings.EqualFold(strings.TrimSpace(k), "q") {
				f, e := strconv.ParseFloat(strings.TrimSpace(v), 64)
				if e != nil {
					return false
				}
				q = f
			}
		}
		return q > 0 && q <= 1
	}
	return false
}
func write(w http.ResponseWriter, r *http.Request, status int, typ string, b []byte) {
	h := w.Header()
	security(h)
	h.Set("Content-Type", typ)
	h.Set("Vary", "Accept-Encoding")
	// Compression is streamed, not copied into a second full-payload allocation.
	if len(b) > 2048 && acceptsGzip(r.Header.Get("Accept-Encoding")) && r.Method != "HEAD" {
		h.Del("Content-Length")
		h.Set("Content-Encoding", "gzip")
		w.WriteHeader(status)
		z := gzPool.Get().(*gzip.Writer)
		z.Reset(w)
		_, _ = z.Write(b)
		_ = z.Close()
		z.Reset(io.Discard)
		gzPool.Put(z)
		return
	}
	h.Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(status)
	if r.Method != "HEAD" {
		_, _ = w.Write(b)
	}
}
func (s *Router) HTML(w http.ResponseWriter, r *http.Request, status int, html string) {
	if s.config.Translate != nil {
		html = s.config.Translate(r.Header.Get("Accept-Language"), html)
	}
	WriteText(w, r, status, "text/html; charset=utf-8", html)
}

// Listener is deliberately restricted to loopback; Caddy remains the TLS edge.
func LocalHTTP(addr string, h http.Handler) (*http.Server, error) {
	host, port, e := net.SplitHostPort(addr)
	if e != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return nil, errors.New("panel must bind a loopback IP")
	}
	n, e := strconv.Atoi(port)
	if e != nil || n < 1 || n > 65535 {
		return nil, errors.New("invalid port")
	}
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 32768}, nil
}
func Shutdown(ctx context.Context, s *http.Server) error { return s.Shutdown(ctx) }
