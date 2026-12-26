// SPDX-License-Identifier: MIT
// Package webrelay implements the independently specified Onyx WEB transport.
package webrelay

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/pprof"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	maxRelayConfigBytes  = 1 << 20
	maxRelayCatalogBytes = 16 << 20
	maxRelayProfiles     = 2048
)

// Config is read once before admission starts. Keep raw unknown fields only
// for faithful round-trip inspection; never expose or rewrite the catalogue.
// This type must not be marshaled into public status responses or logged.
type Config struct {
	PublicHostname, Listen, AdminListen, PublicDir, PublicUpstream, ProfilesFile string
	// Optional key path, used only if a transport needs durable token signing.
	TokenKeyFile        string
	EnablePprof         bool
	Profiles            []Profile `json:"-"`
	Limits              RelayLimits
	Timeouts            RelayTimeouts
	Extra, CatalogExtra map[string]json.RawMessage `json:"-"`
}

type Profile struct {
	Name                 string
	Secret               string `json:"-"`
	SecretBytes          []byte `json:"-"`
	Backend, CarrierMode string
	Limits               ProfileLimits
	Extra                map[string]json.RawMessage `json:"-"`
}

// Limits are integers (bytes where the name describes storage). Per-address
// caps of zero explicitly disable that cap; all global caps remain enabled.
type RelayLimits struct {
	MaxSessionsGlobal, MaxStreamsGlobal, MaxBackendDialsInFlight          int
	NewSessionsPerMinute, NewSessionsBurst                                int
	NewStreamsPerMinute, NewStreamsBurst                                  int
	MaxBootstrapsGlobal, NewBootstrapsPerMinute, NewBootstrapsBurst       int
	MaxPendingGlobal, MaxPendingItemsGlobal                               int
	MaxSessionsPerIP, MaxBootstrapsPerIP                                  int
	MaxStreamsPerSession, MaxPendingPerSession, MaxPendingItemsPerSession int
	CarrierBatchBytes, MaxFramePayload                                    int
}

type ProfileLimits struct {
	MaxSessions, MaxStreams, MaxBackendDialsInFlight int
	NewSessionsPerMinute, NewSessionsBurst           int
	NewStreamsPerMinute, NewStreamsBurst             int
	MaxStreamsPerSession, MaxPendingPerSession       int
}

type RelayTimeouts struct {
	ReconnectGrace, LongPoll, BackendDial time.Duration
}

func defaultRelayLimits() RelayLimits {
	return RelayLimits{
		MaxSessionsGlobal: 128, MaxStreamsGlobal: 4096, MaxBackendDialsInFlight: 256,
		NewSessionsPerMinute: 600, NewSessionsBurst: 128,
		NewStreamsPerMinute: 6000, NewStreamsBurst: 512,
		MaxBootstrapsGlobal: 512, NewBootstrapsPerMinute: 1200, NewBootstrapsBurst: 256,
		MaxPendingGlobal: 512 << 20, MaxPendingItemsGlobal: 262144,
		MaxStreamsPerSession: 128, MaxPendingPerSession: 32 << 20, MaxPendingItemsPerSession: 16384,
		CarrierBatchBytes: 2 << 20, MaxFramePayload: 1 << 20,
	}
}

func defaultRelayTimeouts() RelayTimeouts {
	return RelayTimeouts{ReconnectGrace: 2 * time.Minute, LongPoll: 25 * time.Second, BackendDial: 5 * time.Second}
}

// scanRelayJSON rejects duplicate dictionary keys and deeply nested payloads
// before unmarshalling. Duplicate keys must not ambiguously change auth or
// destination policy depending on the parser used.
func scanRelayJSON(d *json.Decoder, depth int) error {
	if depth > 32 {
		return errors.New("relay JSON nesting limit")
	}
	t, e := d.Token()
	if e != nil {
		return e
	}
	switch t {
	case json.Delim('{'):
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			if e != nil {
				return e
			}
			s, ok := k.(string)
			if !ok || seen[s] {
				return errors.New("relay JSON duplicate or invalid field")
			}
			seen[s] = true
			if e = scanRelayJSON(d, depth+1); e != nil {
				return e
			}
		}
		t, e = d.Token()
		if e != nil || t != json.Delim('}') {
			return errors.New("relay JSON object delimiter")
		}
	case json.Delim('['):
		for d.More() {
			if e = scanRelayJSON(d, depth+1); e != nil {
				return e
			}
		}
		t, e = d.Token()
		if e != nil || t != json.Delim(']') {
			return errors.New("relay JSON array delimiter")
		}
	case json.Delim('}'), json.Delim(']'):
		return errors.New("relay JSON unexpected delimiter")
	}
	return nil
}

func relayJSON(raw []byte, max int) (map[string]json.RawMessage, error) {
	if len(raw) == 0 || len(raw) > max || !utf8.Valid(raw) {
		return nil, errors.New("invalid relay JSON size or encoding")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if e := scanRelayJSON(d, 0); e != nil {
		return nil, errors.New("invalid or ambiguous relay JSON")
	}
	if _, e := d.Token(); e != io.EOF {
		return nil, errors.New("trailing relay JSON data")
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || m == nil {
		return nil, errors.New("expected relay JSON object")
	}
	return m, nil
}

func relayString(m map[string]json.RawMessage, key string, def string, required bool) (string, error) {
	raw, ok := m[key]
	if !ok {
		if required {
			return "", fmt.Errorf("missing relay %s", key)
		}
		return def, nil
	}
	delete(m, key)
	var s *string
	if json.Unmarshal(raw, &s) != nil || s == nil || (!utf8.ValidString(*s)) || (required && *s == "") {
		return "", fmt.Errorf("invalid relay %s", key)
	}
	return *s, nil
}
func relayBool(m map[string]json.RawMessage, key string, def bool) (bool, error) {
	raw, ok := m[key]
	if !ok {
		return def, nil
	}
	delete(m, key)
	var v *bool
	if json.Unmarshal(raw, &v) != nil || v == nil {
		return false, fmt.Errorf("invalid relay %s", key)
	}
	return *v, nil
}
func relayNested(m map[string]json.RawMessage, key string) (map[string]json.RawMessage, error) {
	raw, ok := m[key]
	if !ok {
		return map[string]json.RawMessage{}, nil
	}
	delete(m, key)
	return relayJSON(raw, maxRelayConfigBytes)
}

func relayInt(m map[string]json.RawMessage, key string, def, min, max int) (int, error) {
	raw, ok := m[key]
	if !ok {
		return def, nil
	}
	delete(m, key)
	var v *int64
	if json.Unmarshal(raw, &v) != nil || v == nil || *v < int64(min) || *v > int64(max) {
		return 0, fmt.Errorf("invalid relay limit %s", key)
	}
	return int(*v), nil
}

type relayIntField struct {
	name     string
	target   *int
	min, max int
}

func relayReadInts(m map[string]json.RawMessage, fields []relayIntField) error {
	for _, f := range fields {
		v, e := relayInt(m, f.name, *f.target, f.min, f.max)
		if e != nil {
			return e
		}
		*f.target = v
	}
	// Unknown keys in the *policy* object are not metadata. Refuse rather
	// than accept a misspelled resource ceiling or silently broaden policy.
	if len(m) != 0 {
		return errors.New("unsupported relay limit")
	}
	return nil
}

func readRelayLimits(m map[string]json.RawMessage) (RelayLimits, error) {
	v := defaultRelayLimits()
	// Retain effective global ceilings when a session ceiling is omitted.
	explicit := make(map[string]bool, len(m))
	for k := range m {
		explicit[k] = true
	}
	fields := []relayIntField{
		{"max_sessions_global", &v.MaxSessionsGlobal, 1, 8192},
		{"max_streams_global", &v.MaxStreamsGlobal, 1, 65536},
		{"max_backend_dials_in_flight", &v.MaxBackendDialsInFlight, 1, 4096},
		{"new_sessions_per_minute", &v.NewSessionsPerMinute, 1, 100000}, {"new_sessions_burst", &v.NewSessionsBurst, 1, 16384},
		{"new_streams_per_minute", &v.NewStreamsPerMinute, 1, 1000000}, {"new_streams_burst", &v.NewStreamsBurst, 1, 65536},
		{"max_bootstraps_global", &v.MaxBootstrapsGlobal, 1, 65536}, {"new_bootstraps_per_minute", &v.NewBootstrapsPerMinute, 1, 100000}, {"new_bootstraps_burst", &v.NewBootstrapsBurst, 1, 65536},
		{"max_pending_global", &v.MaxPendingGlobal, 1, 1 << 30}, {"max_pending_items_global", &v.MaxPendingItemsGlobal, 1, 1 << 20},
		{"max_sessions_per_ip", &v.MaxSessionsPerIP, 0, 8192}, {"max_bootstraps_per_ip", &v.MaxBootstrapsPerIP, 0, 65536},
		{"max_streams_per_session", &v.MaxStreamsPerSession, 1, 4096}, {"max_pending_per_session", &v.MaxPendingPerSession, 1, 128 << 20}, {"max_pending_items_per_session", &v.MaxPendingItemsPerSession, 1, 131072},
		{"carrier_batch_bytes", &v.CarrierBatchBytes, 12, 2 << 20}, {"max_frame_payload", &v.MaxFramePayload, 4, 1 << 20},
	}
	if e := relayReadInts(m, fields); e != nil {
		return RelayLimits{}, e
	}
	if !explicit["max_streams_per_session"] {
		v.MaxStreamsPerSession = min(v.MaxStreamsPerSession, v.MaxStreamsGlobal)
	}
	if !explicit["max_pending_per_session"] {
		v.MaxPendingPerSession = min(v.MaxPendingPerSession, v.MaxPendingGlobal)
	}
	if !explicit["max_pending_items_per_session"] {
		v.MaxPendingItemsPerSession = min(v.MaxPendingItemsPerSession, v.MaxPendingItemsGlobal)
	}
	if !explicit["max_frame_payload"] {
		v.MaxFramePayload = min(v.MaxFramePayload, v.CarrierBatchBytes-8)
	}
	if v.MaxFramePayload < 4 {
		return RelayLimits{}, errors.New("relay frames require payload headroom")
	}
	if v.MaxStreamsPerSession > v.MaxStreamsGlobal || v.MaxPendingPerSession > v.MaxPendingGlobal || v.MaxPendingItemsPerSession > v.MaxPendingItemsGlobal || v.MaxSessionsPerIP > v.MaxSessionsGlobal || v.MaxBootstrapsPerIP > v.MaxBootstrapsGlobal || v.CarrierBatchBytes < v.MaxFramePayload+8 {
		return RelayLimits{}, errors.New("inconsistent global relay limits")
	}
	// All admitted sessions must have space for control records and at least
	// one full uplink; otherwise the global budget admits deterministic stalls.
	controls := int64(2*(v.MaxStreamsPerSession+2)) * int64(v.MaxSessionsGlobal)
	if controls*272+int64(v.CarrierBatchBytes) >= int64(v.MaxPendingGlobal) || controls >= int64(v.MaxPendingItemsGlobal) {
		return RelayLimits{}, errors.New("insufficient global relay control reserve")
	}
	return v, nil
}

func readProfileLimits(m map[string]json.RawMessage, g RelayLimits) (ProfileLimits, error) {
	v := ProfileLimits{}
	fields := []relayIntField{
		{"max_sessions", &v.MaxSessions, 1, g.MaxSessionsGlobal}, {"max_streams", &v.MaxStreams, 1, g.MaxStreamsGlobal}, {"max_backend_dials_in_flight", &v.MaxBackendDialsInFlight, 1, g.MaxBackendDialsInFlight},
		{"new_sessions_per_minute", &v.NewSessionsPerMinute, 1, g.NewSessionsPerMinute}, {"new_sessions_burst", &v.NewSessionsBurst, 1, g.NewSessionsBurst},
		{"new_streams_per_minute", &v.NewStreamsPerMinute, 1, g.NewStreamsPerMinute}, {"new_streams_burst", &v.NewStreamsBurst, 1, g.NewStreamsBurst},
		{"max_streams_per_session", &v.MaxStreamsPerSession, 1, g.MaxStreamsPerSession}, {"max_pending_per_session", &v.MaxPendingPerSession, 1, g.MaxPendingPerSession},
	}
	if e := relayReadInts(m, fields); e != nil {
		return ProfileLimits{}, e
	}
	if v.MaxStreams > 0 && v.MaxStreamsPerSession > v.MaxStreams {
		return ProfileLimits{}, errors.New("inconsistent profile relay limits")
	}
	return v, nil
}

func relayDuration(m map[string]json.RawMessage, key string, def, min, max time.Duration) (time.Duration, error) {
	if _, ok := m[key]; !ok {
		return def, nil
	}
	s, e := relayString(m, key, "", true)
	if e != nil {
		return 0, e
	}
	v, e := time.ParseDuration(s)
	if e != nil || v < min || v > max {
		return 0, fmt.Errorf("invalid relay timeout %s", key)
	}
	return v, nil
}
func readRelayTimeouts(m map[string]json.RawMessage) (RelayTimeouts, error) {
	v := defaultRelayTimeouts()
	var e error
	v.ReconnectGrace, e = relayDuration(m, "reconnect_grace", v.ReconnectGrace, time.Second, 10*time.Minute)
	if e != nil {
		return RelayTimeouts{}, e
	}
	v.LongPoll, e = relayDuration(m, "long_poll", v.LongPoll, 100*time.Millisecond, time.Minute)
	if e != nil {
		return RelayTimeouts{}, e
	}
	v.BackendDial, e = relayDuration(m, "backend_dial", v.BackendDial, 100*time.Millisecond, 30*time.Second)
	if e != nil {
		return RelayTimeouts{}, e
	}
	if len(m) != 0 {
		return RelayTimeouts{}, errors.New("unsupported relay timeout")
	}
	return v, nil
}

func validRelayHostname(s string) bool {
	if s == "" || len(s) > 253 || s != strings.ToLower(s) || !strings.Contains(s, ".") {
		return false
	}
	if _, e := netip.ParseAddr(s); e == nil {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range label {
			b := label[i]
			if (b < 'a' || b > 'z') && (b < '0' || b > '9') && b != '-' {
				return false
			}
		}
	}
	return true
}
func normalizeRelayLoopback(s string) (string, error) {
	h, p, e := net.SplitHostPort(s)
	if e != nil {
		return "", errors.New("invalid relay loopback endpoint")
	}
	ip, e := netip.ParseAddr(h)
	if e != nil || !ip.IsLoopback() || ip.Zone() != "" {
		return "", errors.New("relay endpoint not numeric loopback")
	}
	if p == "" || len(p) > 5 {
		return "", errors.New("invalid relay port")
	}
	n, e := strconv.Atoi(p)
	if e != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
		return "", errors.New("invalid relay port")
	}
	return net.JoinHostPort(ip.Unmap().String(), p), nil
}
func relayReservedLocalPort(s string) bool {
	_, p, e := net.SplitHostPort(s)
	return e == nil && (p == "8080" || p == "8081")
}
func relayPathWithin(root, path string) bool {
	r, e := filepath.Rel(root, path)
	return e == nil && (r == "." || (r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator))))
}
func relayAbsolutePath(s string) bool {
	return s != "" && filepath.IsAbs(s) && filepath.Clean(s) == s && !strings.ContainsAny(s, "\x00\r\n") && len(s) <= 4096
}

// DecodeProfileSecret validates the two documented representations, preserving
// dd padding-prefix key material. Unpadded URL-safe base64 must be canonical.
func DecodeProfileSecret(s string) ([]byte, error) {
	var b []byte
	var e error
	if len(s) == 32 || len(s) == 34 {
		b, e = hex.DecodeString(s)
	} else if len(s) == 22 || len(s) == 23 {
		b, e = base64.RawURLEncoding.Strict().DecodeString(s)
		if e == nil && base64.RawURLEncoding.EncodeToString(b) != s {
			e = errors.New("noncanonical")
		}
	} else {
		return nil, errors.New("invalid relay profile secret")
	}
	if e != nil || (len(b) != 16 && (len(b) != 17 || b[0] != 0xdd)) {
		return nil, errors.New("invalid relay profile secret")
	}
	return b, nil
}
func validRelayProfileName(s string) bool {
	if s == "" || len(s) > 256 || strings.TrimSpace(s) != s {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || r == utf8.RuneError {
			return false
		}
	}
	if strings.HasPrefix(s, "panel:") {
		id := strings.TrimPrefix(s, "panel:")
		if len(id) != 16 || id != strings.ToLower(id) {
			return false
		}
		if _, e := hex.DecodeString(id); e != nil {
			return false
		}
	}
	return true
}
func validRelayMode(s string) bool {
	return s == "https" || s == "https-lanes" || s == "websocket" || s == "websocket-lanes"
}

func parseRelayConfiguration(raw []byte, profilesOverride string) (*Config, error) {
	m, e := relayJSON(raw, maxRelayConfigBytes)
	if e != nil {
		return nil, e
	}
	var c Config
	for _, f := range []struct {
		name     string
		target   *string
		def      string
		required bool
	}{
		{"public_hostname", &c.PublicHostname, "", true},
		{"listen", &c.Listen, "127.0.0.1:8080", false}, {"admin_listen", &c.AdminListen, "127.0.0.1:8081", false},
		{"public_dir", &c.PublicDir, "", false}, {"public_upstream", &c.PublicUpstream, "", false},
		{"profiles_file", &c.ProfilesFile, "", false}, {"token_key_file", &c.TokenKeyFile, "", false},
	} {
		*f.target, e = relayString(m, f.name, f.def, f.required)
		if e != nil {
			return nil, e
		}
	}
	if profilesOverride != "" {
		c.ProfilesFile = profilesOverride
	}
	if !validRelayHostname(c.PublicHostname) {
		return nil, errors.New("invalid relay public hostname")
	}
	c.Listen, e = normalizeRelayLoopback(c.Listen)
	if e != nil {
		return nil, e
	}
	c.AdminListen, e = normalizeRelayLoopback(c.AdminListen)
	if e != nil {
		return nil, e
	}
	if c.Listen == c.AdminListen {
		return nil, errors.New("relay public and admin listeners must differ")
	}
	if !relayAbsolutePath(c.ProfilesFile) {
		return nil, errors.New("invalid relay profiles path")
	}
	if c.TokenKeyFile != "" && (!relayAbsolutePath(c.TokenKeyFile) || c.TokenKeyFile == c.ProfilesFile) {
		return nil, errors.New("invalid relay token key path")
	}
	if (c.PublicDir == "") == (c.PublicUpstream == "") {
		return nil, errors.New("exactly one relay public source required")
	}
	if c.PublicDir != "" {
		if !relayAbsolutePath(c.PublicDir) || c.PublicDir == "/" || relayPathWithin(c.PublicDir, c.ProfilesFile) || (c.TokenKeyFile != "" && relayPathWithin(c.PublicDir, c.TokenKeyFile)) {
			return nil, errors.New("invalid relay public directory")
		}
	} else {
		u, e := url.Parse(c.PublicUpstream)
		if e != nil || u.Scheme != "http" || u.User != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
			return nil, errors.New("invalid relay public upstream")
		}
		x, e := normalizeRelayLoopback(u.Host)
		if e != nil || x == c.Listen || x == c.AdminListen || relayReservedLocalPort(x) {
			return nil, errors.New("invalid relay public upstream endpoint")
		}
		c.PublicUpstream = "http://" + x
	}
	c.EnablePprof, e = relayBool(m, "enable_pprof", false)
	if e != nil {
		return nil, e
	}
	lim, e := relayNested(m, "limits")
	if e != nil {
		return nil, e
	}
	c.Limits, e = readRelayLimits(lim)
	if e != nil {
		return nil, e
	}
	tm, e := relayNested(m, "timeouts")
	if e != nil {
		return nil, e
	}
	c.Timeouts, e = readRelayTimeouts(tm)
	if e != nil {
		return nil, e
	}
	c.Extra = m
	return &c, nil
}

func parseRelayProfiles(c *Config, raw []byte) error {
	m, e := relayJSON(raw, maxRelayCatalogBytes)
	if e != nil {
		return e
	}
	p, ok := m["profiles"]
	if !ok {
		return errors.New("relay profiles missing")
	}
	delete(m, "profiles")
	var rows []json.RawMessage
	if json.Unmarshal(p, &rows) != nil || rows == nil || len(rows) > maxRelayProfiles {
		return errors.New("invalid relay profiles array")
	}
	out := make([]Profile, 0, len(rows))
	names := map[string]bool{}
	secrets := map[string]bool{}
	for i, row := range rows {
		m, e := relayJSON(row, maxRelayConfigBytes)
		if e != nil {
			return fmt.Errorf("invalid relay profile %d", i+1)
		}
		var p Profile
		for _, f := range []struct {
			name     string
			target   *string
			def      string
			required bool
		}{
			{"name", &p.Name, "", true}, {"secret", &p.Secret, "", true}, {"backend", &p.Backend, "", true}, {"carrier_mode", &p.CarrierMode, "https", false},
		} {
			*f.target, e = relayString(m, f.name, f.def, f.required)
			if e != nil {
				return fmt.Errorf("invalid relay profile %d: %s", i+1, f.name)
			}
		}
		if !validRelayProfileName(p.Name) || names[p.Name] || !validRelayMode(p.CarrierMode) {
			return fmt.Errorf("invalid or duplicate relay profile %d", i+1)
		}
		p.SecretBytes, e = DecodeProfileSecret(p.Secret)
		if e != nil {
			return fmt.Errorf("invalid credential in relay profile %d", i+1)
		}
		p.Secret = hex.EncodeToString(p.SecretBytes)
		if secrets[p.Secret] {
			return fmt.Errorf("duplicate relay profile credential %d", i+1)
		}
		p.Backend, e = normalizeRelayLoopback(p.Backend)
		if e != nil || p.Backend == c.AdminListen || p.Backend == c.Listen || relayReservedLocalPort(p.Backend) {
			return fmt.Errorf("invalid backend in relay profile %d", i+1)
		}
		if c.PublicUpstream == "http://"+p.Backend {
			return fmt.Errorf("conflicting backend in relay profile %d", i+1)
		}
		lim, e := relayNested(m, "limits")
		if e != nil {
			return fmt.Errorf("invalid relay profile %d limits", i+1)
		}
		p.Limits, e = readProfileLimits(lim, c.Limits)
		if e != nil {
			return fmt.Errorf("invalid relay profile %d limits", i+1)
		}
		p.Extra = m
		out = append(out, p)
		names[p.Name] = true
		secrets[p.Secret] = true
	}
	c.Profiles = out
	c.CatalogExtra = m
	return nil
}

// ParseConfig is pure; it neither touches paths nor admits connections.
func ParseConfig(raw, profilesRaw []byte) (*Config, error) {
	c, e := parseRelayConfiguration(raw, "")
	if e != nil {
		return nil, e
	}
	if e = parseRelayProfiles(c, profilesRaw); e != nil {
		return nil, e
	}
	if e = ValidateSessionConfig(c); e != nil {
		return nil, errors.New("invalid relay session resource policy")
	}
	return c, nil
}

// Private input reading uses an exact canonical regular file, refuses symbolic
// and hard links, group write and all other-user permissions. Profiles require
// no group permissions. Never include a path or its contents in diagnostics.
func readRelayPrivateFile(path string, max int, forbidden os.FileMode) ([]byte, error) {
	path, e := filepath.Abs(path)
	if e != nil || !relayAbsolutePath(path) {
		return nil, errors.New("invalid relay private path")
	}
	real, e := filepath.EvalSymlinks(path)
	if e != nil || real != path {
		return nil, errors.New("unsafe relay private path")
	}
	before, e := os.Lstat(path)
	if e != nil || !before.Mode().IsRegular() || before.Size() > int64(max) || before.Mode().Perm()&forbidden != 0 {
		return nil, errors.New("unsafe relay private file")
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, errors.New("unreadable relay private file")
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !os.SameFile(before, fi) || !fi.Mode().IsRegular() || fi.Mode().Perm()&forbidden != 0 {
		return nil, errors.New("changed relay private file")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		return nil, errors.New("unsafe linked relay private file")
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	after, ae := f.Stat()
	if e != nil || ae != nil || len(b) > max || int64(len(b)) != fi.Size() || !publicSameGeneration(fi, after) {
		return nil, errors.New("invalid or changed relay private file")
	}
	return b, nil
}

// LoadConfigWithProfiles accepts an explicit private catalog override for
// deployment validation. No file is written, including a token signing key.
func LoadConfigWithProfiles(path, profilesOverride string) (*Config, error) {
	raw, e := readRelayPrivateFile(path, maxRelayConfigBytes, 0037)
	if e != nil {
		return nil, e
	}
	if profilesOverride != "" {
		profilesOverride, e = filepath.Abs(profilesOverride)
		if e != nil {
			return nil, errors.New("invalid relay profiles override")
		}
	}
	c, e := parseRelayConfiguration(raw, profilesOverride)
	if e != nil {
		return nil, e
	}
	p, e := readRelayPrivateFile(c.ProfilesFile, maxRelayCatalogBytes, 0077)
	if e != nil {
		return nil, e
	}
	if e = parseRelayProfiles(c, p); e != nil {
		return nil, e
	}
	if e = ValidateSessionConfig(c); e != nil {
		return nil, errors.New("invalid relay session resource policy")
	}
	if c.PublicDir != "" {
		abs, es := filepath.Abs(path)
		if es != nil || relayPathWithin(c.PublicDir, abs) {
			return nil, errors.New("relay configuration must not be public")
		}
		if e = validateRelayStatic(c.PublicDir); e != nil {
			return nil, e
		}
	}
	if c.TokenKeyFile != "" {
		parent := filepath.Dir(c.TokenKeyFile)
		resolved, er := filepath.EvalSymlinks(parent)
		dir, se := os.Lstat(parent)
		if er != nil || se != nil || resolved != parent || !dir.IsDir() || dir.Mode().Perm() != 0700 {
			return nil, errors.New("invalid private relay token directory")
		}
		if _, e = os.Lstat(c.TokenKeyFile); e == nil {
			b, er := readRelayPrivateFile(c.TokenKeyFile, 32, 0077)
			fi, se := os.Lstat(c.TokenKeyFile)
			if er != nil || se != nil || fi.Mode().Perm() != 0600 || len(b) != 32 || bytes.Equal(b, make([]byte, 32)) {
				return nil, errors.New("invalid relay token key file")
			}
		} else if !errors.Is(e, os.ErrNotExist) {
			return nil, errors.New("invalid relay token key path")
		}
	}
	return c, nil
}
func LoadConfig(path string) (*Config, error) { return LoadConfigWithProfiles(path, "") }

// AdminStats uses counts only; no profile identifiers, secrets, URLs or labels.
type AdminStats struct {
	Bootstraps, Sessions, Streams                      uint64
	Requests, Rejected, BackendTxBytes, BackendRxBytes uint64
}

// AdminHandler must only be mounted on the independent numeric loopback
// listener. Forwarded or external requests fail closed as a defense-in-depth
// guard against accidental publication through the frontend proxy.
func AdminHandler(c *Config, ready func() bool, stats func() AdminStats) http.Handler {
	var profiling atomic.Bool
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, _, e := net.SplitHostPort(r.RemoteAddr)
		ip, iperr := netip.ParseAddr(h)
		if e != nil || iperr != nil || !ip.IsLoopback() || r.Method != http.MethodGet || r.URL.RawPath != "" || len(r.Header.Values("Forwarded")) != 0 || len(r.Header.Values("X-Forwarded-For")) != 0 || len(r.Header.Values("X-Forwarded-Host")) != 0 || len(r.Header.Values("X-Forwarded-Proto")) != 0 || len(r.Header.Values("X-Real-IP")) != 0 || len(r.Header.Values("Via")) != 0 {
			http.NotFound(w, r)
			return
		}
		if r.URL.RawQuery != "" && r.URL.Path != "/debug/pprof/profile" && r.URL.Path != "/debug/pprof/trace" && r.URL.Path != "/debug/pprof/symbol" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		switch r.URL.Path {
		case "/healthz":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			fmt.Fprintln(w, "ok")
		case "/readyz":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			if ready == nil || !ready() {
				w.WriteHeader(http.StatusServiceUnavailable)
				fmt.Fprintln(w, "not ready")
				return
			}
			fmt.Fprintln(w, "ok")
		case "/metrics":
			if stats == nil {
				http.Error(w, "metrics unavailable", http.StatusServiceUnavailable)
				return
			}
			v := stats()
			w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
			fmt.Fprintf(w, "tproxy_bootstraps %d\ntproxy_sessions %d\ntproxy_streams %d\ntproxy_requests_total %d\ntproxy_rejected_total %d\ntproxy_bytes_up_total %d\ntproxy_bytes_down_total %d\n", v.Bootstraps, v.Sessions, v.Streams, v.Requests, v.Rejected, v.BackendTxBytes, v.BackendRxBytes)
		default:
			if c != nil && c.EnablePprof {
				switch r.URL.Path {
				case "/debug/pprof/":
					pprof.Index(w, r)
					return
				case "/debug/pprof/cmdline": // Never disclose process command-line paths or credentials.
				case "/debug/pprof/profile", "/debug/pprof/trace":
					q, e := url.ParseQuery(r.URL.RawQuery)
					seconds := 1
					maxSeconds := 10
					if r.URL.Path == "/debug/pprof/trace" {
						maxSeconds = 5
					}
					if e != nil || len(q) > 1 {
						http.NotFound(w, r)
						return
					}
					if len(q) != 0 {
						raw, ok := q["seconds"]
						if !ok || len(raw) != 1 {
							http.NotFound(w, r)
							return
						}
						seconds, e = strconv.Atoi(raw[0])
						if e != nil || seconds < 1 || seconds > maxSeconds || strconv.Itoa(seconds) != raw[0] {
							http.NotFound(w, r)
							return
						}
					}
					if !profiling.CompareAndSwap(false, true) {
						http.Error(w, "profiling busy", http.StatusServiceUnavailable)
						return
					}
					defer profiling.Store(false)
					copy := r.Clone(r.Context())
					copy.URL.RawQuery = "seconds=" + strconv.Itoa(seconds)
					if r.URL.Path == "/debug/pprof/profile" {
						pprof.Profile(w, copy)
					} else {
						pprof.Trace(w, copy)
					}
					return
				case "/debug/pprof/symbol":
					if len(r.URL.RawQuery) > 2048 || strings.IndexFunc(r.URL.RawQuery, func(v rune) bool { return !strings.ContainsRune("0123456789abcdefABCDEFxX+", v) }) >= 0 {
						http.NotFound(w, r)
						return
					}
					pprof.Symbol(w, r)
					return
				case "/debug/pprof/goroutine", "/debug/pprof/heap", "/debug/pprof/allocs", "/debug/pprof/block", "/debug/pprof/mutex", "/debug/pprof/threadcreate":
					pprof.Handler(strings.TrimPrefix(r.URL.Path, "/debug/pprof/")).ServeHTTP(w, r)
					return
				}
			}
			http.NotFound(w, r)
		}
	})
}

// validateRelayStatic checks the operator site without following links and
// verifies that its mandatory index is an actual readable regular file.
func validateRelayStatic(root string) error {
	_, e := loadPublicSnapshot(root)
	return e
}

// NewBackendReadiness produces a short-lived cached, bounded TCP reachability
// probe. Neither validation nor health endpoints write application bytes or
// connect anywhere except the already validated numeric loopback endpoints.
func NewBackendReadiness(c *Config) func() bool {
	addresses := []string{}
	seen := map[string]bool{}
	invalid := false
	if c != nil {
		for _, p := range c.Profiles {
			addr, e := normalizeRelayLoopback(p.Backend)
			if e != nil {
				invalid = true
				continue
			}
			if !seen[addr] {
				addresses = append(addresses, addr)
				seen[addr] = true
			}
		}
	}
	var mu sync.Mutex
	var last time.Time
	var previous bool
	return func() bool {
		mu.Lock()
		defer mu.Unlock()
		if c == nil || invalid {
			return false
		}
		if time.Since(last) < time.Second {
			return previous
		}
		if len(addresses) == 0 {
			previous = true
			last = time.Now()
			return true
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		var cursor atomic.Int64
		var failed atomic.Bool
		var wg sync.WaitGroup
		workers := min(16, len(addresses), max(1, c.Limits.MaxBackendDialsInFlight))
		timeout := min(c.Timeouts.BackendDial, 2*time.Second)
		if timeout <= 0 {
			timeout = time.Second
		}
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					if ctx.Err() != nil {
						failed.Store(true)
						return
					}
					i := int(cursor.Add(1) - 1)
					if i >= len(addresses) {
						return
					}
					d := net.Dialer{Timeout: timeout}
					conn, e := d.DialContext(ctx, "tcp", addresses[i])
					if e != nil {
						failed.Store(true)
						cancel()
						return
					}
					conn.Close()
				}
			}()
		}
		wg.Wait()
		previous = !failed.Load() && ctx.Err() == nil
		last = time.Now()
		return previous
	}
}
