// SPDX-License-Identifier: MIT
package webrelay

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const cfgFixture = `{"public_hostname":"proxy.example.test","listen":"127.0.0.1:38080","admin_listen":"127.0.0.1:38081","public_dir":"/srv/tproxy-site","profiles_file":"/run/credentials/tproxy-server.service/profiles.json","future":{"keep":7}}`
const rowFixture = `{"name":"default","secret":"dd000102030405060708090a0b0c0d0e0f","backend":"127.0.0.1:2398","operator_note":{"value":7}}`

func catalog(rows ...string) []byte {
	return []byte(`{"profiles":[` + strings.Join(rows, ",") + `],"root_extension":{"keep":true}}`)
}
func cfgAppend(fragment string) []byte {
	return []byte(strings.TrimSuffix(cfgFixture, "}") + "," + fragment + "}")
}

func TestRelayConfigDefaultsAndMetadata(t *testing.T) {
	c, e := ParseConfig([]byte(cfgFixture), catalog(rowFixture))
	if e != nil {
		t.Fatal(e)
	}
	if c.PublicHostname != "proxy.example.test" || c.Listen != "127.0.0.1:38080" || c.AdminListen != "127.0.0.1:38081" || c.EnablePprof || c.TokenKeyFile != "" || c.PublicUpstream != "" {
		t.Fatal("wrong config defaults")
	}
	if c.Limits != defaultRelayLimits() || c.Timeouts != defaultRelayTimeouts() {
		t.Fatal("wrong limits/timeouts")
	}
	p := c.Profiles[0]
	if p.CarrierMode != "https" || p.Backend != "127.0.0.1:2398" || len(p.SecretBytes) != 17 || p.SecretBytes[0] != 0xdd {
		t.Fatal("wrong profile defaults")
	}
	if string(p.Extra["operator_note"]) != `{"value":7}` || string(c.CatalogExtra["root_extension"]) != `{"keep":true}` || string(c.Extra["future"]) != `{"keep":7}` {
		t.Fatal("metadata lost")
	}
}

func TestRelayConfigCarriersAndEncodedSecrets(t *testing.T) {
	modes := []string{"https", "https-lanes", "websocket", "websocket-lanes"}
	rows := []string{}
	for i, m := range modes {
		key := make([]byte, 16)
		key[15] = byte(i + 1)
		s := base64.RawURLEncoding.EncodeToString(key)
		rows = append(rows, fmt.Sprintf(`{"name":"manual-%d","secret":%q,"backend":"127.0.0.1:%d","carrier_mode":%q}`, i, s, 2398+i, m))
	}
	c, e := ParseConfig([]byte(cfgFixture), catalog(rows...))
	if e != nil {
		t.Fatal(e)
	}
	for i, p := range c.Profiles {
		if p.CarrierMode != modes[i] || len(p.SecretBytes) != 16 || p.SecretBytes[15] != byte(i+1) {
			t.Fatalf("profile %d mode/credential mismatch", i)
		}
	}
}

func TestRelayConfigRejectsUnsafeInput(t *testing.T) {
	cases := []struct {
		name, raw string
		profiles  []byte
	}{
		{"noncanonical host", strings.Replace(cfgFixture, "proxy.example.test", "Proxy.Example.Test", 1), catalog(rowFixture)},
		{"single label host", strings.Replace(cfgFixture, "proxy.example.test", "localhost", 1), catalog(rowFixture)},
		{"IP public host", strings.Replace(cfgFixture, "proxy.example.test", "127.0.0.1", 1), catalog(rowFixture)},
		{"wildcard listener", strings.Replace(cfgFixture, "127.0.0.1:38080", "0.0.0.0:38080", 1), catalog(rowFixture)},
		{"host listener", strings.Replace(cfgFixture, "127.0.0.1:38080", "localhost:38080", 1), catalog(rowFixture)},
		{"same listener", strings.Replace(cfgFixture, "127.0.0.1:38081", "127.0.0.1:38080", 1), catalog(rowFixture)},
		{"relative credential path", strings.Replace(cfgFixture, "/run/credentials/tproxy-server.service/profiles.json", "profiles.json", 1), catalog(rowFixture)},
		{"directory contains credentials", strings.Replace(cfgFixture, "/run/credentials/tproxy-server.service/profiles.json", "/srv/tproxy-site/profiles.json", 1), catalog(rowFixture)},
		{"ambiguous website", string(cfgAppend(`"public_upstream":"http://127.0.0.1:39000"`)), catalog(rowFixture)},
		{"duplicate field", string(cfgAppend(`"listen":"127.0.0.1:38082"`)), catalog(rowFixture)},
		{"duplicate nested key", string(cfgAppend(`"unknown":{"a":1,"a":2}`)), catalog(rowFixture)},
		{"trailing object", cfgFixture + `{}`, catalog(rowFixture)},
		{"missing profiles", cfgFixture, []byte(`{}`)},
		{"null profiles", cfgFixture, []byte(`{"profiles":null}`)},
		{"nonobject profile", cfgFixture, catalog(`1`)},
		{"missing backend", cfgFixture, catalog(`{"name":"default","secret":"000102030405060708090a0b0c0d0e0f"}`)},
		{"external backend", cfgFixture, catalog(strings.Replace(rowFixture, "127.0.0.1:2398", "192.0.2.1:2398", 1))},
		{"backend no dns", cfgFixture, catalog(strings.Replace(rowFixture, "127.0.0.1:2398", "localhost:2398", 1))},
		{"backend admin", cfgFixture, catalog(strings.Replace(rowFixture, "127.0.0.1:2398", "127.0.0.1:38081", 1))},
		{"backend port zero", cfgFixture, catalog(strings.Replace(rowFixture, "127.0.0.1:2398", "127.0.0.1:0", 1))},
		{"wrong dd prefix", cfgFixture, catalog(strings.Replace(rowFixture, "dd0001", "ee0001", 1))},
		{"noncanonical b64", cfgFixture, catalog(strings.Replace(rowFixture, "dd000102030405060708090a0b0c0d0e0f", "AAECAwQFBgcICQoLDA0ODw==", 1))},
		{"duplicate names", cfgFixture, catalog(rowFixture, strings.Replace(rowFixture, "dd0001", "dd1101", 1))},
		{"duplicate secrets", cfgFixture, catalog(rowFixture, strings.Replace(rowFixture, "default", "manual", 1))},
		{"invalid profile name", cfgFixture, catalog(strings.Replace(rowFixture, "default", "panel:not-a-panel-name", 1))},
		{"invalid carrier", cfgFixture, catalog(strings.TrimSuffix(rowFixture, "}") + `,"carrier_mode":"ws"}`)},
		{"duplicate metadata key", cfgFixture, catalog(strings.TrimSuffix(rowFixture, "}") + `,"unknown":{"x":1,"x":2}}`)},
		{"null timeout", string(cfgAppend(`"timeouts":{"long_poll":null}`)), catalog(rowFixture)},
		{"unknown timeout", string(cfgAppend(`"timeouts":{"new_timeout":"1m"}`)), catalog(rowFixture)},
		{"unknown limit", string(cfgAppend(`"limits":{"unexpected":5}`)), catalog(rowFixture)},
		{"too large batch", string(cfgAppend(`"limits":{"carrier_batch_bytes":2097153}`)), catalog(rowFixture)},
		{"too short batch", string(cfgAppend(`"limits":{"carrier_batch_bytes":11}`)), catalog(rowFixture)},
		{"too short payload", string(cfgAppend(`"limits":{"max_frame_payload":3}`)), catalog(rowFixture)},
		{"bad negative limit", string(cfgAppend(`"limits":{"max_sessions_global":-1}`)), catalog(rowFixture)},
		{"oversized profile cap", cfgFixture, catalog(strings.TrimSuffix(rowFixture, "}") + `,"limits":{"max_sessions":129}}`)},
		{"null profile limits", cfgFixture, catalog(strings.TrimSuffix(rowFixture, "}") + `,"limits":null}`)},
		{"invalid per-session reserve", string(cfgAppend(`"limits":{"max_pending_per_session":1024}`)), catalog(rowFixture)},
	}
	for _, v := range cases {
		t.Run(v.name, func(t *testing.T) {
			c, e := ParseConfig([]byte(v.raw), v.profiles)
			if e == nil || c != nil {
				t.Fatal("unsafe config accepted")
			}
			if strings.Contains(e.Error(), "dd000102030405060708090a0b0c0d0e0f") {
				t.Fatal("credential leaked in error")
			}
		})
	}
}

func TestRelayConfigDecodedCredentialDuplicateAcrossRepresentations(t *testing.T) {
	key, _ := hex.DecodeString("dd000102030405060708090a0b0c0d0e0f")
	other := strings.Replace(rowFixture, "default", "manual", 1)
	other = strings.Replace(other, "dd000102030405060708090a0b0c0d0e0f", base64.RawURLEncoding.EncodeToString(key), 1)
	if _, e := ParseConfig([]byte(cfgFixture), catalog(rowFixture, other)); e == nil {
		t.Fatal("semantically duplicate secret accepted")
	}
}
func TestRelayConfigLowerGlobalAndProfileLimits(t *testing.T) {
	r := strings.TrimSuffix(rowFixture, "}") + `,"limits":{"max_sessions":2,"max_streams":10,"max_streams_per_session":4,"new_streams_per_minute":5}}`
	c, e := ParseConfig(cfgAppend(`"limits":{"max_sessions_global":5,"max_streams_global":20},"timeouts":{"long_poll":"500ms","backend_dial":"1s"}`), catalog(r))
	if e != nil {
		t.Fatal(e)
	}
	if c.Limits.MaxSessionsGlobal != 5 || c.Limits.MaxStreamsGlobal != 20 || c.Limits.MaxStreamsPerSession != 20 || c.Profiles[0].Limits.MaxStreamsPerSession != 4 || c.Timeouts.LongPoll != 500*time.Millisecond {
		t.Fatal("limits not applied")
	}
}
func TestRelayConfigPublicUpstream(t *testing.T) {
	base := strings.Replace(cfgFixture, `"public_dir":"/srv/tproxy-site"`, `"public_upstream":"http://127.0.0.1:39000/"`, 1)
	c, e := ParseConfig([]byte(base), catalog(rowFixture))
	if e != nil || c.PublicUpstream != "http://127.0.0.1:39000" || c.PublicDir != "" {
		t.Fatal("upstream not normalized", e)
	}
	for _, v := range []string{"https://127.0.0.1:39000", "http://example.test:39000", "http://127.0.0.1:38081", "http://127.0.0.1:39000/q", "http://127.0.0.1:39000?x=1"} {
		raw := strings.Replace(base, "http://127.0.0.1:39000/", v, 1)
		if _, e := ParseConfig([]byte(raw), catalog(rowFixture)); e == nil {
			t.Fatalf("accepted unsafe public target %q", v)
		}
	}
}

func newConfigFixture(t *testing.T) (dir, path, profiles, site string) {
	t.Helper()
	dir = t.TempDir()
	path = filepath.Join(dir, "config.json")
	profiles = filepath.Join(dir, "profiles.json")
	site = filepath.Join(dir, "public")
	if e := os.Mkdir(site, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(site, "index.html"), []byte("<html>public</html>"), 0600); e != nil {
		t.Fatal(e)
	}
	raw := strings.Replace(cfgFixture, "/srv/tproxy-site", site, 1)
	raw = strings.Replace(raw, "/run/credentials/tproxy-server.service/profiles.json", profiles, 1)
	if e := os.WriteFile(path, []byte(raw), 0640); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(profiles, catalog(rowFixture), 0400); e != nil {
		t.Fatal(e)
	}
	return
}
func TestRelayLoadConfigFileModesAndOverride(t *testing.T) {
	dir, path, profiles, _ := newConfigFixture(t)
	if _, e := LoadConfig(path); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(profiles, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadConfig(path); e == nil {
		t.Fatal("public credentials accepted")
	}
	override := filepath.Join(dir, "alternate.json")
	if e := os.WriteFile(override, catalog(rowFixture), 0600); e != nil {
		t.Fatal(e)
	}
	if c, e := LoadConfigWithProfiles(path, override); e != nil || c.ProfilesFile != override {
		t.Fatal("private override failed", e)
	}
	if e := os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadConfigWithProfiles(path, override); e == nil {
		t.Fatal("public config accepted")
	}
}
func TestRelayLoadConfigFileLinksAndSite(t *testing.T) {
	dir, path, profiles, site := newConfigFixture(t)
	other := filepath.Join(dir, "link.json")
	if e := os.Symlink(profiles, other); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadConfigWithProfiles(path, other); e == nil {
		t.Fatal("symlink accepted")
	}
	hard := filepath.Join(dir, "hard.json")
	if e := os.Link(profiles, hard); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadConfig(path); e == nil {
		t.Fatal("hardlink accepted")
	}
	if e := os.Remove(hard); e != nil {
		t.Fatal(e)
	}
	link := filepath.Join(site, "oops.json")
	if e := os.Symlink(profiles, link); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadConfig(path); e == nil {
		t.Fatal("site link accepted")
	}
	if e := os.Remove(link); e != nil {
		t.Fatal(e)
	}
	if e := os.Remove(filepath.Join(site, "index.html")); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadConfig(path); e == nil {
		t.Fatal("site without index accepted")
	}
}
func TestRelayCheckDoesNotCreateTokenKey(t *testing.T) {
	dir, path, _, _ := newConfigFixture(t)
	state := filepath.Join(dir, "state")
	if e := os.Mkdir(state, 0700); e != nil {
		t.Fatal(e)
	}
	key := filepath.Join(state, "token.key")
	raw, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	raw = []byte(strings.TrimSuffix(string(raw), "}") + fmt.Sprintf(`,"token_key_file":%q}`, key))
	if e = os.WriteFile(path, raw, 0640); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadConfig(path); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Lstat(key); !os.IsNotExist(e) {
		t.Fatal("check created key")
	}
	if e := os.WriteFile(key, make([]byte, 32), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadConfig(path); e == nil {
		t.Fatal("zero existing key accepted")
	}
}
func TestRelayAdminPrivateMetricsAndReady(t *testing.T) {
	var ready atomic.Bool
	h := AdminHandler(&Config{}, ready.Load, func() AdminStats { return AdminStats{Sessions: 2, Streams: 3, BackendTxBytes: 41, BackendRxBytes: 39} })
	for _, v := range []struct {
		path, remote, method, forward string
		code                          int
	}{
		{"/healthz", "127.0.0.1:1234", http.MethodGet, "", 200}, {"/readyz", "127.0.0.1:1234", http.MethodGet, "", 503},
		{"/metrics", "127.0.0.1:1234", http.MethodGet, "", 200}, {"/debug/pprof/", "127.0.0.1:1234", http.MethodGet, "", 404},
		{"/metrics", "192.0.2.1:1234", http.MethodGet, "", 404}, {"/metrics", "127.0.0.1:1234", http.MethodGet, "192.0.2.1", 404},
		{"/metrics", "127.0.0.1:1234", http.MethodPost, "", 404}, {"/metrics?extra=1", "127.0.0.1:1234", http.MethodGet, "", 404},
	} {
		t.Run(v.path+v.remote+v.method+v.forward, func(t *testing.T) {
			r := httptest.NewRequest(v.method, v.path, nil)
			r.RemoteAddr = v.remote
			if v.forward != "" {
				r.Header.Set("X-Forwarded-For", v.forward)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != v.code {
				t.Fatalf("status %d expected %d", w.Code, v.code)
			}
			if v.path == "/metrics" && v.code == 200 {
				if !strings.Contains(w.Body.String(), "tproxy_bytes_up_total 41\n") || !strings.Contains(w.Body.String(), "tproxy_bytes_down_total 39\n") {
					t.Fatal("wrong metric names or values")
				}
			}
		})
	}
	ready.Store(true)
	r := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatal("ready failed")
	}
}
func TestRelayBackendReadinessRealLoopback(t *testing.T) {
	if os.Getenv("ONYX_RELAY_LOOPBACK_FIXTURE") != "1" {
		t.Skip("explicit isolated loopback fixture")
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	c := &Config{Profiles: []Profile{{Backend: l.Addr().String()}}, Limits: defaultRelayLimits(), Timeouts: defaultRelayTimeouts()}
	if !NewBackendReadiness(c)() {
		l.Close()
		t.Fatal("live loopback not ready")
	}
	l.Close()
	if NewBackendReadiness(c)() {
		t.Fatal("closed loopback reported ready")
	}
}

func TestRelayAdminOptionalProfilingBoundaries(t *testing.T) {
	h := AdminHandler(&Config{EnablePprof: true}, nil, nil)
	for _, v := range []struct {
		path string
		want int
	}{
		{"/debug/pprof/", 200}, {"/debug/pprof/goroutine", 200}, {"/debug/pprof/cmdline", 404},
		{"/debug/pprof/profile?seconds=11", 404}, {"/debug/pprof/trace?seconds=6", 404},
		{"/debug/pprof/profile?seconds=1&seconds=2", 404}, {"/debug/pprof/profile?bad=1", 404},
	} {
		t.Run(v.path, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, v.path, nil)
			r.RemoteAddr = "127.0.0.1:1234"
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != v.want {
				t.Fatalf("status %d expected %d", w.Code, v.want)
			}
		})
	}
}
