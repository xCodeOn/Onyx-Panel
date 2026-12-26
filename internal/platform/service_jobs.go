package platform

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
)

const PanelService = "onyx-panel.service"
const CaddyService = "caddy.service"
const PrimaryService = "mtproxy.service"

func systemJobUnit(u string) bool {
	return u == PanelService || u == CaddyService || u == PrimaryService
}
func systemCaddyStage(root, path string) bool {
	return cleanRoot(root) && filepath.IsAbs(path) && filepath.Clean(path) == path && filepath.Dir(path) == filepath.Join(root, ".onyx-system-runtime") && strings.HasPrefix(filepath.Base(path), ".caddy-") && strings.HasSuffix(path, ".conf")
}

var invocationRE = regexp.MustCompile("^[a-fA-F0-9]{32}$")
var healthPrefixRE = regexp.MustCompile("^/[a-z0-9][a-z0-9-]{2,58}[a-z0-9]$")

type ServiceObservation struct{ Unit, Load, Active, Enabled, Invocation string }
type ServiceJobs struct {
	Root                        string
	Commands                    CommandExecutor
	BeforeCounterReset          func(context.Context, []string) error
	CheckTimeout, CheckInterval time.Duration
	TUICCoreSHA256              string
}

func (s ServiceJobs) runner() Runner {
	return Runner{Root: s.Root, Commands: s.Commands, CheckTimeout: s.CheckTimeout, CheckInterval: s.CheckInterval, TUICCoreSHA256: s.TUICCoreSHA256}
}
func (s ServiceJobs) Inspect(ctx context.Context, u string) (ServiceObservation, error) {
	r := s.runner()
	state, e := r.readUnit(ctx, u)
	if e != nil {
		return ServiceObservation{}, e
	}
	out := ServiceObservation{state.Unit, state.Load, state.Active, state.Enabled, ""}
	if state.Load == "not-found" || state.Active != "active" {
		return out, nil
	}
	v, e := r.call(ctx, Systemctl, "show", "--property=InvocationID", "--property=ActiveState", u)
	if e != nil || v.Code != 0 {
		return out, errors.New("service generation unavailable")
	}
	fields := map[string]string{}
	for _, line := range strings.Split(v.Stdout, "\n") {
		k, x, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok {
			if _, seen := fields[k]; seen {
				return out, errors.New("ambiguous service generation")
			}
			fields[k] = x
		}
	}
	if fields["ActiveState"] != "active" || !invocationRE.MatchString(fields["InvocationID"]) {
		return out, errors.New("service generation unavailable")
	}
	out.Invocation = fields["InvocationID"]
	return out, nil
}
func (s ServiceJobs) Snapshot(ctx context.Context, units []string) ([]ServiceObservation, error) {
	out := []ServiceObservation{}
	seen := map[string]bool{}
	for _, u := range units {
		if seen[u] || (!unitOK(u) && !systemJobUnit(u)) {
			return nil, errors.New("invalid service snapshot request")
		}
		seen[u] = true
		v, e := s.Inspect(ctx, u)
		if e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, nil
}
func (s ServiceJobs) ValidateCaddy(ctx context.Context, config []byte) error {
	if len(config) == 0 || len(config) > 2<<20 || !cleanRoot(s.Root) || s.Commands == nil {
		return errors.New("invalid Caddy candidate")
	}
	dir := filepath.Join(s.Root, ".onyx-system-runtime")
	if e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return e
	}
	i, e := os.Lstat(dir)
	if e != nil || !i.IsDir() || i.Mode()&os.ModeSymlink != 0 || i.Mode().Perm() != 0700 {
		return errors.New("unsafe Caddy staging directory")
	}
	file, e := os.CreateTemp(dir, ".caddy-*.conf")
	if e != nil {
		return e
	}
	defer os.Remove(file.Name())
	if _, e = file.Write(config); e == nil {
		e = file.Sync()
	}
	ce := file.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	r := s.runner()
	return r.ok(ctx, Caddy, "validate", "--config", file.Name(), "--adapter", "caddyfile")
}
func (s ServiceJobs) DaemonReload(ctx context.Context) error {
	r := s.runner()
	return r.system(ctx, "daemon-reload")
}
func (s ServiceJobs) SetEnabled(ctx context.Context, u string, on bool) error {
	if !openFluxUnitRE.MatchString(u) {
		return errors.New("service enable not allowed")
	}
	r := s.runner()
	if on {
		return r.system(ctx, "enable", u)
	}
	return r.system(ctx, "disable", "--now", u)
}
func (s ServiceJobs) Stop(ctx context.Context, u string) error {
	r := s.runner()
	if e := r.system(ctx, "stop", u); e != nil {
		return e
	}
	got, e := s.Inspect(ctx, u)
	if e != nil || got.Active != "inactive" {
		return errors.New("service stop not verified")
	}
	return nil
}
func (s ServiceJobs) RestartVerified(ctx context.Context, u string) error {
	if u == host.TUICUnit {
		r := s.runner()
		if e := r.tuicCore(ctx); e != nil {
			return e
		}
	}
	prior, e := s.Inspect(ctx, u)
	if e != nil || prior.Load != "loaded" {
		return errors.New("service unavailable")
	}
	// Only destructive counter-bearing services require the traffic snapshot.
	if u == host.XrayUnit || u == host.TUICUnit || u == host.RelayUnit || u == PrimaryService || directOrAWG(u) {
		if s.BeforeCounterReset != nil {
			if e = s.BeforeCounterReset(ctx, []string{u}); e != nil {
				return errors.New("pre-restart counters unavailable")
			}
		} else if realLinuxExecutor(s.Commands) {
			return errors.New("pre-restart counters required")
		}
	}
	r := s.runner()
	if e = r.system(ctx, "restart", u); e != nil {
		return e
	}
	if e = r.health(ctx, u); e != nil {
		return e
	}
	return r.wait(ctx, func(c context.Context) bool {
		got, e := s.Inspect(c, u)
		return e == nil && got.Load == "loaded" && got.Active == "active" && invocationRE.MatchString(got.Invocation) && (prior.Active != "active" || got.Invocation != prior.Invocation)
	})
}
func (s ServiceJobs) Stable(ctx context.Context, u string) error {
	timeout := s.CheckTimeout
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 8 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	interval := s.CheckInterval
	if interval <= 0 || interval > time.Second {
		interval = 250 * time.Millisecond
	}
	for i := 0; i < 4; i++ {
		if i > 0 {
			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		got, e := s.Inspect(ctx, u)
		if e != nil || got.Active != "active" {
			return errors.New("service not stable")
		}
	}
	return nil
}
func (s ServiceJobs) Restore(ctx context.Context, want ServiceObservation) error {
	if !validUnitState(unitState{want.Unit, want.Load, want.Active, want.Enabled}) {
		return errors.New("invalid service recovery state")
	}
	got, e := s.Inspect(ctx, want.Unit)
	if e != nil {
		return e
	}
	if want.Load == "not-found" {
		if got.Load == "not-found" {
			return nil
		}
		if !openFluxUnitRE.MatchString(want.Unit) {
			return errors.New("unexpected service appeared")
		}
		return errors.New("new unit artifact not removed")
	}
	if got.Load != "loaded" {
		return errors.New("old unit unavailable")
	}
	if got.Enabled != want.Enabled {
		if !openFluxUnitRE.MatchString(want.Unit) {
			return errors.New("service enable state changed unexpectedly")
		}
		if want.Enabled == "enabled" {
			if e = s.SetEnabled(ctx, want.Unit, true); e != nil {
				return e
			}
		} else if want.Enabled == "disabled" {
			if e = s.SetEnabled(ctx, want.Unit, false); e != nil {
				return e
			}
		} else {
			return errors.New("unsupported enable-state rollback")
		}
	}
	if want.Active == "active" {
		if e = s.RestartVerified(ctx, want.Unit); e != nil {
			return e
		}
	} else if got.Active != "inactive" {
		if e = s.Stop(ctx, want.Unit); e != nil {
			return e
		}
	}
	got, e = s.Inspect(ctx, want.Unit)
	if e != nil || got.Load != want.Load || got.Active != want.Active || got.Enabled != want.Enabled {
		return errors.New("service rollback not verified")
	}
	return nil
}

// PanelRouteVerifier checks the actual login route after the supervised worker
// restarts services. Local probe pins destination to loopback; certificate
// validation and Host/SNI remain those of the configured public domain.
type PanelRouteVerifier interface {
	VerifyPanelRoute(context.Context, string) error
}
type LoopbackPanelProbe struct {
	Domain    string
	AllowHost bool
}

func (p LoopbackPanelProbe) VerifyPanelRoute(ctx context.Context, prefix string) error {
	if !p.AllowHost || !healthPrefixRE.MatchString(prefix) || p.Domain == "" || strings.ContainsAny(p.Domain, "/:@?#\\\x00\r\n") || net.ParseIP(p.Domain) != nil {
		return errors.New("panel route probe unavailable")
	}
	d := net.Dialer{Timeout: 3 * time.Second}
	for _, target := range []struct{ url, address string }{{"http://127.0.0.1:8090" + prefix + "/__health", "127.0.0.1:8090"}, {"https://" + p.Domain + prefix + "/__health", "127.0.0.1:443"}} {
		tr := &http.Transport{Proxy: nil, DisableCompression: true, TLSClientConfig: &tls.Config{ServerName: p.Domain, MinVersion: tls.VersionTLS12}, DialContext: func(c context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(c, network, target.address)
		}}
		client := http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, e := http.NewRequestWithContext(ctx, "GET", target.url, nil)
		if e != nil {
			tr.CloseIdleConnections()
			return e
		}
		req.Host = p.Domain
		req.Header.Set("Cache-Control", "no-cache")
		resp, e := client.Do(req)
		if e != nil {
			tr.CloseIdleConnections()
			return errors.New("panel route probe failed")
		}
		b, readErr := io.ReadAll(io.LimitReader(resp.Body, 65))
		resp.Body.Close()
		tr.CloseIdleConnections()
		if readErr != nil || resp.StatusCode != 200 || string(b) != "OK" {
			return errors.New("panel route not verified")
		}
	}
	return nil
}
func EncodeServiceSnapshot(v []ServiceObservation) ([]byte, error) { return json.Marshal(v) }

func fluxUnitStagePath(root, path string) bool {
	if !cleanRoot(root) || !filepath.IsAbs(path) || filepath.Clean(path) != path || !openFluxUnitRE.MatchString(filepath.Base(path)) {
		return false
	}
	dir := filepath.Dir(path)
	return filepath.Dir(dir) == filepath.Join(root, ".onyx-system-runtime") && strings.HasPrefix(filepath.Base(dir), ".flux-")
}
func (s ServiceJobs) ValidateOpenFluxUnit(ctx context.Context, unit string, raw []byte) error {
	if !openFluxUnitRE.MatchString(unit) || len(raw) == 0 || len(raw) > 64<<10 || !cleanRoot(s.Root) || s.Commands == nil {
		return errors.New("invalid OpenFlux unit candidate")
	}
	dir := filepath.Join(s.Root, ".onyx-system-runtime")
	if e := os.Mkdir(dir, 0700); e != nil && !os.IsExist(e) {
		return e
	}
	i, e := os.Lstat(dir)
	if e != nil || !i.IsDir() || i.Mode()&os.ModeSymlink != 0 || i.Mode().Perm() != 0700 {
		return errors.New("unsafe unit staging directory")
	}
	temp, e := os.MkdirTemp(dir, ".flux-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(temp)
	path := filepath.Join(temp, unit)
	if e = os.WriteFile(path, raw, 0600); e != nil {
		return e
	}
	r := s.runner()
	return r.ok(ctx, SystemdAnalyze, "verify", path)
}

// ReloadCaddy validates running service stability; caller must verify the
// actual HTTPS route. No panel process is restarted here.
func (s ServiceJobs) ReloadCaddy(ctx context.Context) error {
	prior, e := s.Inspect(ctx, CaddyService)
	if e != nil || prior.Load != "loaded" || prior.Active != "active" {
		return errors.New("Caddy service unavailable")
	}
	r := s.runner()
	if e = r.system(ctx, "reload", CaddyService); e != nil {
		return s.RestartVerified(ctx, CaddyService)
	}
	return s.Stable(ctx, CaddyService)
}
