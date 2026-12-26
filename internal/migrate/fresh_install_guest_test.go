//go:build linux

package migrate

// Opt-in disconnected disposable systemd guest only. Real signed candidate
// asset verification and private fresh transaction; real mapped Go panel and
// WEB relay process/HTTP/loopback transit. External dependency services and
// ACME are explicitly synthetic. Never invokes production Apply or permit.
import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/auth"
	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

type guestFreshRuntime struct {
	*freshFixtureRuntime
	t                                   *testing.T
	units                               map[string]string
	paths                               []string
	panelAddr, relayAddr, relayAdmin    string
	panelPrefix, domain, user, password string
	digest, relayDigest                 string
	staged                              []freshPayload
	failHealth                          bool
	panelPID, relayPID                  int
}

func (r *guestFreshRuntime) systemctl(ctx context.Context, args ...string) ([]byte, error) {
	return guestCmd(ctx, SystemctlPath, append([]string{"--no-pager", "--no-ask-password"}, args...)...)
}
func (r *guestFreshRuntime) Validate(ctx context.Context, p BootstrapPlan) error {
	if err := r.freshFixtureRuntime.Validate(ctx, p); err != nil {
		return err
	}
	for _, a := range r.staged {
		f := filepath.Join(r.root, strings.TrimPrefix(a.Target, "/"))
		data, mode, err := read(f, maxFreshMember)
		if err != nil || uint32(mode) != a.Mode || hash(data) != a.Digest {
			return fmt.Errorf("staged artifact mismatch: %s (%v)", a.Target, err)
		}
	}
	b, _, err := read(filepath.Join(r.root, "opt/onyx-next/current/bin/onyx-panel"), maxBinary)
	if err != nil || hash(b) != r.digest {
		return errors.New("installed exact panel digest mismatch")
	}
	// Preserve signed plan config and profile bytes; only runtime mapped
	// path/address overrides are written to the independent work directory.
	cfgPath := filepath.Join(r.root, "etc/tproxy-server/config.json")
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		return err
	}
	var cfg map[string]any
	if err = json.Unmarshal(raw, &cfg); err != nil {
		return err
	}
	if cfg["public_hostname"] != r.domain || cfg["listen"] != "127.0.0.1:8080" || cfg["admin_listen"] != "127.0.0.1:8081" || cfg["public_dir"] != "/srv/tproxy-site" {
		return errors.New("staged WEB config differs from bootstrap contract")
	}
	cfg["listen"], cfg["admin_listen"] = r.relayAddr, r.relayAdmin
	cfg["public_dir"] = filepath.Join(r.root, "srv/tproxy-site")
	cfg["profiles_file"] = filepath.Join(r.root, "etc/tproxy-server/profiles.json")
	mapped, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	path := filepath.Join(r.work, "fixture-relay-mapped.json")
	if err = os.WriteFile(path, mapped, 0600); err != nil {
		return err
	}
	relay := filepath.Join(r.root, strings.TrimPrefix(WebRelayInstallPath, "/"))
	out, err := guestCmd(ctx, relay, "-check", "-config", path)
	if err != nil || strings.TrimSpace(string(out)) != "Configuration OK" {
		return fmt.Errorf("actual mapped WEB -check failed: %v %s", err, out)
	}
	// The only actual services map to unique guest /run unit names.
	// No original host units, accounts, privilege or network settings.
	commands := map[string]string{
		"onyx-panel.service":    fmt.Sprintf("%s --root %s --listen %s --panel-path %s --domain %s", filepath.Join(r.root, "opt/onyx-next/current/bin/onyx-panel"), r.root, r.panelAddr, r.panelPrefix, r.domain),
		"tproxy-server.service": fmt.Sprintf("%s -config %s -profiles-file %s", relay, path, filepath.Join(r.root, "etc/tproxy-server/profiles.json")),
	}
	for role, cmd := range commands {
		unit := r.units[role]
		unitPath := filepath.Join("/run/systemd/system", unit)
		if _, err = os.Lstat(unitPath); !errors.Is(err, os.ErrNotExist) {
			return errors.New("mapped fresh guest unit already exists")
		}
		body := fmt.Sprintf("[Unit]\nDescription=Disposable Onyx fresh transaction fixture\n[Service]\nType=simple\nExecStart=%s\nRestart=no\nNoNewPrivileges=true\nRestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX\n", cmd)
		if err = os.WriteFile(unitPath, []byte(body), 0644); err != nil {
			return err
		}
		if err = os.Chmod(unitPath, 0644); err != nil {
			return err
		}
		r.paths = append(r.paths, unitPath)
	}
	r.t.Logf("actual staged payload verification: %d files digest+mode, exact panel+relay mapped config PASS", len(r.staged))
	return nil
}
func (r *guestFreshRuntime) ReloadUnits(ctx context.Context) error {
	_, err := r.systemctl(ctx, "daemon-reload")
	return err
}
func (r *guestFreshRuntime) Start(ctx context.Context, u string) error {
	if err := r.freshFixtureRuntime.Start(ctx, u); err != nil {
		return err
	}
	if mapped, ok := r.units[u]; ok {
		b, err := r.systemctl(ctx, "start", mapped)
		if err != nil {
			return fmt.Errorf("mapped start %s: %v %s", mapped, err, b)
		}
	}
	return nil
}
func (r *guestFreshRuntime) Stop(ctx context.Context, u string) error {
	if mapped, ok := r.units[u]; ok {
		if _, err := r.systemctl(ctx, "stop", mapped); err != nil {
			return err
		}
	}
	return r.freshFixtureRuntime.Stop(ctx, u)
}
func (r *guestFreshRuntime) TLS(_ context.Context, domain string) ([]byte, []byte, error) {
	// Local self-signed synthetic certificate ONLY. No actual ACME or TLS
	// endpoint is exercised; external TLS-dependent units are inert.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: domain}, DNSNames: []string{domain},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	raw, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}), nil
}
func (r *guestFreshRuntime) pid(ctx context.Context, role, digest string) (int, error) {
	raw, err := r.systemctl(ctx, "show", "--property=ActiveState", "--property=MainPID", r.units[role])
	if err != nil {
		return 0, err
	}
	values := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			values[k] = v
		}
	}
	pid, err := strconv.Atoi(values["MainPID"])
	if err != nil || pid <= 0 || values["ActiveState"] != "active" {
		return 0, errors.New("mapped process not active")
	}
	h, err := runningDigest(pid)
	if err != nil || h != digest {
		return 0, errors.New("mapped running executable differs")
	}
	return pid, nil
}
func (r *guestFreshRuntime) request(ctx context.Context, method, path, cookie, body string) (int, []byte, []*http.Cookie, error) {
	c := &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, method, "http://"+r.panelAddr+r.panelPrefix+path, strings.NewReader(body))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("Accept-Language", "ru-RU")
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	if method == "POST" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Onyx-Async", "1")
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, b, resp.Cookies(), err
}
func (r *guestFreshRuntime) Health(ctx context.Context, phase, domain, version, digest string) error {
	if err := r.freshFixtureRuntime.Health(ctx, phase, domain, version, digest); err != nil {
		return err
	}
	c, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	relayClient := &http.Client{Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true}, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for {
		panel, pe := r.pid(c, "onyx-panel.service", r.digest)
		relay, re := r.pid(c, "tproxy-server.service", r.relayDigest)
		if pe == nil && re == nil {
			code, b, _, err := r.request(c, "GET", "/__health", "", "")
			relayCode, _, relayBody, err2 := guestSwitchHTTP(c, relayClient, r.relayAdmin, "GET", "/readyz", "", nil, nil)
			if err == nil && code == 200 && len(b) > 0 && err2 == nil && relayCode == 200 && string(relayBody) == "ok\n" {
				for name, pin := range map[string]string{"dashboard-sans-normal.woff2": DashboardFontBookSHA256, "dashboard-sans-semibold.woff2": DashboardFontDemiSHA256} {
					status, font, _, err := r.request(c, "GET", "/__font/"+name, "", "")
					if err != nil || status != 200 || hash(font) != pin {
						return errors.New("actual panel external font bytes differ")
					}
				}
				if err = guestRelayTransit(c, relayClient, r.relayAddr); err != nil {
					return err
				}
				if panel2, err := r.pid(c, "onyx-panel.service", r.digest); err != nil || panel2 != panel {
					return errors.New("panel changed during proof")
				}
				if relay2, err := r.pid(c, "tproxy-server.service", r.relayDigest); err != nil || relay2 != relay {
					return errors.New("relay changed during proof")
				}
				r.panelPID, r.relayPID = panel, relay
				r.t.Logf("actual %s health: exact panel PID=%d digest, two font endpoints SHA, WEB PID=%d digest, authenticated TCP echo PASS", phase, panel, relay)
				if phase == "final" && r.failHealth {
					return errors.New("intentional final-health fault after actual panel+relay readiness")
				}
				return nil
			}
		}
		select {
		case <-c.Done():
			return fmt.Errorf("mapped panel/relay readiness timeout: panel=%v relay=%v", pe, re)
		case <-time.After(100 * time.Millisecond):
		}
	}
}
func (r *guestFreshRuntime) login(ctx context.Context) error {
	// Only AFTER committed fresh transaction: authentication legitimately
	// mutates account/login telemetry. Candidate/rollback health is read-only.
	form := url.Values{"user": {r.user}, "password": {r.password}}
	code, b, cookies, err := r.request(ctx, "POST", "/login", "", form.Encode())
	var result struct {
		OK bool `json:"ok"`
	}
	if err != nil || code != 200 || json.Unmarshal(b, &result) != nil || !result.OK {
		return fmt.Errorf("actual committed panel login failed HTTP %d (%v)", code, err)
	}
	for _, c := range cookies {
		if c.Name == "sid" && c.Value != "" {
			status, page, _, err := r.request(ctx, "GET", "/dashboard", "sid="+c.Value, "")
			if err != nil || status != 200 || !bytes.Contains(page, []byte("Дашборд")) {
				return fmt.Errorf("actual committed dashboard failed HTTP %d (%v)", status, err)
			}
			return nil
		}
	}
	return errors.New("actual committed panel returned no login session")
}
func (r *guestFreshRuntime) cleanup() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, unit := range r.units {
		if len(r.paths) > 0 {
			r.systemctl(ctx, "stop", unit)
		}
	}
	for _, path := range r.paths {
		os.Remove(path)
	}
	if len(r.paths) > 0 {
		r.systemctl(ctx, "daemon-reload")
	}
}

func TestGuestFreshSignedCandidateTransaction(t *testing.T) {
	if os.Getenv("ONYX_GUEST_FRESH_CANDIDATE") != "1" {
		t.Skip("requires explicit offline signed fresh guest fixture")
	}
	requireDisposableGuest(t)
	pkg := guestEnvPath(t, "ONYX_GUEST_FRESH_PACKAGE")
	pubfile := guestEnvPath(t, "ONYX_GUEST_FRESH_PUBLIC_KEY")
	raw, err := os.ReadFile(filepath.Join(pkg, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := os.ReadFile(filepath.Join(pkg, "manifest.sig"))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := os.ReadFile(pubfile)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		t.Fatal("separate fixture release public key required", err)
	}
	signed := update.SignedManifest{Manifest: raw, Signature: sig}
	m, id, err := signed.Verify(ed25519.PublicKey(pub))
	if err != nil {
		t.Fatal(err)
	}
	tuic := os.Getenv("ONYX_GUEST_FRESH_TUIC_SHA256")
	xray := os.Getenv("ONYX_GUEST_FRESH_XRAY_SHA256")
	if !hashValid(tuic) || !hashValid(xray) {
		t.Fatal("separate exact TUIC/Xray pins required")
	}
	panel, err := qualifiedUpdateManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	report, err := VerifyBootstrapBundle(context.Background(), filepath.Join(pkg, "files"), signed, ed25519.PublicKey(pub), tuic, xray)
	if err != nil || report.ProductionAllowed || len(report.Missing) != 0 {
		t.Fatal("exact signed fixture bundle rejected", report, err)
	}
	t.Logf("actual signed candidate bundle PASS release=%s files=%d pins=%d; production gate remains false", id, report.FilesVerified, report.PinsVerified)
	backend, err := net.Listen("tcp", "127.0.0.1:2398")
	if err != nil {
		t.Fatal("synthetic loopback backend port unavailable", err)
	}
	defer backend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				c.SetDeadline(time.Now().Add(10 * time.Second))
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	for i, scenario := range []string{"commit", "rollback"} {
		t.Run(scenario, func(t *testing.T) {
			root, work := t.TempDir(), t.TempDir()
			for _, p := range []string{root, work} {
				if err := os.Chmod(p, 0700); err != nil {
					t.Fatal(err)
				}
			}
			in := bootstrapInput()
			in.Domain = switchGuestHost
			in.Email = "admin@" + switchGuestHost
			in.PrimarySecret = hex.EncodeToString(switchGuestSecret)
			in.ReleasePublicKey = ed25519.PublicKey(pub)
			// Distinct fixture-only public key bytes; no qualification or private
			// key exists, and applyPrepared never accepts a production permit.
			q, _, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			in.QualificationPublicKey = q
			in.TUICCoreSHA256 = tuic
			in.XrayCoreSHA256 = xray
			password := "fresh-fixture-not-real-password"
			in.AdminHash, err = auth.HashPassword(password)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := RenderBootstrap(in)
			if err != nil || plan.ProductionAllowed {
				t.Fatal("fixture bootstrap plan", err)
			}
			stage := filepath.Join(work, "stage")
			if err = os.Mkdir(stage, 0700); err != nil {
				t.Fatal(err)
			}
			source := update.DirectoryFetcher{Directory: filepath.Join(pkg, "files")}
			payloads, err := stageFreshAssets(context.Background(), stage, plan, m, source)
			if err != nil {
				t.Fatal("actual signed core staging", err)
			}
			r := &guestFreshRuntime{freshFixtureRuntime: &freshFixtureRuntime{accounts: map[string]bool{}, active: map[string]bool{}, enabled: map[string]bool{}, root: root, work: work},
				t: t, units: map[string]string{"onyx-panel.service": fmt.Sprintf("onyx-qa-fresh-panel-%d-%d.service", os.Getpid(), i), "tproxy-server.service": fmt.Sprintf("onyx-qa-fresh-relay-%d-%d.service", os.Getpid(), i)},
				panelAddr: guestSwitchFreeAddr(t), relayAddr: guestSwitchFreeAddr(t), relayAdmin: guestSwitchFreeAddr(t),
				panelPrefix: in.PanelPath, domain: in.Domain, user: in.AdminName, password: password, digest: panel.SHA256, relayDigest: report.WebRelaySHA256, staged: payloads, failHealth: scenario == "rollback"}
			t.Cleanup(r.cleanup)
			e := FreshInstallEngine{Root: root, WorkDir: work, Runtime: r}
			prepared := freshPrepared{plan: plan, manifest: m, id: id, digest: panel.SHA256, signed: signed, source: source, payloads: payloads, verified: true}
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			result, err := e.applyPrepared(ctx, SignedManifest{}, prepared, stage)
			if scenario == "commit" {
				if err != nil || !result.Committed || !result.CandidateHealth || !result.RuntimeHealth || !result.Fixture {
					t.Fatal(result, err)
				}
				v, err := os.ReadFile(filepath.Join(root, "etc/onyx-panel/version"))
				if err != nil || strings.TrimSpace(string(v)) != m.Version {
					t.Fatal("committed version mismatch", err)
				}
				if err = r.login(ctx); err != nil {
					t.Fatal(err)
				}
				t.Logf("actual fresh commit and authenticated dashboard PASS: %+v", result)
			} else {
				if err == nil || !result.RolledBack || result.Committed || !result.CandidateHealth || result.RuntimeHealth {
					// Preserve exact journal state and avoid masking actual
					// transaction rollback conflicts from live runtime.
					j, je := e.load()
					t.Fatalf("actual fresh rollback failed: %+v err=%v journal_phase=%s journal_err=%v", result, err, j.Phase, je)
				}
				j, err := e.load()
				if err != nil || j.Phase != "rolledback" {
					t.Fatal("terminal rollback receipt missing", err)
				}
				if _, err = os.Lstat(filepath.Join(root, "opt/onyx-next/current")); !os.IsNotExist(err) {
					t.Fatal("failed release pointer retained")
				}
				for _, a := range j.Files {
					if _, err = os.Lstat(filepath.Join(root, strings.TrimPrefix(a.Path, "/"))); !os.IsNotExist(err) {
						t.Fatalf("rollback file left: %s (%v)", a.Path, err)
					}
				}
				for _, v := range r.active {
					if v {
						t.Fatal("failed fresh active unit")
					}
				}
				for _, v := range r.enabled {
					if v {
						t.Fatal("failed fresh enabled unit")
					}
				}
				for _, v := range r.accounts {
					if v {
						t.Fatal("failed fresh account")
					}
				}
				for _, addr := range []string{r.panelAddr, r.relayAddr, r.relayAdmin} {
					if c, err := net.DialTimeout("tcp", addr, 250*time.Millisecond); err == nil {
						c.Close()
						t.Fatal("failed fresh listener retained", addr)
					}
				}
				t.Logf("actual final-health rollback PASS: %d staged files absent, both real mapped processes/listeners stopped, receipt retained, immutable release quarantine allowed", len(j.Files))
			}
		})
	}
}
