package hosthelpers

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func put(t *testing.T, root, rel string, b []byte, mode os.FileMode) {
	t.Helper()
	p := filepath.Join(root, rel)
	if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(p, b, mode); e != nil {
		t.Fatal(e)
	}
}
func get(t *testing.T, root, rel string) string {
	t.Helper()
	b, e := os.ReadFile(filepath.Join(root, rel))
	if e != nil {
		t.Fatal(e)
	}
	return string(b)
}
func root(t *testing.T) string {
	r := t.TempDir()
	if e := os.Chmod(r, 0700); e != nil {
		t.Fatal(e)
	}
	return r
}

type awgRun struct {
	commands []Command
	ready    bool
	waits    int
}

func (a *awgRun) Run(_ context.Context, c Command) error {
	a.commands = append(a.commands, c)
	return nil
}
func (a *awgRun) Foreground(c context.Context, v Command) error        { return a.Run(c, v) }
func (a *awgRun) InterfaceReady(context.Context, string) (bool, error) { return a.ready, nil }
func (a *awgRun) Wait(context.Context, time.Duration) error            { a.waits++; return nil }
func TestAWGContractAndReadiness(t *testing.T) {
	r := root(t)
	uid := "abcdef0123456789"
	iface, e := protocols.AWGInterface(uid)
	if e != nil {
		t.Fatal(e)
	}
	put(t, r, "etc/onyx-panel/awg/"+uid+".json", []byte(`{"interface":"`+iface+`","address":"10.90.0.1/30","mtu":1280}`), 0600)
	put(t, r, "etc/onyx-panel/awg/"+uid+".conf", []byte("[Interface]\nPrivateKey = synthetic\n"), 0600)
	m := &awgRun{ready: true}
	a := AWG{Root: r, Runtime: m}
	ctx := context.Background()
	if e = a.Run(ctx, uid); e != nil {
		t.Fatal(e)
	}
	if e = a.Up(ctx, uid); e != nil {
		t.Fatal(e)
	}
	if len(m.commands) != 4 || m.commands[0].Executable != "/usr/local/bin/amneziawg-go" || m.commands[1].Args[0] != "setconf" {
		t.Fatal(m.commands)
	}
	if e = a.Down(ctx, uid); e != nil || len(m.commands) != 5 {
		t.Fatal(e)
	}
	if e = a.Up(ctx, "../../root"); e == nil {
		t.Fatal("traversal accepted")
	}
	m.ready = false
	if e = a.Up(ctx, uid); e == nil || m.waits != 80 {
		t.Fatal(e, m.waits)
	}
}

type refresher struct {
	next  []byte
	calls []string
	fail  bool
	url   string
}

func (r *refresher) FetchPublic(_ context.Context, u string, _ int) ([]byte, error) {
	r.url = u
	return r.next, nil
}
func (r *refresher) PrimaryActive(context.Context) (bool, error) { return true, nil }
func (r *refresher) CapturePrimaryCounters(context.Context) error {
	r.calls = append(r.calls, "capture")
	return nil
}
func (r *refresher) RestartPrimary(context.Context) error {
	r.calls = append(r.calls, "restart")
	return nil
}
func (r *refresher) HealthPrimary(context.Context) error {
	r.calls = append(r.calls, "health")
	if r.fail {
		r.fail = false
		return errors.New("injected")
	}
	return nil
}
func TestRefreshNoopAndRollback(t *testing.T) {
	d := root(t)
	old := "default 1;\nproxy_for a;\n" + strings.Repeat("# fixture\n", 12)
	next := old + "# candidate\n"
	put(t, d, routingRel, []byte(old), 0640)
	if e := os.MkdirAll(filepath.Join(d, "var/lib/onyx-panel"), 0700); e != nil {
		t.Fatal(e)
	}
	f := &refresher{next: []byte(old)}
	r := Refresh{Root: d, Runtime: f}
	ctx := context.Background()
	p, e := r.Run(ctx)
	if e != nil || p.Changed || len(f.calls) > 0 || f.url != TelegramRoutingURL {
		t.Fatal(p, e, f)
	}
	f.next = []byte(next)
	f.fail = true
	p, e = r.Run(ctx)
	if e == nil || !p.RolledBack || get(t, d, routingRel) != old {
		t.Fatal(p, e, f)
	}
	p, e = r.Run(ctx)
	if e != nil || !p.Changed || !p.Restarted || get(t, d, routingRel) != next {
		t.Fatal(p, e)
	}
	f.next = []byte("bad")
	p, e = r.Run(ctx)
	if e == nil || p.Changed || get(t, d, routingRel) != next {
		t.Fatal(p, e)
	}
}

type tlsRuntime struct {
	raw      []byte
	restarts []string
	fail     bool
	reload   int
}

func (r *tlsRuntime) ProbeLiveCertificate(context.Context, string) ([]byte, error) { return r.raw, nil }
func (r *tlsRuntime) ValidateCaddy(context.Context) error                          { return nil }
func (r *tlsRuntime) ReloadCaddy(context.Context) error                            { r.reload++; return nil }
func (r *tlsRuntime) Wait(context.Context, time.Duration) error                    { return nil }
func (r *tlsRuntime) CoreActive(context.Context, string) (bool, error)             { return true, nil }
func (r *tlsRuntime) ValidateCore(context.Context, string) error                   { return nil }
func (r *tlsRuntime) CaptureCounters(context.Context, []string) error              { return nil }
func (r *tlsRuntime) RestartCore(_ context.Context, u string) error {
	r.restarts = append(r.restarts, u)
	return nil
}
func (r *tlsRuntime) HealthCore(context.Context, string) error {
	if r.fail {
		r.fail = false
		return errors.New("injected")
	}
	return nil
}
func certPair(t *testing.T, now time.Time, serial int64) ([]byte, []byte, []byte) {
	_, k, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), DNSNames: []string{"fixture.example"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(30 * 24 * time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if e != nil {
		t.Fatal(e)
	}
	pk, e := x509.MarshalPKCS8PrivateKey(k)
	if e != nil {
		t.Fatal(e)
	}
	return der, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
}
func TestTLSMatchingPairScopedRestartAndRollback(t *testing.T) {
	d := root(t)
	now := time.Now()
	oldDER, oldC, oldK := certPair(t, now, 1)
	der, c, k := certPair(t, now, 2)
	put(t, d, "etc/systemd/system/caddy.service.d/tproxy.conf", []byte("Environment=TPROXY_HOSTNAME=fixture.example\n"), 0644)
	put(t, d, certRel, oldC, 0640)
	put(t, d, keyRel, oldK, 0640)
	rel := "var/lib/caddy/caddy/certificates/test/fixture.example/fixture.example"
	put(t, d, rel+".crt", oldC, 0600)
	put(t, d, rel+".key", oldK, 0600)
	put(t, d, "etc/onyx-panel-xray/config.json", []byte(`{"certificateFile":"/`+certRel+`","keyFile":"/`+keyRel+`"}`), 0640)
	put(t, d, "etc/onyx-panel-tuic/config.json", []byte("{}"), 0640)
	if e := os.MkdirAll(filepath.Join(d, "var/lib/onyx-panel"), 0700); e != nil {
		t.Fatal(e)
	}
	rt := &tlsRuntime{raw: oldDER}
	x := TLS{Root: d, Runtime: rt, Now: func() time.Time { return now }}
	ctx := context.Background()
	p, e := x.Sync(ctx, "sync")
	if e != nil || p.Changed || len(rt.restarts) > 0 {
		t.Fatal(p, e, rt.restarts)
	}
	put(t, d, rel+".crt", c, 0600)
	put(t, d, rel+".key", k, 0600)
	rt.raw = der
	rt.fail = true
	p, e = x.Sync(ctx, "sync")
	if e == nil || !p.RolledBack || get(t, d, certRel) != string(oldC) || get(t, d, keyRel) != string(oldK) {
		t.Fatal(p, e)
	}
	p, e = x.Sync(ctx, "sync")
	if e != nil || !p.Changed || len(p.Restarted) != 1 || p.Restarted[0] != xrayUnit || get(t, d, certRel) != string(c) {
		t.Fatal(p, e)
	}
	for _, u := range rt.restarts {
		if u != xrayUnit {
			t.Fatal("unaffected service restarted", u)
		}
	}
}

type fwRuntime struct {
	exists bool
	count  int
}

func (f *fwRuntime) OwnedTableExists(context.Context) (bool, error) { return f.exists, nil }
func (f *fwRuntime) ApplyInitialOwnedTable(context.Context) error {
	f.exists = true
	f.count++
	return nil
}
func TestInitialFirewallDoesNotReplaceExisting(t *testing.T) {
	d := root(t)
	p, e := protocols.RenderFirewall(protocols.DeploymentState{}, nil)
	if e != nil {
		t.Fatal(e)
	}
	put(t, d, "usr/local/sbin/onyx-panel-user-firewall", []byte(p.Script.Content), 0750)
	f := &fwRuntime{}
	ctx := context.Background()
	yes, e := FirewallInit(ctx, d, f)
	if e != nil || !yes || f.count != 1 {
		t.Fatal(yes, e)
	}
	yes, e = FirewallInit(ctx, d, f)
	if e != nil || yes || f.count != 1 {
		t.Fatal(yes, e)
	}
	f.exists = false
	put(t, d, "usr/local/sbin/onyx-panel-user-firewall", []byte("tampered"), 0750)
	yes, e = FirewallInit(ctx, d, f)
	if e == nil || yes || f.count != 1 {
		t.Fatal(yes, e)
	}
}
