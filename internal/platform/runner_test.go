package platform

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

type executorFunc func(context.Context, Command) (Result, error)

func (f executorFunc) Run(ctx context.Context, c Command) (Result, error) { return f(ctx, c) }
func TestValidationUsesPrivateJSONSuffix(t *testing.T) {
	root := t.TempDir()
	dir := stageDir(root)
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(dir, "00.new")
	data := []byte(`{"inbounds":[]}`)
	if e := os.WriteFile(p, data, 0600); e != nil {
		t.Fatal(e)
	}
	var validation string
	calls := 0
	r := Runner{Root: root, Commands: executorFunc(func(_ context.Context, c Command) (Result, error) {
		calls++
		if c.Executable != Xray || len(c.Args) != 4 || !strings.HasSuffix(c.Args[3], ".json") {
			t.Fatal(c)
		}
		validation = c.Args[3]
		b, e := os.ReadFile(validation)
		if e != nil || string(b) != string(data) {
			t.Fatal(e)
		}
		i, e := os.Stat(validation)
		if e != nil || i.Mode().Perm() != 0600 {
			t.Fatal(i, e)
		}
		return Result{}, nil
	})}
	if e := r.Validate(context.Background(), []host.StagedConfig{{Path: host.XrayConfig, File: p}}); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(validation); !os.IsNotExist(e) {
		t.Fatal("temporary file left")
	}
	if e := r.Validate(context.Background(), []host.StagedConfig{{Path: "/etc/passwd", File: p}}); e == nil {
		t.Fatal("unknown target")
	}
	link := filepath.Join(dir, "01.new")
	os.Symlink(p, link)
	if e := r.Validate(context.Background(), []host.StagedConfig{{Path: host.XrayConfig, File: link}}); e == nil {
		t.Fatal("symlink accepted")
	}
	if calls != 1 {
		t.Fatal(calls)
	}
	// A fixture-root LinuxExecutor can never touch actual systemd.
	if _, e := (LinuxExecutor{Root: root, AllowHost: true}).Run(context.Background(), Command{Systemctl, []string{"daemon-reload"}}); e == nil {
		t.Fatal("fixture executor permitted host command")
	}
}

type fakeSystem struct {
	units    map[string]unitState
	calls    []Command
	wrongMTU bool
	port     string
}

func (f *fakeSystem) Run(_ context.Context, c Command) (Result, error) {
	f.calls = append(f.calls, c)
	a := c.Args
	switch c.Executable {
	case Systemctl:
		if a[0] == "daemon-reload" {
			return Result{}, nil
		}
		u := a[len(a)-1]
		s := f.units[u]
		if s.Unit == "" {
			s = unitState{u, "not-found", "inactive", ""}
		}
		switch a[0] {
		case "show":
			return Result{Stdout: fmt.Sprintf("LoadState=%s\nActiveState=%s\nUnitFileState=%s\n", s.Load, s.Active, s.Enabled)}, nil
		case "enable":
			s.Enabled = "enabled"
		case "disable":
			s.Enabled = "disabled"
			if len(a) == 3 && a[1] == "--now" {
				s.Active = "inactive"
			}
		case "start", "restart":
			s.Active = "active"
		case "stop":
			s.Active = "inactive"
		case "is-active":
			if s.Active != "active" {
				return Result{Code: 3}, nil
			}
		}
		f.units[u] = s
		return Result{}, nil
	case SS:
		return Result{Stdout: "LISTEN 0 128 127.0.0.1:" + f.port + " 0.0.0.0:*\n"}, nil
	case AWG:
		return Result{Stdout: base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n"}, nil
	case IP:
		mtu := "1280"
		if f.wrongMTU {
			mtu = "1400"
		}
		return Result{Stdout: "42: " + a[4] + ": <POINTOPOINT> mtu " + mtu + " qdisc noqueue"}, nil
	}
	return Result{}, errors.New("unexpected command")
}
func TestServiceHealthAndRollback(t *testing.T) {
	root := t.TempDir()
	unit := "onyx-user-0123456789abcdef.service"
	f := &fakeSystem{units: map[string]unitState{unit: {unit, "loaded", "active", "enabled"}}, port: "12345"}
	r := Runner{Root: root, Commands: f, CheckTimeout: 20 * time.Millisecond, CheckInterval: time.Millisecond}
	steps := []host.RuntimeStep{{Action: protocols.DeployDisable, Unit: unit}, {Action: protocols.DeployReload}, {Action: protocols.DeployEnable, Unit: unit}, {Action: protocols.DeployRestart, Unit: unit}, {Action: protocols.DeployCheckActive, Unit: unit}, {Action: protocols.DeployCheckPort, Port: 12345}}
	b, e := r.Snapshot(context.Background(), steps)
	if e != nil {
		t.Fatal(e)
	}
	for _, step := range steps {
		if e = r.Execute(context.Background(), step); e != nil {
			t.Fatal(step, e)
		}
	}
	if e = r.Execute(context.Background(), host.RuntimeStep{Action: protocols.DeployDisable, Unit: unit}); e != nil {
		t.Fatal(e)
	}
	if e = r.Restore(context.Background(), b, steps); e != nil {
		t.Fatal(e)
	}
	if f.units[unit].Active != "active" || f.units[unit].Enabled != "enabled" {
		t.Fatal(f.units)
	}
	before := len(f.calls)
	if e = r.Restore(context.Background(), b, []host.RuntimeStep{{Action: protocols.DeployReload}}); e == nil || len(f.calls) != before {
		t.Fatal("tampered snapshot executed")
	}
	if e = r.Execute(context.Background(), host.RuntimeStep{Action: protocols.DeployRestart, Unit: "sshd.service"}); e == nil || len(f.calls) != before {
		t.Fatal("unmanaged unit")
	}
	if e = r.Execute(context.Background(), host.RuntimeStep{Action: protocols.DeployCheckPort, Port: 2345}); e == nil {
		t.Fatal("partial port match")
	}
	iface := "wa0123456789a"
	if e = r.Execute(context.Background(), host.RuntimeStep{Action: protocols.DeployCheckAWG, Interface: iface}); e != nil {
		t.Fatal(e)
	}
	if e = r.Execute(context.Background(), host.RuntimeStep{Action: protocols.DeployCheckMTU, Interface: iface, MTU: 1280}); e != nil {
		t.Fatal(e)
	}
	f.wrongMTU = true
	if e = r.Execute(context.Background(), host.RuntimeStep{Action: protocols.DeployCheckMTU, Interface: iface, MTU: 1280}); e == nil {
		t.Fatal("incorrect MTU passed")
	}
}

type fakeAdapter struct {
	calls []string
	state string
}

func (a *fakeAdapter) Validate(context.Context, []host.StagedConfig) error {
	a.calls = append(a.calls, "validate")
	return nil
}
func (a *fakeAdapter) Snapshot(context.Context, []host.RuntimeStep) ([]byte, error) {
	a.calls = append(a.calls, "snapshot")
	return []byte(a.state), nil
}
func (a *fakeAdapter) Apply(context.Context, host.RuntimeStep) error {
	a.calls = append(a.calls, "apply")
	a.state = "new"
	return nil
}
func (a *fakeAdapter) Restore(_ context.Context, b []byte, _ []host.RuntimeStep) error {
	a.calls = append(a.calls, "restore")
	a.state = string(b)
	return nil
}
func TestAdaptersAndXray(t *testing.T) {
	root := t.TempDir()
	f := &fakeSystem{units: map[string]unitState{host.XrayUnit: {host.XrayUnit, "loaded", "active", "enabled"}}}
	r := Runner{Root: root, Commands: f}
	step := host.RuntimeStep{Action: protocols.DeployFirewall, TCP: []int{443}, UDP: []int{8443}}
	if _, e := r.Snapshot(context.Background(), []host.RuntimeStep{step}); e == nil || len(f.calls) != 0 {
		t.Fatal("missing firewall adapter not blocked")
	}
	a := &fakeAdapter{state: "owned-old"}
	r.Firewall = a
	snap, e := r.Snapshot(context.Background(), []host.RuntimeStep{step})
	if e != nil {
		t.Fatal(e)
	}
	if e = r.Execute(context.Background(), step); e != nil || a.state != "new" {
		t.Fatal(e)
	}
	if e = r.Restore(context.Background(), snap, []host.RuntimeStep{step}); e != nil || a.state != "owned-old" {
		t.Fatal(e, a.state)
	}
	p := filepath.Join(root, strings.TrimPrefix(host.XrayConfig, "/"))
	os.MkdirAll(filepath.Dir(p), 0700)
	os.WriteFile(p, []byte(`{"inbounds":[]}`), 0600)
	xs := host.RuntimeStep{Action: protocols.DeployXray}
	snap, e = r.Snapshot(context.Background(), []host.RuntimeStep{xs})
	if e != nil {
		t.Fatal(e)
	}
	if e = r.Execute(context.Background(), xs); e != nil || f.units[host.XrayUnit].Active != "inactive" {
		t.Fatal(e, f.units)
	}
	os.WriteFile(p, []byte(`{"inbounds":[{"tag":"fixture"}]}`), 0600)
	if e = r.Restore(context.Background(), snap, []host.RuntimeStep{xs}); e != nil || f.units[host.XrayUnit].Active != "active" {
		t.Fatal(e, f.units)
	}
	if e = r.Execute(context.Background(), xs); e != nil {
		t.Fatal(e)
	}
}
func TestCommandAllowlist(t *testing.T) {
	for _, c := range []Command{{"/bin/bash", []string{"-c", "true"}}, {Systemctl, []string{"restart", "ssh.service"}}, {Systemctl, []string{"enable", "--runtime", "onyx-user-0123456789abcdef.service"}}, {Xray, []string{"run", "-test", "-config", "/tmp/xray.json"}}, {SS, []string{"-H", "-ltn", "sport = :443;echo a"}}, {AWG, []string{"show", "all", "private-key"}}} {
		if allowed("/", c) {
			t.Fatal("unsafe command", c)
		}
	}
}
func TestTUICAndRequiredCounterHook(t *testing.T) {
	root := t.TempDir()
	data := []byte("fixture core")
	bin := putFixture(t, root, strings.TrimPrefix(SingBox, "/"), data, 0700)
	_ = bin
	h := sha256.Sum256(data)
	hash := hex.EncodeToString(h[:])
	stage := putFixture(t, root, ".onyx-host/deployment/01.new", []byte(`{"inbounds":[{"type":"tuic"}]}`), 0600)
	published := putFixture(t, root, strings.TrimPrefix(host.TUICConfig, "/"), []byte(`{"inbounds":[{"type":"tuic"}]}`), 0600)
	f := &fakeSystem{units: map[string]unitState{host.TUICUnit: {host.TUICUnit, "loaded", "active", "enabled"}}}
	versionCalls := 0
	checkCalls := 0
	r := Runner{Root: root, TUICCoreSHA256: hash, RequireCounterSnapshot: true, Commands: executorFunc(func(ctx context.Context, c Command) (Result, error) {
		if c.Executable == SingBox {
			if c.Args[0] == "version" {
				versionCalls++
				return Result{Stdout: "sing-box version 1.14.11\nTags: with_quic,with_v2ray_api\n"}, nil
			}
			if c.Args[0] == "check" {
				checkCalls++
				if !strings.HasSuffix(c.Args[2], ".json") {
					t.Fatal(c)
				}
				return Result{}, nil
			}
		}
		return f.Run(ctx, c)
	})}
	if e := r.Validate(context.Background(), []host.StagedConfig{{Path: host.TUICConfig, File: stage}}); e != nil || checkCalls != 1 || versionCalls != 1 {
		t.Fatal(e, checkCalls, versionCalls)
	}
	steps := []host.RuntimeStep{{Action: protocols.DeployTUIC}}
	if _, e := r.Snapshot(context.Background(), steps); e == nil {
		t.Fatal("missing counter snapshot allowed")
	}
	hookCalls := 0
	r.BeforeCounterReset = func(context.Context, []host.RuntimeStep) error { hookCalls++; return nil }
	b, e := r.Snapshot(context.Background(), steps)
	if e != nil || hookCalls != 1 {
		t.Fatal(e, hookCalls)
	}
	if e = r.Execute(context.Background(), steps[0]); e != nil {
		t.Fatal(e)
	}
	os.WriteFile(published, []byte(`{"inbounds":[]}`), 0600)
	if e = r.Execute(context.Background(), steps[0]); e != nil || f.units[host.TUICUnit].Active != "inactive" {
		t.Fatal(e)
	}
	if e = r.Restore(context.Background(), b, steps); e != nil || f.units[host.TUICUnit].Active != "active" {
		t.Fatal(e)
	}
	r.TUICCoreSHA256 = strings.Repeat("0", 64)
	if e = r.Validate(context.Background(), []host.StagedConfig{{Path: host.TUICConfig, File: stage}}); e == nil {
		t.Fatal("unapproved binary accepted")
	}
}
