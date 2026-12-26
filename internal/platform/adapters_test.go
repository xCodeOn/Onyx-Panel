package platform

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

func putFixture(t *testing.T, root, rel string, b []byte, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(root, rel)
	if e := os.MkdirAll(filepath.Dir(p), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(p, b, mode); e != nil {
		t.Fatal(e)
	}
	return p
}
func TestRelayAdapter(t *testing.T) {
	root := t.TempDir()
	old := []byte(`{"profiles":[{"name":"default","secret":"preserve","backend":"127.0.0.1:2398","carrier_mode":"https"}],"extension":7}`)
	newer := []byte(`{"profiles":[{"name":"default","secret":"preserve","backend":"127.0.0.1:2398","carrier_mode":"https"},{"name":"panel:0123456789abcdef","secret":"0123456789abcdef0123456789abcdef","backend":"127.0.0.1:2500","carrier_mode":"https"}],"extension":7}`)
	published := putFixture(t, root, strings.TrimPrefix(host.RelayProfiles, "/"), old, 0600)
	stage := putFixture(t, root, ".onyx-host/deployment/00.new", newer, 0600)
	adapter := RelayAdapter{Root: root, Commands: executorFunc(func(_ context.Context, c Command) (Result, error) {
		port := strings.TrimPrefix(c.Args[2], "sport = :")
		return Result{Stdout: "LISTEN 0 128 127.0.0.1:" + port + " 0.0.0.0:*"}, nil
	})}
	ctx := context.Background()
	if e := adapter.Validate(ctx, []host.StagedConfig{{Path: host.RelayProfiles, File: stage}}); e != nil {
		t.Fatal(e)
	}
	steps := []host.RuntimeStep{{Action: protocols.DeployRelay}}
	snap, e := adapter.Snapshot(ctx, steps)
	if e != nil {
		t.Fatal(e)
	}
	os.WriteFile(published, newer, 0600)
	if e = adapter.Apply(ctx, steps[0]); e != nil {
		t.Fatal(e)
	}
	if e = adapter.VerifyRelay(ctx); e != nil {
		t.Fatal(e)
	}
	os.WriteFile(published, old, 0600)
	if e = adapter.Restore(ctx, snap, steps); e != nil {
		t.Fatal(e)
	}
	os.WriteFile(stage, []byte(`{"profiles":[]}`), 0600)
	if e = adapter.Validate(ctx, []host.StagedConfig{{Path: host.RelayProfiles, File: stage}}); e == nil {
		t.Fatal("unmanaged default removed")
	}
}

type firewallFake struct {
	rules   []nftRule
	next    uint64
	calls   []Command
	ufw     []string
	failUFW bool
}

func (f *firewallFake) Run(_ context.Context, c Command) (Result, error) {
	f.calls = append(f.calls, c)
	a := c.Args
	if c.Executable == NFT {
		if a[0] == "-a" {
			family, table := a[4], a[5]
			var b strings.Builder
			fmt.Fprintf(&b, "table %s %s { # handle 1\n", family, table)
			chains := []string{"input", "output"}
			if family == "inet" {
				b.WriteString(" set ban4 { # handle 2\n type ipv4_addr\n elements = { 192.0.2.1 }\n }\n set ban6 { # handle 3\n type ipv6_addr\n }\n")
			} else {
				chains = []string{"forward", "postrouting"}
			}
			for _, chain := range chains {
				fmt.Fprintf(&b, " chain %s { # handle 4\n type filter hook %s priority -20; policy accept;\n", chain, chain)
				for _, r := range f.rules {
					if r.Table == table && r.Chain == chain {
						expr := strings.Replace(r.Expr, "counter", fmt.Sprintf("counter packets %d bytes %d", r.Packets, r.Bytes), 1)
						if r.Tagged && !strings.Contains(expr, `comment "`) {
							expr += ` comment "onyx-managed:` + marker(r) + `"`
						}
						fmt.Fprintf(&b, "  %s # handle %d\n", expr, r.Handle)
					}
				}
				if family == "inet" && chain == "input" {
					b.WriteString("  ip saddr 192.0.2.99 counter packets 10 bytes 200 accept # handle 999\n")
				}
				b.WriteString(" }\n")
			}
			b.WriteString("}\n")
			return Result{Stdout: b.String()}, nil
		}
		if a[0] == "add" {
			r := nftRule{Family: a[2], Table: a[3], Chain: a[4], Tagged: true}
			x := strings.Join(a[5:], " ")
			r.Expr = exprNormalize(nftManaged.ReplaceAllString(nftCounter.ReplaceAllString(x, "counter"), ""))
			f.next++
			r.Handle = f.next
			f.rules = append(f.rules, r)
			return Result{}, nil
		}
		if a[0] == "delete" {
			for i, r := range f.rules {
				if fmt.Sprint(r.Handle) == a[6] {
					f.rules = append(f.rules[:i], f.rules[i+1:]...)
					return Result{}, nil
				}
			}
			return Result{Code: 1}, nil
		}
	}
	if c.Executable == UFW {
		if a[0] == "show" {
			return Result{Stdout: strings.Join(f.ufw, "\n")}, nil
		}
		if f.failUFW {
			f.failUFW = false
			return Result{Code: 1}, nil
		}
		if a[0] == "allow" {
			f.ufw = append(f.ufw, "ufw allow "+a[1]+" comment 'Onyx Panel'")
			return Result{}, nil
		}
		if a[0] == "--force" && a[1] == "delete" {
			for i, v := range f.ufw {
				if strings.HasPrefix(v, "ufw allow "+a[3]+" ") {
					f.ufw = append(f.ufw[:i], f.ufw[i+1:]...)
					return Result{}, nil
				}
			}
		}
	}
	return Result{Code: 1}, nil
}
func TestOwnedFirewallPreservesBansAndRollback(t *testing.T) {
	root := t.TempDir()
	ctx := context.Background()
	prev, e := protocols.RenderFirewall(protocols.DeploymentState{}, nil)
	if e != nil {
		t.Fatal(e)
	}
	// One new managed MTProto endpoint, distinct from existing primary rules.
	users := []protocols.Object{{"id": "0123456789abcdef", "protocol": "mtproto", "backend_port": 2555, "enabled": true}}
	next, e := protocols.RenderFirewall(protocols.DeploymentState{}, users)
	if e != nil {
		t.Fatal(e)
	}
	p := putFixture(t, root, strings.TrimPrefix(firewallArtifactPath, "/"), []byte(prev.Script.Content), 0750)
	staged := putFixture(t, root, ".onyx-host/deployment/00.new", []byte(next.Script.Content), 0600)
	putFixture(t, root, "etc/ufw/ufw.conf", []byte("ENABLED=yes\n"), 0644)
	putFixture(t, root, "etc/onyx-panel/ufw-owned.json", []byte(`{"rules":[],"routes":[]}`), 0600)
	old, e := parseFirewallArtifact([]byte(prev.Script.Content))
	if e != nil {
		t.Fatal(e)
	}
	for i := range old {
		old[i].Handle = uint64(i + 10)
		old[i].Packets = 42
		old[i].Bytes = 4200
	}
	f := &firewallFake{rules: old, next: 100, ufw: []string{"ufw allow 80/tcp", "ufw allow 443/tcp"}, failUFW: true}
	a := OwnedFirewallAdapter{Root: root, Commands: f}
	step := host.RuntimeStep{Action: protocols.DeployFirewall, TCP: next.TCP, UDP: next.UDP, Routes: next.Routes}
	if e = a.Validate(ctx, []host.StagedConfig{{Path: firewallArtifactPath, File: staged}}); e != nil {
		t.Fatal(e)
	}
	snap, e := a.Snapshot(ctx, []host.RuntimeStep{step})
	if e != nil {
		t.Fatal(e)
	}
	os.WriteFile(p, []byte(next.Script.Content), 0750)
	if e = a.Apply(ctx, step); e == nil {
		t.Fatal("injected partial failure not surfaced")
	}
	if len(f.rules) <= len(old) {
		t.Fatal("fixture did not apply nft changes before failure")
	}
	os.WriteFile(p, []byte(prev.Script.Content), 0750)
	if e = a.Restore(ctx, snap, []host.RuntimeStep{step}); e != nil {
		t.Fatal(e)
	}
	if len(f.rules) != len(old) || len(f.ufw) != 2 {
		t.Fatal("rollback not restored")
	}
	for _, rule := range f.rules {
		if rule.Handle < 10 || rule.Handle >= 100 || rule.Packets != 42 || rule.Bytes != 4200 {
			t.Fatal("old counters lost")
		}
	}
	for _, call := range f.calls {
		if strings.Contains(strings.Join(call.Args, " "), "delete table") || strings.Contains(strings.Join(call.Args, " "), "flush") || strings.Contains(strings.Join(call.Args, " "), "handle 999") {
			t.Fatal("unsafe operation")
		}
	}
}
func TestOwnedFirewallDoesNotDeleteAdministratorUFWRule(t *testing.T) {
	root := t.TempDir()
	ctx := context.Background()
	users := []protocols.Object{{"id": "0123456789abcdef", "protocol": "mtproto", "backend_port": 2555, "enabled": true}}
	prev, _ := protocols.RenderFirewall(protocols.DeploymentState{}, users)
	next, _ := protocols.RenderFirewall(protocols.DeploymentState{}, nil)
	p := putFixture(t, root, strings.TrimPrefix(firewallArtifactPath, "/"), []byte(prev.Script.Content), 0750)
	staged := putFixture(t, root, ".onyx-host/deployment/00.new", []byte(next.Script.Content), 0600)
	putFixture(t, root, "etc/ufw/ufw.conf", []byte("ENABLED=yes\n"), 0644)
	putFixture(t, root, "etc/onyx-panel/ufw-owned.json", []byte(`{"rules":["2555/tcp"],"routes":[]}`), 0600)
	old, _ := parseFirewallArtifact([]byte(prev.Script.Content))
	for i := range old {
		old[i].Handle = uint64(i + 10)
	}
	f := &firewallFake{rules: old, next: 100, ufw: []string{"ufw allow 80/tcp", "ufw allow 443/tcp", "ufw allow 2555/tcp"}}
	a := OwnedFirewallAdapter{Root: root, Commands: f}
	step := host.RuntimeStep{Action: protocols.DeployFirewall, TCP: next.TCP, UDP: next.UDP, Routes: next.Routes}
	if e := a.Validate(ctx, []host.StagedConfig{{Path: firewallArtifactPath, File: staged}}); e != nil {
		t.Fatal(e)
	}
	if _, e := a.Snapshot(ctx, []host.RuntimeStep{step}); e != nil {
		t.Fatal(e)
	}
	os.WriteFile(p, []byte(next.Script.Content), 0750)
	if e := a.Apply(ctx, step); e != nil {
		t.Fatal(e)
	}
	if len(f.ufw) != 3 || len(f.rules) != len(old)-2 {
		t.Fatal(f.ufw, len(f.rules))
	}
	for _, call := range f.calls {
		if call.Executable == UFW && call.Args[0] != "show" {
			t.Fatal("unowned rule modified")
		}
	}
}
