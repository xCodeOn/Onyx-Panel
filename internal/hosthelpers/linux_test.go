package hosthelpers

import (
	"context"
	"errors"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"testing"
)

func TestLinuxTypedCommandAllowlist(t *testing.T) {
	iface := "wa0123456789a"
	good := []Command{{awg, []string{"setconf", iface, "/etc/onyx-panel/awg/0123456789abcdef.conf"}}, {ip, []string{"address", "replace", "10.80.1.1/30", "dev", iface}}, {ip, []string{"link", "set", "mtu", "1280", "up", "dev", iface}}, {systemctl, []string{"restart", xrayUnit}}, {nft, []string{"--check", "-f", "-"}}, {xray, []string{"run", "-test", "-config", "/etc/onyx-panel-xray/config.json"}}}
	for _, c := range good {
		if !allowedLinux(c, false) {
			t.Fatal(c)
		}
	}
	bad := []Command{{"/bin/sh", []string{"-c", "evil"}}, {awg, []string{"setconf", iface, "/etc/onyx-panel/awg/ffffffffffffffff.conf"}}, {ip, []string{"link", "delete", "eth0"}}, {ip, []string{"address", "replace", "192.0.2.1/24", "dev", iface}}, {systemctl, []string{"restart", "sshd.service"}}, {nft, []string{"flush", "ruleset"}}, {xray, []string{"run", "-test", "-config", "/tmp/evil"}}}
	for _, c := range bad {
		if allowedLinux(c, false) {
			t.Fatal(c)
		}
	}
	if !allowedLinux(Command{awgGo, []string{"-f", iface}}, true) || allowedLinux(Command{awgGo, []string{"-f", "eth0"}}, true) {
		t.Fatal("foreground restriction")
	}
}
func TestClosedLinuxRuntimeBeforeHostIO(t *testing.T) {
	for _, p := range []*migrate.RuntimePermit{nil, new(migrate.RuntimePermit)} {
		r := &linuxRuntime{permit: p}
		if e := RunQualified(context.Background(), p, "firewall-init", nil); !errors.Is(e, migrate.ErrProductionLocked) {
			t.Fatal(e)
		}
		if e := r.Run(context.Background(), Command{systemctl, []string{"restart", xrayUnit}}); !errors.Is(e, migrate.ErrProductionLocked) {
			t.Fatal(e)
		}
		if _, e := r.FetchPublic(context.Background(), TelegramRoutingURL, maxRouting); !errors.Is(e, migrate.ErrProductionLocked) {
			t.Fatal(e)
		}
		if _, e := r.ProbeLiveCertificate(context.Background(), "fixture.example"); !errors.Is(e, migrate.ErrProductionLocked) {
			t.Fatal(e)
		}
	}
}
