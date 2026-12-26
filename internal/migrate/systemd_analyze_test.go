package migrate

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Optional parser-only qualification. Never contacts a running systemd
// manager; no unit generators or man-page execution; alternate temp root.
func TestSystemdAnalyzeReleaseUnitFixture(t *testing.T) {
	if os.Getenv("ONYX_VERIFY_SYSTEMD_FIXTURE") != "1" {
		t.Skip("optional isolated systemd-analyze verification")
	}
	if _, err := os.Stat("/usr/bin/systemd-analyze"); err != nil {
		t.Skip("systemd-analyze unavailable")
	}
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	stock := "[Unit]\nDescription=Onyx Panel 3.1.5\nAfter=network-online.target caddy.service tproxy-server.service mtproxy.service onyx-panel-firewall.service\nWants=network-online.target\nRequires=onyx-panel-firewall.service\n\n[Service]\nType=simple\nUser=root\nGroup=root\nWorkingDirectory=/opt/onyx-panel\nExecStart=/usr/bin/python3 /opt/onyx-panel/panel.py\nEnvironment=ONYX_DOMAIN=fixture.example\nEnvironment=ONYX_MTPROTO_HOST=192.0.2.1\nEnvironment=ONYX_PANEL_PATH=/private-fixture\nRestart=always\nRestartSec=2\nNoNewPrivileges=true\nPrivateTmp=true\nReadWritePaths=/var/lib/onyx-panel /etc/onyx-panel /srv/tproxy-site\n[Install]\nWantedBy=multi-user.target\n"
	unit, err := RenderReleaseUnit([]byte(stock))
	if err != nil {
		t.Fatal(err)
	}
	putDiscovery(t, root, unitRel, string(unit), 0644)
	putDiscovery(t, root, "opt/onyx-next/releases/fixture/bin/onyx-panel", "#!/bin/sh\nexit 0\n", 0755)
	if err = os.Symlink("releases/fixture", filepath.Join(root, "opt/onyx-next/current")); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"opt/onyx-panel", "var/lib/onyx-panel", "etc/onyx-panel", "srv/tproxy-site", "tmp", "var/tmp", "usr/lib/systemd/system"} {
		if err = os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range []string{"network-online.target", "multi-user.target", "sysinit.target", "basic.target", "shutdown.target", "local-fs.target", "swap.target", "paths.target", "sockets.target", "timers.target", "remote-fs.target", "umount.target"} {
		putDiscovery(t, root, "usr/lib/systemd/system/"+u, "[Unit]\nDescription=Fixture target\nDefaultDependencies=no\n", 0644)
	}
	putDiscovery(t, root, "usr/lib/systemd/system/onyx-panel-firewall.service", "[Unit]\nDescription=Fixture dependency\nDefaultDependencies=no\n[Service]\nType=oneshot\nExecStart=/opt/onyx-next/current/bin/onyx-panel\nRemainAfterExit=true\n", 0644)
	if _, err := os.Stat("/usr/bin/bwrap"); err != nil {
		t.Skip("read-only mount namespace for parser unavailable")
	}
	// Parser internally creates /run/systemd even with --root. A read-only
	// namespace plus private /run makes this safe: host filesystem stays
	// read-only, manager socket is absent, unit generators remain disabled.
	cmd := exec.Command("/usr/bin/bwrap", "--die-with-parent", "--ro-bind", "/", "/", "--tmpfs", "/run", "--tmpfs", "/var", "--dir", "/var/lib", "--symlink", "/tmp", "/var/tmp", "--bind", root, "/tmp", "--chdir", "/tmp", "--", "/usr/bin/systemd-analyze", "--root=/tmp", "--generators=no", "--man=no", "verify", "/etc/systemd/system/onyx-panel.service")
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin", "SYSTEMD_LOG_LEVEL=warning", "TMPDIR=/tmp", "HOME=/tmp"}
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("isolated systemd-analyze verify failed: %v\n%s", err, strings.TrimSpace(string(output)))
	}
}
