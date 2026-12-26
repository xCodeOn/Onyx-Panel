package migrate

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/landing"
	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

func bootstrapInput() BootstrapInput {
	return BootstrapInput{
		Domain: "fixture.example", Email: "admin@fixture.example", MTProtoHost: "192.0.2.1",
		PanelPath: "/panel-0123456789abcdef0123456789abcdef", XrayPath: "/vless-0123456789abcdef01234567",
		AdminName: "fixture-admin", AdminHash: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 48)), PrimarySecret: strings.Repeat("a", 32),
		SessionKey: bytes.Repeat([]byte{11}, 32), TUICBridgeKey: bytes.Repeat([]byte{12}, 32),
		ReleasePublicKey: ed25519.PublicKey(bytes.Repeat([]byte{13}, 32)), QualificationPublicKey: ed25519.PublicKey(bytes.Repeat([]byte{14}, 32)),
		TUICCoreSHA256: strings.Repeat("b", 64),
		XrayCoreSHA256: XrayVerifiedBaselineBinarySHA256,
	}
}
func TestBootstrapDeterministicPrivateAndPortContracts(t *testing.T) {
	i := bootstrapInput()
	p, e := RenderBootstrap(i)
	if e != nil {
		t.Fatal(e)
	}
	q, e := RenderBootstrap(i)
	if e != nil || len(p.Artifacts) != len(q.Artifacts) || p.ProductionAllowed {
		t.Fatal("bootstrap plan mismatch", e)
	}
	for n, a := range p.Artifacts {
		if a.Path != q.Artifacts[n].Path || !bytes.Equal(a.Content, q.Artifacts[n].Content) {
			t.Fatal("nondeterministic artifact", a.Path)
		}
	}
	public, e := json.Marshal(p)
	if e != nil {
		t.Fatal(e)
	}
	for _, secret := range []string{i.Domain, i.Email, i.PanelPath, i.XrayPath, i.AdminHash, i.PrimarySecret, i.AdminName} {
		if strings.Contains(string(public), secret) {
			t.Fatal("secret leaked in public plan")
		}
	}
	check := func(path string, parts ...string) {
		t.Helper()
		a, ok := p.Artifact(path)
		if !ok {
			t.Fatal("missing", path)
		}
		for _, part := range parts {
			if !strings.Contains(string(a.Content), part) {
				t.Fatal("missing contract", path, part)
			}
		}
	}
	check("/etc/caddy/Caddyfile", "admin off", i.PanelPath, i.XrayPath, "127.0.0.1:8090", "127.0.0.1:8080", "127.0.0.1:10000", "versions h2c", "protocols h1 h2", "read_header 10s", "read_body 60s", "response_header_timeout 40s", "encode zstd gzip", landing.PublicCSP)
	check("/etc/systemd/system/onyx-panel.service", NativePanelBinary, "--root /", "127.0.0.1:8090")
	check("/etc/systemd/system/onyx-panel-web-update.service", NativeUpdaterBinary, "run-job --prefix /")
	check("/etc/systemd/system/mtproxy.service", "-u mtproxy -p 8888 -H 2398", "-C ${MTPROXY_MAX_CONNECTIONS}", "tproxy-firewall.service")
	check("/etc/tproxy-server/firewall.nft", "iifname != \"lo\"", "2398", "10087-10119")
	check("/etc/systemd/system/tproxy-server.service", "LoadCredential=profiles.json:/etc/tproxy-server/profiles.json", "IPAddressDeny=any", "IPAddressAllow=localhost")
	check("/etc/tproxy-server/config.json", "127.0.0.1:8080", "127.0.0.1:8081")
	check("/etc/systemd/system/onyx-panel-tuic.service", TUICCorePath, "/etc/onyx-panel-tuic/config.json")
	check("/etc/onyx-panel-tuic/config.json", `"inbounds": []`)
	check("/etc/onyx-panel-xray/config.json", "10085")
	check("/srv/tproxy-site/index.html", "<script src=", "panel-site-")
	if _, ok := p.Artifact("/etc/onyx-panel/version"); ok {
		t.Fatal("unqualified install stamped version")
	}
	for _, s := range p.Services {
		if (s.Name == "onyx-panel-tuic.service" || s.Name == "onyx-panel-awg@.service") && !strings.HasPrefix(s.StartPolicy, "disabled-") {
			t.Fatal("empty profile service enabled")
		}
	}
}
func TestBootstrapFixtureRejectsDirtyRootsAndInputInjection(t *testing.T) {
	i := bootstrapInput()
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	p, e := RenderBootstrapFixture(root, i)
	if e != nil {
		t.Fatal(e)
	}
	for _, a := range p.Artifacts {
		f := filepath.Join(root, strings.TrimPrefix(a.Path, "/"))
		fi, e := os.Stat(f)
		if e != nil || fi.Mode().Perm() != os.FileMode(a.Mode) {
			t.Fatal("fixture artifact mode mismatch", a.Path, e)
		}
	}
	if _, e = RenderBootstrapFixture(root, i); e == nil {
		t.Fatal("existing bootstrap overwritten")
	}
	if _, e = RenderBootstrapFixture("/", i); e == nil {
		t.Fatal("live root permitted")
	}
	bad := i
	bad.Domain = "fixture.example\nreverse_proxy evil.example"
	if _, e = RenderBootstrap(bad); e == nil {
		t.Fatal("Caddy injection accepted")
	}
	bad = i
	bad.Email = "x@example.org\nExecStart=/bin/sh"
	if _, e = RenderBootstrap(bad); e == nil {
		t.Fatal("email injection accepted")
	}
	bad = i
	bad.SessionKey = bad.TUICBridgeKey
	if _, e = RenderBootstrap(bad); e == nil {
		t.Fatal("shared secrets accepted")
	}
}
func TestBootstrapSignedBundleVerificationAndFrozenPins(t *testing.T) {
	root := t.TempDir()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	i := bootstrapInput()
	content := []byte("fixture panel binary")
	putDiscovery(t, root, "bin/onyx-panel", string(content), 0755)
	m := update.Manifest{Format: 1, Version: "4.0.0-preview", Sequence: 1, Files: []update.Artifact{{Path: "bin/onyx-panel", SHA256: hash(content), Size: int64(len(content)), Mode: 0755, Service: "onyx-panel"}}}
	sig, e := update.Sign(m, key)
	if e != nil {
		t.Fatal(e)
	}
	report, e := VerifyBootstrapBundle(context.Background(), root, sig, pub, i.TUICCoreSHA256)
	if e != nil || report.FilesVerified != 1 || len(report.Missing) == 0 || report.ProductionAllowed {
		t.Fatalf("%+v %v", report, e)
	}
	putDiscovery(t, root, "bin/onyx-panel", "tampered", 0755)
	if _, e = VerifyBootstrapBundle(context.Background(), root, sig, pub, i.TUICCoreSHA256); e == nil {
		t.Fatal("tampered asset accepted")
	}
	// Signature cannot override the frozen upstream core SHA.
	fake := []byte("fake Xray")
	putDiscovery(t, root, "assets/Xray-linux-64.zip", string(fake), 0644)
	m.Files = []update.Artifact{{Path: "assets/Xray-linux-64.zip", SHA256: hash(fake), Size: int64(len(fake)), Mode: 0644}}
	sig, e = update.Sign(m, key)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = VerifyBootstrapBundle(context.Background(), root, sig, pub, i.TUICCoreSHA256); e == nil {
		t.Fatal("signed but unpinned core accepted")
	}
}
func TestSystemdAnalyzeBootstrapFixtureUnits(t *testing.T) {
	if os.Getenv("ONYX_VERIFY_SYSTEMD_FIXTURE") != "1" {
		t.Skip("optional isolated systemd-analyze verification")
	}
	if _, e := os.Stat("/usr/bin/systemd-analyze"); e != nil {
		t.Skip("systemd-analyze unavailable")
	}
	if _, e := os.Stat("/usr/bin/bwrap"); e != nil {
		t.Skip("mount namespace unavailable")
	}
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	p, e := RenderBootstrapFixture(root, bootstrapInput())
	if e != nil {
		t.Fatal(e)
	}
	// Only parser path/dependency verification: fake executable placeholders,
	// no proprietary binaries or credentials generated, no service starts.
	for _, name := range []string{"opt/onyx-next/current/bin/onyx-panel", "opt/onyx-next/current/bin/onyx-updater", "opt/onyx-next/current/bin/onyx-helper", "opt/onyx-next/cores/sing-box", "opt/onyx-panel/xray/xray", "opt/MTProxy/objs/bin/mtproto-proxy", "usr/local/bin/caddy", "usr/local/bin/tproxy-server", "usr/local/sbin/onyx-panel-awg-run", "usr/local/sbin/onyx-panel-awg-up", "usr/local/sbin/onyx-panel-awg-down", "usr/local/sbin/onyx-panel-sync-tls", "usr/local/sbin/refresh-mtproxy-config", "usr/sbin/nft", "bin/kill"} {
		putDiscovery(t, root, name, "#!/bin/sh\nexit 0\n", 0755)
	}
	for _, u := range []string{"network-online.target", "multi-user.target", "sysinit.target", "basic.target", "shutdown.target", "local-fs.target", "swap.target", "paths.target", "sockets.target", "timers.target", "remote-fs.target", "umount.target"} {
		putDiscovery(t, root, "usr/lib/systemd/system/"+u, "[Unit]\nDescription=Fixture target\nDefaultDependencies=no\n", 0644)
	}
	putDiscovery(t, root, "usr/lib/systemd/system/nftables.service", "[Unit]\nDescription=Fixture nftables\nDefaultDependencies=no\n[Service]\nType=oneshot\nExecStart=/usr/sbin/nft -f /etc/tproxy-server/firewall.nft\n", 0644)
	args := []string{"--die-with-parent", "--ro-bind", "/", "/", "--tmpfs", "/run", "--tmpfs", "/var", "--dir", "/var/lib", "--symlink", "/tmp", "/var/tmp", "--bind", root, "/tmp", "--chdir", "/tmp", "--", "/usr/bin/systemd-analyze", "--root=/tmp", "--generators=no", "--man=no", "verify"}
	for _, s := range p.Services {
		args = append(args, "/etc/systemd/system/"+s.Name)
	}
	cmd := exec.Command("/usr/bin/bwrap", args...)
	cmd.Env = []string{"LANG=C", "LC_ALL=C", "PATH=/usr/bin:/usr/sbin:/bin:/sbin", "SYSTEMD_LOG_LEVEL=warning", "TMPDIR=/tmp", "HOME=/tmp"}
	if output, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("systemd unit parser failed: %v\n%s", e, strings.TrimSpace(string(output)))
	}
}

func TestXrayArchiveExecutableDigestAndBootstrapOwnership(t *testing.T) {
	i := bootstrapInput()
	p, e := RenderBootstrap(i)
	if e != nil {
		t.Fatal(e)
	}
	a, ok := p.Artifact(XrayDigestPath)
	if !ok || string(a.Content) != i.XrayCoreSHA256+"\n" || a.Mode != 0600 || a.Owner != "root" {
		t.Fatal("fixed Xray digest artifact missing")
	}
	want := map[string]BootstrapDirectory{"/etc/onyx-panel": {Path: "/etc/onyx-panel", Mode: 0710, Owner: "root", Group: "onyx-openflux"}, "/etc/onyx-panel/openflux": {Path: "/etc/onyx-panel/openflux", Mode: 0750, Owner: "root", Group: "onyx-openflux"}, "/var/lib/onyx-panel/probes": {Path: "/var/lib/onyx-panel/probes", Mode: 0700, Owner: "root", Group: "root"}}
	for _, d := range p.Directories {
		if x, ok := want[d.Path]; ok {
			if x != d {
				t.Fatal("directory contract mismatch", d, x)
			}
			delete(want, d.Path)
		}
	}
	if len(want) != 0 {
		t.Fatal(want)
	}
	i.XrayCoreSHA256 = ""
	if _, e = RenderBootstrap(i); e == nil {
		t.Fatal("missing Xray digest accepted")
	}
	root := t.TempDir()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	f, e := z.Create("xray")
	if e != nil {
		t.Fatal(e)
	}
	content := []byte("synthetic core bytes")
	if _, e = f.Write(content); e != nil {
		t.Fatal(e)
	}
	if e = z.Close(); e != nil {
		t.Fatal(e)
	}
	name := "assets/Xray-linux-64.zip"
	putDiscovery(t, root, name, buf.String(), 0644)
	got, e := verifiedXrayArchiveMember(context.Background(), update.DirectoryFetcher{Directory: root}, update.Artifact{Path: name, Size: int64(buf.Len())})
	if e != nil || got != hash(content) {
		t.Fatal(got, e)
	}
}

func TestRealPinnedXrayArchiveExecutable(t *testing.T) {
	p := os.Getenv("ONYX_XRAY_PINNED_ARCHIVE")
	if p == "" {
		t.Skip("optional verified pinned archive")
	}
	fi, e := os.Stat(p)
	if e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(p)
	if e != nil || hash(b) != "8195d909f1109b8f3d99eefe401a3c451d7bf4af71f24d3815420f77e5dd2a40" {
		t.Fatal("compressed Xray archive pin mismatch")
	}
	root := t.TempDir()
	name := "assets/Xray-linux-64.zip"
	putDiscovery(t, root, name, string(b), 0644)
	got, e := verifiedXrayArchiveMember(context.Background(), update.DirectoryFetcher{Directory: root}, update.Artifact{Path: name, Size: fi.Size()})
	if e != nil || got != XrayVerifiedBaselineBinarySHA256 {
		t.Fatal(got, e)
	}
}

func TestBootstrapSeparatePrivateFederationBearer(t *testing.T) {
	i := bootstrapInput()
	p, e := RenderBootstrap(i)
	if e != nil {
		t.Fatal(e)
	}
	a, ok := p.Artifact("/var/lib/onyx-panel/api.key")
	if !ok || a.Mode != 0600 || a.Owner != "root" || a.Group != "root" || !a.Sensitive {
		t.Fatal("private node bearer missing")
	}
	b, e := base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(a.Content)))
	if e != nil || len(b) != 32 || bytes.Equal(b, i.SessionKey) || bytes.Equal(b, i.TUICBridgeKey) {
		t.Fatal("node key not separately derived")
	}
	if string(a.Content) != strings.TrimSpace(string(a.Content))+"\n" {
		t.Fatal("node credential representation not canonical")
	}
	q, e := RenderBootstrap(i)
	if e != nil {
		t.Fatal(e)
	}
	c, _ := q.Artifact(a.Path)
	if !bytes.Equal(a.Content, c.Content) {
		t.Fatal("deterministic private provisioning changed credential")
	}
	i.SessionKey = bytes.Repeat([]byte{22}, 32)
	q, e = RenderBootstrap(i)
	if e != nil {
		t.Fatal(e)
	}
	c, _ = q.Artifact(a.Path)
	if bytes.Equal(a.Content, c.Content) {
		t.Fatal("node credential reused across installations")
	}
}
