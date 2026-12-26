package migrate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/backup"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

func putDiscovery(t *testing.T, root, p, s string, mode os.FileMode) {
	t.Helper()
	f := filepath.Join(root, p)
	if e := os.MkdirAll(filepath.Dir(f), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(f, []byte(s), mode); e != nil {
		t.Fatal(e)
	}
}
func platformFixture(t *testing.T, root, osID, version string) {
	t.Helper()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	putDiscovery(t, root, "usr/lib/os-release", "ID="+osID+"\nVERSION_ID=\""+version+"\"\n", 0644)
	if e := os.MkdirAll(filepath.Join(root, "etc"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("../usr/lib/os-release", filepath.Join(root, "etc/os-release")); e != nil {
		t.Fatal(e)
	}
	if e := os.MkdirAll(filepath.Join(root, "run/systemd/system"), 0700); e != nil {
		t.Fatal(e)
	}
	putDiscovery(t, root, "usr/bin/systemctl", "#!/bin/sh\nexit 99\n", 0755)
	var pkg strings.Builder
	for _, p := range BaselinePackages() {
		pkg.WriteString("Package: " + p + "\nStatus: install ok installed\nVersion: 1.2.3\n\n")
	}
	putDiscovery(t, root, "var/lib/dpkg/status", pkg.String(), 0644)
}
func rootOptions(root string) DiscoveryOptions {
	uid := 0
	return DiscoveryOptions{Root: root, Architecture: "amd64", FixtureUID: &uid}
}
func TestDiscoverExactBaselinePlatformsAndPackages(t *testing.T) {
	for _, c := range []struct {
		id, v     string
		supported bool
	}{{"ubuntu", "22.04", true}, {"ubuntu", "24.04", true}, {"ubuntu", "20.04", false}, {"ubuntu", "22.03", false}, {"debian", "12", true}, {"debian", "13", true}, {"debian", "11", false}, {"fedora", "45", false}} {
		t.Run(c.id+c.v, func(t *testing.T) {
			root := t.TempDir()
			platformFixture(t, root, c.id, c.v)
			r, e := Discover(context.Background(), rootOptions(root))
			if e != nil || r.SupportedOS != c.supported || !r.SupportedArchitecture || !r.SystemdMarker || !r.SystemctlPresent || !r.DpkgDatabase || r.Layout.Kind != "fresh" || r.ProductionAllowed || !r.ReadOnly {
				t.Fatalf("%+v %v", r, e)
			}
			if len(r.Packages) != len(BaselinePackages()) {
				t.Fatal("prerequisites mismatch")
			}
			for _, p := range r.Packages {
				if !p.Installed {
					t.Fatal("package omitted")
				}
			}
			if _, e = os.Stat(filepath.Join(root, "opt")); !os.IsNotExist(e) {
				t.Fatal("read-only probe created opt directory")
			}
		})
	}
	root := t.TempDir()
	platformFixture(t, root, "debian", "12")
	o := rootOptions(root)
	o.Architecture = "arm64"
	r, e := Discover(context.Background(), o)
	if e != nil || r.SupportedArchitecture {
		t.Fatal("unsupported baseline architecture accepted")
	}
}
func TestDiscoveryRejectsMaliciousEnvironmentAndSymlink(t *testing.T) {
	root := t.TempDir()
	platformFixture(t, root, "ubuntu", "22.04")
	p := filepath.Join(root, "etc/os-release")
	if e := os.Remove(p); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("/etc/passwd", p); e != nil {
		t.Fatal(e)
	}
	r, e := Discover(context.Background(), rootOptions(root))
	if e != nil || r.SupportedOS {
		t.Fatal("outside os-release symlink followed")
	}
	if e = os.Remove(p); e != nil {
		t.Fatal(e)
	}
	putDiscovery(t, root, "etc/os-release", "ID=ubuntu\nVERSION_ID=\"22.04$(touch /tmp/not-run)\"\n", 0644)
	r, e = Discover(context.Background(), rootOptions(root))
	if e != nil || r.SupportedOS {
		t.Fatal("shell expansion accepted")
	}
	if _, e = Discover(context.Background(), DiscoveryOptions{Root: "/", Architecture: "amd64"}); e == nil {
		t.Fatal("real platform override accepted")
	}
}
func TestDiscoveryLegacyLayoutCoreMarkersAndRedaction(t *testing.T) {
	e, _, _, _ := setup(t)
	platformFixture(t, e.Root, "debian", "12")
	putDiscovery(t, e.Root, "opt/onyx-panel/xray/xray", "fixture binary", 0755)
	putDiscovery(t, e.Root, "opt/onyx-panel/xray/version", "v26.7.28\n", 0644)
	putDiscovery(t, e.Root, "opt/onyx-panel/openflux/openflux", "fixture binary", 0755)
	putDiscovery(t, e.Root, "opt/onyx-panel/openflux/version", "private-token-do-not-print\n", 0644)
	putDiscovery(t, e.Root, "etc/systemd/system/caddy.service.d/tproxy.conf", "Environment=TPROXY_HOSTNAME=secret.example", 0600)
	r, err := Discover(context.Background(), rootOptions(e.Root))
	if err != nil || r.Layout.Kind != "legacy-3.1.5" || !r.Layout.DomainConfigured || !r.Layout.PanelPathConfigured || !r.Layout.MTProtoHostConfigured || !r.Layout.StandardExecStart || r.Layout.UnsafeEnvironment || !r.Layout.CaddyDropInPresent {
		t.Fatalf("%+v %v", r.Layout, err)
	}
	for _, c := range r.Components {
		if c.Name == "Xray" && (!c.Present || !c.Executable || c.Version != "v26.7.28" || c.VersionSource != "recorded-marker") {
			t.Fatal("xray marker not discovered", c)
		}
		if c.Name == "OpenFlux" && c.Version != "" {
			t.Fatal("arbitrary marker exposed")
		}
	}
	b, _ := json.Marshal(r)
	for _, secret := range []string{"secret.example", "/secret-panel-path", "secret-mt.example", "private-token-do-not-print", "private admin hash", "subscription key"} {
		if strings.Contains(string(b), secret) {
			t.Fatal("secret leaked")
		}
	}
	putDiscovery(t, e.Root, "etc/systemd/system/onyx-panel.service.d/custom.conf", "[Service]\nEnvironmentFile=/bad\n", 0600)
	r, err = Discover(context.Background(), rootOptions(e.Root))
	if err != nil || !r.Layout.CustomPanelDropIns {
		t.Fatal("custom override ignored")
	}
}
func TestInspectOldBackupReadsNoSecretsOrFiles(t *testing.T) {
	a := &backup.Archive{Manifest: store.Document{"app": "onyx-panel", "version": "3.1.5", "domain": "secret.example"}, Files: map[string][]byte{"panel/data.json": []byte(`{"admin":{"hash":"private hash"}}`), "onyx-panel/users.json": []byte(`{"users":[],"subscriptions":[]}`)}}
	raw, e := backup.Encode(a, time.Unix(1, 0))
	if e != nil {
		t.Fatal(e)
	}
	root := t.TempDir()
	path := filepath.Join(root, "backup.tar.gz")
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	r, e := InspectBackup(path)
	if e != nil || !r.Compatible || !r.ContainsRegistry || r.FullSystemSnapshot || r.Files != 2 {
		t.Fatalf("%+v %v", r, e)
	}
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), "secret.example") || strings.Contains(string(b), "private hash") {
		t.Fatal("backup secrets leaked")
	}
	link := filepath.Join(root, "link.tar.gz")
	if e = os.Symlink(path, link); e != nil {
		t.Fatal(e)
	}
	if _, e = InspectBackup(link); e == nil {
		t.Fatal("backup symlink accepted")
	}
	if e = os.WriteFile(path, []byte("damaged archive"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = InspectBackup(path); e == nil {
		t.Fatal("corrupt backup accepted")
	}
}
func handoffReq(t *testing.T, root, source string) (HandoffRequest, ed25519.PrivateKey) {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	bin := []byte("signed panel")
	m := update.Manifest{Format: 1, Version: "4.0.0-preview", Sequence: 1, Files: []update.Artifact{{Path: "bin/onyx-panel", SHA256: hash(bin), Size: int64(len(bin)), Mode: 0755, Service: "onyx-panel"}}}
	signed, e := update.Sign(m, key)
	if e != nil {
		t.Fatal(e)
	}
	qualPub, qualKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	q, e := Sign(Manifest{Format: 1, Source: source, Target: m.Version, Scope: ScopeProduction, BinarySHA256: hash(bin), Passed: RequiredQualifications()}, qualKey)
	if e != nil {
		t.Fatal(e)
	}
	return HandoffRequest{Discovery: rootOptions(root), Release: signed, ReleaseKey: pub, Qualification: &q, QualificationKey: qualPub}, key
}

type failProductionBackend struct{ calls int }

func (m *failProductionBackend) InstallFresh(context.Context, HandoffRequest, Handoff) error {
	m.calls++
	return nil
}
func (m *failProductionBackend) MigrateLegacy(context.Context, HandoffRequest, Handoff) error {
	m.calls++
	return nil
}
func (m *failProductionBackend) UpdateNext(context.Context, HandoffRequest, Handoff) error {
	m.calls++
	return nil
}
func TestSignedFreshHandoffNeverRunsBackend(t *testing.T) {
	root := t.TempDir()
	platformFixture(t, root, "ubuntu", "22.04")
	req, _ := handoffReq(t, root, SourceFresh)
	plan, e := PlanHandoff(context.Background(), req)
	if e != nil || plan.Mode != "fresh-install" || !plan.QualificationVerified || !plan.PanelArtifactFound || plan.ProductionAllowed || len(plan.MissingFreshAssets) == 0 || len(plan.Release.Download) != 1 {
		t.Fatalf("%+v %v", plan, e)
	}
	backend := &failProductionBackend{}
	if e = ExecuteProduction(context.Background(), req, backend); e != ErrProductionLocked || backend.calls != 0 {
		t.Fatal("production backend called", e)
	}
	if _, e = os.Stat(filepath.Join(root, "opt")); !os.IsNotExist(e) {
		t.Fatal("handoff wrote install files")
	}
}
func TestSignedLegacyHandoffPreservesCoreAndMismatchRejected(t *testing.T) {
	e, _, _, _ := setup(t)
	platformFixture(t, e.Root, "debian", "12")
	putDiscovery(t, e.Root, "opt/onyx-panel/xray/xray", "old binary", 0755)
	req, _ := handoffReq(t, e.Root, LegacyVersion)
	plan, err := PlanHandoff(context.Background(), req)
	if err != nil || plan.Mode != "migrate-3.1.5" || !plan.QualificationVerified || plan.ProductionAllowed || len(plan.PreserveComponents) != 1 || plan.PreserveComponents[0] != "Xray" {
		t.Fatalf("%+v %v", plan, err)
	}
	req2, _ := handoffReq(t, e.Root, SourceFresh)
	if _, err = PlanHandoff(context.Background(), req2); err == nil {
		t.Fatal("fresh qualification used for migration")
	}
	p := filepath.Join(e.Root, "etc/onyx-panel/users.json")
	if err = os.Remove(p); err != nil {
		t.Fatal(err)
	}
	req.Qualification = nil
	plan, err = PlanHandoff(context.Background(), req)
	if err != nil || plan.Mode != "blocked-existing" || plan.ProductionAllowed {
		t.Fatal("partial legacy regarded fresh", err)
	}
}

type handoffController struct{}

func (handoffController) Validate(context.Context, string, []string) error { return nil }
func (handoffController) Activate(context.Context, string, []string) error { return nil }
func (handoffController) Health(context.Context, string, []string) error   { return nil }
func (handoffController) Deactivate(context.Context, []string) error       { return nil }

func TestHandoffExistingNextReleaseReusesUnchangedCore(t *testing.T) {
	root := t.TempDir()
	platformFixture(t, root, "ubuntu", "22.04")
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	oldPanel := []byte("old Go panel")
	newPanel := []byte("new Go panel")
	core := []byte("unchanged VPN core")
	makeManifest := func(v string, n uint64, p []byte) update.Manifest {
		return update.Manifest{Format: 1, Version: v, Sequence: n, Files: []update.Artifact{
			{Path: "bin/onyx-panel", SHA256: hash(p), Size: int64(len(p)), Mode: 0755, Service: "onyx-panel"},
			{Path: "bin/xray", SHA256: hash(core), Size: int64(len(core)), Mode: 0755, Service: "onyx-panel-xray"},
		}}
	}
	first, e := update.Sign(makeManifest("4.0.0-preview", 1, oldPanel), priv)
	if e != nil {
		t.Fatal(e)
	}
	d := t.TempDir()
	putDiscovery(t, d, "bin/onyx-panel", string(oldPanel), 0755)
	putDiscovery(t, d, "bin/xray", string(core), 0755)
	engine := update.Engine{Root: filepath.Join(root, "opt/onyx-next"), PublicKey: pub, Fetcher: update.DirectoryFetcher{Directory: d}, Controller: handoffController{}}
	if _, e = engine.Apply(context.Background(), first); e != nil {
		t.Fatal(e)
	}
	next, e := update.Sign(makeManifest("4.0.1-preview", 2, newPanel), priv)
	if e != nil {
		t.Fatal(e)
	}
	qpub, qkey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	q, e := Sign(Manifest{Format: 1, Source: "4.0.0-preview", Target: "4.0.1-preview", Scope: ScopeProduction, BinarySHA256: hash(newPanel), Passed: RequiredQualifications()}, qkey)
	if e != nil {
		t.Fatal(e)
	}
	req := HandoffRequest{Discovery: rootOptions(root), Release: next, ReleaseKey: pub, Qualification: &q, QualificationKey: qpub}
	p, e := PlanHandoff(context.Background(), req)
	if e != nil || p.Mode != "update-next" || p.Release.From != "4.0.0-preview" || p.Release.To != "4.0.1-preview" || !p.QualificationVerified || len(p.Release.Reuse) != 1 || p.Release.Reuse[0].Path != "bin/xray" || len(p.Release.Download) != 1 || p.Release.Download[0].Path != "bin/onyx-panel" || len(p.Release.Services) != 1 || p.Release.Services[0] != "onyx-panel" {
		t.Fatalf("%+v %v", p, e)
	}
	current, present, e := engine.Current()
	if e != nil || !present || current.Version != "4.0.0-preview" {
		t.Fatal("preflight activated new release", e)
	}
}
