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

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

func TestWebRelayFreshAssetContract(t *testing.T) {
	var native *CoreAsset
	for _, pin := range BootstrapCoreAssets(strings.Repeat("a", 64)) {
		if legacyRelayArtifactName(pin.BundlePath) {
			t.Fatalf("historical relay remained in fresh asset plan: %s", pin.BundlePath)
		}
		if pin.BundlePath == WebRelayArtifactPath {
			copy := pin
			native = &copy
		}
	}
	if native == nil || native.TargetPath != WebRelayInstallPath || native.InstallMode != 0755 || native.Owner != "root" || native.Group != "root" || native.HashAlgorithm != "" || native.NativeModule != WebRelayCommandModule {
		t.Fatalf("invalid native relay contract: %+v", native)
	}
	for _, path := range FreshAssetNames() {
		if legacyRelayArtifactName(path) {
			t.Fatal("historical relay advertised")
		}
	}

	p, e := RenderBootstrap(bootstrapInput())
	if e != nil {
		t.Fatal(e)
	}
	unit, ok := p.Artifact("/etc/systemd/system/tproxy-server.service")
	if !ok {
		t.Fatal("relay unit missing")
	}
	for _, needle := range []string{"ExecStart=" + WebRelayInstallPath + " -config /etc/tproxy-server/config.json", "LoadCredential=profiles.json:/etc/tproxy-server/profiles.json"} {
		if !strings.Contains(string(unit.Content), needle) {
			t.Fatalf("native relay service missing %s", needle)
		}
	}
	cfg, ok := p.Artifact("/etc/tproxy-server/config.json")
	if !ok || strings.Contains(string(cfg.Content), "token_key_file") {
		t.Fatal("frozen opaque-token mode must not require persistent keys")
	}
	for _, d := range p.Directories {
		if d.Path == WebRelayStatePath {
			t.Fatal("default relay unexpectedly mutates persistent token state")
		}
	}
}

func TestWebRelayArtifactManifestRules(t *testing.T) {
	valid := update.Artifact{Path: WebRelayArtifactPath, Size: 123, Mode: 0755, SHA256: strings.Repeat("a", 64)}
	tests := []struct {
		name  string
		files []update.Artifact
		good  bool
	}{
		{"native", []update.Artifact{valid}, true},
		{"missing", nil, false},
		{"duplicate", []update.Artifact{valid, valid}, false},
		{"legacy archive", []update.Artifact{valid, {Path: "assets/tproxy-server-52a5feb.tar.gz"}}, false},
		{"hidden legacy binary", []update.Artifact{valid, {Path: "docs/archive/tproxy-server-linux-amd64"}}, false},
		{"renamed old archive", []update.Artifact{valid, {Path: "docs/archive.dat", SHA256: legacyWebRelayArchiveSHA256}}, false},
		{"renamed old binary docs", []update.Artifact{valid, {Path: "README.md", SHA256: LegacyWebRelaySHA256}}, false},
	}
	for name, mutate := range map[string]func(*update.Artifact){
		"wrong mode":         func(a *update.Artifact) { a.Mode = 0644 },
		"auto restart":       func(a *update.Artifact) { a.Service = "onyx-panel" },
		"old binary renamed": func(a *update.Artifact) { a.SHA256 = LegacyWebRelaySHA256 },
		"zero digest":        func(a *update.Artifact) { a.SHA256 = strings.Repeat("0", 64) },
		"oversize":           func(a *update.Artifact) { a.Size = maxWebRelaySize + 1 },
	} {
		a := valid
		mutate(&a)
		tests = append(tests, struct {
			name  string
			files []update.Artifact
			good  bool
		}{name, []update.Artifact{a}, false})
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, e := exactWebRelayArtifact(update.Manifest{Files: tc.files})
			if (e == nil) != tc.good {
				t.Fatalf("good=%v err=%v", tc.good, e)
			}
		})
	}
}

func TestWebRelayFreshBundleRejectsUnlicensedAndFakeExecutable(t *testing.T) {
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	for _, path := range []string{WebRelayArtifactPath, "assets/tproxy-server-52a5feb.tar.gz", "docs/tproxy-server-linux-amd64"} {
		t.Run(path, func(t *testing.T) {
			root := t.TempDir()
			b := []byte("not an executable")
			putDiscovery(t, root, path, string(b), 0755)
			m := update.Manifest{Format: update.ManifestFormat, Version: "4.0.0-lab", Sequence: 1, Files: []update.Artifact{{Path: path, Size: int64(len(b)), Mode: 0755, SHA256: hash(b)}}}
			sig, e := update.Sign(m, key)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = VerifyBootstrapBundle(context.Background(), root, sig, pub, strings.Repeat("a", 64)); e == nil {
				t.Fatal("signed invalid relay accepted")
			}
		})
	}
}

func TestWebRelayStagingIndependentFromReleasePointer(t *testing.T) {
	// Stage-only fixture: cryptographic package validation is performed
	// separately above. The bin/ prefix must not suppress the external payload.
	root, stage := t.TempDir(), t.TempDir()
	body := []byte("opaque preverified fixture payload")
	putDiscovery(t, root, WebRelayArtifactPath, string(body), 0755)
	a := update.Artifact{Path: WebRelayArtifactPath, Size: int64(len(body)), Mode: 0755, SHA256: hash(body)}
	plan := BootstrapPlan{CoreAssets: []CoreAsset{{Name: "Native WEB relay", BundlePath: WebRelayArtifactPath, TargetPath: WebRelayInstallPath, Owner: "root", Group: "root", InstallMode: 0755, NativeModule: WebRelayCommandModule}}}
	p, e := stageFreshAssets(context.Background(), stage, plan, update.Manifest{Files: []update.Artifact{a}}, update.DirectoryFetcher{Directory: root})
	if e != nil || len(p) != 1 || p[0].Target != WebRelayInstallPath || p[0].Mode != 0755 || p[0].Digest != a.SHA256 {
		t.Fatalf("native relay staging: %+v %v", p, e)
	}
	b, e := os.ReadFile(p[0].Staged)
	if e != nil || string(b) != string(body) {
		t.Fatal("staged relay bytes differ")
	}
	putDiscovery(t, root, WebRelayArtifactPath, "tampered fixture", 0755)
	if _, e = stageFreshAssets(context.Background(), t.TempDir(), plan, update.Manifest{Files: []update.Artifact{a}}, update.DirectoryFetcher{Directory: root}); e == nil {
		t.Fatal("mutated relay accepted")
	}
}

func TestWebRelayIndependentQualification(t *testing.T) {
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	wrong, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	id, digest := strings.Repeat("a", 64), strings.Repeat("b", 64)
	q := WebRelayQualification{Format: 1, Scope: ScopeProduction, ReleaseID: id, Source: SourceFresh, Target: "4.0.0", Action: WebRelayInstallNative, NativeSHA256: digest, RebuildSHA256: digest, Toolchain: "go1.26.12", Passed: RequiredWebRelayQualifications()}
	sign := func(q WebRelayQualification) ([]byte, []byte) {
		b, e := json.Marshal(q)
		if e != nil {
			t.Fatal(e)
		}
		return b, ed25519.Sign(key, b)
	}
	b, s := sign(q)
	if e = VerifyWebRelayQualification(b, s, pub, id, q.Source, q.Target, digest, q.Toolchain, q.Action); e != nil {
		t.Fatal(e)
	}
	if VerifyWebRelayQualification(b, s, wrong, id, q.Source, q.Target, digest, q.Toolchain, q.Action) == nil {
		t.Fatal("release-key-only signature accepted")
	}
	for name, mutate := range map[string]func(*WebRelayQualification){
		"wrong release":    func(q *WebRelayQualification) { q.ReleaseID = strings.Repeat("c", 64) },
		"wrong candidate":  func(q *WebRelayQualification) { q.NativeSHA256 = strings.Repeat("d", 64) },
		"wrong rebuild":    func(q *WebRelayQualification) { q.RebuildSHA256 = strings.Repeat("c", 64) },
		"fixture scope":    func(q *WebRelayQualification) { q.Scope = ScopeFixture },
		"unknown action":   func(q *WebRelayQualification) { q.Action = "replace-legacy" },
		"mixed state":      func(q *WebRelayQualification) { q.LegacySHA256 = LegacyWebRelaySHA256 },
		"wrong toolchain":  func(q *WebRelayQualification) { q.Toolchain = "go1.25.0" },
		"missing behavior": func(q *WebRelayQualification) { q.Passed = q.Passed[:len(q.Passed)-1] },
		"duplicate behavior": func(q *WebRelayQualification) {
			q.Passed = append([]string(nil), q.Passed...)
			q.Passed[0] = q.Passed[1]
		},
	} {
		t.Run(name, func(t *testing.T) {
			qq := q
			mutate(&qq)
			b, s := sign(qq)
			if VerifyWebRelayQualification(b, s, pub, id, q.Source, q.Target, digest, q.Toolchain, q.Action) == nil {
				t.Fatal("invalid receipt accepted")
			}
		})
	}
	q.Action, q.Source, q.LegacySHA256 = WebRelayPreserveLegacy, LegacyVersion, LegacyWebRelaySHA256
	b, s = sign(q)
	if e = VerifyWebRelayQualification(b, s, pub, id, q.Source, q.Target, digest, q.Toolchain, q.Action); e != nil {
		t.Fatal(e)
	}
	q.LegacySHA256 = strings.Repeat("c", 64)
	b, s = sign(q)
	if VerifyWebRelayQualification(b, s, pub, id, q.Source, q.Target, digest, q.Toolchain, q.Action) == nil {
		t.Fatal("unqualified historical relay preserved")
	}
	if ProductionAllowed() {
		t.Fatal("production lock opened")
	}
}

// Actual native artifact metadata is opt-in because implementation is built by
// the offline release script; an arbitrary synthetic ELF never stands in for it.
func TestRealNativeWebRelayArtifact(t *testing.T) {
	root := os.Getenv("ONYX_NATIVE_WEB_RELAY_BUILD")
	if root == "" {
		t.Skip("optional verified native WEB relay build")
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		t.Fatal("absolute build root required")
	}
	b, e := os.ReadFile(filepath.Join(root, WebRelayArtifactPath))
	if e != nil {
		t.Fatal(e)
	}
	a := update.Artifact{Path: WebRelayArtifactPath, Size: int64(len(b)), Mode: 0755, SHA256: hash(b)}
	v, e := verifyNativeWebRelayArtifact(context.Background(), update.DirectoryFetcher{Directory: root}, a)
	if e != nil {
		t.Fatal(e)
	}
	t.Logf("native relay artifact identity verified, %s; no runtime qualification", v)
}
