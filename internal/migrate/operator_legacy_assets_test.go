package migrate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

func operatorLegacyTestManifest() update.Manifest {
	return update.Manifest{Format: 1, Version: "4.0.0-candidate", Sequence: 1, Files: []update.Artifact{
		{Path: "bin/onyx-panel", Mode: 0755, Size: 111, SHA256: strings.Repeat("a", 64), Service: "onyx-panel"},
		{Path: "bin/onyx-updater", Mode: 0755, Size: 222, SHA256: strings.Repeat("b", 64)},
		{Path: "bin/onyx-helper", Mode: 0755, Size: 333, SHA256: strings.Repeat("c", 64)},
		{Path: WebRelayArtifactPath, Mode: 0755, Size: 444, SHA256: strings.Repeat("d", 64)},
		{Path: DashboardFontBookPath, Mode: 0644, Size: 53512, SHA256: DashboardFontBookSHA256},
		{Path: DashboardFontDemiPath, Mode: 0644, Size: 53264, SHA256: DashboardFontDemiSHA256},
		{Path: "LICENSE", Mode: 0644, Size: 12, SHA256: strings.Repeat("e", 64)},
		{Path: "licenses/vendor/example/LICENSE", Mode: 0644, Size: 12, SHA256: strings.Repeat("f", 64)},
		{Path: "docs/FONT-PROVENANCE.md", Mode: 0644, Size: 12, SHA256: strings.Repeat("e", 64)},
	}}
}
func TestOperatorLegacyManifestAllowlist(t *testing.T) {
	m := operatorLegacyTestManifest()
	if e := operatorLegacyManifest(m); e != nil {
		t.Fatal(e)
	}
	m.Files = append(m.Files, update.Artifact{Path: operatorTUICAssetPath, Mode: 0755, Size: 40820898, SHA256: operatorTUICAssetSHA256})
	if e := operatorLegacyManifest(m); e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*update.Manifest)
	}{
		{"missing relay", func(m *update.Manifest) { m.Files = append(m.Files[:3], m.Files[4:]...) }},
		{"missing font", func(m *update.Manifest) { m.Files = append(m.Files[:4], m.Files[5:]...) }},
		{"wrong font hash", func(m *update.Manifest) { m.Files[4].SHA256 = strings.Repeat("a", 64) }},
		{"unsigned helper service", func(m *update.Manifest) { m.Files[2].Service = "onyx-panel" }},
		{"relay service", func(m *update.Manifest) { m.Files[3].Service = "onyx-panel" }},
		{"historical relay under docs", func(m *update.Manifest) { m.Files[6].SHA256 = LegacyWebRelaySHA256 }},
		{"historical relayed filename", func(m *update.Manifest) { m.Files[6].Path = "docs/tproxy-server.md" }},
		{"historical geoip under notice", func(m *update.Manifest) { m.Files[6].SHA256 = operatorHistoricalGeoIPSHA256 }},
		{"historical geosite under notice", func(m *update.Manifest) { m.Files[6].SHA256 = operatorHistoricalGeoSiteSHA256 }},
		{"historical Xray archive", func(m *update.Manifest) { m.Files[6].SHA256 = operatorHistoricalXrayZipSHA256 }},
		{"foreign executable", func(m *update.Manifest) { m.Files[6].Path = "assets/amneziawg-go-linux-amd64"; m.Files[6].Mode = 0755 }},
		{"host config", func(m *update.Manifest) { m.Files[6].Path = "docs/users.json" }},
		{"private data", func(m *update.Manifest) { m.Files[6].Path = "docs/private.md" }},
		{"wrong TUIC digest", func(m *update.Manifest) { m.Files[len(m.Files)-1].SHA256 = strings.Repeat("a", 64) }},
		{"TUIC service label", func(m *update.Manifest) { m.Files[len(m.Files)-1].Service = "onyx-panel" }},
		{"unknown executable notice", func(m *update.Manifest) { m.Files[6].Mode = 0755 }},
		{"hidden notice", func(m *update.Manifest) { m.Files[6].Path = "docs/.hidden.md" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := operatorLegacyTestManifest()
			x.Files = append(x.Files, update.Artifact{Path: operatorTUICAssetPath, Mode: 0755, Size: 40820898, SHA256: operatorTUICAssetSHA256})
			tc.mutate(&x)
			if e := operatorLegacyManifest(x); e == nil {
				t.Fatal("invalid candidate accepted")
			}
		})
	}
}

func TestOperatorLegacyBinding(t *testing.T) {
	m := operatorLegacyTestManifest()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	op, opkey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	q, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	rel, e := update.Sign(m, key)
	if e != nil {
		t.Fatal(e)
	}
	parsed, id, e := rel.Verify(pub)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	machine, e := ComputeOperatorMachineBinding(strings.Repeat("1", 32), bytes.Repeat([]byte{7}, 32))
	if e != nil {
		t.Fatal(e)
	}
	base := OperatorDeploymentAuthorization{Format: 1, Scope: ScopeOperatorAccepted, Operation: OperatorMigratePanel, MachineBinding: machine, Source: update.ReleaseIdentity{Version: LegacyVersion}, Target: update.ReleaseIdentity{Version: m.Version, Sequence: m.Sequence, ManifestID: id}, PanelSHA256: m.Files[0].SHA256, UpdaterSHA256: m.Files[1].SHA256, IssuedAt: now.Unix() - 10, ExpiresAt: now.Unix() + 600}
	verify := func(a OperatorDeploymentAuthorization) VerifiedOperatorDeploymentAuthorization {
		t.Helper()
		s, e := SignOperatorDeploymentAuthorization(a, opkey)
		if e != nil {
			t.Fatal(e)
		}
		v, e := s.Verify(OperatorDeploymentContext{Operation: a.Operation, MachineBinding: machine, Source: a.Source, Release: rel, OperatorKey: op, ReleaseKey: pub, QualificationKey: q, Now: now})
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	v := verify(base)
	if e = bindOperatorLegacyManifest(parsed, id, v, rel.Manifest, now); e != nil {
		t.Fatal(e)
	}
	reject := func(m update.Manifest, id string, v VerifiedOperatorDeploymentAuthorization, raw []byte, clock time.Time) {
		t.Helper()
		if e := bindOperatorLegacyManifest(m, id, v, raw, clock); e == nil {
			t.Fatal("unbound operator manifest accepted")
		}
	}
	reject(parsed, id, VerifiedOperatorDeploymentAuthorization{}, rel.Manifest, now)
	reject(parsed, strings.Repeat("1", 64), v, rel.Manifest, now)
	reject(parsed, id, v, append(append([]byte{}, rel.Manifest...), '\n'), now)
	reject(parsed, id, v, rel.Manifest, now.Add(time.Hour))
	x := operatorLegacyTestManifest()
	x.Files[2].SHA256 = strings.Repeat("9", 64)
	reject(x, id, v, rel.Manifest, now)
	a := base
	a.Operation = OperatorFreshInstall
	a.Source = update.ReleaseIdentity{Version: SourceFresh}
	reject(parsed, id, verify(a), rel.Manifest, now)
	if ProductionAllowed() {
		t.Fatal("operator asset checks altered production gate")
	}
	if e := verifyOperatorLegacyAssets(context.Background(), update.DirectoryFetcher{Directory: "/does/not/exist/files"}, parsed, id, VerifiedOperatorDeploymentAuthorization{}); e == nil {
		t.Fatal("zero authorization admitted")
	}
}

func TestOperatorTUICStaticFormat(t *testing.T) {
	b := []byte("not a core")
	if verifyOperatorTUICFormat(bytes.NewReader(b), int64(len(b))) == nil {
		t.Fatal("non-ELF core accepted")
	}
	// Optional exact QA executable test: no execution, interface or network IO.
	path := os.Getenv("ONYX_OPERATOR_TUIC_FIXTURE")
	if path == "" {
		t.Skip("exact independently reproduced stats binary not supplied")
	}
	f, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil {
		t.Fatal(e)
	}
	if e = verifyOperatorTUICFormat(f, fi.Size()); e != nil {
		t.Fatal(e)
	}
	all, e := os.ReadFile(path)
	if e != nil || hash(all) != operatorTUICAssetSHA256 {
		t.Fatal("exact independent stats fixture digest mismatch")
	}
}
