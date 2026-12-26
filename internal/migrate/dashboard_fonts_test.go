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

func TestDashboardFontSeparateAssetContract(t *testing.T) {
	repo, e := filepath.Abs("../..")
	if e != nil {
		t.Fatal(e)
	}
	root, stage := t.TempDir(), t.TempDir()
	var pins []CoreAsset
	m := update.Manifest{Version: "4.0.0"}
	for _, p := range BootstrapCoreAssets("") {
		if _, ok := dashboardFontPins()[p.BundlePath]; !ok {
			continue
		}
		pins = append(pins, p)
		b, e := os.ReadFile(filepath.Join(repo, "font-component", filepath.Base(p.BundlePath)))
		if e != nil || hash(b) != p.Hash || p.InstallMode != 0644 || p.Owner != "root" || p.Group != "root" || p.TargetPath != filepath.Join(DashboardFontsPath, filepath.Base(p.BundlePath)) {
			t.Fatalf("invalid separate dashboard asset pin %s", p.BundlePath)
		}
		putDiscovery(t, root, p.BundlePath, string(b), 0644)
		m.Files = append(m.Files, update.Artifact{Path: p.BundlePath, SHA256: hash(b), Mode: 0644, Size: int64(len(b))})
	}
	if len(pins) != 2 {
		t.Fatal("font asset contract incomplete")
	}
	fontAssets, e := exactDashboardFontArtifacts(m, true)
	if e != nil || len(fontAssets) != 2 {
		t.Fatal("exact font manifest rejected")
	}
	p, e := stageFreshAssets(context.Background(), stage, BootstrapPlan{CoreAssets: pins}, m, update.DirectoryFetcher{Directory: root})
	if e != nil || len(p) != 2 {
		t.Fatalf("separate font staging failed: %v", e)
	}
	for _, a := range p {
		source := filepath.Join(repo, "font-component", filepath.Base(a.Target))
		b, e := os.ReadFile(source)
		if e != nil {
			t.Fatal(e)
		}
		staged, e := os.ReadFile(a.Staged)
		if e != nil || hash(staged) != hash(b) || a.Mode != 0644 || a.Owner != "root" || a.Group != "root" {
			t.Fatal("staged font changed")
		}
	}
	// Ordinary update metadata cannot substitute different bytes, modes, partial
	// font pairs or service labels; installed files are checked separately.
	for _, mutation := range []func(*update.Manifest){
		func(m *update.Manifest) { m.Files = m.Files[:1] },
		func(m *update.Manifest) { m.Files[0].SHA256 = strings.Repeat("a", 64) },
		func(m *update.Manifest) { m.Files[0].Mode = 0755 },
		func(m *update.Manifest) { m.Files[0].Service = "onyx-panel" },
	} {
		mm := m
		mm.Files = append([]update.Artifact(nil), m.Files...)
		mutation(&mm)
		if _, e = exactDashboardFontArtifacts(mm, true); e == nil {
			t.Fatal("font substitution accepted")
		}
	}
}
func TestDashboardFontIndependentQualification(t *testing.T) {
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	id, d := strings.Repeat("a", 64), strings.Repeat("b", 64)
	q := DashboardFontQualification{Format: 1, Scope: ScopeProduction, ReleaseID: id, Source: LegacyVersion, Target: "4.0.0", BookSHA256: DashboardFontBookSHA256, DemiSHA256: DashboardFontDemiSHA256, PreferredSourceEvidenceSHA256: d, ReproducibleRecipeSHA256: d, NoticesSHA256: d, DistributionReviewSHA256: d}
	verify := func(q DashboardFontQualification) error {
		b, e := json.Marshal(q)
		if e != nil {
			t.Fatal(e)
		}
		return VerifyDashboardFontQualification(b, ed25519.Sign(key, b), pub, id, LegacyVersion, "4.0.0")
	}
	if e = verify(q); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*DashboardFontQualification){
		func(q *DashboardFontQualification) { q.Scope = ScopeFixture },
		func(q *DashboardFontQualification) { q.BookSHA256 = d },
		func(q *DashboardFontQualification) { q.DemiSHA256 = d },
		func(q *DashboardFontQualification) { q.PreferredSourceEvidenceSHA256 = "" },
		func(q *DashboardFontQualification) { q.ReproducibleRecipeSHA256 = "" },
		func(q *DashboardFontQualification) { q.DistributionReviewSHA256 = "" },
		func(q *DashboardFontQualification) { q.ReleaseID = d },
	} {
		qq := q
		mutate(&qq)
		if verify(qq) == nil {
			t.Fatal("unreviewed font component accepted")
		}
	}
	if ProductionAllowed() {
		t.Fatal("production lock opened")
	}
}

// Separate asset deployment uses the same durable fresh-install file
// transaction. Fixture runtime is simulated here; exact production bundle,
// independent font receipt and real service qualification remain separate.
func TestDashboardFontFreshTransactionRollback(t *testing.T) {
	for _, fail := range []bool{false, true} {
		name := "commit"
		if fail {
			name = "rollback"
		}
		t.Run(name, func(t *testing.T) {
			eng, p, _, stage := freshFixturePrepared(t, fail)
			for path, digest := range dashboardFontPins() {
				b, e := os.ReadFile(filepath.Join("../..", "font-component", filepath.Base(path)))
				if e != nil || hash(b) != digest {
					t.Fatal("font fixture source mismatch")
				}
				payload, e := eng.stageBytes(stage, BootstrapArtifact{Path: filepath.Join(DashboardFontsPath, filepath.Base(path)), Mode: 0644, Owner: "root", Group: "root", Content: b})
				if e != nil {
					t.Fatal(e)
				}
				p.payloads = append(p.payloads, payload)
			}
			report, e := eng.applyPrepared(context.Background(), SignedManifest{}, p, stage)
			if fail {
				if e == nil || !report.RolledBack || report.Committed {
					t.Fatalf("expected rollback: %+v %v", report, e)
				}
			} else if e != nil || !report.Committed {
				t.Fatalf("expected commit: %+v %v", report, e)
			}
			for asset, digest := range dashboardFontPins() {
				target := filepath.Join(eng.Root, DashboardFontsPath, filepath.Base(asset))
				if fail {
					if _, e = os.Lstat(target); !os.IsNotExist(e) {
						t.Fatal("failed font payload still installed")
					}
				} else {
					b, mode, e := read(target, maxDashboardFontSize)
					if e != nil || hash(b) != digest || mode != 0644 {
						t.Fatal("committed font differs")
					}
				}
			}
		})
	}
}
