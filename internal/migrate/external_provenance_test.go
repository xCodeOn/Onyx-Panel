package migrate

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

func TestExternalAssetProvenanceGate(t *testing.T) {
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	id, digest, evidence := strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	m := update.Manifest{Version: "4.0.0"}
	q := ExternalAssetsQualification{Format: 1, Scope: ScopeProduction, ReleaseID: id, Target: m.Version}
	direct := ApprovedDirectExternalURLs()
	for _, p := range BootstrapCoreAssets("") {
		if !strings.HasPrefix(p.BundlePath, "assets/") {
			continue
		}
		a := update.Artifact{Path: p.BundlePath, SHA256: digest, Mode: 0755, Size: 1}
		if digest, size, ok := cleanSourceArtifactMetadata(p.BundlePath); ok {
			a.SHA256, a.Size = digest, size
		}
		m.Files = append(m.Files, a)
		o := ExternalArtifactOrigin{Path: p.BundlePath, ArtifactSHA256: a.SHA256, Method: QualifiedSourceBuildDelivery, SourceEvidenceSHA256: evidence, NoticesSHA256: evidence, DistributionReviewSHA256: evidence, BuildRecipeSHA256: evidence}
		if direct[p.BundlePath] != "" {
			o.Method = OfficialDirectDelivery
			o.OfficialURL = direct[p.BundlePath]
			o.BuildRecipeSHA256 = ""
		}
		q.Artifacts = append(q.Artifacts, o)
	}
	verify := func(q ExternalAssetsQualification, m update.Manifest) error {
		raw, e := json.Marshal(q)
		if e != nil {
			t.Fatal(e)
		}
		return VerifyExternalAssetsQualification(raw, ed25519.Sign(key, raw), pub, id, m)
	}
	if e = verify(q, m); e != nil {
		t.Fatal(e)
	}
	for name, change := range map[string]func(*ExternalAssetsQualification){
		"fixture scope":        func(q *ExternalAssetsQualification) { q.Scope = ScopeFixture },
		"wrong release":        func(q *ExternalAssetsQualification) { q.ReleaseID = strings.Repeat("d", 64) },
		"missing asset":        func(q *ExternalAssetsQualification) { q.Artifacts = q.Artifacts[:len(q.Artifacts)-1] },
		"duplicate asset":      func(q *ExternalAssetsQualification) { q.Artifacts[0] = q.Artifacts[1] },
		"missing source":       func(q *ExternalAssetsQualification) { q.Artifacts[0].SourceEvidenceSHA256 = "" },
		"missing notice":       func(q *ExternalAssetsQualification) { q.Artifacts[0].NoticesSHA256 = "" },
		"missing legal review": func(q *ExternalAssetsQualification) { q.Artifacts[0].DistributionReviewSHA256 = "" },
		"arbitrary host": func(q *ExternalAssetsQualification) {
			for i := range q.Artifacts {
				if q.Artifacts[i].Method == OfficialDirectDelivery {
					q.Artifacts[i].OfficialURL = "https://invalid.example/core"
					break
				}
			}
		},
		"modified local pretending official": func(q *ExternalAssetsQualification) {
			for i := range q.Artifacts {
				if q.Artifacts[i].Method == QualifiedSourceBuildDelivery {
					q.Artifacts[i].Method = OfficialDirectDelivery
					q.Artifacts[i].OfficialURL = "https://github.com/xCodeOn/unknown"
					q.Artifacts[i].BuildRecipeSHA256 = ""
					break
				}
			}
		},
		"missing build recipe": func(q *ExternalAssetsQualification) {
			for i := range q.Artifacts {
				if q.Artifacts[i].Method == QualifiedSourceBuildDelivery {
					q.Artifacts[i].BuildRecipeSHA256 = ""
					break
				}
			}
		},
		"AWG without source build": func(q *ExternalAssetsQualification) {
			for i := range q.Artifacts {
				if q.Artifacts[i].Path == CleanAWGArtifactPath {
					q.Artifacts[i].Method = OperatorProvidedDelivery
				}
			}
		},
		"wrong artifact digest": func(q *ExternalAssetsQualification) { q.Artifacts[0].ArtifactSHA256 = strings.Repeat("f", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			copy := q
			copy.Artifacts = append([]ExternalArtifactOrigin(nil), q.Artifacts...)
			change(&copy)
			if verify(copy, m) == nil {
				t.Fatal("invalid origin accepted")
			}
		})
	}
	for _, path := range []string{CleanAWGArtifactPath, CleanMTProxyArtifactPath, CleanAWGToolsArtifactPath, CleanAWGQuickArtifactPath} {
		t.Run(path, func(t *testing.T) {
			for _, method := range []string{LicensedBundleDelivery, OperatorProvidedDelivery} {
				copy := q
				copy.Artifacts = append([]ExternalArtifactOrigin(nil), q.Artifacts...)
				for i := range copy.Artifacts {
					if copy.Artifacts[i].Path == path {
						copy.Artifacts[i].Method = method
					}
				}
				if verify(copy, m) == nil {
					t.Fatalf("clean source build accepted %s delivery", method)
				}
			}
			copy := q
			copy.Artifacts = append([]ExternalArtifactOrigin(nil), q.Artifacts...)
			for i := range copy.Artifacts {
				if copy.Artifacts[i].Path == path {
					copy.Artifacts[i].BuildRecipeSHA256 = ""
				}
			}
			if verify(copy, m) == nil {
				t.Fatal("missing source recipe accepted")
			}
		})
	}
	for _, digest := range []string{HistoricalAWGSHA256, HistoricalMTProxySHA256, HistoricalAWGToolsSHA256, IncompatibleMTProxySHA256, CleanAWGSHA256, CleanMTProxySHA256, CleanAWGToolsSHA256, CleanAWGQuickSHA256} {
		copy := m
		copy.Files = append(append([]update.Artifact(nil), m.Files...), update.Artifact{Path: "docs/renamed-core.dat", SHA256: digest})
		if verify(q, copy) == nil {
			t.Fatal("renamed source-built or historical core accepted")
		}
	}
	m.Files = append(m.Files, update.Artifact{Path: "docs/historical-relay.dat", SHA256: LegacyWebRelaySHA256})
	if verify(q, m) == nil {
		t.Fatal("historical relay provenance accepted")
	}
	if ProductionAllowed() {
		t.Fatal("production lock opened")
	}
}
