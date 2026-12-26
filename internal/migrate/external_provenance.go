package migrate

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"path/filepath"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

const (
	ExternalProvenanceFile       = "external-assets-qualification.json"
	ExternalProvenanceSignature  = "external-assets-qualification.sig"
	OfficialDirectDelivery       = "direct-upstream-v1"
	QualifiedSourceBuildDelivery = "qualified-source-build-v1"
	LicensedBundleDelivery       = "licensed-bundle-v1"
	OperatorProvidedDelivery     = "operator-provided-v1"
)

// Only exact known official asset links are proposed for direct acquisition.
// No HTTP fetch, execution or legal approval occurs here. The exact signed
// manifest and baseline pins still govern byte identity. Components that may
// contain local modifications or have no demonstrated exact public binary
// provenance are excluded from this direct-download route.
func ApprovedDirectExternalURLs() map[string]string {
	return map[string]string{
		"assets/caddy_2.11.4_linux_amd64.tar.gz": "https://github.com/caddyserver/caddy/releases/download/v2.11.4/caddy_2.11.4_linux_amd64.tar.gz",
		"assets/Xray-linux-64.zip":               "https://github.com/XTLS/Xray-core/releases/download/v26.7.28/Xray-linux-64.zip",
		"assets/OpenFlux-linux-amd64":            "https://github.com/damnurmum/OpenFlux-Android/releases/download/v1.0.0/openflux-linux-amd64",
		"assets/mtproxy/proxy-secret":            "https://core.telegram.org/getProxySecret",
		"assets/mtproxy/proxy-multi.conf":        "https://core.telegram.org/getProxyConfig",
	}
}

type ExternalArtifactOrigin struct {
	Path           string `json:"path"`
	ArtifactSHA256 string `json:"artifact_sha256"`
	Method         string `json:"delivery_method"`
	OfficialURL    string `json:"official_url,omitempty"`
	// The independent reviewer binds exact source/source-provenance record,
	// notices, and distribution decision, not unreviewed web links. For local
	// builds also bind the exact reproducible recipe/toolchain input record.
	SourceEvidenceSHA256     string `json:"source_evidence_sha256"`
	NoticesSHA256            string `json:"notices_sha256"`
	DistributionReviewSHA256 string `json:"distribution_review_sha256"`
	BuildRecipeSHA256        string `json:"build_recipe_sha256,omitempty"`
}
type ExternalAssetsQualification struct {
	Format    int                      `json:"format"`
	Scope     string                   `json:"scope"`
	ReleaseID string                   `json:"release_id"`
	Target    string                   `json:"target"`
	Artifacts []ExternalArtifactOrigin `json:"artifacts"`
}

// VerifyExternalAssetsQualification is a nondeploying gate: a separate signed
// exact-release record is necessary before any production fresh bundle may be
// considered. It does not assert that the referenced source/notice/legal
// evidence exists or that the signer performed their independent review.
// License review cannot be replaced by a digest or synthetic test signature.
func VerifyExternalAssetsQualification(raw, sig []byte, key ed25519.PublicKey, releaseID string, m update.Manifest) error {
	if len(raw) == 0 || len(raw) > 128<<10 || len(sig) != ed25519.SignatureSize || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, raw, sig) {
		return errors.New("independent external asset provenance signature invalid")
	}
	var q ExternalAssetsQualification
	if json.Unmarshal(raw, &q) != nil {
		return errors.New("invalid external asset provenance")
	}
	b, e := json.Marshal(q)
	if e != nil || !bytes.Equal(b, raw) || q.Format != 1 || q.Scope != ScopeProduction || !relayDigestValid(q.ReleaseID) || q.ReleaseID != releaseID || q.Target != m.Version || !versionPattern.MatchString(q.Target) {
		return errors.New("external asset qualification not bound to exact release")
	}
	want := map[string]bool{}
	for _, pin := range BootstrapCoreAssets("") {
		if len(pin.BundlePath) > 7 && pin.BundlePath[:7] == "assets/" {
			want[pin.BundlePath] = true
		}
	}
	by := map[string]update.Artifact{}
	for _, a := range m.Files {
		if legacyRelayArtifact(a) {
			return errors.New("historical relay payload cannot be qualified")
		}
		if err := validateCleanSourceArtifact(a); err != nil {
			return err
		}
		if want[a.Path] {
			if _, ok := by[a.Path]; ok {
				return errors.New("duplicate external asset")
			}
			by[a.Path] = a
		}
	}
	if len(by) != len(want) || len(q.Artifacts) != len(want) {
		return errors.New("external asset provenance incomplete")
	}
	allowed := ApprovedDirectExternalURLs()
	seen := map[string]bool{}
	for _, origin := range q.Artifacts {
		a, ok := by[origin.Path]
		if !ok || seen[origin.Path] || !relayDigestValid(origin.ArtifactSHA256) || origin.ArtifactSHA256 != a.SHA256 ||
			!relayDigestValid(origin.SourceEvidenceSHA256) || !relayDigestValid(origin.NoticesSHA256) || !relayDigestValid(origin.DistributionReviewSHA256) {
			return errors.New("external artifact evidence mismatch")
		}
		seen[origin.Path] = true
		if _, _, ok := cleanSourceArtifactMetadata(origin.Path); ok && origin.Method != QualifiedSourceBuildDelivery {
			return errors.New("clean external component source-build evidence required")
		}
		switch origin.Method {
		case OfficialDirectDelivery:
			if allowed[origin.Path] == "" || origin.OfficialURL != allowed[origin.Path] || origin.BuildRecipeSHA256 != "" {
				return errors.New("external download is not an approved exact official input")
			}
		case QualifiedSourceBuildDelivery, LicensedBundleDelivery, OperatorProvidedDelivery:
			// For locally built or redistributed artifacts, the signed exact review
			// records must contain the recipe for their reproducible origin. No
			// arbitrary installer URL fallback is allowed.
			if origin.OfficialURL != "" || !relayDigestValid(origin.BuildRecipeSHA256) {
				return errors.New("external source/build provenance incomplete")
			}
		default:
			return errors.New("unknown external delivery method")
		}
	}
	return nil
}
func verifyOfflineExternalAssetsQualification(dir string, key ed25519.PublicKey, id string, m update.Manifest) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return errors.New("absolute offline qualified external bundle required")
	}
	parent := filepath.Dir(dir)
	raw, e := trustedRootFile(filepath.Join(parent, ExternalProvenanceFile), 128<<10)
	if e != nil {
		return errors.New("independent external asset provenance receipt required")
	}
	sig, e := trustedRootFile(filepath.Join(parent, ExternalProvenanceSignature), ed25519.SignatureSize)
	if e != nil {
		return errors.New("independent external asset provenance signature required")
	}
	return VerifyExternalAssetsQualification(raw, sig, key, id, m)
}
