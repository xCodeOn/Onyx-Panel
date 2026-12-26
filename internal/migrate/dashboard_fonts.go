package migrate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"path/filepath"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

const (
	DashboardFontsPath                  = "/usr/local/share/onyx-panel/fonts"
	DashboardFontBookPath               = "assets/ui-fonts/dashboard-sans-normal.woff2"
	DashboardFontDemiPath               = "assets/ui-fonts/dashboard-sans-semibold.woff2"
	DashboardFontBookSHA256             = "43a9849d3ae4e9e76d48a3f183293bb61c4fdcee4cb3adcd2244a310df469dc8"
	DashboardFontDemiSHA256             = "d54c21d9b4e267f10998803d5707e47232e61fef55a1778d47d445df4e759345"
	DashboardFontQualificationFile      = "dashboard-fonts-qualification.json"
	DashboardFontQualificationSignature = "dashboard-fonts-qualification.sig"
	maxDashboardFontSize                = 1 << 20
)

func dashboardFontPins() map[string]string {
	return map[string]string{DashboardFontBookPath: DashboardFontBookSHA256, DashboardFontDemiPath: DashboardFontDemiSHA256}
}
func exactDashboardFontArtifacts(m update.Manifest, required bool) ([]update.Artifact, error) {
	pins := dashboardFontPins()
	var out []update.Artifact
	seen := map[string]bool{}
	for _, a := range m.Files {
		pin, ok := pins[a.Path]
		if !ok {
			continue
		}
		if seen[a.Path] || a.Mode != 0644 || a.Size <= 0 || a.Size > maxDashboardFontSize || a.SHA256 != pin || a.Service != "" {
			return nil, errors.New("dashboard font exact asset identity mismatch")
		}
		seen[a.Path] = true
		out = append(out, a)
	}
	if (!required && len(out) == 0) || len(out) == len(pins) {
		return out, nil
	}
	return nil, errors.New("both exact separate dashboard fonts required")
}

// No installer path silently generates or replaces a dashboard font. Legacy
// and ordinary updates require the preprovisioned exact component; fresh
// installation journals the regular pinned assets in its existing transaction.
func verifyInstalledDashboardFonts() error {
	for path, digest := range dashboardFontPins() {
		b, e := preflightRead(filepath.Join(DashboardFontsPath, filepath.Base(path)), 0644, 0, maxDashboardFontSize)
		if e != nil || hash(b) != digest {
			return errors.New("exact separate dashboard font component must be preprovisioned")
		}
	}
	return nil
}

// DashboardFontQualification binds independently reviewed corresponding-source
// and distribution evidence. The canonical signed receipt is not a legal
// conclusion or self-issued permission, and fixture receipts never qualify.
type DashboardFontQualification struct {
	Format                        int    `json:"format"`
	Scope                         string `json:"scope"`
	ReleaseID                     string `json:"release_id"`
	Source                        string `json:"source"`
	Target                        string `json:"target"`
	BookSHA256                    string `json:"book_sha256"`
	DemiSHA256                    string `json:"demi_sha256"`
	PreferredSourceEvidenceSHA256 string `json:"preferred_source_evidence_sha256"`
	ReproducibleRecipeSHA256      string `json:"reproducible_recipe_sha256"`
	NoticesSHA256                 string `json:"notices_sha256"`
	DistributionReviewSHA256      string `json:"distribution_review_sha256"`
}

func VerifyDashboardFontQualification(raw, sig []byte, key ed25519.PublicKey, id, from, to string) error {
	if len(raw) == 0 || len(raw) > 64<<10 || len(sig) != ed25519.SignatureSize || len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, raw, sig) {
		return errors.New("independent dashboard font qualification signature invalid")
	}
	var q DashboardFontQualification
	if json.Unmarshal(raw, &q) != nil {
		return errors.New("invalid dashboard font qualification")
	}
	b, e := json.Marshal(q)
	if e != nil || !bytes.Equal(b, raw) || q.Format != 1 || q.Scope != ScopeProduction || !relayDigestValid(q.ReleaseID) || q.ReleaseID != id ||
		q.Source != from || (from != SourceFresh && from != LegacyVersion) || q.Target != to || !versionPattern.MatchString(to) ||
		q.BookSHA256 != DashboardFontBookSHA256 || q.DemiSHA256 != DashboardFontDemiSHA256 ||
		!relayDigestValid(q.PreferredSourceEvidenceSHA256) || !relayDigestValid(q.ReproducibleRecipeSHA256) || !relayDigestValid(q.NoticesSHA256) || !relayDigestValid(q.DistributionReviewSHA256) {
		return errors.New("dashboard font qualification not bound to exact assets/source evidence")
	}
	return nil
}
func verifyOfflineDashboardFontQualification(dir string, key ed25519.PublicKey, id, from, to string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return errors.New("absolute offline qualified font package required")
	}
	parent := filepath.Dir(dir)
	raw, e := trustedRootFile(filepath.Join(parent, DashboardFontQualificationFile), 64<<10)
	if e != nil {
		return errors.New("independent dashboard font qualification receipt required")
	}
	sig, e := trustedRootFile(filepath.Join(parent, DashboardFontQualificationSignature), ed25519.SignatureSize)
	if e != nil {
		return errors.New("independent dashboard font signature required")
	}
	return VerifyDashboardFontQualification(raw, sig, key, id, from, to)
}
func verifyLegacyDashboardFontProvision(ctx context.Context, f update.DirectoryFetcher, m update.Manifest, id string, key ed25519.PublicKey) error {
	fonts, e := exactDashboardFontArtifacts(m, true)
	if e != nil {
		return e
	}
	for _, a := range fonts {
		if e = verifyBootstrapAsset(ctx, f, a, CoreAsset{HashAlgorithm: "sha256", Hash: dashboardFontPins()[a.Path]}); e != nil {
			return e
		}
	}
	if e = verifyOfflineDashboardFontQualification(f.Directory, key, id, LegacyVersion, m.Version); e != nil {
		return e
	}
	return verifyInstalledDashboardFonts()
}
