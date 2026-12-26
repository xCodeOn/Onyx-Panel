package migrate

// Operator acceptance is neither production qualification nor a distribution
// review. These checks are read-only and preserve the already installed old
// relay. They do not create an installer/runtime permit or activate a service.

import (
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

const (
	operatorTUICAssetPath = "assets/sing-box-stats-linux-amd64"
	// Exact independently reproduced private QA build of official sing-box
	// dd41fd809165ededc39f55d8017713cc7a223b30, Go 1.26.12, stats and QUIC.
	// This is an artifact identity, not an entitlement to convey its bytes.
	operatorTUICAssetSHA256         = "246503022bed5a665c77ba3be3450ee400a85aa3503e68077e0c5bce84e1c919"
	operatorHistoricalGeoIPSHA256   = "cdf411fce977a1f48adb6a3b224e3e2bd7eccfcd4d6e2e30c6dc443f1a0e8e52"
	operatorHistoricalGeoSiteSHA256 = "ea8d817c4782a84db4104ba416329bb14024f69568c666f5cca6c4303ef1942e"
	operatorHistoricalXrayZipSHA256 = "8195d909f1109b8f3d99eefe401a3c451d7bf4af71f24d3815420f77e5dd2a40"
	operatorLegacyNoticeMax         = 4 << 20
)

// A local migration package carries only the native panel tree, the exact
// font pair, optional qualified local stats-core bytes, and textual notices.
// Host configuration, historical data, third-party executables and opaque
// archive payloads cannot hitch a ride on a signed operator trial.
func operatorLegacyManifest(m update.Manifest) error {
	if e := m.Validate(); e != nil {
		return e
	}
	if _, e := qualifiedUpdateManifest(m); e != nil {
		return e
	}
	if _, e := exactWebRelayArtifact(m); e != nil {
		return e
	}
	if _, e := exactDashboardFontArtifacts(m, true); e != nil {
		return e
	}
	for _, a := range m.Files {
		if legacyRelayArtifact(a) || a.SHA256 == operatorHistoricalGeoIPSHA256 || a.SHA256 == operatorHistoricalGeoSiteSHA256 || a.SHA256 == operatorHistoricalXrayZipSHA256 {
			return errors.New("historical relay/geodata cannot accompany operator migration")
		}
		switch a.Path {
		case "bin/onyx-panel":
			if !relayDigestValid(a.SHA256) || a.Mode != 0755 || a.Size <= 0 || a.Size > maxBinary || (a.Service != "onyx-panel" && a.Service != PanelService) {
				return errors.New("invalid operator panel artifact")
			}
		case "bin/onyx-updater", "bin/onyx-helper":
			if !relayDigestValid(a.SHA256) || a.Mode != 0755 || a.Size <= 0 || a.Size > maxBinary || a.Service != "" {
				return errors.New("invalid operator native artifact")
			}
		case WebRelayArtifactPath, DashboardFontBookPath, DashboardFontDemiPath:
			// Exact metadata verified above.
		case operatorTUICAssetPath:
			if a.SHA256 != operatorTUICAssetSHA256 || a.Mode != 0755 || a.Size < 100000 || a.Size > 256<<20 || a.Service != "" {
				return errors.New("operator dormant TUIC requires exact independently reproduced stats core")
			}
		default:
			if !operatorLegacyTextArtifact(a) {
				return errors.New("unexpected artifact in operator panel-only migration")
			}
		}
	}
	return nil
}

func operatorLegacyTextArtifact(a update.Artifact) bool {
	if a.Mode != 0644 || a.Service != "" || a.Size <= 0 || a.Size > operatorLegacyNoticeMax || !relayDigestValid(a.SHA256) {
		return false
	}
	lower := strings.ToLower(a.Path)
	for _, p := range strings.Split(lower, "/") {
		if strings.HasPrefix(p, ".") || strings.Contains(p, "secret") || strings.Contains(p, "private") {
			return false
		}
	}
	if a.Path == "LICENSE" || a.Path == "README.md" {
		return true
	}
	if strings.HasPrefix(a.Path, "docs/") {
		return strings.HasSuffix(lower, ".md") || strings.HasSuffix(lower, ".txt")
	}
	if strings.HasPrefix(a.Path, "licenses/") {
		name := strings.ToLower(filepath.Base(a.Path))
		return strings.HasSuffix(name, ".txt") || strings.HasSuffix(name, ".md") || strings.HasPrefix(name, "license") || strings.HasPrefix(name, "copying") || strings.HasPrefix(name, "notice") || strings.HasPrefix(name, "patents")
	}
	return false
}

// Signed release IDs hash the raw manifest (not a reserialized parsed struct).
// Bind parsed metadata to exactly those authenticated bytes to prevent a
// caller from substituting an artifact list under an accepted release ID.
func bindOperatorLegacyManifest(m update.Manifest, id string, verified VerifiedOperatorDeploymentAuthorization, raw []byte, now time.Time) error {
	return bindOperatorLegacyManifestAt(m, id, verified, raw, now, false)
}

// Only the live host wrapper may establish the recovery exception after
// re-verifying the exact pending journal and process-local authorization.
func bindOperatorLegacyManifestAt(m update.Manifest, id string, verified VerifiedOperatorDeploymentAuthorization, raw []byte, now time.Time, recoveryPending bool) error {
	a, _, ok := verified.Identity()
	if !ok || a.Scope != ScopeOperatorAccepted || a.Operation != OperatorMigratePanel || a.Source != (update.ReleaseIdentity{Version: LegacyVersion}) || a.Target != (update.ReleaseIdentity{Version: m.Version, Sequence: m.Sequence, ManifestID: id}) || now.IsZero() || (!recoveryPending && now.Unix() >= a.ExpiresAt) || a.IssuedAt > now.Unix()+300 {
		return errors.New("verified exact operator migration acceptance required")
	}
	if len(raw) == 0 || len(raw) > 1<<20 || hash(raw) != id {
		return errors.New("operator release manifest byte identity mismatch")
	}
	var parsed update.Manifest
	if json.Unmarshal(raw, &parsed) != nil || !reflect.DeepEqual(parsed, m) {
		return errors.New("operator parsed manifest differs from accepted bytes")
	}
	if e := operatorLegacyManifest(m); e != nil {
		return e
	}
	for _, f := range m.Files {
		if f.Path == "bin/onyx-panel" && f.SHA256 != a.PanelSHA256 || f.Path == "bin/onyx-updater" && f.SHA256 != a.UpdaterSHA256 {
			return errors.New("operator panel/updater identity mismatch")
		}
	}
	return nil
}

func operatorLegacyBinding(f update.DirectoryFetcher, m update.Manifest, id string, verified VerifiedOperatorDeploymentAuthorization) error {
	if os.Geteuid() != 0 || !filepath.IsAbs(f.Directory) || filepath.Clean(f.Directory) != f.Directory || filepath.Base(f.Directory) != "files" {
		return errors.New("absolute trusted local operator release package required")
	}
	raw, e := trustedRootFile(filepath.Join(filepath.Dir(f.Directory), "manifest.json"), 1<<20)
	if e != nil {
		return errors.New("trusted exact operator release manifest unavailable")
	}
	// Expiry is enforced for every new or pure authorization. A recovery
	// can continue the exact already-consumed operation after expiry only
	// when the host revalidated its pending journal and this process is bound
	// to that very operation; it is not permission for another migration.
	recovery := false
	if verified.hostProvenance == operatorHostRecoveryPending && OperatorLiveExecutionAllowed() {
		a, digest, ok := verified.Identity()
		p := operatorProcess.Load()
		if ok && p != nil && p.digest == digest && p.target == a.Target.Version && p.binary == a.PanelSHA256 && p.operation == OperatorMigratePanel && VerifyPendingOperatorMigrationRecovery(verified) == nil {
			recovery = true
		}
	}
	return bindOperatorLegacyManifestAt(m, id, verified, raw, time.Now(), recovery)
}

// Verify every artifact from the root-owned, nofollow path before metadata
// parsers inspect the signed file. The bytes are hashed without executing it.
func verifyOperatorLegacyPackageFile(ctx context.Context, f update.DirectoryFetcher, a update.Artifact) error {
	x, e := preflightOpen(filepath.Join(f.Directory, a.Path), os.FileMode(a.Mode), 0, a.Size)
	if e != nil {
		return fmt.Errorf("operator artifact %s unsafe or absent", a.Path)
	}
	defer x.Close()
	before, e := x.Stat()
	if e != nil || before.Size() != a.Size {
		return errors.New("operator artifact size mismatch")
	}
	h := sha256.New()
	r := &contextLegacyReader{ctx: ctx, r: io.LimitReader(x, a.Size+1)}
	if operatorLegacyTextArtifact(a) {
		b, er := io.ReadAll(r)
		if er != nil || int64(len(b)) != a.Size || !utf8.Valid(b) || strings.ContainsRune(string(b), 0) {
			return errors.New("operator notice must be bounded UTF-8 text")
		}
		_, _ = h.Write(b)
	} else {
		n, er := io.Copy(h, r)
		if er != nil || n != a.Size {
			return errors.New("operator artifact length mismatch")
		}
	}
	after, e := x.Stat()
	if e != nil || before.Size() != after.Size() || before.Mode() != after.Mode() || !before.ModTime().Equal(after.ModTime()) || !os.SameFile(before, after) || ctx.Err() != nil || hex.EncodeToString(h.Sum(nil)) != a.SHA256 {
		return errors.New("operator artifact signed digest or metadata mismatch")
	}
	return nil
}

// Static, non-executing format check supplements the exact known digest. This
// does not prove a running transport, qualification, or a right to redistribute.
func verifyOperatorTUICFormat(r io.ReaderAt, size int64) error {
	s := io.NewSectionReader(r, 0, size)
	image, e := elf.NewFile(s)
	if e != nil {
		return errors.New("operator stats core not ELF")
	}
	defer image.Close()
	if image.Class != elf.ELFCLASS64 || image.Machine != elf.EM_X86_64 || image.Data != elf.ELFDATA2LSB || (image.Type != elf.ET_EXEC && image.Type != elf.ET_DYN) {
		return errors.New("operator stats core architecture mismatch")
	}
	for _, p := range image.Progs {
		if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
			return errors.New("operator stats core must be static")
		}
	}
	bi, e := buildinfo.Read(io.NewSectionReader(r, 0, size))
	if e != nil || bi.Path != "github.com/sagernet/sing-box/cmd/sing-box" || bi.Main.Path != "github.com/sagernet/sing-box" || bi.GoVersion != "go1.26.12" {
		return errors.New("operator stats core build identity mismatch")
	}
	settings := map[string]string{}
	for _, v := range bi.Settings {
		if _, ok := settings[v.Key]; ok || strings.HasPrefix(v.Key, "vcs.") {
			return errors.New("operator stats core unexpected build stamp")
		}
		settings[v.Key] = v.Value
	}
	for k, w := range map[string]string{"GOOS": "linux", "GOARCH": "amd64", "GOAMD64": "v1", "CGO_ENABLED": "0", "-trimpath": "true", "-buildmode": "exe", "-tags": "with_quic,with_v2ray_api"} {
		if settings[k] != w {
			return errors.New("operator stats core build profile mismatch")
		}
	}
	return nil
}

func verifyOperatorTUICArtifact(ctx context.Context, f update.DirectoryFetcher, a update.Artifact) error {
	if a.Path != operatorTUICAssetPath || a.SHA256 != operatorTUICAssetSHA256 || a.Mode != 0755 || a.Service != "" || a.Size < 100000 || a.Size > 256<<20 {
		return errors.New("exact local-build stats core required for operator dormant TUIC")
	}
	if e := verifyOperatorLegacyPackageFile(ctx, f, a); e != nil {
		return e
	}
	x, e := preflightOpen(filepath.Join(f.Directory, a.Path), 0755, 0, a.Size)
	if e != nil {
		return e
	}
	defer x.Close()
	return verifyOperatorTUICFormat(x, a.Size)
}

// approvedOperatorTUICAsset is for the explicit operator trial's separate
// dormant provisioning branch only. It never writes the target, fabricates
// independent core receipts or expands production/fresh install. Caller must
// retain dormantTUICEligible, port/accounting and all ordinary rollback checks.
func approvedOperatorTUICAsset(ctx context.Context, f update.DirectoryFetcher, m update.Manifest, id string, verified VerifiedOperatorDeploymentAuthorization) (string, string, error) {
	if e := operatorLegacyBinding(f, m, id, verified); e != nil {
		return "", "", e
	}
	for _, a := range m.Files {
		if a.Path == operatorTUICAssetPath {
			if e := verifyOperatorTUICArtifact(ctx, f, a); e != nil {
				return "", "", e
			}
			return filepath.Join(f.Directory, a.Path), a.SHA256, nil
		}
	}
	return "", "", errors.New("missing exact local-build dormant stats core asset")
}

// verifyOperatorLegacyAssets is read-only. Independent qualification remains
// unestablished; the caller must not present success as production or license
// approval. The existing active relay is preserved, not deployed from package.
func verifyOperatorLegacyAssets(ctx context.Context, f update.DirectoryFetcher, m update.Manifest, id string, verified VerifiedOperatorDeploymentAuthorization) error {
	if e := operatorLegacyBinding(f, m, id, verified); e != nil {
		return e
	}
	for _, a := range m.Files {
		if e := verifyOperatorLegacyPackageFile(ctx, f, a); e != nil {
			return e
		}
		if a.Path == operatorTUICAssetPath {
			if e := verifyOperatorTUICArtifact(ctx, f, a); e != nil {
				return e
			}
		}
	}
	a, e := exactWebRelayArtifact(m)
	if e != nil {
		return e
	}
	if _, e = verifyNativeWebRelayArtifact(ctx, f, a); e != nil {
		return e
	}
	// No qualified receipt is created or accepted here. The exact already
	// installed historical binary is checked by pinned identity only and left
	// untouched; the existing live runner still must prove active PID identity.
	legacy, e := preflightBinary(WebRelayInstallPath, LegacyWebRelaySHA256, maxWebRelaySize)
	if e != nil {
		return errors.New("installed legacy WEB relay must match exact preserved artifact")
	}
	if e = legacy.Close(); e != nil {
		return e
	}
	return verifyInstalledDashboardFonts()
}
