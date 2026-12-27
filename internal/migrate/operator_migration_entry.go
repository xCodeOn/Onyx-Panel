package migrate

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

func readOperatorMigrationPackage(packageDir, releaseKeyPath, qualificationKeyPath string) (ReleaseMigrationRequest, ed25519.PublicKey, ed25519.PublicKey, error) {
	var zero ReleaseMigrationRequest
	if os.Geteuid() != 0 || !filepath.IsAbs(packageDir) || filepath.Clean(packageDir) != packageDir || packageDir == "/" {
		return zero, nil, nil, errors.New("absolute private root-owned operator package required")
	}
	readKey := func(p string) (ed25519.PublicKey, error) {
		b, e := trustedRootFile(p, ed25519.PublicKeySize)
		if e != nil || len(b) != ed25519.PublicKeySize {
			return nil, errors.New("trusted local public key required")
		}
		return ed25519.PublicKey(b), nil
	}
	r, e := readKey(releaseKeyPath)
	if e != nil {
		return zero, nil, nil, e
	}
	q, e := readKey(qualificationKeyPath)
	if e != nil {
		return zero, nil, nil, e
	}
	raw, e := trustedRootFile(filepath.Join(packageDir, "manifest.json"), 1<<20)
	if e != nil {
		return zero, nil, nil, e
	}
	sig, e := trustedRootFile(filepath.Join(packageDir, "manifest.sig"), ed25519.SignatureSize)
	if e != nil {
		return zero, nil, nil, e
	}
	req := ReleaseMigrationRequest{Release: update.SignedManifest{Manifest: raw, Signature: sig}, Fetcher: update.DirectoryFetcher{Directory: filepath.Join(packageDir, "files")}}
	m, _, e := req.Release.Verify(r)
	if e != nil {
		return zero, nil, nil, e
	}
	if e = operatorLegacyManifest(m); e != nil {
		return zero, nil, nil, e
	}
	return req, r, q, nil
}

// Show and prepare the exact local opt-in. The normal public build never
// creates an operator acceptance. Preparing the separate private directory
// does not start, stop, update or install any service.
func ShowLocalOperatorMigrationAcknowledgment(packageDir, releaseKeyPath, qualificationKeyPath string) (string, error) {
	if !OperatorTrialBuild() {
		return "", ErrProductionLocked
	}
	req, r, _, e := readOperatorMigrationPackage(packageDir, releaseKeyPath, qualificationKeyPath)
	if e != nil {
		return "", e
	}
	return OperatorMigrationAcknowledgment(req.Release, r)
}
func PrepareLocalOperatorMigration(packageDir, releaseKeyPath, qualificationKeyPath, ack string) (LocalOperatorAcceptance, error) {
	var zero LocalOperatorAcceptance
	if !OperatorTrialBuild() {
		return zero, ErrProductionLocked
	}
	req, r, q, e := readOperatorMigrationPackage(packageDir, releaseKeyPath, qualificationKeyPath)
	if e != nil {
		return zero, e
	}
	return PrepareLocalOperatorMigrationAcceptance("/", req.Release, r, q, ack, time.Now())
}

// LocalOperatorMigrationCheck is a non-authorizing view of a prepared
// migration. It binds the old UI listing to exact local signed bytes, not a
// remote Git tag, and grants no runtime privileges or independent receipt.
type LocalOperatorMigrationCheck struct {
	Target                  string `json:"target"`
	ReleaseID               string `json:"release_id"`
	BinarySHA256            string `json:"binary_sha256"`
	OperatorAuthorizationID string `json:"operator_authorization_id"`
	ExpiresAt               int64  `json:"expires_at"`
}

func CheckLocalOperatorMigration(ctx context.Context, packageDir, releaseKeyPath, qualificationKeyPath string) (LocalOperatorMigrationCheck, error) {
	var zero LocalOperatorMigrationCheck
	if !OperatorTrialBuild() {
		return zero, ErrProductionLocked
	}
	req, r, q, e := readOperatorMigrationPackage(packageDir, releaseKeyPath, qualificationKeyPath)
	if e != nil {
		return zero, e
	}
	m, rid, e := req.Release.Verify(r)
	if e != nil {
		return zero, e
	}
	now := time.Now()
	v, e := VerifyLocalOperatorMigrationAcceptance("/", req.Release, r, q, now)
	if e != nil {
		return zero, e
	}
	a, aid, ok := v.Identity()
	if !ok || a.Target.ManifestID != rid {
		return zero, errors.New("operator migration acceptance mismatch")
	}
	// The calling updater must itself be the exact signed target tool.
	self, e := runningDigest(os.Getpid())
	if e != nil || self != a.UpdaterSHA256 {
		return zero, errors.New("operator migration check updater differs from exact signed tool")
	}
	for _, path := range []string{filepath.Join(qualifiedReleaseRoot, "current"), filepath.Join(LiveMigrationWorkDir, "release-migration.json"), filepath.Join(LiveMigrationWorkDir, "migration-committed.json"), filepath.Join(LiveMigrationWorkDir, "migration-rolledback.json")} {
		if _, e = os.Lstat(path); !errors.Is(e, os.ErrNotExist) {
			return zero, errors.New("existing migration or installed release requires separate reconciliation")
		}
	}
	old, e := update.InspectLegacy("/")
	if e != nil || old.Version != LegacyVersion || len(old.Issues) > 0 || old.FilesPresent != old.FilesRequired {
		return zero, errors.New("legacy structure preflight failed")
	}
	layout := inspectLayout("/")
	if layout.UnsafeEnvironment || layout.CustomPanelDropIns || !layout.StandardExecStart {
		return zero, errors.New("legacy unit environment, drop-ins or ExecStart not qualified")
	}
	f := req.Fetcher.(update.DirectoryFetcher)
	if e = verifyOperatorLegacyAssets(ctx, f, m, rid, v); e != nil {
		return zero, e
	}
	// Reject known eligibility blockers before displaying an installable
	// button. The actual engine repeats these after taking its lock and
	// performs the full transactional preflight; this is only read-only.
	xgid, e := preflightGroup("xray")
	if e != nil {
		return zero, e
	}
	if e = verifyMigrationDormantTUICRegistry(xgid); e != nil {
		return zero, e
	}
	if _, e = openFluxParentOwnership(); e != nil {
		return zero, e
	}
	for _, core := range []struct {
		path, digest string
		limit        int64
	}{{"/opt/onyx-panel/xray/xray", XrayVerifiedBaselineBinarySHA256, 128 << 20}, {"/opt/onyx-panel/openflux/openflux", pinnedOpenFluxDigest, 256 << 20}} {
		fd, er := preflightBinary(core.path, core.digest, core.limit)
		if er != nil {
			return zero, errors.New("existing pinned core differs or missing")
		}
		fd.Close()
	}
	caddy, e := openPinnedCaddyAt("/", 0)
	if e != nil {
		return zero, e
	}
	caddy.Close()
	if _, e = os.Lstat(TUICCorePath); errors.Is(e, os.ErrNotExist) {
		if _, _, e = approvedOperatorTUICAsset(ctx, f, m, rid, v); e != nil {
			return zero, e
		}
	} else if e != nil {
		return zero, e
	} else {
		fd, er := preflightBinary(TUICCorePath, operatorTUICAssetSHA256, 256<<20)
		if er != nil {
			return zero, er
		}
		fd.Close()
	}
	// Repeat host acceptance after potentially expensive artifact hashing.
	again, e := VerifyLocalOperatorMigrationAcceptance("/", req.Release, r, q, time.Now())
	if e != nil {
		return zero, e
	}
	_, againID, ok := again.Identity()
	if !ok || againID != aid {
		return zero, errors.New("operator migration acceptance changed")
	}
	return LocalOperatorMigrationCheck{a.Target.Version, rid, a.PanelSHA256, aid, a.ExpiresAt}, nil
}

// RunLocalOperatorMigration is a separate, explicit owner-accepted trial
// command. No independent Passed receipt is created or substituted. Before
// consuming the one-time authorization, check each signed local artifact,
// exact installed font pair/legacy relay and the old registry layout.
// The actual engine rechecks all preconditions under its installer lock.
func RunLocalOperatorMigration(ctx context.Context, packageDir, releaseKeyPath, qualificationKeyPath string, recover bool) (ReleaseMigrationReport, error) {
	var zero ReleaseMigrationReport
	if !OperatorTrialBuild() {
		return zero, ErrProductionLocked
	}
	req, r, q, e := readOperatorMigrationPackage(packageDir, releaseKeyPath, qualificationKeyPath)
	if e != nil {
		return zero, e
	}
	var v VerifiedOperatorDeploymentAuthorization
	if recover {
		v, e = VerifyLocalOperatorConsumedMigration("/", req.Release, r, q, time.Now())
	} else {
		m, _, er := req.Release.Verify(r)
		if er != nil {
			return zero, er
		}
		f := req.Fetcher.(update.DirectoryFetcher)
		for _, a := range m.Files {
			if er = verifyOperatorLegacyPackageFile(ctx, f, a); er != nil {
				return zero, er
			}
		}
		old, er := update.InspectLegacy("/")
		if er != nil || old.Version != LegacyVersion || len(old.Issues) > 0 || old.FilesPresent != old.FilesRequired {
			return zero, errors.New("legacy structure preflight failed before operator acceptance consumption")
		}
		if er = verifyInstalledDashboardFonts(); er != nil {
			return zero, er
		}
		relay, er := preflightBinary(WebRelayInstallPath, LegacyWebRelaySHA256, maxWebRelaySize)
		if er != nil {
			return zero, errors.New("legacy WEB relay differs from pinned preserved executable")
		}
		relay.Close()
		v, e = ConsumeLocalOperatorMigrationAcceptance("/", req.Release, r, q, time.Now())
	}
	if e != nil {
		return zero, e
	}
	if e = verifyOperatorMigrationRunReceipt(req.Release, r, q); e != nil {
		return zero, e
	}
	if _, e = NewOperatorRuntimePermit(v); e != nil {
		return zero, e
	}
	req.Operator = &v
	engine, e := NewQualifiedReleaseMigration(req, r, q)
	if e != nil {
		return zero, e
	}
	if recover {
		return zero, engine.Recover(ctx)
	}
	return engine.Apply(ctx, req)
}
