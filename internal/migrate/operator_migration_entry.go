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
