package migrate

// Read-only live trial startup. Only a deliberately tagged binary on the
// locally accepted host may verify and enter the exact installed-run scope.
// No qualification receipt, automatic update or component switch is enabled.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

func loadOperatorInstalledRuntime(requiredName, expectedVersion string) (version, digest, releaseID string, permit *RuntimePermit, err error) {
	fail := func(e error) (string, string, string, *RuntimePermit, error) { return "", "", "", nil, e }
	if !operatorTrialBuild || os.Geteuid() != 0 {
		return fail(ErrProductionLocked)
	}
	pub, e := trustedRootFile(ReleasePublicKeyPath, ed25519.PublicKeySize)
	if e != nil || len(pub) != ed25519.PublicKeySize {
		return fail(errors.New("operator release trust unavailable"))
	}
	qual, e := trustedRootFile(QualificationKeyPath, ed25519.PublicKeySize)
	if e != nil || !operatorKeysOK(ed25519.PublicKey(pub), ed25519.PublicKey(qual)) {
		return fail(errors.New("operator qualification trust unavailable"))
	}
	current := filepath.Join(qualifiedReleaseRoot, "current")
	link, e := os.Readlink(current)
	if e != nil || !strings.HasPrefix(link, "releases/") {
		return fail(errors.New("operator installed release unavailable"))
	}
	id := strings.TrimPrefix(link, "releases/")
	if !operatorHash(id) || link != "releases/"+id {
		return fail(errors.New("operator installed release identity invalid"))
	}
	root := filepath.Join(qualifiedReleaseRoot, "releases", id)
	raw, e := trustedRootFile(filepath.Join(root, ".onyx-manifest.json"), 1<<20)
	if e != nil {
		return fail(e)
	}
	sig, e := trustedRootFile(filepath.Join(root, ".onyx-manifest.sig"), ed25519.SignatureSize)
	if e != nil {
		return fail(e)
	}
	release := update.SignedManifest{Manifest: raw, Signature: sig}
	m, actual, e := release.Verify(ed25519.PublicKey(pub))
	if e != nil || actual != id || (expectedVersion != "" && expectedVersion != m.Version) {
		return fail(errors.New("operator installed manifest identity mismatch"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	engine := update.Engine{Root: qualifiedReleaseRoot, PublicKey: ed25519.PublicKey(pub)}
	var verified update.Manifest
	if requiredName == "bin/onyx-panel" {
		verified, e = engine.VerifyActiveForCandidateStartup(ctx, id)
	} else {
		verified, e = engine.VerifyActiveForReadiness(ctx, id)
	}
	if e != nil || verified.Version != m.Version || verified.Sequence != m.Sequence {
		return fail(errors.New("operator selected release not verified"))
	}
	v, e := VerifyLocalOperatorRunAcceptance("/", release, ed25519.PublicKey(pub), ed25519.PublicKey(qual), time.Now())
	if e != nil {
		return fail(e)
	}
	a, _, ok := v.Identity()
	if !ok || a.Operation != OperatorRunInstalled || a.Target != (update.ReleaseIdentity{Version: m.Version, Sequence: m.Sequence, ManifestID: id}) {
		return fail(errors.New("operator installed authorization differs"))
	}
	self, e := runningDigest(os.Getpid())
	if e != nil {
		return fail(e)
	}
	matched := false
	for _, f := range m.Files {
		// First manual migration trial permits running panel and existing helper
		// only. Updater and component workers still require separate authority.
		if requiredName != "" && f.Path != requiredName {
			continue
		}
		if f.Path != "bin/onyx-panel" && f.Path != "bin/onyx-helper" {
			continue
		}
		if f.Mode == 0755 && f.Size > 0 && f.SHA256 == self {
			matched = true
			break
		}
	}
	if !matched {
		return fail(errors.New("running operator executable not in exact installed release"))
	}
	again, e := os.Readlink(current)
	if e != nil || again != link {
		return fail(errors.New("operator active release changed"))
	}
	v.hostProvenance = operatorHostInstalledRun
	permit, e = NewOperatorRuntimePermit(v)
	if e != nil {
		return fail(e)
	}
	return m.Version, a.PanelSHA256, id, permit, nil
}

// LoadOperatorPanelRuntimePermit is the fixed panel startup boundary. The
// private signed tree, running executable and durable local receipt must all
// match. A tagged build without local acceptance cannot enter.
func LoadOperatorPanelRuntimePermit() (version, digest, releaseID string, permit *RuntimePermit, err error) {
	return loadOperatorInstalledRuntime("bin/onyx-panel", "")
}

// LoadOperatorRuntimePermit supports the existing panel/helper boundary only.
// It verifies that the calling executable is the exact current signed panel
// or helper. It never grants a production receipt or component/update scope.
func LoadOperatorRuntimePermit(version, panelBinary string) (*RuntimePermit, error) {
	if panelBinary != NativePanelBinary {
		return nil, errors.New("unexpected operator panel path")
	}
	_, _, _, p, e := loadOperatorInstalledRuntime("", version)
	return p, e
}
