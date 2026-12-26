package migrate

// Explicit per-target operator update acceptance. Updates inherit the
// existing local machine binding and independently trusted keys from the
// exact accepted installed source. No wildcard or future-version consent.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
	"golang.org/x/sys/unix"
)

func OperatorUpdateAcknowledgment(release update.SignedManifest, releaseKey ed25519.PublicKey, installed update.ReleaseIdentity) (string, error) {
	target, _, _, e := migrationAcceptanceTarget(release, releaseKey)
	if e != nil || !operatorReleaseIdentity(installed) || target.Sequence <= installed.Sequence || target.Version == installed.Version {
		return "", errors.New("invalid exact operator update identity")
	}
	return "ACCEPT UNQUALIFIED UPDATE " + installed.Version + " SHA256 " + installed.ManifestID + " -> " + target.Version + " SHA256 " + target.ManifestID, nil
}

// Verify the exact previously consumed source run receipt; transfer only its
// local machine nonce into the new immutable target directory. Caller-supplied
// installed identity cannot be replaced by an arbitrary source receipt.
func operatorUpdateSource(root string, etc, panel *os.File, installed update.ReleaseIdentity, releaseKey, qualificationKey ed25519.PublicKey, now time.Time, requireCurrent bool) ([]byte, string, error) {
	if !operatorReleaseIdentity(installed) || !operatorKeysOK(releaseKey, qualificationKey) {
		return nil, "", errors.New("invalid operator update source trust")
	}
	if requireCurrent {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		actual, e := (update.Engine{Root: filepath.Join(root, strings.TrimPrefix(qualifiedReleaseRoot, "/")), PublicKey: releaseKey}).CurrentReleaseIdentity(ctx)
		if e != nil || actual != installed {
			return nil, "", errors.New("operator update source not exact current installed release")
		}
	}
	store, e := operatorAcceptanceStore(panel, false)
	if e != nil {
		return nil, "", e
	}
	defer store.Close()
	d, e := operatorHostDir(store, installed.ManifestID, true)
	if e != nil {
		return nil, "", e
	}
	defer d.Close()
	manifest, e := operatorHostRead(d, "manifest.json", 1<<20, true)
	if e != nil {
		return nil, "", e
	}
	sig, e := operatorHostRead(d, "manifest.sig", ed25519.SignatureSize, true)
	if e != nil {
		return nil, "", e
	}
	old := update.SignedManifest{Manifest: manifest, Signature: sig}
	m, id, e := old.Verify(releaseKey)
	if e != nil || (update.ReleaseIdentity{Version: m.Version, Sequence: m.Sequence, ManifestID: id}) != installed {
		return nil, "", errors.New("operator update stored source differs")
	}
	v, e := VerifyLocalOperatorRunAcceptance(root, old, releaseKey, qualificationKey, now)
	if e != nil {
		return nil, "", e
	}
	a, _, ok := v.Identity()
	if !ok || a.Operation != OperatorRunInstalled || a.Target != installed {
		return nil, "", errors.New("operator update source run receipt mismatch")
	}
	nonce, e := operatorHostRead(d, "machine-nonce", 32, true)
	if e != nil || len(nonce) != 32 {
		return nil, "", errors.New("operator update source nonce unavailable")
	}
	machineID, e := readOperatorMachineID(etc)
	if e != nil {
		clear(nonce)
		return nil, "", e
	}
	binding, e := ComputeOperatorMachineBinding(machineID, nonce)
	if e != nil || binding != a.MachineBinding {
		clear(nonce)
		return nil, "", errors.New("operator update source host binding differs")
	}
	return nonce, binding, nil
}

func PrepareLocalOperatorUpdateAcceptance(root string, release update.SignedManifest, releaseKey, qualificationKey ed25519.PublicKey, installed update.ReleaseIdentity, ack string, now time.Time) (LocalOperatorAcceptance, error) {
	var zero LocalOperatorAcceptance
	if !operatorKeysOK(releaseKey, qualificationKey) || now.IsZero() || now.Unix() <= 0 || now.Unix() > 253402300799-86400 {
		return zero, errors.New("invalid operator update preparation trust or time")
	}
	want, e := OperatorUpdateAcknowledgment(release, releaseKey, installed)
	if e != nil || ack != want {
		return zero, errors.New("explicit exact operator update acknowledgment required")
	}
	target, panelHash, updaterHash, e := migrationAcceptanceTarget(release, releaseKey)
	if e != nil {
		return zero, e
	}
	host, etc, panel, e := operatorHostDirs(root)
	if e != nil {
		return zero, e
	}
	defer host.Close()
	defer etc.Close()
	defer panel.Close()
	nonce, binding, e := operatorUpdateSource(root, etc, panel, installed, releaseKey, qualificationKey, now, true)
	if e != nil {
		return zero, e
	}
	defer clear(nonce)
	store, e := operatorAcceptanceStore(panel, false)
	if e != nil {
		return zero, e
	}
	defer store.Close()
	return writeLocalOperatorAcceptance(store, release, releaseKey, qualificationKey, nonce, binding, OperatorUpdatePanel, installed, target, panelHash, updaterHash, now, 86400)
}

func verifyLocalOperatorUpdate(root string, release update.SignedManifest, releaseKey, qualificationKey ed25519.PublicKey, installed update.ReleaseIdentity, now time.Time, consume bool) (VerifiedOperatorDeploymentAuthorization, error) {
	var zero VerifiedOperatorDeploymentAuthorization
	host, etc, panel, e := operatorHostDirs(root)
	if e != nil {
		return zero, e
	}
	defer host.Close()
	defer etc.Close()
	defer panel.Close()
	nonce, binding, e := operatorUpdateSource(root, etc, panel, installed, releaseKey, qualificationKey, now, true)
	if e != nil {
		return zero, e
	}
	defer clear(nonce)
	d, e := openOperatorAcceptance(panel, release, releaseKey)
	if e != nil {
		return zero, e
	}
	defer d.Close()
	var st unix.Stat_t
	if e = unix.Fstatat(int(d.Fd()), operatorConsumedFile, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(e, unix.ENOENT) {
		return zero, errors.New("operator update acceptance already consumed")
	}
	mat, e := loadLocalOperatorMaterial(etc, d, release, releaseKey, qualificationKey, now)
	if e != nil {
		return zero, e
	}
	if mat.context.MachineBinding != binding {
		return zero, errors.New("operator update host binding differs from installed source")
	}
	actualNonce, e := operatorHostRead(d, "machine-nonce", 32, true)
	if e != nil {
		return zero, e
	}
	defer clear(actualNonce)
	if !bytes.Equal(nonce, actualNonce) {
		return zero, errors.New("operator update nonce differs from installed source")
	}
	activation, run, e := verifyOperatorMaterial(mat, OperatorUpdatePanel, installed, now, now)
	if e != nil {
		return zero, e
	}
	if !consume {
		return activation, nil
	}
	// The production trial worker must be the exact source updater executable.
	// UI/preparation verification is read-only and does not require that self.
	if root == "/" {
		sourceRelease := qualifiedReleaseRoot + "/releases/" + installed.ManifestID
		raw, e := trustedRootFile(sourceRelease+"/.onyx-manifest.json", 1<<20)
		if e != nil {
			return zero, e
		}
		sig, e := trustedRootFile(sourceRelease+"/.onyx-manifest.sig", ed25519.SignatureSize)
		if e != nil {
			return zero, e
		}
		m, id, e := (update.SignedManifest{Manifest: raw, Signature: sig}).Verify(releaseKey)
		self, se := runningDigest(os.Getpid())
		valid := false
		if e == nil && se == nil && id == installed.ManifestID {
			for _, f := range m.Files {
				if f.Path == "bin/onyx-updater" && f.Mode == 0755 && f.Size > 0 && f.SHA256 == self {
					valid = true
				}
			}
		}
		if !valid {
			return zero, errors.New("running operator updater differs from exact installed source")
		}
	}
	_, ad, _ := activation.Identity()
	_, rd, _ := run.Identity()
	raw, e := json.Marshal(localOperatorConsumed{1, ad, rd, now.Unix()})
	if e != nil {
		return zero, e
	}
	if e = operatorHostWrite(d, operatorConsumedFile, raw); e != nil {
		return zero, e
	}
	if root == "/" {
		activation.hostProvenance = operatorHostUpdateConsumed
	}
	return activation, nil
}

// VerifyLocalOperatorUpdateAcceptance is read-only; it does not reserve or
// consume the target and grants no process capability.
func VerifyLocalOperatorUpdateAcceptance(root string, release update.SignedManifest, releaseKey, qualificationKey ed25519.PublicKey, installed update.ReleaseIdentity, now time.Time) (VerifiedOperatorDeploymentAuthorization, error) {
	return verifyLocalOperatorUpdate(root, release, releaseKey, qualificationKey, installed, now, false)
}

// ConsumeLocalOperatorUpdateAcceptance atomically consumes the exact
// unexpired activation once. The caller must hold the shared installer lock.
func ConsumeLocalOperatorUpdateAcceptance(root string, release update.SignedManifest, releaseKey, qualificationKey ed25519.PublicKey, installed update.ReleaseIdentity, now time.Time) (VerifiedOperatorDeploymentAuthorization, error) {
	return verifyLocalOperatorUpdate(root, release, releaseKey, qualificationKey, installed, now, true)
}

// VerifyLocalOperatorConsumedUpdate validates an already consumed update at
// its exact consumption time, even if expired today. It never authorizes a
// new update. The trial permit constructor additionally requires an actual
// verified pending journal before activating recovery.
func VerifyLocalOperatorConsumedUpdate(root string, release update.SignedManifest, releaseKey, qualificationKey ed25519.PublicKey, installed update.ReleaseIdentity, now time.Time) (VerifiedOperatorDeploymentAuthorization, error) {
	var zero VerifiedOperatorDeploymentAuthorization
	host, etc, panel, e := operatorHostDirs(root)
	if e != nil {
		return zero, e
	}
	defer host.Close()
	defer etc.Close()
	defer panel.Close()
	nonce, binding, e := operatorUpdateSource(root, etc, panel, installed, releaseKey, qualificationKey, now, false)
	if e != nil {
		return zero, e
	}
	defer clear(nonce)
	activation, _, e := verifyLocalOperatorConsumed(root, release, releaseKey, qualificationKey, now)
	if e != nil {
		return zero, e
	}
	a, _, ok := activation.Identity()
	if !ok || a.Operation != OperatorUpdatePanel || a.Source != installed || a.MachineBinding != binding {
		return zero, errors.New("operator consumed update source differs")
	}
	if root == "/" {
		activation.hostProvenance = operatorHostUpdateRecoveryPending
	}
	return activation, nil
}
