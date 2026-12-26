package migrate

// Future authenticated catalog preparation for an already qualified installation.
// This command stages only a verified local candidate; it never activates it.
// The existing installer gate is checked before any filesystem or network IO.
import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

const NativeIndexCheckpointPath = "/var/lib/onyx-panel-update/index-checkpoint"
const NativeIndexWorkPath = "/var/lib/onyx-panel-update/index-work"

type RemoteUpdatePreparation struct {
	Version         string `json:"version"`
	ReleaseID       string `json:"release_id"`
	Available       bool   `json:"available"`
	DownloadedFiles int    `json:"downloaded_files"`
	DownloadedBytes int64  `json:"downloaded_bytes"`
}

func privateUpdateCatalogDirectory(path string, create bool) error {
	if filepath.Clean(path) != path || !strings.HasPrefix(path, "/var/lib/onyx-panel-update/") {
		return errors.New("invalid catalog directory")
	}
	parent := filepath.Dir(path)
	for x := parent; ; x = filepath.Dir(x) {
		fi, e := os.Lstat(x)
		if e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
			return errors.New("unsafe catalog parent")
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return errors.New("untrusted catalog parent")
		}
		if x == "/" {
			break
		}
	}
	if create {
		if e := os.Mkdir(path, 0700); e != nil && !errors.Is(e, os.ErrExist) {
			return e
		}
	}
	fi, e := os.Lstat(path)
	if e != nil || !fi.IsDir() || fi.Mode().Perm() != 0700 {
		return errors.New("private catalog directory required")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		return errors.New("untrusted catalog directory owner")
	}
	return nil
}

// RunQualifiedRemoteUpdatePrepare is deliberately unavailable in this source
// candidate. When the gate has genuinely been opened, it can be invoked by
// an authenticated operator to stage a release for the ordinary UI/worker.
func RunQualifiedRemoteUpdatePrepare(ctx context.Context, seed bool) (RemoteUpdatePreparation, error) {
	var zero RemoteUpdatePreparation
	if !ProductionAllowed() {
		return zero, ErrProductionLocked
	}
	if os.Geteuid() != 0 {
		return zero, errors.New("root-owned qualified runtime required")
	}
	version, digest, e := VerifyInstalledReleaseArtifact("bin/onyx-updater")
	if e != nil {
		return zero, e
	}
	self, e := runningDigest(os.Getpid())
	if e != nil || self != digest {
		return zero, errors.New("running updater digest mismatch")
	}
	permit, e := LoadRuntimePermit(version, NativePanelBinary)
	if e != nil {
		return zero, e
	}
	lock, e := AcquireInstallerLock(ctx, "/", permit)
	if e != nil {
		return zero, e
	}
	defer lock.Close()
	lockedVersion, lockedDigest, e := VerifyInstalledReleaseArtifact("bin/onyx-updater")
	if e != nil || lockedVersion != version || lockedDigest != digest {
		return zero, errors.New("installed updater changed")
	}
	permit, e = LoadRuntimePermit(version, NativePanelBinary)
	if e != nil {
		return zero, e
	}
	if _, ok := permit.ReceiptIdentity(); !ok {
		return zero, ErrProductionLocked
	}
	pub, e := trustedRootFile(ReleasePublicKeyPath, ed25519.PublicKeySize)
	if e != nil || len(pub) != ed25519.PublicKeySize {
		return zero, errors.New("release trust unavailable")
	}
	qkey, e := trustedRootFile(QualificationKeyPath, ed25519.PublicKeySize)
	if e != nil || len(qkey) != ed25519.PublicKeySize || bytes.Equal(pub, qkey) {
		return zero, errors.New("independent qualification trust unavailable")
	}
	releaseKey, qualificationKey := ed25519.PublicKey(pub), ed25519.PublicKey(qkey)
	engine := update.Engine{Root: qualifiedReleaseRoot, PublicKey: releaseKey}
	identity, e := engine.CurrentReleaseIdentity(ctx)
	if e != nil || identity.Version != version {
		return zero, errors.New("current installed release identity unavailable")
	}
	if e = privateUpdateCatalogDirectory(UpdatePackagesPath, false); e != nil {
		return zero, e
	}
	if e = privateUpdateCatalogDirectory(NativeIndexCheckpointPath, true); e != nil {
		return zero, e
	}
	if e = privateUpdateCatalogDirectory(NativeIndexWorkPath, true); e != nil {
		return zero, e
	}
	raw, e := update.FetchSignedReleaseIndex(ctx)
	if e != nil {
		return zero, e
	}
	var v update.VerifiedReleaseIndex
	if seed {
		v, e = update.SeedReleaseIndexForInstalled(ctx, NativeIndexCheckpointPath, raw, releaseKey, time.Now(), identity)
	} else {
		v, e = update.AcceptReleaseIndex(ctx, NativeIndexCheckpointPath, raw, releaseKey, time.Now(), identity, false)
	}
	if e != nil {
		return zero, e
	}
	m, e := update.FetchIndexedMetadata(ctx, v, releaseKey)
	if e != nil {
		return zero, e
	}
	plan, e := engine.Plan(ctx, m.SignedManifest)
	if e != nil {
		return zero, e
	}
	result := RemoteUpdatePreparation{Version: m.Manifest.Version, ReleaseID: plan.ReleaseID, Available: !plan.NoOp}
	if plan.NoOp {
		return result, nil
	}
	if seed || plan.From != identity.Version || !qualifiedUpdateServices(plan.Services) {
		return zero, errors.New("remote release scope not eligible")
	}
	panel, e := qualifiedUpdateManifest(m.Manifest)
	if e != nil {
		return zero, e
	}
	if e = candidateReceipt(SignedManifest{Manifest: m.Qualification, Signature: m.QualificationSignature}, qualificationKey, plan.From, plan.To, panel.SHA256); e != nil {
		return zero, e
	}
	relay, e := exactWebRelayArtifact(m.Manifest)
	if e != nil {
		return zero, e
	}
	installed, e := preflightBinary(WebRelayInstallPath, relay.SHA256, maxWebRelaySize)
	if e != nil {
		return zero, errors.New("ordinary update cannot change running WEB relay")
	}
	installed.Close()
	if _, e = exactDashboardFontArtifacts(m.Manifest, true); e != nil {
		return zero, e
	}
	if e = verifyInstalledDashboardFonts(); e != nil {
		return zero, e
	}
	dirName, e := update.IndexedPackageDirectoryName(v)
	if e != nil {
		return zero, e
	}
	existing := filepath.Join(UpdatePackagesPath, dirName)
	if _, e = os.Lstat(existing); e == nil {
		if e = verifyExistingRemotePackage(ctx, existing, raw, m, plan); e != nil {
			return zero, e
		}
		if _, e = update.VerifyAcceptedReleaseIndex(ctx, NativeIndexCheckpointPath, raw, releaseKey, time.Now(), identity); e != nil {
			return zero, e
		}
		return result, nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return zero, e
	}
	blobRoot, e := os.MkdirTemp(NativeIndexWorkPath, "blobs-")
	if e != nil {
		return zero, e
	}
	defer os.RemoveAll(blobRoot)
	wanted := make([]string, 0, len(plan.Download))
	for _, a := range plan.Download {
		wanted = append(wanted, a.Path)
	}
	if len(wanted) != 0 {
		report, e := update.StageIndexedArtifacts(ctx, blobRoot, v, m.SignedManifest, releaseKey, m.Qualification, m.QualificationSignature, wanted)
		if e != nil {
			return zero, e
		}
		result.DownloadedFiles, result.DownloadedBytes = report.Downloaded, report.Bytes
	}
	// Publication of metadata and staged local package is implemented by the
	// immutable materializer; qualification and current index are rechecked
	// by the detached worker before the existing engine can activate anything.
	if _, e = update.VerifyAcceptedReleaseIndex(ctx, NativeIndexCheckpointPath, raw, releaseKey, time.Now(), identity); e != nil {
		return zero, e
	}
	f, e := update.NewIndexedStageFetcher(blobRoot, v, m.SignedManifest, releaseKey, m.Qualification, m.QualificationSignature)
	if e != nil {
		return zero, e
	}
	if _, e = update.MaterializeIndexedLocalPackage(ctx, NativeIndexWorkPath, UpdatePackagesPath, v, raw, releaseKey, time.Now(), m.SignedManifest, releaseKey, m.Qualification, m.QualificationSignature, plan, f); e != nil {
		return zero, e
	}
	if _, e = update.VerifyAcceptedReleaseIndex(ctx, NativeIndexCheckpointPath, raw, releaseKey, time.Now(), identity); e != nil {
		return zero, e
	}
	return result, nil
}

// The ordinary detached update worker holds the same installer lock as the
// remote preparation path. For a reserved indexed candidate it must recheck
// the signed index freshness, highest accepted identity and exact sidecars
// before it can activate the existing transaction.
func verifyIndexedWorkerSelection(ctx context.Context, engine update.Engine, j update.DurableJob, p update.Plan, releaseKey ed25519.PublicKey) error {
	parent := filepath.Dir(j.Release.ArtifactsDir)
	base := filepath.Base(parent)
	if !strings.HasPrefix(base, "indexed-") {
		return nil
	}
	if filepath.Dir(parent) != UpdatePackagesPath || filepath.Base(j.Release.ArtifactsDir) != "files" {
		return errors.New("invalid indexed package path")
	}
	raw, e := trustedRootFile(filepath.Join(parent, "release-index.json"), 16<<10)
	if e != nil {
		return e
	}
	sig, e := trustedRootFile(filepath.Join(parent, "release-index.sig"), ed25519.SignatureSize)
	if e != nil {
		return e
	}
	qb, e := trustedRootFile(filepath.Join(parent, qualificationSidecarJSON), 64<<10)
	if e != nil {
		return e
	}
	qs, e := trustedRootFile(filepath.Join(parent, qualificationSidecarSig), ed25519.SignatureSize)
	if e != nil {
		return e
	}
	identity, e := engine.CurrentReleaseIdentity(ctx)
	if e != nil {
		return e
	}
	v, e := update.VerifyAcceptedReleaseIndex(ctx, NativeIndexCheckpointPath, update.SignedReleaseIndex{Index: raw, Signature: sig}, releaseKey, time.Now(), identity)
	if e != nil {
		return e
	}
	selected, _, _ := v.IndexCheckpointCandidate()
	if selected.ManifestID != p.ReleaseID || selected.Version != p.To {
		return errors.New("indexed job is not the accepted release")
	}
	if expected, er := update.IndexedPackageDirectoryName(v); er != nil || base != expected {
		return errors.New("indexed directory does not match signed manifest")
	}
	_, _, e = v.BindManifest(j.Release.Signed, releaseKey, qb, qs)
	return e
}

// Repeated preparation of the same accepted index must not overwrite an
// immutable staged package. Reverify all files the current plan needs.
func verifyExistingRemotePackage(ctx context.Context, parent string, raw update.SignedReleaseIndex, meta update.IndexedReleaseMetadata, p update.Plan) error {
	if e := privateUpdateCatalogDirectory(parent, false); e != nil {
		return e
	}
	for _, x := range []struct {
		name string
		data []byte
	}{
		{"release-index.json", raw.Index}, {"release-index.sig", raw.Signature}, {"manifest.json", meta.SignedManifest.Manifest}, {"manifest.sig", meta.SignedManifest.Signature}, {"qualification.json", meta.Qualification}, {"qualification.sig", meta.QualificationSignature},
	} {
		got, e := trustedRootFile(filepath.Join(parent, x.name), len(x.data))
		if e != nil || !bytes.Equal(got, x.data) {
			return errors.New("existing indexed package metadata differs")
		}
	}
	f := update.DirectoryFetcher{Directory: filepath.Join(parent, "files")}
	for _, a := range p.Download {
		r, e := f.Open(ctx, a)
		if e != nil {
			return e
		}
		h := sha256.New()
		n, e := io.Copy(h, io.LimitReader(r, a.Size+1))
		ce := r.Close()
		if e != nil || ce != nil || n != a.Size || hex.EncodeToString(h.Sum(nil)) != a.SHA256 {
			return errors.New("existing indexed payload differs")
		}
	}
	return nil
}
