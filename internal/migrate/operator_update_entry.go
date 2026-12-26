package migrate

// Explicit local operator one-time update. No production qualification is
// synthesized and the worker only controls the installed panel service.
import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

var operatorUpdatePackageName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,100}$`)

func operatorUpdatePackageDir(p string) bool {
	name := filepath.Base(p)
	return filepath.Clean(p) == p && filepath.Dir(p) == UpdatePackagesPath && operatorUpdatePackageName.MatchString(name) && !strings.Contains(name, "..") && !strings.HasPrefix(name, "indexed-")
}

func operatorUpdateTrust() (ed25519.PublicKey, ed25519.PublicKey, error) {
	if !OperatorTrialBuild() || os.Geteuid() != 0 {
		return nil, nil, ErrProductionLocked
	}
	r, e := trustedRootFile(ReleasePublicKeyPath, ed25519.PublicKeySize)
	if e != nil {
		return nil, nil, e
	}
	q, e := trustedRootFile(QualificationKeyPath, ed25519.PublicKeySize)
	if e != nil {
		return nil, nil, e
	}
	if !operatorKeysOK(r, q) {
		return nil, nil, errors.New("distinct installed operator trust required")
	}
	return ed25519.PublicKey(r), ed25519.PublicKey(q), nil
}

func operatorUpdateLocalPackage(dir string, key ed25519.PublicKey) (update.SignedManifest, update.Manifest, string, error) {
	var zero update.SignedManifest
	if !operatorUpdatePackageDir(dir) {
		return zero, update.Manifest{}, "", errors.New("explicit local update package must be under fixed operator packages directory")
	}
	raw, e := trustedRootFile(filepath.Join(dir, "manifest.json"), 1<<20)
	if e != nil {
		return zero, update.Manifest{}, "", e
	}
	sig, e := trustedRootFile(filepath.Join(dir, "manifest.sig"), ed25519.SignatureSize)
	if e != nil {
		return zero, update.Manifest{}, "", e
	}
	signed := update.SignedManifest{Manifest: raw, Signature: sig}
	m, id, e := signed.Verify(key)
	if e != nil {
		return zero, update.Manifest{}, "", e
	}
	if e = operatorLegacyManifest(m); e != nil {
		return zero, update.Manifest{}, "", e
	}
	return signed, m, id, nil
}

func operatorUpdateInstalledManifest(id string, key ed25519.PublicKey) (update.SignedManifest, update.Manifest, update.ReleaseIdentity, error) {
	var zero update.SignedManifest
	var ident update.ReleaseIdentity
	if !operatorHash(id) {
		return zero, update.Manifest{}, ident, errors.New("invalid installed operator release ID")
	}
	dir := filepath.Join(qualifiedReleaseRoot, "releases", id)
	raw, e := trustedRootFile(filepath.Join(dir, ".onyx-manifest.json"), 1<<20)
	if e != nil {
		return zero, update.Manifest{}, ident, e
	}
	sig, e := trustedRootFile(filepath.Join(dir, ".onyx-manifest.sig"), ed25519.SignatureSize)
	if e != nil {
		return zero, update.Manifest{}, ident, e
	}
	signed := update.SignedManifest{Manifest: raw, Signature: sig}
	m, actual, e := signed.Verify(key)
	if e != nil || actual != id {
		return zero, update.Manifest{}, ident, errors.New("installed operator release signature mismatch")
	}
	return signed, m, update.ReleaseIdentity{Version: m.Version, Sequence: m.Sequence, ManifestID: id}, nil
}

// Disallow all changes to separately installed components. Notices may change
// and native panel/updater/helper may change, but native WEB, font and optional
// dormant core bytes/metadata must remain identical to signed source.
func validateOperatorPanelOnlyUpdate(old, next update.Manifest) error {
	if e := operatorLegacyManifest(old); e != nil {
		return e
	}
	if e := operatorLegacyManifest(next); e != nil {
		return e
	}
	if next.Sequence <= old.Sequence || next.Version == old.Version {
		return errors.New("operator update must advance exact release")
	}
	stable := func(m update.Manifest) map[string]update.Artifact {
		out := map[string]update.Artifact{}
		for _, a := range m.Files {
			switch a.Path {
			case "bin/onyx-panel", "bin/onyx-helper", "bin/onyx-updater":
				continue
			}
			if operatorLegacyTextArtifact(a) {
				continue
			}
			out[a.Path] = a
		}
		return out
	}
	a, b := stable(old), stable(next)
	if len(a) != len(b) {
		return errors.New("operator update cannot add/remove external components")
	}
	for p, v := range a {
		if b[p] != v {
			return errors.New("operator update cannot replace WEB, fonts or core assets")
		}
	}
	return nil
}

func validateOperatorUpdateFiles(ctx context.Context, dir string, old, next update.Manifest) error {
	if e := validateOperatorPanelOnlyUpdate(old, next); e != nil {
		return e
	}
	f := update.DirectoryFetcher{Directory: filepath.Join(dir, "files")}
	for _, a := range next.Files {
		if e := verifyOperatorLegacyPackageFile(ctx, f, a); e != nil {
			return e
		}
	}
	// Migration preserves the exact historical installed relay even though
	// native relay is carried as a separate signed component. Both identities
	// are allowed if unchanged; this worker never performs a relay switch.
	relay, e := exactWebRelayArtifact(old)
	if e != nil {
		return e
	}
	installed, e := preflightBinary(WebRelayInstallPath, relay.SHA256, maxWebRelaySize)
	if e != nil {
		installed, e = preflightBinary(WebRelayInstallPath, LegacyWebRelaySHA256, maxWebRelaySize)
	}
	if e != nil {
		return errors.New("operator panel-only update requires exact preserved relay")
	}
	installed.Close()
	return verifyInstalledDashboardFonts()
}

func currentOperatorUpdateSource(ctx context.Context, key, qkey ed25519.PublicKey) (update.Manifest, update.ReleaseIdentity, error) {
	var zero update.ReleaseIdentity
	id, e := (update.Engine{Root: qualifiedReleaseRoot, PublicKey: key}).CurrentReleaseIdentity(ctx)
	if e != nil {
		return update.Manifest{}, zero, e
	}
	signed, m, actual, e := operatorUpdateInstalledManifest(id.ManifestID, key)
	if e != nil || actual != id {
		return update.Manifest{}, zero, errors.New("exact committed operator source unavailable")
	}
	if _, e = VerifyLocalOperatorRunAcceptance("/", signed, key, qkey, time.Now()); e != nil {
		return update.Manifest{}, zero, e
	}
	return m, id, nil
}

func ShowLocalOperatorUpdateAcknowledgment(ctx context.Context, dir string) (string, error) {
	r, q, e := operatorUpdateTrust()
	if e != nil {
		return "", e
	}
	old, id, e := currentOperatorUpdateSource(ctx, r, q)
	if e != nil {
		return "", e
	}
	signed, next, _, e := operatorUpdateLocalPackage(dir, r)
	if e != nil {
		return "", e
	}
	if e = validateOperatorPanelOnlyUpdate(old, next); e != nil {
		return "", e
	}
	return OperatorUpdateAcknowledgment(signed, r, id)
}

func PrepareLocalOperatorUpdate(ctx context.Context, dir, ack string) (LocalOperatorAcceptance, error) {
	var zero LocalOperatorAcceptance
	r, q, e := operatorUpdateTrust()
	if e != nil {
		return zero, e
	}
	old, id, e := currentOperatorUpdateSource(ctx, r, q)
	if e != nil {
		return zero, e
	}
	signed, next, _, e := operatorUpdateLocalPackage(dir, r)
	if e != nil {
		return zero, e
	}
	if e = validateOperatorUpdateFiles(ctx, dir, old, next); e != nil {
		return zero, e
	}
	return PrepareLocalOperatorUpdateAcceptance("/", signed, r, q, id, ack, time.Now())
}

func validateOperatorUpdateJob(raw []byte, key ed25519.PublicKey) (update.DurableJob, update.Manifest, error) {
	var job update.DurableJob
	if json.Unmarshal(raw, &job) != nil {
		return job, update.Manifest{}, errors.New("invalid operator worker job")
	}
	canon, e := json.Marshal(job)
	if e != nil || (!bytes.Equal(raw, canon) && !bytes.Equal(raw, append(append([]byte(nil), canon...), '\n'))) || !operatorUpdateJobID.MatchString(job.ID) || job.EngineRoot != qualifiedReleaseRoot || job.Created <= 0 || job.Created > time.Now().Add(5*time.Minute).Unix() {
		return job, update.Manifest{}, errors.New("noncanonical or invalid operator worker job")
	}
	dir := filepath.Dir(job.Release.ArtifactsDir)
	if !operatorUpdatePackageDir(dir) || filepath.Join(dir, "files") != job.Release.ArtifactsDir {
		return job, update.Manifest{}, errors.New("operator job artifacts outside exact local packages")
	}
	m, id, e := job.Release.Signed.Verify(key)
	if e != nil || id != job.ReleaseID || (job.Version != m.Version && job.Version != "v"+m.Version) || job.Sequence != m.Sequence || job.Plan.ReleaseID != id || job.Plan.To != m.Version || job.Plan.From == "" || job.Plan.NoOp || (len(job.Plan.Services) != 1 || !qualifiedUpdateServices(job.Plan.Services)) {
		return job, update.Manifest{}, errors.New("operator job signed identity mismatch")
	}
	return job, m, nil
}

func readOperatorUpdateJob(key ed25519.PublicKey) (update.DurableJob, update.Manifest, []byte, error) {
	raw, e := trustedRootFile(NativeUpdateJobPath, 4<<20)
	if e != nil {
		return update.DurableJob{}, update.Manifest{}, nil, e
	}
	st, e := os.Lstat(NativeUpdateJobPath)
	if e != nil || st.Mode().Perm() != 0600 {
		return update.DurableJob{}, update.Manifest{}, nil, errors.New("operator job must be private")
	}
	j, m, e := validateOperatorUpdateJob(raw, key)
	if e != nil {
		return j, m, nil, e
	}
	s, _, _, e := operatorUpdateLocalPackage(filepath.Dir(j.Release.ArtifactsDir), key)
	if e != nil || !bytes.Equal(s.Manifest, j.Release.Signed.Manifest) || !bytes.Equal(s.Signature, j.Release.Signed.Signature) {
		return j, m, nil, errors.New("job differs from trusted local package metadata")
	}
	return j, m, raw, nil
}

func operatorUpdateUnit() error {
	b, e := trustedRootFile("/etc/systemd/system/"+NativeUpdateUnitName, 64<<10)
	if e != nil || string(b) != NativeUpdateUnitContent() {
		return errors.New("exact external update unit required")
	}
	cg, e := os.ReadFile("/proc/self/cgroup")
	if e != nil || len(cg) > 64<<10 {
		return errors.New("operator update cgroup unavailable")
	}
	for _, line := range strings.Split(string(cg), "\n") {
		for _, part := range strings.Split(line, "/") {
			if part == NativeUpdateUnitName {
				return nil
			}
		}
	}
	return errors.New("operator update requires dedicated external systemd worker")
}

func operatorUpdateSelf(key ed25519.PublicKey, allowed ...string) error {
	link, e := os.Readlink(filepath.Join(qualifiedReleaseRoot, "current"))
	if e != nil {
		return e
	}
	id := strings.TrimPrefix(link, "releases/")
	allowedID := false
	for _, a := range allowed {
		if id == a {
			allowedID = true
		}
	}
	if !allowedID || link != "releases/"+id {
		return errors.New("operator updater current identity not authorized")
	}
	_, m, _, e := operatorUpdateInstalledManifest(id, key)
	if e != nil {
		return e
	}
	self, e := runningDigest(os.Getpid())
	if e != nil {
		return e
	}
	for _, a := range m.Files {
		if a.Path == "bin/onyx-updater" && a.Mode == 0755 && a.SHA256 == self {
			return nil
		}
	}
	return errors.New("running operator update worker differs from selected release")
}

// The fixed native update service invokes run-job. In a deliberately tagged
// build it may enter only the exact separately accepted local operator path.
func RunOperatorUpdateJob(ctx context.Context) (update.WorkerReceipt, error) {
	var zero update.WorkerReceipt
	r, q, e := operatorUpdateTrust()
	if e != nil {
		return zero, e
	}
	if e = operatorUpdateUnit(); e != nil {
		return zero, e
	}
	job, next, raw, e := readOperatorUpdateJob(r)
	if e != nil {
		return zero, e
	}
	engine := update.Engine{Root: qualifiedReleaseRoot, PublicKey: r}
	var old update.Manifest
	var source update.ReleaseIdentity
	var v VerifiedOperatorDeploymentAuthorization
	journalPath := filepath.Join(qualifiedReleaseRoot, ".onyx-update-journal.json")
	_, pendingErr := os.Lstat(journalPath)
	recovery := pendingErr == nil
	if recovery {
		journal, e := trustedRootFile(journalPath, 1<<20)
		if e != nil {
			return zero, e
		}
		var j operatorPendingUpdateJournal
		if json.Unmarshal(journal, &j) != nil || j.Next != job.ReleaseID || !operatorHash(j.Previous) {
			return zero, errors.New("pending operator update journal differs")
		}
		_, old, source, e = operatorUpdateInstalledManifest(j.Previous, r)
		if e != nil {
			return zero, e
		}
		if e = operatorUpdateSelf(r, source.ManifestID, job.ReleaseID); e != nil {
			return zero, e
		}
		v, e = VerifyLocalOperatorConsumedUpdate("/", job.Release.Signed, r, q, source, time.Now())
		if e == nil {
			e = VerifyPendingOperatorUpdateRecovery(v)
		}
	} else {
		if !errors.Is(pendingErr, os.ErrNotExist) {
			return zero, pendingErr
		}
		old, source, e = currentOperatorUpdateSource(ctx, r, q)
		if e != nil {
			return zero, e
		}
		if job.Plan.From != source.Version {
			return zero, errors.New("operator queued source differs from current")
		}
		if e = operatorUpdateSelf(r, source.ManifestID); e != nil {
			return zero, e
		}
		if e = validateOperatorUpdateFiles(ctx, filepath.Dir(job.Release.ArtifactsDir), old, next); e != nil {
			return zero, e
		}
		// Consuming reserves this one exact target. On race/failure it safely
		// burns acceptance; all state mutation still awaits host lock and recheck.
		v, e = ConsumeLocalOperatorUpdateAcceptance("/", job.Release.Signed, r, q, source, time.Now())
	}
	if e != nil {
		return zero, e
	}
	permit, e := NewOperatorRuntimePermit(v)
	if e != nil {
		return zero, e
	}
	lock, e := AcquireInstallerLock(ctx, "/", permit)
	if e != nil {
		return zero, e
	}
	defer lock.Close()
	again, _, lockedRaw, e := readOperatorUpdateJob(r)
	if e != nil || !bytes.Equal(raw, lockedRaw) || again.ID != job.ID {
		return zero, errors.New("operator update job changed while acquiring lock")
	}
	if recovery {
		if e = VerifyPendingOperatorUpdateRecovery(v); e != nil {
			return zero, e
		}
	} else {
		_, actual, e := currentOperatorUpdateSource(ctx, r, q)
		if e != nil || actual != source {
			return zero, errors.New("operator current source changed while acquiring lock")
		}
		if e = operatorUpdateSelf(r, source.ManifestID); e != nil {
			return zero, e
		}
	}
	if recovery {
		// Recovery revalidates the signed immutable source via Engine.Recover.
		// Missing/corrupt target payload must not prevent restoring old panel;
		// the worker callback below forbids a second Apply.
		if e = validateOperatorPanelOnlyUpdate(old, next); e != nil {
			return zero, e
		}
	} else if e = validateOperatorUpdateFiles(ctx, filepath.Dir(job.Release.ArtifactsDir), old, next); e != nil {
		return zero, e
	}
	ctl := &qualifiedUpdateController{permit: permit, releaseKey: r, qualificationKey: q}
	engine.Controller = ctl
	worker := update.JobWorker{Engine: engine, JobFile: NativeUpdateJobPath, ReceiptFile: NativeUpdateReceiptPath, PackagesDir: UpdatePackagesPath, FixtureRoot: "/"}
	return worker.RunAuthorized(ctx, ctl.authority, func(ctx context.Context, j update.DurableJob, p update.Plan) error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if e := ctl.authority(); e != nil {
			return e
		}
		// Recovery is never permission to apply again, even if the historical
		// worker's generic recovery branch would retry a “running” job.
		if recovery {
			return errors.New("operator interrupted transaction recovered; new acceptance required")
		}
		if j.ID != job.ID || j.ReleaseID != job.ReleaseID || !bytes.Equal(j.Release.Signed.Manifest, job.Release.Signed.Manifest) || !bytes.Equal(j.Release.Signed.Signature, job.Release.Signed.Signature) || p.NoOp || p.From != source.Version || p.To != next.Version || p.ReleaseID != job.ReleaseID || (len(p.Services) != 1 || !qualifiedUpdateServices(p.Services)) {
			return errors.New("recomputed operator update differs from accepted exact job")
		}
		auth, _, ok := v.Identity()
		if !ok || auth.Source != source || auth.Target != (update.ReleaseIdentity{Version: next.Version, Sequence: next.Sequence, ManifestID: job.ReleaseID}) || !permit.AllowsLive(next.Version, auth.PanelSHA256) {
			return errors.New("operator update authorization differs")
		}
		return verifyOperatorMigrationRunReceipt(j.Release.Signed, r, q)
	})
}
