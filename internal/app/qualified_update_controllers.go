package app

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
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/components"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

const qualifiedReleaseTree = "/opt/onyx-next"
const qualifiedUpdateStatus = "/var/lib/onyx-panel-update/status.json"

var qualifiedNativeVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$`)
var qualifiedPackageDir = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,100}$`)

type QualifiedReleaseIdentity struct {
	ID, Version, BinarySHA256 string
	Sequence                  uint64
}
type QualifiedUpdateControllerInput struct {
	Permit         *migrate.RuntimePermit
	Domain, Prefix string
	Services       platform.ServiceJobs
}
type QualifiedUpdateControllers struct {
	Identity        QualifiedReleaseIdentity
	Updates         *NativeUpdateCoordinator
	Components      *components.Manager
	ComponentWorker *NativeComponentController
}

func readQualifiedIdentity(ctx context.Context, s *ExternalUpdateScheduler, releaseKey ed25519.PublicKey) (QualifiedReleaseIdentity, error) {
	var out QualifiedReleaseIdentity
	if e := s.checkRoot(); e != nil {
		return out, e
	}
	root := s.path(qualifiedReleaseTree)
	engine := update.Engine{Root: root, PublicKey: releaseKey}
	m, ok, e := engine.Current()
	if e != nil || !ok {
		return out, errors.New("signed current release unavailable")
	}
	if !qualifiedNativeVersion.MatchString(m.Version) {
		return out, errors.New("native version identity invalid")
	}
	target, e := os.Readlink(filepath.Join(root, "current"))
	if e != nil || !strings.HasPrefix(target, "releases/") {
		return out, errors.New("current release identity invalid")
	}
	id := strings.TrimPrefix(target, "releases/")
	if !updateHex(id, 32) || target != "releases/"+id {
		return out, errors.New("current release link invalid")
	}
	dir := filepath.Join(root, "releases", id)
	raw, e := s.read(filepath.Join(dir, ".onyx-manifest.json"), 1<<20, false)
	if e != nil {
		return out, e
	}
	sig, e := s.read(filepath.Join(dir, ".onyx-manifest.sig"), 64, false)
	if e != nil {
		return out, e
	}
	signed := update.SignedManifest{Manifest: raw, Signature: sig}
	verified, actual, e := signed.Verify(releaseKey)
	if e != nil || actual != id || verified.Version != m.Version || verified.Sequence != m.Sequence {
		return out, errors.New("current release identity changed")
	}
	full, e := engine.VerifyActiveForReadiness(ctx, id)
	if e != nil || full.Version != verified.Version || full.Sequence != verified.Sequence {
		return out, errors.New("current release tree not verified")
	}
	panel, e := qualifiedPanelArtifact(verified)
	if e != nil {
		return out, e
	}
	for _, artifact := range verified.Files {
		path := filepath.Join(dir, artifact.Path)
		if e = qualifiedPackageDirectory(s, filepath.Dir(path), false); e != nil {
			return out, e
		}
		st, e := os.Lstat(path)
		if e != nil || !st.Mode().IsRegular() || uint32(st.Mode().Perm()) != artifact.Mode || st.Size() != artifact.Size {
			return out, errors.New("current artifact ownership metadata differs")
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != uint32(os.Geteuid()) || owner.Nlink != 1 {
			return out, errors.New("current artifact owner or hardlink rejected")
		}
	}

	// Re-check immutable active link after full tree hashing.
	if now, e := os.Readlink(filepath.Join(root, "current")); e != nil || now != target {
		return out, errors.New("current release changed during verification")
	}
	return QualifiedReleaseIdentity{ID: id, Version: m.Version, BinarySHA256: panel.SHA256, Sequence: m.Sequence}, nil
}
func qualifiedPanelArtifact(m update.Manifest) (update.Artifact, error) {
	var panel update.Artifact
	required := map[string]bool{"bin/onyx-panel": false, "bin/onyx-updater": false, "bin/onyx-helper": false}
	if !qualifiedNativeVersion.MatchString(m.Version) {
		return panel, errors.New("qualified panel version invalid")
	}
	for _, a := range m.Files {
		if a.Service != "" && a.Service != "onyx-panel" && a.Service != platform.PanelService {
			return panel, errors.New("release service not approved")
		}
		if _, ok := required[a.Path]; ok {
			if a.Mode != 0755 || a.Size <= 0 {
				return panel, errors.New("native executable metadata invalid")
			}
			required[a.Path] = true
		}
		if a.Path == "bin/onyx-panel" {
			panel = a
			if a.Service != "onyx-panel" && a.Service != platform.PanelService {
				return panel, errors.New("panel service label missing")
			}
		}
	}
	for _, ok := range required {
		if !ok {
			return panel, errors.New("native executable missing")
		}
	}
	return panel, nil
}

// QualifiedLocalUpdateSource scans only fixed root-owned package directories.
// It verifies an independent production qualification sidecar for the exact
// installed->candidate version and panel digest, before offering a package
// to the read-only UI planner.
type QualifiedLocalUpdateSource struct {
	scheduler                    *ExternalUpdateScheduler
	ReleaseKey, QualificationKey ed25519.PublicKey
	CurrentVersion               string
	CurrentManifestID            string
	CurrentSequence              uint64
}

func (s QualifiedLocalUpdateSource) List(ctx context.Context) ([]NativeRelease, error) {
	q := s.scheduler
	if q == nil || len(s.ReleaseKey) != 32 || len(s.QualificationKey) != 32 || bytes.Equal(s.ReleaseKey, s.QualificationKey) || !qualifiedNativeVersion.MatchString(s.CurrentVersion) {
		return nil, errors.New("qualified local release catalog unavailable")
	}
	if e := q.checkRoot(); e != nil {
		return nil, e
	}
	base := q.path(migrate.UpdatePackagesPath)
	if e := qualifiedPackageDirectory(q, base, true); e != nil {
		return nil, e
	}
	entries, e := os.ReadDir(base)
	if e != nil {
		return nil, e
	}
	if len(entries) > 512 {
		return nil, errors.New("too many archived update package entries")
	}
	out := []NativeRelease{}
	seen := map[uint64]string{}
	for _, ent := range entries {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		if !ent.IsDir() || !qualifiedPackageDir.MatchString(ent.Name()) || strings.Contains(ent.Name(), "..") {
			return nil, errors.New("unsafe qualified package directory entry")
		}
		dir := filepath.Join(base, ent.Name())
		if e = qualifiedPackageDirectory(q, dir, true); e != nil {
			return nil, e
		}
		var indexed *update.VerifiedReleaseIndex
		if strings.HasPrefix(ent.Name(), "indexed-") {
			if !updateHex(s.CurrentManifestID, 32) {
				continue
			}
			ir, er := q.read(filepath.Join(dir, "release-index.json"), 16<<10, false)
			if er != nil {
				continue
			}
			is, er := q.read(filepath.Join(dir, "release-index.sig"), 64, false)
			if er != nil {
				continue
			}
			current := update.ReleaseIdentity{Version: s.CurrentVersion, Sequence: s.CurrentSequence, ManifestID: s.CurrentManifestID}
			v, er := update.VerifyAcceptedReleaseIndex(ctx, q.path(migrate.NativeIndexCheckpointPath), update.SignedReleaseIndex{Index: ir, Signature: is}, s.ReleaseKey, time.Now(), current)
			if er != nil {
				continue
			}
			expected, er := update.IndexedPackageDirectoryName(v)
			if er != nil || expected != ent.Name() {
				continue
			}
			indexed = &v
		}
		b, e := q.read(filepath.Join(dir, "manifest.json"), 1<<20, false)
		if e != nil {
			return nil, e
		}
		sig, e := q.read(filepath.Join(dir, "manifest.sig"), 64, false)
		if e != nil {
			return nil, e
		}
		signed := update.SignedManifest{Manifest: b, Signature: sig}
		manifest, id, e := signed.Verify(s.ReleaseKey)
		if e != nil {
			return nil, e
		}
		// Older known packages remain in the local archive, but cannot be queued.
		if manifest.Sequence <= s.CurrentSequence {
			continue
		}
		panel, e := qualifiedPanelArtifact(manifest)
		if e != nil {
			return nil, e
		}
		qb, e := q.read(filepath.Join(dir, "qualification.json"), 64<<10, false)
		if e != nil {
			return nil, e
		}
		qs, e := q.read(filepath.Join(dir, "qualification.sig"), 64, false)
		if e != nil {
			return nil, e
		}
		if indexed != nil {
			if _, _, er := indexed.BindManifest(signed, s.ReleaseKey, qb, qs); er != nil {
				continue
			}
		}
		if old, ok := seen[manifest.Sequence]; ok {
			if old != id {
				return nil, errors.New("conflicting qualified update sequences")
			}
			continue
		}
		seen[manifest.Sequence] = id
		receipt, e := (migrate.SignedManifest{Manifest: qb, Signature: qs}).Verify(s.QualificationKey)
		if e != nil || receipt.Scope != migrate.ScopeProduction || receipt.Source != s.CurrentVersion || receipt.Target != manifest.Version || receipt.BinarySHA256 != panel.SHA256 {
			return nil, errors.New("candidate qualification identity mismatch")
		}
		artifacts := filepath.Join(dir, "files")
		if e = qualifiedPackageDirectory(q, artifacts, false); e != nil {
			return nil, e
		}
		out = append(out, NativeRelease{Signed: signed, ArtifactsDir: artifacts})
		if len(out) > 32 {
			return nil, errors.New("too many eligible qualified update packages")
		}
	}
	return out, nil
}
func qualifiedPackageDirectory(q *ExternalUpdateScheduler, p string, private bool) error {
	if !updateChild(q.Root, p) {
		return errors.New("qualified package directory outside root")
	}
	real, e := filepath.EvalSymlinks(p)
	if e != nil || real != p {
		return errors.New("qualified package symlink rejected")
	}
	for x := p; x != q.Root; x = filepath.Dir(x) {
		st, e := os.Lstat(x)
		if e != nil || !st.IsDir() || st.Mode().Perm()&0022 != 0 || x == p && private && st.Mode().Perm()&0077 != 0 {
			return errors.New("qualified package directory unsafe")
		}
		if !componentOwnedDir(st) {
			return errors.New("qualified package directory owner rejected")
		}
	}
	return nil
}

// PrepareQualifiedUpdateControllers refuses before IO in this source-preview.
// UI cannot execute Engine.Apply; only the separately supervised signed
// worker uses a mutation-capable update controller.
func PrepareQualifiedUpdateControllers(ctx context.Context, i QualifiedUpdateControllerInput) (*QualifiedUpdateControllers, error) {
	if !migrate.ProductionAllowed() {
		return nil, migrate.ErrProductionLocked
	}
	if _, ok := i.Permit.ReceiptIdentity(); !ok || os.Geteuid() != 0 || !healDomain.MatchString(i.Domain) || !panelPathPattern.MatchString(i.Prefix) {
		return nil, errors.New("qualified update factory input rejected")
	}
	if i.Services.Root != "/" || i.Services.Commands == nil || i.Services.BeforeCounterReset == nil {
		return nil, errors.New("qualified component service runtime unavailable")
	}
	digest := ""
	switch qualified := i.Services.Commands.(type) {
	case platform.LinuxExecutor:
		digest = qualified.XrayCoreSHA256
	case *platform.LinuxExecutor:
		if qualified != nil {
			digest = qualified.XrayCoreSHA256
		}
	}
	if !updateHex(digest, 32) {
		return nil, errors.New("qualified Xray core digest unavailable")
	}
	executor := platform.LinuxExecutor{Root: "/", AllowHost: true, Permit: i.Permit, TUICCoreSHA256: i.Services.TUICCoreSHA256, XrayCoreSHA256: digest}
	sched := &ExternalUpdateScheduler{Root: "/", Commands: executor, Permit: i.Permit}
	releaseKey, e := sched.read(migrate.ReleasePublicKeyPath, ed25519.PublicKeySize, false)
	if e != nil || len(releaseKey) != ed25519.PublicKeySize {
		return nil, errors.New("release trust unavailable")
	}
	qualificationKey, e := sched.read(migrate.QualificationKeyPath, ed25519.PublicKeySize, false)
	if e != nil || len(qualificationKey) != ed25519.PublicKeySize || bytes.Equal(releaseKey, qualificationKey) {
		return nil, errors.New("independent qualification trust unavailable")
	}
	identity, e := readQualifiedIdentity(ctx, sched, ed25519.PublicKey(releaseKey))
	if e != nil || !i.Permit.Allows(identity.Version, identity.BinarySHA256) {
		return nil, errors.New("current native panel identity not qualified")
	}
	out := &QualifiedUpdateControllers{Identity: identity}
	out.Updates = &NativeUpdateCoordinator{Engine: update.Engine{Root: qualifiedReleaseTree, PublicKey: ed25519.PublicKey(releaseKey)}, Source: QualifiedLocalUpdateSource{scheduler: sched, ReleaseKey: ed25519.PublicKey(releaseKey), QualificationKey: ed25519.PublicKey(qualificationKey), CurrentVersion: identity.Version, CurrentManifestID: identity.ID, CurrentSequence: identity.Sequence}, Scheduler: sched, StatusPath: qualifiedUpdateStatus, JobPath: migrate.NativeUpdateJobPath, CurrentVersion: identity.Version}
	out.Updates.LegacyMigrationStatus = func() (store.Document, error) {
		return legacyMigrationStatus(sched.read, identity)
	}
	client := &NativeComponentController{Root: "/", Commands: executor, Permit: i.Permit}
	out.Components = components.New(componentDir+"/status.json", client)
	worker := &NativeComponentController{Root: "/", Commands: executor, Permit: i.Permit}
	validator := worker.ValidateQualifiedComponentBinary
	inventory := qualifiedComponentInventory(executor)
	drain := ComponentDrainProbe{Root: "/", Domain: i.Domain, Prefix: i.Prefix, Version: identity.Version, BinarySHA256: identity.BinarySHA256, Permit: i.Permit}
	rebind := func(ctx context.Context, newDigest string) (platform.ServiceJobs, error) {
		if e := worker.verifyXrayPin(newDigest); e != nil {
			return platform.ServiceJobs{}, e
		}
		h, _, e := worker.hash(ctx, components.Specs()["xray"].Binary)
		if e != nil || h != newDigest {
			return platform.ServiceJobs{}, errors.New("new Xray binary digest mismatch")
		}
		bound := executor
		bound.XrayCoreSHA256 = newDigest
		traffic := platform.TrafficCollector{Commands: bound, Paths: store.LegacyPaths(), TUICStatsAddress: "127.0.0.1:10086"}
		return platform.ServiceJobs{Root: "/", Commands: bound, TUICCoreSHA256: i.Services.TUICCoreSHA256, BeforeCounterReset: func(ctx context.Context, _ []string) error { return traffic.Collect(ctx) }}, nil
	}
	worker.Runtime = &NativeComponentServiceRuntime{Services: platform.ServiceJobs{Root: "/", Commands: executor, BeforeCounterReset: i.Services.BeforeCounterReset, TUICCoreSHA256: i.Services.TUICCoreSHA256}, Validator: validator, UnitInventory: inventory, Drain: drain.Verify, Rebind: rebind}
	out.ComponentWorker = worker
	return out, nil
}

func componentOwnedDir(st os.FileInfo) bool {
	x, ok := st.Sys().(*syscall.Stat_t)
	return ok && x.Uid == uint32(os.Geteuid())
}

// RunQualifiedComponentJob is the external worker entrypoint for the fixed
// bootstrap oneshot. The caller must dispatch it only for run-component-job.
// The preview hard gate is checked before any proc/state/service access.
func RunQualifiedComponentJob(ctx context.Context) error {
	if !migrate.ProductionAllowed() {
		return migrate.ErrProductionLocked
	}
	version, digest, e := migrate.VerifyInstalledReleaseArtifact("bin/onyx-updater")
	if e != nil {
		return e
	}
	permit, e := migrate.LoadRuntimePermit(version, migrate.NativePanelBinary)
	if e != nil {
		return e
	}
	self, e := os.Open("/proc/self/exe")
	if e != nil {
		return errors.New("running component worker identity unavailable")
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(self, componentMaxBinary+1))
	self.Close()
	if e != nil || n <= 0 || n > componentMaxBinary || hex.EncodeToString(h.Sum(nil)) != digest {
		return errors.New("running component worker digest mismatch")
	}
	f, e := os.Open("/proc/self/cgroup")
	if e != nil {
		return errors.New("component worker cgroup unavailable")
	}
	b, e := io.ReadAll(io.LimitReader(f, (64<<10)+1))
	f.Close()
	if e != nil || len(b) > 64<<10 {
		return errors.New("component worker cgroup unavailable")
	}
	isolated := false
	for _, line := range strings.Split(string(b), "\n") {
		parts := strings.SplitN(line, ":", 3)
		if len(parts) == 3 {
			for _, part := range strings.Split(parts[2], "/") {
				if part == migrate.NativeComponentUnitName {
					isolated = true
				}
			}
		}
	}
	if !isolated {
		return errors.New("component worker must run from external systemd unit")
	}
	executor := platform.LinuxExecutor{Root: "/", AllowHost: true, Permit: permit}
	sched := &ExternalUpdateScheduler{Root: "/", Commands: executor, Permit: permit}
	pin, e := (&NativeComponentController{Root: "/", Permit: permit}).readCorePin("xray")
	if e != nil {
		return errors.New("qualified installed Xray digest unavailable")
	}
	executor.XrayCoreSHA256 = strings.TrimSpace(string(pin.Raw))
	sched.Commands = executor
	unit, e := sched.read("/etc/systemd/system/"+migrate.NativeComponentUnitName, 64<<10, false)
	if e != nil || string(unit) != migrate.NativeComponentUnitContent() {
		return errors.New("external component unit not approved")
	}
	panelUnit, e := sched.read("/etc/systemd/system/onyx-panel.service", 64<<10, false)
	if e != nil {
		return e
	}
	domain, prefix, e := qualifiedPanelEnvironment(string(panelUnit))
	if e != nil {
		return e
	}
	traffic := platform.TrafficCollector{Commands: executor, Paths: store.LegacyPaths(), TUICStatsAddress: "127.0.0.1:10086"}
	service := platform.ServiceJobs{Root: "/", Commands: executor, BeforeCounterReset: func(ctx context.Context, _ []string) error { return traffic.Collect(ctx) }}
	controllers, e := PrepareQualifiedUpdateControllers(ctx, QualifiedUpdateControllerInput{Permit: permit, Domain: domain, Prefix: prefix, Services: service})
	if e != nil {
		return e
	}
	return controllers.ComponentWorker.RunComponentJob(ctx)
}
func qualifiedPanelEnvironment(unit string) (domain, prefix string, e error) {
	for _, line := range strings.Split(unit, "\n") {
		if strings.HasPrefix(line, "Environment=ONYX_DOMAIN=") {
			if domain != "" {
				return "", "", errors.New("ambiguous panel domain")
			}
			domain = strings.TrimPrefix(line, "Environment=ONYX_DOMAIN=")
		}
		if strings.HasPrefix(line, "Environment=ONYX_PANEL_PATH=") {
			if prefix != "" {
				return "", "", errors.New("ambiguous panel path")
			}
			prefix = strings.TrimPrefix(line, "Environment=ONYX_PANEL_PATH=")
		}
	}
	if !healDomain.MatchString(domain) || !panelPathPattern.MatchString(prefix) {
		return "", "", errors.New("qualified panel environment unavailable")
	}
	return domain, prefix, nil
}
