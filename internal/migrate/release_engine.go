package migrate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

const releaseExecStart = "ExecStart=/opt/onyx-next/current/bin/onyx-panel --root / --listen 127.0.0.1:8090 --panel-path ${ONYX_PANEL_PATH} --domain ${ONYX_DOMAIN}"

// RenderReleaseUnit preserves every original service option and environment
// directive, replacing only the exact stock Python ExecStart. The unit is a
// production-compatible artifact, but the preview binary still rejects /.
func RenderReleaseUnit(old []byte) ([]byte, error) {
	lines := strings.Split(string(old), "\n")
	section := ""
	count := 0
	for i, l := range lines {
		if strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]") {
			section = l
		}
		if section == "[Service]" && strings.HasPrefix(strings.TrimSpace(l), "ExecStart=") {
			if l != "ExecStart=/usr/bin/python3 /opt/onyx-panel/panel.py" {
				return nil, errors.New("custom legacy ExecStart requires manual qualification")
			}
			count++
			lines[i] = releaseExecStart
		}
	}
	if count != 1 {
		return nil, errors.New("expected exactly one stock panel ExecStart")
	}
	return []byte(strings.Join(lines, "\n")), nil
}

type ReleaseMigrationRequest struct {
	Release       update.SignedManifest
	Qualification SignedManifest
	// Operator is exact host-specific acceptance, never a production qualification.
	Operator *VerifiedOperatorDeploymentAuthorization
	Fetcher  update.Fetcher
}

// FullReleaseRunner separates startup identity from full native readiness.
type FullReleaseRunner interface {
	ReleaseRunner
	FinalHealth(context.Context, Candidate) error
	CommitNativeMaintenance(context.Context, MaintenanceState) error
}

const LiveMigrationWorkDir = "/var/lib/onyx-panel-migration"

type ReleaseMigrationEngine struct {
	Root, WorkDir                string
	ReleaseKey, QualificationKey ed25519.PublicKey
	Runner                       ReleaseRunner
	permit                       *RuntimePermit
	operator                     *VerifiedOperatorDeploymentAuthorization
}
type ReleaseMigrationReport struct {
	Report
	ReleaseID               string `json:"release_id"`
	OperatorAccepted        bool   `json:"operator_accepted,omitempty"`
	OperatorAuthorizationID string `json:"operator_authorization_id,omitempty"`
	ReleaseImported         bool   `json:"release_imported"`
	MaintenanceQuiesced     bool   `json:"maintenance_quiesced"`
	MaintenanceRestored     bool   `json:"maintenance_restored"`
}
type releaseReceipt struct {
	Format                  int              `json:"format"`
	Phase                   string           `json:"phase"`
	ReleaseID               string           `json:"release_id"`
	OperatorAuthorizationID string           `json:"operator_authorization_id,omitempty"`
	Target                  string           `json:"target"`
	BinaryHash              string           `json:"binary_hash"`
	OldUnitHash             string           `json:"old_unit_hash"`
	NewUnitHash             string           `json:"new_unit_hash"`
	OldUnitMode             uint32           `json:"old_unit_mode"`
	Captured                bool             `json:"captured"`
	Maintenance             MaintenanceState `json:"maintenance"`
	PanelStopAttempted      bool             `json:"panel_stop_attempted"`
	SnapshotReady           bool             `json:"snapshot_ready"`
	StateTouched            bool             `json:"state_touched,omitempty"`
	ProvisionedTUICDigest   string           `json:"provisioned_tuic_digest,omitempty"`
	ProvisionedTUICCoreDir  bool             `json:"provisioned_tuic_core_dir,omitempty"`
	ProvisionedTUICUnit     bool             `json:"provisioned_tuic_unit,omitempty"`
	SwitchAttempted         bool             `json:"switch_attempted"`
}

func verifyOperatorMigrationIdentity(v VerifiedOperatorDeploymentAuthorization, m update.Manifest, id, panelHash string) (string, error) {
	a, digest, ok := v.Identity()
	if !ok || a.Scope != ScopeOperatorAccepted || a.Operation != OperatorMigratePanel || a.Source != (update.ReleaseIdentity{Version: LegacyVersion}) || a.Target != (update.ReleaseIdentity{Version: m.Version, Sequence: m.Sequence, ManifestID: id}) || a.PanelSHA256 != panelHash {
		return "", errors.New("operator migration authorization not bound to exact signed target")
	}
	return digest, nil
}

func verifyOperatorMigrationJournal(j releaseReceipt, v VerifiedOperatorDeploymentAuthorization) error {
	a, digest, ok := v.Identity()
	if !ok || a.Scope != ScopeOperatorAccepted || a.Operation != OperatorMigratePanel || a.Source != (update.ReleaseIdentity{Version: LegacyVersion}) || digest != j.OperatorAuthorizationID || a.Target.ManifestID != j.ReleaseID || a.Target.Version != j.Target || a.PanelSHA256 != j.BinaryHash {
		return errors.New("operator recovery journal not bound to authorized migration")
	}
	return nil
}

// VerifyPendingOperatorMigrationRecovery never authorizes or mutates a host.
// It verifies an existing exact pending journal before operator recovery admission.
func VerifyPendingOperatorMigrationRecovery(v VerifiedOperatorDeploymentAuthorization) error {
	e := ReleaseMigrationEngine{Root: "/", WorkDir: LiveMigrationWorkDir}
	j, err := e.load()
	if err != nil {
		return err
	}
	return verifyOperatorMigrationJournal(j, v)
}

func validReleasePhase(p string) bool {
	switch p {
	case "prepared", "switching", "finalizing", "rollback", "committed", "rolledback":
		return true
	}
	return false
}

func (e ReleaseMigrationEngine) base() Engine {
	return Engine{Root: e.Root, WorkDir: e.WorkDir, Runner: e.Runner}
}
func (e ReleaseMigrationEngine) receiptPath() string {
	return filepath.Join(e.WorkDir, "release-migration.json")
}
func (e ReleaseMigrationEngine) releaseRoot() string   { return filepath.Join(e.Root, "opt/onyx-next") }
func (e ReleaseMigrationEngine) stage(n string) string { return filepath.Join(e.WorkDir, n) }
func (e ReleaseMigrationEngine) save(j releaseReceipt) error {
	b, err := json.Marshal(j)
	if err != nil {
		return err
	}
	return write(e.receiptPath(), b, 0600)
}
func (e ReleaseMigrationEngine) load() (releaseReceipt, error) {
	var j releaseReceipt
	var b []byte
	var m os.FileMode
	var err error
	if e.Root == "/" {
		if e.WorkDir != LiveMigrationWorkDir {
			return j, errors.New("invalid live migration journal path")
		}
		fi, er := os.Lstat(e.WorkDir)
		if er != nil {
			return j, er
		}
		if !fi.IsDir() || fi.Mode().Perm() != 0700 {
			return j, errors.New("unsafe live migration journal parent")
		}
		b, err = trustedRootFile(e.receiptPath(), 64<<10)
		if err != nil {
			return j, err
		}
		fi, err = os.Lstat(e.receiptPath())
		if err != nil {
			return j, err
		}
		m = fi.Mode().Perm()
	} else {
		b, m, err = read(e.receiptPath(), 64<<10)
		if err != nil {
			return j, err
		}
	}
	if m != 0600 || json.Unmarshal(b, &j) != nil {
		return j, errors.New("invalid release migration receipt")
	}
	canonical, err := json.Marshal(j)
	if err != nil || !bytes.Equal(b, canonical) || j.Format != 1 || (j.OperatorAuthorizationID != "" && !hashValid(j.OperatorAuthorizationID)) || !hashValid(j.ReleaseID) || !hashValid(j.BinaryHash) || !hashValid(j.OldUnitHash) || !hashValid(j.NewUnitHash) || j.OldUnitMode > 0777 || !versionPattern.MatchString(j.Target) || !validMaintenance(j.Maintenance) || !validReleasePhase(j.Phase) || ((j.SwitchAttempted || j.StateTouched) && !j.SnapshotReady) || (j.ProvisionedTUICDigest != "" && !hashValid(j.ProvisionedTUICDigest)) || (j.ProvisionedTUICCoreDir && j.ProvisionedTUICDigest == "") || ((j.ProvisionedTUICDigest != "" || j.ProvisionedTUICUnit) && !j.StateTouched) || (j.SnapshotReady && !j.PanelStopAttempted) || (j.PanelStopAttempted && !j.Captured) {
		return j, errors.New("invalid release migration receipt")
	}
	return j, nil
}

// importController stages and verifies an updater release while the old
// panel remains running. It never activates any systemd service. The actual
// service switch is the later, journalled migration operation.
type importController struct {
	engine        ReleaseMigrationEngine
	receipt       releaseReceipt
	preflightDone bool
}

func (c importController) Validate(ctx context.Context, dir string, services []string) error {
	for _, s := range services {
		if s != "onyx-panel" && s != PanelService {
			return errors.New("initial migration must not activate core services")
		}
	}
	b, mode, err := read(filepath.Join(dir, "bin/onyx-panel"), maxBinary)
	if err != nil || mode != 0755 || hash(b) != c.receipt.BinaryHash {
		return errors.New("staged candidate binary did not verify")
	}
	if c.preflightDone {
		return nil
	}
	return c.engine.Runner.Preflight(ctx, Candidate{Root: c.engine.Root, Binary: filepath.Join(dir, "bin/onyx-panel"), Unit: c.engine.stage("new.release.unit"), Generation: "next"})
}
func (importController) Activate(context.Context, string, []string) error { return nil } // pointer import only, no service call
func (importController) Health(context.Context, string, []string) error   { return nil } // service health deferred until unit switch
func (importController) Deactivate(context.Context, []string) error       { return nil }
func (e ReleaseMigrationEngine) updater(j releaseReceipt, fetcher update.Fetcher) update.Engine {
	return update.Engine{Root: e.releaseRoot(), PublicKey: e.ReleaseKey, Fetcher: fetcher, Controller: importController{engine: e, receipt: j}}
}
func (e ReleaseMigrationEngine) Apply(ctx context.Context, request ReleaseMigrationRequest) (ReleaseMigrationReport, error) {
	p := ReleaseMigrationReport{Report: Report{Source: LegacyVersion, Fixture: e.Root != "/"}}
	if e.Root == "/" {
		if err := e.authority(); err != nil {
			return p, err
		}
		if _, ok := e.Runner.(FullReleaseRunner); !ok {
			return p, errors.New("qualified readiness runner missing")
		}
	}
	if (e.operator == nil) != (request.Operator == nil) || (p.Fixture && request.Operator != nil) {
		return p, errors.New("operator acceptance scope mismatch")
	}
	if err := ctx.Err(); err != nil {
		return p, err
	}
	if e.Runner == nil {
		return p, errors.New("explicit fixture release runner required")
	}
	manifest, id, err := request.Release.Verify(e.ReleaseKey)
	if err != nil {
		return p, err
	}
	p.Target = manifest.Version
	p.ReleaseID = id
	// Production and fixture qualifications retain their exact prior meaning.
	// The operator path is distinct, bound to verified host acceptance below.
	var q Manifest
	if request.Operator == nil {
		q, err = request.Qualification.Verify(e.QualificationKey)
		if err != nil {
			return p, err
		}
		scope := ScopeFixture
		if !p.Fixture {
			scope = ScopeProduction
		}
		if q.Scope != scope || q.Source != LegacyVersion || q.Target != manifest.Version {
			return p, errors.New("migration qualification scope or exact source mismatch")
		}
	} else if len(request.Qualification.Manifest) != 0 || len(request.Qualification.Signature) != 0 {
		return p, errors.New("operator acceptance cannot be combined with a qualification receipt")
	}
	binarySHA := ""
	for _, a := range manifest.Files {
		if legacyRelayArtifact(a) {
			return p, errors.New("historical relay payload cannot accompany a panel migration")
		}
		if a.Service != "" && a.Service != "onyx-panel" && a.Service != PanelService {
			return p, errors.New("initial migration cannot include service-tagged core changes")
		}
		if a.Path == "bin/onyx-panel" && a.Mode == 0755 && (a.Service == "onyx-panel" || a.Service == PanelService) {
			binarySHA = a.SHA256
		}
	}
	if binarySHA == "" {
		return p, errors.New("missing exact panel artifact")
	}
	operatorID := ""
	if request.Operator != nil {
		operatorID, err = verifyOperatorMigrationIdentity(*request.Operator, manifest, id, binarySHA)
		if err != nil {
			return p, err
		}
		_, engineID, engineOK := e.operator.Identity()
		permitID, permitOK := e.permit.AuthorityIdentity()
		if !engineOK || !permitOK || operatorID != engineID || operatorID != permitID || !e.permit.AllowsLive(manifest.Version, binarySHA) {
			return p, errors.New("operator migration authority mismatch")
		}
		p.OperatorAccepted = true
		p.OperatorAuthorizationID = operatorID
	} else if binarySHA != q.BinarySHA256 {
		return p, errors.New("qualified panel artifact mismatch")
	}
	unlock, err := e.lock(ctx)
	if err != nil {
		return p, err
	}
	defer unlock()
	if _, err = e.load(); !errors.Is(err, os.ErrNotExist) {
		return p, errors.New("migration receipt already exists; recover or retain prior private work")
	}
	if _, err = e.base().load(); !errors.Is(err, os.ErrNotExist) {
		return p, errors.New("legacy fixture migration receipt already exists")
	}
	if e.Root == "/" {
		f, ok := request.Fetcher.(update.DirectoryFetcher)
		if !ok {
			return p, errors.New("trusted local offline migration package required")
		}
		if request.Operator != nil {
			if err = verifyOperatorLegacyAssets(ctx, f, manifest, id, *request.Operator); err != nil {
				return p, err
			}
		} else {
			if err = verifyLegacyRelayPreservation(ctx, f, manifest, id, e.QualificationKey); err != nil {
				return p, err
			}
			if err = verifyLegacyDashboardFontProvision(ctx, f, manifest, id, e.QualificationKey); err != nil {
				return p, err
			}
		}
	}

	old, err := update.InspectLegacy(e.Root)
	if err != nil || old.Version != LegacyVersion || len(old.Issues) > 0 || old.FilesPresent != old.FilesRequired {
		return p, errors.New("legacy structure preflight failed")
	}
	layout := inspectLayout(e.Root)
	if layout.UnsafeEnvironment || layout.CustomPanelDropIns || !layout.StandardExecStart {
		return p, errors.New("legacy unit environment, drop-ins or ExecStart not qualified")
	}
	if opt, err := os.Lstat(filepath.Join(e.Root, "opt")); err != nil || !opt.IsDir() || opt.Mode().Perm()&0022 != 0 {
		return p, errors.New("unsafe release parent")
	}
	u, err := child(e.Root, unitRel)
	if err != nil {
		return p, err
	}
	oldUnit, oldMode, err := read(u, maxUnit)
	if err != nil {
		return p, err
	}
	newUnit, err := RenderReleaseUnit(oldUnit)
	if err != nil {
		return p, err
	}
	for _, name := range []string{"old.release.unit", "new.release.unit", "backup", "verified"} {
		if _, err = os.Lstat(e.stage(name)); !errors.Is(err, os.ErrNotExist) {
			return p, errors.New("migration work directory not clean; private data retained")
		}
	}
	j := releaseReceipt{Format: 1, Phase: "prepared", ReleaseID: id, OperatorAuthorizationID: operatorID, Target: manifest.Version, BinaryHash: binarySHA, OldUnitHash: hash(oldUnit), NewUnitHash: hash(newUnit), OldUnitMode: uint32(oldMode)}
	engine := e.updater(j, request.Fetcher)
	plan, err := engine.Plan(ctx, request.Release)
	if err != nil {
		return p, err
	}
	if plan.From != "" || plan.NoOp {
		return p, errors.New("active Go release already exists; preserve old migration state")
	}
	if err = write(e.stage("old.release.unit"), oldUnit, 0600); err != nil {
		return p, err
	}
	if err = write(e.stage("new.release.unit"), newUnit, 0600); err != nil {
		return p, err
	}
	// Durable receipt before immutable release staging or pointer selection.
	if err = e.save(j); err != nil {
		return p, err
	}
	fail := func(cause error) (ReleaseMigrationReport, error) {
		if rb := e.rollback(j); rb != nil {
			return p, fmt.Errorf("release migration failed; recovery pending: %w", rb)
		}
		p.RolledBack = true
		return p, cause
	}
	if _, err = engine.Prepare(ctx, request.Release); err != nil {
		return fail(fmt.Errorf("signed release staging/validation failed: %w", err))
	}
	p.Preflight = true
	if err = e.verifyReleaseAndUnit(j, false); err != nil {
		return fail(err)
	}
	m, err := e.Runner.CaptureMaintenance(ctx)
	if err != nil || !validMaintenance(m) {
		return fail(errors.New("maintenance state capture failed"))
	}
	j.Maintenance = m
	j.Captured = true
	if err = e.save(j); err != nil {
		return fail(err)
	}
	if err = e.Runner.QuiesceMaintenance(ctx, m); err != nil {
		return fail(errors.New("maintenance quiesce failed"))
	}
	p.MaintenanceQuiesced = true
	j.PanelStopAttempted = true
	if err = e.save(j); err != nil {
		return fail(err)
	}
	if err = e.Runner.StopPanel(ctx); err != nil {
		return fail(errors.New("old panel failed to stop"))
	}
	if err = e.snapshot(ctx); err != nil {
		return fail(errors.New("private legacy snapshot failed"))
	}
	if err = e.verifyBackup(ctx, e.stage("verified")); err != nil {
		return fail(errors.New("private legacy snapshot verification failed"))
	}
	snapshotUnit, _, err := read(filepath.Join(e.stage("verified"), unitRel), maxUnit)
	if err != nil || hash(snapshotUnit) != j.OldUnitHash {
		return fail(errors.New("snapshot service differs"))
	}
	if err = os.RemoveAll(e.stage("verified")); err != nil {
		return fail(err)
	}
	j.SnapshotReady = true
	if err = e.save(j); err != nil {
		return fail(err)
	}
	p.SnapshotVerified = true
	if !p.Fixture {
		j.StateTouched = true
		if r, ok := e.Runner.(*liveReleaseRunner); ok {
			if r.provision.CorePath != "" {
				j.ProvisionedTUICDigest = r.provision.CoreDigest
				j.ProvisionedTUICCoreDir = r.provision.CreateCoreDir
			}
			j.ProvisionedTUICUnit = r.provision.CreateTUICUnit
		}
		if err = e.save(j); err != nil {
			return fail(err)
		}
		if err = e.prepareLiveTrust(request, j); err != nil {
			return fail(err)
		}
	}
	if err = e.verifyReleaseAndUnit(j, false); err != nil {
		return fail(err)
	}
	if err = ctx.Err(); err != nil {
		return fail(err)
	}
	j.SwitchAttempted = true
	j.Phase = "switching"
	if err = e.save(j); err != nil {
		return fail(err)
	}
	// Select current only after the old state is stopped and independently
	// backed up. Apply re-verifies and reuses the already staged tree.
	engine.Controller = importController{engine: e, receipt: j, preflightDone: true}
	if _, err = engine.Apply(ctx, request.Release); err != nil {
		return fail(errors.New("signed release pointer selection failed"))
	}
	p.ReleaseImported = true
	if err = e.verifyReleaseAndUnit(j, true); err != nil {
		return fail(err)
	}
	b, _, err := read(e.stage("new.release.unit"), maxUnit)
	if err != nil || hash(b) != j.NewUnitHash {
		return fail(errors.New("new unit stage invalid"))
	}
	if err = write(u, b, os.FileMode(j.OldUnitMode)); err != nil {
		return fail(err)
	}
	if err = e.Runner.ReloadPanelUnit(ctx); err != nil {
		return fail(errors.New("panel unit reload failed"))
	}
	if err = e.Runner.StartPanel(ctx); err != nil {
		return fail(errors.New("new panel start failed"))
	}
	if err = e.Runner.Health(ctx, e.candidate("next")); err != nil {
		return fail(errors.New("new panel health failed"))
	}
	if qualified, ok := e.Runner.(FullReleaseRunner); ok {
		// Supervisor timers must be active before full runtime composition.
		// They cannot mutate while switching marker and installer lock exist.
		if err = qualified.CommitNativeMaintenance(ctx, m); err != nil {
			return fail(errors.New("native maintenance handoff failed"))
		}
		j.Phase = "finalizing"
		if err = e.save(j); err != nil {
			return fail(err)
		}
		if err = qualified.FinalHealth(ctx, e.candidate("next")); err != nil {
			return fail(errors.New("native runtime readiness failed"))
		}
	} else {
		if err = e.Runner.RestoreMaintenance(ctx, m); err != nil {
			return fail(errors.New("maintenance resume failed"))
		}
	}
	p.MaintenanceRestored = true
	j.Phase = "committed"
	if err = e.save(j); err != nil {
		j.Phase = "prepared"
		if e.save(j) != nil {
			return p, errors.New("release migration receipt uncertain; preserve private backup")
		}
		return fail(err)
	}
	if !p.Fixture {
		if err = e.archiveReceipt(j); err != nil {
			return p, errors.New("committed migration marker requires external cleanup")
		}
	}
	p.Committed = true
	return p, nil
}
func (e ReleaseMigrationEngine) candidate(g string) Candidate {
	binary := filepath.Join(e.releaseRoot(), "current/bin/onyx-panel")
	if g == "legacy" {
		binary = filepath.Join(e.Root, "opt/onyx-panel/panel.py")
	}
	return Candidate{Root: e.Root, Unit: filepath.Join(e.Root, unitRel), Binary: binary, Generation: g}
}
func (e ReleaseMigrationEngine) verifyReleaseAndUnit(j releaseReceipt, selected bool) error {
	target := "releases/" + j.ReleaseID
	actual, err := os.Readlink(filepath.Join(e.releaseRoot(), "current"))
	if selected {
		if err != nil || actual != target {
			return errors.New("release pointer changed during migration")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New("release pointer selected before safe migration")
	}

	bin, mode, err := read(filepath.Join(e.releaseRoot(), target, "bin/onyx-panel"), maxBinary)
	if err != nil || mode != 0755 || hash(bin) != j.BinaryHash {
		return errors.New("release panel binary changed during migration")
	}
	u, err := child(e.Root, unitRel)
	if err != nil {
		return err
	}
	b, m, err := read(u, maxUnit)
	if err != nil || hash(b) != j.OldUnitHash || uint32(m) != j.OldUnitMode {
		return errors.New("old panel unit changed during migration")
	}
	for _, a := range []struct{ name, h string }{{"old.release.unit", j.OldUnitHash}, {"new.release.unit", j.NewUnitHash}} {
		b, m, err = read(e.stage(a.name), maxUnit)
		if err != nil || m != 0600 || hash(b) != a.h {
			return errors.New("unit stage changed during migration")
		}
	}
	return nil
}
func (e ReleaseMigrationEngine) removeCandidatePointer(ctx context.Context, j releaseReceipt) error {
	fi, err := os.Lstat(e.releaseRoot())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !fi.IsDir() {
		return errors.New("unsafe release root in rollback")
	}
	// Resolve interrupted updater import first. Its controller deliberately
	// does not change services.
	if _, err = os.Lstat(filepath.Join(e.releaseRoot(), ".onyx-update-journal.json")); err == nil {
		if err = e.updater(j, nil).Recover(ctx); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	unlock, err := acquire(filepath.Join(e.releaseRoot(), ".onyx-update.lock"))
	if err != nil {
		return err
	}
	defer unlock()
	pointer := filepath.Join(e.releaseRoot(), "current")
	target, err := os.Readlink(pointer)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || target != "releases/"+j.ReleaseID {
		return errors.New("active release changed outside migration")
	}
	if err = os.Remove(pointer); err != nil {
		return err
	}
	return fsyncDir(e.releaseRoot())
}

// restoreMutableFixture is deliberately only a fixture implementation. The
// independently verified snapshot is restored into a separate private tree,
// then the old application state directories and explicitly owned files are returned by atomic rename.
// Failed candidate data are quarantined, not silently deleted.
func (e ReleaseMigrationEngine) restoreMutableFixture(ctx context.Context) error {
	return e.restoreMutableTree(ctx, false)
}
func (e ReleaseMigrationEngine) restoreMutableTree(ctx context.Context, live bool) error {
	dir, err := os.MkdirTemp(e.WorkDir, "rollback-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	restored := filepath.Join(dir, "state")
	if err = e.verifyBackup(ctx, restored); err != nil {
		return errors.New("private state snapshot cannot be restored")
	}
	// These paths contain the panel/client/subscription/backup/site state and
	// service configurations. Core processes/binaries are never restarted.
	dirs := []string{"etc/onyx-panel", "etc/tproxy-server", "etc/onyx-panel-xray", "etc/onyx-panel-tuic", "var/lib/onyx-panel", "var/lib/onyx-panel-xray", "var/lib/onyx-panel-update", "var/lib/onyx-panel-components", "var/lib/onyx-panel-tuic", "srv/tproxy-site"}
	files := []string{"etc/caddy/Caddyfile", "etc/unbound/unbound.conf.d/onyx-adblock.conf"}
	if live {
		files = append(files, nativeMigrationUnits()...)
	}
	for _, rel := range append(dirs, files...) {
		wantDir := true
		for _, owned := range files {
			if rel == owned {
				wantDir = false
			}
		}
		validType := func(i os.FileInfo) bool {
			if wantDir {
				return i.IsDir()
			}
			return i.Mode().IsRegular()
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		src := filepath.Join(restored, rel)
		oldInfo, oldErr := os.Lstat(src)
		if oldErr != nil && !errors.Is(oldErr, os.ErrNotExist) {
			return oldErr
		}
		if oldErr == nil && !validType(oldInfo) {
			return errors.New("invalid restored state entry")
		}
		dst, err := child(e.Root, rel)
		if errors.Is(err, os.ErrNotExist) && errors.Is(oldErr, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		liveInfo, liveErr := os.Lstat(dst)
		if liveErr != nil && !errors.Is(liveErr, os.ErrNotExist) {
			return liveErr
		}
		if liveErr == nil && !validType(liveInfo) {
			return errors.New("unsafe existing state entry")
		}
		if oldErr != nil && liveErr != nil {
			continue
		}
		if oldErr == nil && liveErr == nil {
			same, err := sameFixtureTree(src, dst)
			if live {
				same, err = sameLiveTree(src, dst)
			}
			if err != nil {
				return err
			}
			if same {
				continue
			}
		}
		if live && oldErr == nil {
			stageDir, er := os.MkdirTemp(filepath.Dir(dst), ".onyx-restore-owned-")
			if er != nil {
				return er
			}
			defer os.RemoveAll(stageDir)
			staged := filepath.Join(stageDir, "state")
			if er = copyVerifiedTree(ctx, src, staged); er != nil {
				return er
			}
			if same, er := sameLiveTree(src, staged); er != nil || !same {
				return errors.New("prepared rollback metadata mismatch")
			}
			src = staged
		}
		quarantine := ""
		if liveErr == nil {
			tmp, err := os.MkdirTemp(filepath.Dir(dst), ".onyx-failed-state-")
			if err != nil {
				return err
			}
			if live {
				quarantine = filepath.Join(tmp, "state")
			} else {
				if err = os.Remove(tmp); err != nil {
					return err
				}
				quarantine = tmp
			}
			if err = os.Rename(dst, quarantine); err != nil {
				return err
			}
			if err = fsyncDir(filepath.Dir(dst)); err != nil {
				return err
			}
		}
		if oldErr == nil {
			// Private fixture snapshot and state live on temporary storage. A
			// production backend needs explicitly qualified filesystem/ACL handling.
			if err = os.Rename(src, dst); err != nil {
				if quarantine != "" {
					_ = os.Rename(quarantine, dst)
				}
				return errors.New("atomic fixture state restoration failed")
			}
			if err = fsyncDir(filepath.Dir(dst)); err != nil {
				return err
			}
			if err = fsyncDir(filepath.Dir(src)); err != nil {
				return err
			}
		}
	}
	return nil
}

// Avoid rewriting unchanged core configs or state during rollback. Fixture
// snapshots are bounded regular files/directories with exact recorded modes.
func sameFixtureTree(a, b string) (bool, error) {
	ai, err := os.Lstat(a)
	if err != nil {
		return false, err
	}
	bi, err := os.Lstat(b)
	if err != nil {
		return false, err
	}
	if ai.Mode().Type() != bi.Mode().Type() || ai.Mode().Perm() != bi.Mode().Perm() {
		return false, nil
	}
	if ai.IsDir() {
		ad, err := os.ReadDir(a)
		if err != nil {
			return false, err
		}
		bd, err := os.ReadDir(b)
		if err != nil {
			return false, err
		}
		if len(ad) != len(bd) {
			return false, nil
		}
		for i, x := range ad {
			if x.Name() != bd[i].Name() {
				return false, nil
			}
			same, err := sameFixtureTree(filepath.Join(a, x.Name()), filepath.Join(b, x.Name()))
			if err != nil || !same {
				return same, err
			}
		}
		return true, nil
	}
	if !ai.Mode().IsRegular() {
		return false, errors.New("unsupported state entry")
	}
	if ai.Size() != bi.Size() {
		return false, nil
	}
	ab, _, err := read(a, 128<<20)
	if err != nil {
		return false, err
	}
	bb, _, err := read(b, 128<<20)
	if err != nil {
		return false, err
	}
	return bytes.Equal(ab, bb), nil
}
func (e ReleaseMigrationEngine) rollback(j releaseReceipt) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	old, mode, err := read(e.stage("old.release.unit"), maxUnit)
	if err != nil || mode != 0600 || hash(old) != j.OldUnitHash {
		return errors.New("old unit backup invalid")
	}
	unit, err := child(e.Root, unitRel)
	if err != nil {
		return err
	}
	live, _, err := read(unit, maxUnit)
	if err != nil || (hash(live) != j.OldUnitHash && hash(live) != j.NewUnitHash) {
		return errors.New("unrelated unit edit conflicts with rollback")
	}
	j.Phase = "rollback"
	if err = e.save(j); err != nil {
		return err
	}
	if j.PanelStopAttempted {
		// If a candidate started, stop it before restoring writable state.
		if err = e.Runner.StopPanel(ctx); err != nil {
			return errors.New("candidate stop failed during rollback")
		}
		if (j.SwitchAttempted || j.StateTouched) && j.SnapshotReady {
			// Re-quiesce in case maintenance resume partially succeeded.
			if err = e.Runner.EnsureMaintenanceQuiesced(ctx, j.Maintenance); err != nil {
				return errors.New("maintenance cannot be quiesced for state rollback")
			}
			if e.Root == "/" {
				if r, ok := e.Runner.(*liveReleaseRunner); ok {
					if err = r.quiesceProvisionedTUIC(ctx, j); err != nil {
						return err
					}
				} else {
					return errors.New("live TUIC rollback runner unavailable")
				}
			}
			if err = e.restoreMutable(ctx); err != nil {
				return err
			}
			if e.Root == "/" {
				if err = rollbackProvisionedTUIC(j, e.permit); err != nil {
					return err
				}
			}
		}
		if err = write(unit, old, os.FileMode(j.OldUnitMode)); err != nil {
			return err
		}
	}
	if err = e.removeCandidatePointer(ctx, j); err != nil {
		return err
	}
	if j.PanelStopAttempted {
		if err = e.Runner.ReloadPanelUnit(ctx); err != nil {
			return errors.New("old panel reload failed")
		}
		if err = e.Runner.StartPanel(ctx); err != nil {
			return errors.New("old panel failed to start")
		}
		if err = e.Runner.Health(ctx, e.candidate("legacy")); err != nil {
			return errors.New("old panel health failed")
		}
	}
	if j.Captured {
		if err = e.Runner.RestoreMaintenance(ctx, j.Maintenance); err != nil {
			return errors.New("maintenance timer restore failed")
		}
	}
	j.Phase = "rolledback"
	if err = e.save(j); err != nil {
		return err
	}
	if e.Root == "/" {
		return e.archiveReceipt(j)
	}
	return nil
}
func (e ReleaseMigrationEngine) Recover(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	unlock, err := e.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	j, err := e.load()
	if errors.Is(err, os.ErrNotExist) {
		if e.operator != nil {
			return errors.New("no pending operator migration journal")
		}
		return nil
	}
	if err != nil {
		return err
	}
	if j.OperatorAuthorizationID != "" || e.operator != nil {
		if e.Root != "/" || e.operator == nil {
			return errors.New("operator recovery scope mismatch")
		}
		if err := verifyOperatorMigrationJournal(j, *e.operator); err != nil {
			return err
		}
		permitID, ok := e.permit.AuthorityIdentity()
		if !ok || permitID != j.OperatorAuthorizationID || !e.permit.AllowsLive(j.Target, j.BinaryHash) {
			return errors.New("operator recovery permit mismatch")
		}
	}
	if j.Phase == "committed" || j.Phase == "rolledback" {
		if e.Root == "/" {
			return e.archiveReceipt(j)
		}
		return nil
	}
	return e.rollback(j)
}
