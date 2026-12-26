package migrate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

type FreshInstallRequest struct {
	Input         BootstrapInput
	Release       update.SignedManifest
	Qualification SignedManifest
	Source        update.DirectoryFetcher
}
type FreshAccountState struct {
	UserExists, GroupExists bool
	UID, GID                int
}
type FreshRuntime interface {
	Preflight(context.Context, BootstrapPlan) error
	InspectAccount(context.Context, BootstrapAccount) (FreshAccountState, error)
	EnsureAccount(context.Context, BootstrapAccount, FreshAccountState) error
	UndoAccount(context.Context, BootstrapAccount, FreshAccountState) error
	Owner(string, string) (int, int, error)
	Validate(context.Context, BootstrapPlan) error
	ReloadUnits(context.Context) error
	Start(context.Context, string) error
	Stop(context.Context, string) error
	Enable(context.Context, string) error
	Disable(context.Context, string) error
	TLS(context.Context, string) ([]byte, []byte, error)          // independently verified live ACME leaf and matching key
	Health(context.Context, string, string, string, string) error // phase, domain, version, binary SHA
	RollbackFirewall(context.Context) error
}
type FreshInstallEngine struct {
	Root, WorkDir string
	Runtime       FreshRuntime
	permit        *RuntimePermit
}
type FreshInstallReport struct {
	ReleaseID, Version                                                                          string
	Fixture, AssetsVerified, StateStaged, CandidateHealth, RuntimeHealth, Committed, RolledBack bool
	CreatedFiles, CreatedAccounts, StartedServices                                              int
}
type freshPrepared struct {
	plan          BootstrapPlan
	manifest      update.Manifest
	id, digest    string
	signed        update.SignedManifest
	source        update.DirectoryFetcher
	qualification SignedManifest
	payloads      []freshPayload
	verified      bool
}
type freshAccountReceipt struct {
	Account  BootstrapAccount
	Previous FreshAccountState
}
type freshCreated struct {
	Path, Hash             string
	Owner, Group, TempPath string
	Mode                   uint32
	UID, GID               int
	Owned                  bool
}
type freshReceipt struct {
	Kind                                    string `json:"kind"`
	Phase                                   string `json:"phase"`
	ReleaseID                               string `json:"release_id"`
	Target                                  string `json:"target"`
	BinaryHash                              string `json:"binary_hash"`
	Files, Directories                      []freshCreated
	Accounts                                []freshAccountReceipt
	Started, Enabled                        []string
	ReleaseAttempted                        bool
	QualificationAttempted                  bool
	QualificationHash, QualificationSigHash string
}

func (e FreshInstallEngine) marker() string {
	return filepath.Join(e.WorkDir, "release-migration.json")
}
func (e FreshInstallEngine) authority() error {
	if e.Runtime == nil {
		return errors.New("explicit fresh runtime required")
	}
	if e.Root != "/" {
		if e.permit != nil {
			return errors.New("fixture does not accept a production permit")
		}
		if er := privateTemp(e.Root); er != nil {
			return er
		}
		if er := privateTemp(e.WorkDir); er != nil {
			return er
		}
		if contained(e.Root, e.WorkDir) || contained(e.WorkDir, e.Root) {
			return errors.New("fresh work outside fixture required")
		}
		return nil
	}
	if !ProductionAllowed() {
		return ErrProductionLocked
	}
	if _, ok := e.permit.ReceiptIdentity(); !ok || e.WorkDir != LiveMigrationWorkDir || os.Geteuid() != 0 {
		return ErrProductionLocked
	}
	return nil
}
func (e FreshInstallEngine) lock(ctx context.Context) (func(), error) {
	if er := e.authority(); er != nil {
		return nil, er
	}
	if e.Root == "/" {
		l, er := AcquireInstallerLock(ctx, "/", e.permit)
		if er != nil {
			return nil, er
		}
		if er = os.Mkdir(e.WorkDir, 0700); er != nil && !errors.Is(er, os.ErrExist) {
			l.Close()
			return nil, er
		}
		fi, er := os.Lstat(e.WorkDir)
		if er != nil || !fi.IsDir() || fi.Mode().Perm() != 0700 {
			l.Close()
			return nil, errors.New("private fresh work directory invalid")
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			l.Close()
			return nil, errors.New("fresh work ownership invalid")
		}
		return func() { l.Close() }, nil
	}
	return acquire(filepath.Join(e.WorkDir, "fresh.lock"))
}
func (e FreshInstallEngine) save(j freshReceipt) error {
	b, er := json.Marshal(j)
	if er != nil {
		return er
	}
	return write(e.marker(), b, 0600)
}
func (e FreshInstallEngine) load() (freshReceipt, error) {
	var j freshReceipt
	b, m, er := read(e.marker(), 2<<20)
	if er != nil {
		return j, er
	}
	if m != 0600 || json.Unmarshal(b, &j) != nil || j.Kind != "fresh" || !validReleasePhase(j.Phase) || !hashValid(j.ReleaseID) || !hashValid(j.BinaryHash) || !versionPattern.MatchString(j.Target) {
		return j, errors.New("invalid fresh journal")
	}
	canonical, e2 := json.Marshal(j)
	if e2 != nil || !bytes.Equal(b, canonical) {
		return j, errors.New("fresh receipt is not canonical")
	}
	if len(j.Files) > 256 || len(j.Directories) > 256 || len(j.Accounts) > 8 || len(j.Started) > 24 || len(j.Enabled) > 24 {
		return j, errors.New("fresh journal bounds exceeded")
	}
	return j, nil
}
func (e FreshInstallEngine) archive(j freshReceipt) error {
	if j.Phase != "committed" && j.Phase != "rolledback" {
		return errors.New("nonterminal fresh receipt")
	}
	if e.Root != "/" {
		return nil
	}
	path := filepath.Join(e.WorkDir, "fresh-"+j.Phase+".json")
	if _, er := os.Lstat(path); !errors.Is(er, os.ErrNotExist) {
		return errors.New("prior terminal fresh receipt retained")
	}
	if er := os.Rename(e.marker(), path); er != nil {
		return er
	}
	return fsyncDir(e.WorkDir)
}
func (e FreshInstallEngine) hostPath(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || strings.ContainsAny(path, "\x00\r\n") {
		return "", errors.New("invalid planned absolute target")
	}
	// Every existing ancestor must be a real trusted-owner directory. Missing
	// ancestors are allowed for a planned mkdir but are rechecked at publish.
	at := e.Root
	for _, part := range strings.Split(filepath.Dir(strings.TrimPrefix(path, "/")), "/") {
		if part == "." {
			continue
		}
		at = filepath.Join(at, part)
		fi, er := os.Lstat(at)
		if errors.Is(er, os.ErrNotExist) {
			continue
		}
		if er != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
			return "", errors.New("untrusted fresh path ancestor")
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Geteuid()) {
			return "", errors.New("fresh path ancestor ownership invalid")
		}
	}
	return filepath.Join(e.Root, strings.TrimPrefix(path, "/")), nil
}
func freshTemporaryPath(releaseID, target string) string {
	return filepath.Join(filepath.Dir(target), ".onyx-fresh-"+hash([]byte(releaseID + "\x00" + target))[:24])
}
func (e FreshInstallEngine) mkdir(j *freshReceipt, path string, mode uint32, owner, group string, owned bool) error {
	p, er := e.hostPath(path)
	if er != nil {
		return er
	}
	// Missing implicit parents are root-owned and only removed if empty.
	parent := filepath.Dir(path)
	if parent != "/" {
		if _, er = os.Lstat(filepath.Join(e.Root, strings.TrimPrefix(parent, "/"))); errors.Is(er, os.ErrNotExist) {
			if er = e.mkdir(j, parent, 0755, "root", "root", false); er != nil {
				return er
			}
		} else if er != nil {
			return er
		}
	}
	uid, gid, er := e.Runtime.Owner(owner, group)
	if er != nil {
		return er
	}
	if fi, er := os.Lstat(p); er == nil {
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
			return errors.New("unsafe existing fresh directory")
		}
		if owned && (!ok || int(st.Uid) != uid || int(st.Gid) != gid || fi.Mode().Perm() != os.FileMode(mode)) {
			return errors.New("existing owned directory metadata conflicts with fresh plan")
		}
		return nil
	} else if !errors.Is(er, os.ErrNotExist) {
		return er
	}
	j.Directories = append(j.Directories, freshCreated{Path: path, Mode: mode, UID: uid, GID: gid, Owner: owner, Group: group, Owned: owned})
	if er = e.save(*j); er != nil {
		return er
	}
	if er = os.Mkdir(p, 0700); er != nil {
		return er
	}
	if er = os.Chown(p, uid, gid); er != nil {
		return er
	}
	if er = os.Chmod(p, os.FileMode(mode)); er != nil {
		return er
	}
	return fsyncDir(filepath.Dir(p))
}
func (e FreshInstallEngine) put(j *freshReceipt, a freshPayload) error {
	p, er := e.hostPath(a.Target)
	if er != nil {
		return er
	}
	if _, er = os.Lstat(p); !errors.Is(er, os.ErrNotExist) {
		return errors.New("fresh file already exists")
	}
	parent := filepath.Dir(a.Target)
	if parent != "/" {
		if _, er = os.Lstat(filepath.Join(e.Root, strings.TrimPrefix(parent, "/"))); errors.Is(er, os.ErrNotExist) {
			if er = e.mkdir(j, parent, 0755, "root", "root", false); er != nil {
				return er
			}
		} else if er != nil {
			return er
		}
	}
	uid, gid, er := e.Runtime.Owner(a.Owner, a.Group)
	if er != nil {
		return er
	}
	tempRel := freshTemporaryPath(j.ReleaseID, a.Target)
	tempPath, er := e.hostPath(tempRel)
	if er != nil {
		return er
	}
	if _, er = os.Lstat(tempPath); !errors.Is(er, os.ErrNotExist) {
		return errors.New("fresh private temp collision")
	}
	j.Files = append(j.Files, freshCreated{Path: a.Target, Hash: a.Digest, Mode: a.Mode, UID: uid, GID: gid, Owner: a.Owner, Group: a.Group, TempPath: tempRel})
	if er = e.save(*j); er != nil {
		return er
	}
	in, er := os.Open(a.Staged)
	if er != nil {
		return er
	}
	defer in.Close()
	fd, er := unix.Open(tempPath, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if er != nil {
		return er
	}
	tmp := os.NewFile(uintptr(fd), tempPath)
	n, er := io.Copy(tmp, io.LimitReader(in, a.Size+1))
	if er == nil && n != a.Size {
		er = errors.New("fresh staged file length changed")
	}
	if er == nil {
		er = tmp.Chown(uid, gid)
	}
	if er == nil {
		er = tmp.Chmod(os.FileMode(a.Mode))
	}
	if er == nil {
		er = tmp.Sync()
	}
	c := tmp.Close()
	if er == nil {
		er = c
	}
	if er != nil {
		return er
	}
	b, _, er := read(tempPath, maxFreshMember)
	if er != nil || hash(b) != a.Digest {
		return errors.New("fresh staged artifact digest changed")
	}
	// Atomic no-replace publish; no temporary hardlink window after crash.
	if er = unix.Renameat2(unix.AT_FDCWD, tempPath, unix.AT_FDCWD, p, unix.RENAME_NOREPLACE); er != nil {
		return er
	}
	return fsyncDir(filepath.Dir(p))
}
func (e FreshInstallEngine) stageBytes(stage string, a BootstrapArtifact) (freshPayload, error) {
	var p freshPayload
	f, er := os.CreateTemp(stage, "artifact-")
	if er != nil {
		return p, er
	}
	path := f.Name()
	f.Close()
	if er = write(path, a.Content, 0600); er != nil {
		return p, er
	}
	return freshPayload{Target: a.Path, Staged: path, Digest: hash(a.Content), Size: int64(len(a.Content)), Owner: a.Owner, Group: a.Group, Mode: a.Mode}, nil
}

type freshImportController struct{ digest string }

func (c freshImportController) Validate(_ context.Context, dir string, services []string) error {
	if !qualifiedUpdateServices(services) {
		return errors.New("fresh release service label unapproved")
	}
	b, mode, e := read(filepath.Join(dir, "bin/onyx-panel"), maxBinary)
	if e != nil || mode != 0755 || hash(b) != c.digest {
		return errors.New("fresh panel artifact mismatch")
	}
	return nil
}
func (freshImportController) Activate(context.Context, string, []string) error { return nil }
func (freshImportController) Health(context.Context, string, []string) error   { return nil }
func (freshImportController) Deactivate(context.Context, []string) error       { return nil }
func (e FreshInstallEngine) release(p freshPrepared) update.Engine {
	return update.Engine{Root: filepath.Join(e.Root, "opt/onyx-next"), PublicKey: p.planKey(), Fetcher: p.source, Controller: freshImportController{p.digest}}
}
func (p freshPrepared) planKey() ed25519.PublicKey {
	a, ok := p.plan.Artifact(ReleasePublicKeyPath)
	if !ok {
		return nil
	}
	return ed25519.PublicKey(a.Content)
}
func (e FreshInstallEngine) prepare(ctx context.Context, req FreshInstallRequest, stage string) (freshPrepared, error) {
	var p freshPrepared
	plan, er := RenderBootstrap(req.Input)
	if er != nil {
		return p, er
	}
	m, id, er := req.Release.Verify(req.Input.ReleasePublicKey)
	if er != nil {
		return p, er
	}
	panel, er := qualifiedUpdateManifest(m)
	if er != nil {
		return p, er
	}
	if e.Root == "/" {
		if !e.permit.Allows(m.Version, panel.SHA256) {
			return p, errors.New("fresh permit does not bind panel")
		}
		if er = candidateReceipt(req.Qualification, req.Input.QualificationPublicKey, SourceFresh, m.Version, panel.SHA256); er != nil {
			return p, er
		}
	} else {
		return p, errors.New("public fresh preparation is production-only; use isolated synthetic fixture tests")
	}
	verified, er := VerifyBootstrapBundle(ctx, req.Source.Directory, req.Release, req.Input.ReleasePublicKey, req.Input.TUICCoreSHA256, req.Input.XrayCoreSHA256)
	if er != nil || len(verified.Missing) != 0 {
		return p, errors.New("complete signed fresh offline bundle required")
	}
	if er = verifyOfflineWebRelayQualification(req.Source.Directory, req.Input.QualificationPublicKey, id, SourceFresh, m.Version, verified.WebRelaySHA256, verified.WebRelayToolchain, WebRelayInstallNative); er != nil {
		return p, er
	}
	if er = verifyOfflineExternalAssetsQualification(req.Source.Directory, req.Input.QualificationPublicKey, id, m); er != nil {
		return p, er
	}
	if er = verifyOfflineDashboardFontQualification(req.Source.Directory, req.Input.QualificationPublicKey, id, SourceFresh, m.Version); er != nil {
		return p, er
	}
	payloads, er := stageFreshAssets(ctx, stage, plan, m, req.Source)
	if er != nil {
		return p, er
	}
	if r, ok := e.Runtime.(*liveFreshRuntime); ok {
		for _, a := range payloads {
			r.expected[a.Target] = a.Digest
		}
	}
	p = freshPrepared{plan: plan, manifest: m, id: id, digest: panel.SHA256, signed: req.Release, source: req.Source, qualification: req.Qualification, payloads: payloads, verified: true}
	return p, nil
}
func (e FreshInstallEngine) preflight(ctx context.Context, p freshPrepared) error {
	if !p.verified {
		return errors.New("fresh staged assets not verified")
	}
	if er := e.Runtime.Preflight(ctx, p.plan); er != nil {
		return er
	}
	// Never overwrite an existing panel, core, secret, native unit, or public
	// asset. Existing shared parent directories are checked by mkdir.
	paths := []string{"/opt/onyx-next/current", "/etc/onyx-panel/version", "/etc/onyx-panel-xray/tls/domain.crt", "/etc/onyx-panel-xray/tls/domain.key", QualificationArchive}
	for _, a := range p.plan.Artifacts {
		paths = append(paths, a.Path)
	}
	for _, a := range p.payloads {
		paths = append(paths, a.Target)
	}
	for _, path := range paths {
		v, er := e.hostPath(path)
		if er != nil {
			return er
		}
		if _, er = os.Lstat(v); !errors.Is(er, os.ErrNotExist) {
			return errors.New("existing state conflicts with fresh installation")
		}
	}
	return nil
}
func (e FreshInstallEngine) Apply(ctx context.Context, req FreshInstallRequest) (FreshInstallReport, error) {
	p := FreshInstallReport{Fixture: e.Root != "/"}
	unlock, er := e.lock(ctx)
	if er != nil {
		return p, er
	}
	defer unlock()
	if _, er = os.Lstat(e.marker()); !errors.Is(er, os.ErrNotExist) {
		return p, errors.New("fresh/migration journal already exists")
	}
	stage, er := os.MkdirTemp(e.WorkDir, "fresh-stage-")
	if er != nil {
		return p, er
	}
	defer os.RemoveAll(stage)
	prepared, er := e.prepare(ctx, req, stage)
	if er != nil {
		return p, er
	}
	return e.applyPrepared(ctx, req.Qualification, prepared, stage)
}
func freshBaseServices() []string {
	return []string{"tproxy-firewall.service", "onyx-panel-firewall.service", "mtproxy.service", "tproxy-server.service", "caddy.service", "onyx-panel-xray.service"}
}
func freshTimers() []string {
	return []string{NativeSystemJobTimerName, NativeRestoreJobTimerName, "onyx-panel-sync-tls.timer", "refresh-mtproxy-config.timer"}
}
func freshUnitAllowed(s string) bool {
	for _, u := range append(append(freshBaseServices(), freshTimers()...), "onyx-panel.service") {
		if s == u {
			return true
		}
	}
	return false
}
func (e FreshInstallEngine) applyPrepared(ctx context.Context, qualification SignedManifest, p freshPrepared, stage string) (FreshInstallReport, error) {
	report := FreshInstallReport{ReleaseID: p.id, Version: p.manifest.Version, Fixture: e.Root != "/", AssetsVerified: p.verified}
	if er := e.preflight(ctx, p); er != nil {
		return report, er
	}
	j := freshReceipt{Kind: "fresh", Phase: "prepared", ReleaseID: p.id, Target: p.manifest.Version, BinaryHash: p.digest}
	if er := e.save(j); er != nil {
		return report, er
	}
	fail := func(er error) (FreshInstallReport, error) {
		if rb := e.rollbackFresh(p, j); rb != nil {
			return report, fmt.Errorf("fresh install failed; recovery pending: %w", rb)
		}
		report.RolledBack = true
		return report, er
	}
	for _, a := range p.plan.Accounts {
		old, er := e.Runtime.InspectAccount(ctx, a)
		if er != nil {
			return fail(er)
		}
		j.Accounts = append(j.Accounts, freshAccountReceipt{a, old})
		if er = e.save(j); er != nil {
			return fail(er)
		}
		if er = e.Runtime.EnsureAccount(ctx, a, old); er != nil {
			return fail(er)
		}
		if !old.UserExists {
			report.CreatedAccounts++
		}
	}
	dirs := append([]BootstrapDirectory{}, p.plan.Directories...)
	sort.Slice(dirs, func(i, k int) bool { return len(dirs[i].Path) < len(dirs[k].Path) })
	for _, d := range dirs {
		if er := e.mkdir(&j, d.Path, d.Mode, d.Owner, d.Group, true); er != nil {
			return fail(er)
		}
	}
	for _, a := range p.plan.Artifacts {
		pay, er := e.stageBytes(stage, a)
		if er != nil {
			return fail(er)
		}
		if er = e.put(&j, pay); er != nil {
			return fail(er)
		}
	}
	for _, a := range p.payloads {
		if er := e.put(&j, a); er != nil {
			return fail(er)
		}
	}
	report.CreatedFiles = len(j.Files)
	report.StateStaged = true
	if e.Root == "/" {
		j.QualificationAttempted = true
		j.QualificationHash = hash(qualification.Manifest)
		j.QualificationSigHash = hash(qualification.Signature)
		if er := e.save(j); er != nil {
			return fail(er)
		}
		key, _ := p.plan.Artifact(QualificationKeyPath)
		if er := publishQualification(qualification, ed25519.PublicKey(key.Content), SourceFresh, p.manifest.Version, p.digest); er != nil {
			return fail(er)
		}
	}
	j.ReleaseAttempted = true
	j.Phase = "switching"
	if er := e.save(j); er != nil {
		return fail(er)
	}
	if _, er := e.release(p).Apply(ctx, p.signed); er != nil {
		return fail(er)
	}
	// Under the switching marker, native helpers can prove identity but no
	// panel user traffic/worker mutation is permitted.
	if er := e.Runtime.Validate(ctx, p.plan); er != nil {
		return fail(er)
	}
	if er := e.Runtime.ReloadUnits(ctx); er != nil {
		return fail(er)
	}
	start := func(u string) error {
		if !freshUnitAllowed(u) {
			return errors.New("fresh unit not allowlisted")
		}
		j.Started = append(j.Started, u)
		if er := e.save(j); er != nil {
			return er
		}
		return e.Runtime.Start(ctx, u)
	}
	enable := func(u string) error {
		if !freshUnitAllowed(u) {
			return errors.New("fresh unit not allowlisted")
		}
		j.Enabled = append(j.Enabled, u)
		if er := e.save(j); er != nil {
			return er
		}
		return e.Runtime.Enable(ctx, u)
	}
	for _, u := range freshBaseServices() {
		if er := start(u); er != nil {
			return fail(er)
		}
	}
	// ACME and public HTTPS actual readiness are external to offline package
	// validation. No self-signed placeholder is accepted by production adapter.
	cert, key, er := e.Runtime.TLS(ctx, extractFreshDomain(p.plan))
	if er != nil {
		return fail(er)
	}
	for _, a := range []BootstrapArtifact{{Path: "/etc/onyx-panel-xray/tls/domain.crt", Mode: 0640, Owner: "root", Group: "xray", Content: cert}, {Path: "/etc/onyx-panel-xray/tls/domain.key", Mode: 0640, Owner: "root", Group: "xray", Sensitive: true, Content: key}} {
		pay, er := e.stageBytes(stage, a)
		if er != nil {
			return fail(er)
		}
		if er = e.put(&j, pay); er != nil {
			return fail(er)
		}
	}
	if er = start("onyx-panel.service"); er != nil {
		return fail(er)
	}
	if er = e.Runtime.Health(ctx, "candidate", extractFreshDomain(p.plan), j.Target, j.BinaryHash); er != nil {
		return fail(er)
	}
	report.CandidateHealth = true
	for _, u := range append(append(freshBaseServices(), "onyx-panel.service"), freshTimers()...) {
		if er = enable(u); er != nil {
			return fail(er)
		}
	}
	for _, u := range freshTimers() {
		if er = start(u); er != nil {
			return fail(er)
		}
	}
	j.Phase = "finalizing"
	if er = e.save(j); er != nil {
		return fail(er)
	}
	if er = e.Runtime.Health(ctx, "final", extractFreshDomain(p.plan), j.Target, j.BinaryHash); er != nil {
		return fail(er)
	}
	report.RuntimeHealth = true
	version, er := e.stageBytes(stage, BootstrapArtifact{Path: "/etc/onyx-panel/version", Mode: 0644, Owner: "root", Group: "root", Content: []byte(j.Target + "\n")})
	if er != nil {
		return fail(er)
	}
	if er = e.put(&j, version); er != nil {
		return fail(er)
	}
	j.Phase = "committed"
	if er = e.save(j); er != nil {
		return fail(er)
	}
	if er = e.archive(j); er != nil {
		return report, er
	}
	report.Committed = true
	report.CreatedFiles = len(j.Files)
	report.StartedServices = len(j.Started)
	return report, nil
}
func extractFreshDomain(p BootstrapPlan) string {
	a, _ := p.Artifact("/etc/systemd/system/onyx-panel.service")
	for _, line := range strings.Split(string(a.Content), "\n") {
		if value, ok := strings.CutPrefix(line, "Environment=ONYX_DOMAIN="); ok {
			return value
		}
	}
	return ""
}
func (e FreshInstallEngine) rollbackFresh(p freshPrepared, j freshReceipt) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	j.Phase = "rollback"
	if er := e.save(j); er != nil {
		return er
	}
	for i := len(j.Started) - 1; i >= 0; i-- {
		u := j.Started[i]
		if !freshUnitAllowed(u) {
			return errors.New("fresh rollback unit invalid")
		}
		if er := e.Runtime.Stop(ctx, u); er != nil {
			return er
		}
	}
	for i := len(j.Enabled) - 1; i >= 0; i-- {
		u := j.Enabled[i]
		if !freshUnitAllowed(u) {
			return errors.New("fresh rollback unit invalid")
		}
		if er := e.Runtime.Disable(ctx, u); er != nil {
			return er
		}
	}
	if len(j.Started) > 0 {
		if er := e.Runtime.RollbackFirewall(ctx); er != nil {
			return er
		}
	}
	if j.ReleaseAttempted {
		eng := e.release(p)
		if er := eng.Recover(ctx); er != nil {
			return er
		}
		root := filepath.Join(e.Root, "opt/onyx-next")
		cur := filepath.Join(root, "current")
		if target, er := os.Readlink(cur); er == nil {
			if target != "releases/"+j.ReleaseID {
				return errors.New("fresh release pointer unexpectedly changed")
			}
			if _, er = eng.Plan(ctx, p.signed); er != nil {
				return er
			}
			if er = os.Remove(cur); er != nil {
				return er
			}
			if er = fsyncDir(root); er != nil {
				return er
			}
		} else if !errors.Is(er, os.ErrNotExist) {
			return er
		}
		// Immutable release is retained/quarantined inside created root instead of
		// unverified recursive deletion. Root itself is handled below.
	}
	if j.QualificationAttempted {
		archive, er := e.hostPath(QualificationArchive)
		if er != nil {
			return er
		}
		if fi, er := os.Lstat(archive); er == nil {
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok || !fi.IsDir() || int(st.Uid) != os.Geteuid() || fi.Mode().Perm() != 0700 {
				return errors.New("unexpected fresh qualification archive")
			}
			id := qualificationID(j.Target, j.BinaryHash)
			if scoped, er := os.Lstat(filepath.Join(archive, id)); er == nil {
				st, ok := scoped.Sys().(*syscall.Stat_t)
				if !ok || !scoped.IsDir() || int(st.Uid) != os.Geteuid() || scoped.Mode().Perm() != 0700 {
					return errors.New("unsafe scoped fresh qualification directory")
				}
				for _, v := range []struct{ name, digest string }{{qualificationSidecarJSON, j.QualificationHash}, {qualificationSidecarSig, j.QualificationSigHash}} {
					b, _, er := read(filepath.Join(archive, id, v.name), 64<<10)
					if er != nil || hash(b) != v.digest {
						return errors.New("fresh scoped qualification differs")
					}
				}
			} else if !errors.Is(er, os.ErrNotExist) {
				return er
			}
			// Archive was absent before the transaction. Preserve any interrupted
			// private qualification temp directories in same-parent quarantine.
			q, er := os.MkdirTemp(filepath.Dir(archive), ".onyx-fresh-qualification-")
			if er != nil {
				return er
			}
			if er = os.Rename(archive, filepath.Join(q, "state")); er != nil {
				return er
			}
			if er = fsyncDir(q); er != nil {
				return er
			}
			if er = fsyncDir(filepath.Dir(archive)); er != nil {
				return er
			}
		} else if !errors.Is(er, os.ErrNotExist) {
			return er
		}
	}
	for i := len(j.Files) - 1; i >= 0; i-- {
		a := j.Files[i]
		if a.TempPath != freshTemporaryPath(j.ReleaseID, a.Path) {
			return errors.New("fresh temp receipt differs")
		}
		temp, er := e.hostPath(a.TempPath)
		if er != nil {
			return er
		}
		if fi, er := os.Lstat(temp); er == nil {
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok || !fi.Mode().IsRegular() || st.Nlink != 1 || (int(st.Uid) != os.Geteuid() && int(st.Uid) != a.UID) || fi.Mode().Perm()&0022 != 0 {
				return errors.New("unexpected fresh temp file")
			}
			if er = os.Remove(temp); er != nil {
				return er
			}
			if er = fsyncDir(filepath.Dir(temp)); er != nil {
				return er
			}
		} else if !errors.Is(er, os.ErrNotExist) {
			return er
		}
		path, er := e.hostPath(a.Path)
		if er != nil {
			return er
		}
		b, mode, er := read(path, maxFreshMember)
		if errors.Is(er, os.ErrNotExist) {
			continue
		}
		if er != nil || hash(b) != a.Hash || uint32(mode) != a.Mode {
			return errors.New("unexpected fresh file edit conflicts with rollback")
		}
		if fi, er := os.Lstat(path); er != nil {
			return er
		} else if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != a.UID || int(st.Gid) != a.GID {
			return errors.New("fresh artifact owner changed during rollback")
		}
		if er = os.Remove(path); er != nil {
			return er
		}
		if er = fsyncDir(filepath.Dir(path)); er != nil {
			return er
		}
	}
	for i := len(j.Directories) - 1; i >= 0; i-- {
		a := j.Directories[i]
		path, er := e.hostPath(a.Path)
		if er != nil {
			return er
		}
		fi, er := os.Lstat(path)
		if errors.Is(er, os.ErrNotExist) {
			continue
		}
		if er != nil || !fi.IsDir() {
			return errors.New("unexpected fresh directory type")
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || int(st.Uid) != a.UID || int(st.Gid) != a.GID || uint32(fi.Mode().Perm()) != a.Mode {
			// A crash immediately after mkdir, before chown/chmod, can leave only
			// the exact private creating-process metadata and an empty directory.
			children, ce := os.ReadDir(path)
			if !ok || ce != nil || len(children) != 0 || int(st.Uid) != os.Geteuid() || fi.Mode().Perm() != 0700 {
				return errors.New("fresh directory ownership changed during rollback")
			}
		}
		if er = os.Remove(path); er == nil {
			if er = fsyncDir(filepath.Dir(path)); er != nil {
				return er
			}
			continue
		}
		// Preserve any service-created data within wholly new owned directory;
		// never delete unrelated bytes from shared system parent directories.
		if !a.Owned {
			continue
		}
		quarantine, er := os.MkdirTemp(filepath.Dir(path), ".onyx-fresh-failed-")
		if er != nil {
			return er
		}
		if er = os.Rename(path, filepath.Join(quarantine, "state")); er != nil {
			return er
		}
		if er = fsyncDir(quarantine); er != nil {
			return er
		}
		if er = fsyncDir(filepath.Dir(path)); er != nil {
			return er
		}
	}
	if len(j.Files) > 0 || len(j.Started) > 0 {
		if er := e.Runtime.ReloadUnits(ctx); er != nil {
			return er
		}
	}
	for i := len(j.Accounts) - 1; i >= 0; i-- {
		a := j.Accounts[i]
		if er := e.Runtime.UndoAccount(ctx, a.Account, a.Previous); er != nil {
			return er
		}
	}
	j.Phase = "rolledback"
	if er := e.save(j); er != nil {
		return er
	}
	return e.archive(j)
}

// Recovery is a separate explicit command and requires the original signed
// offline package. It does not retry failed installations automatically.
func (e FreshInstallEngine) Recover(ctx context.Context, req FreshInstallRequest) error {
	unlock, er := e.lock(ctx)
	if er != nil {
		return er
	}
	defer unlock()
	j, er := e.load()
	if errors.Is(er, os.ErrNotExist) {
		return nil
	}
	if er != nil {
		return er
	}
	stage, er := os.MkdirTemp(e.WorkDir, "fresh-recovery-")
	if er != nil {
		return er
	}
	defer os.RemoveAll(stage)
	p, er := e.prepare(ctx, req, stage)
	if er != nil {
		return er
	}
	if er = validateFreshJournal(p, j); er != nil {
		return er
	}
	if j.Phase == "committed" {
		plan, er := e.release(p).Plan(ctx, p.signed)
		if er != nil || !plan.NoOp {
			return errors.New("committed fresh release not confirmed")
		}
		return e.archive(j)
	}
	if j.Phase == "rolledback" {
		return e.archive(j)
	}
	return e.rollbackFresh(p, j)
}
func validateFreshJournal(p freshPrepared, j freshReceipt) error {
	if j.QualificationAttempted && (j.QualificationHash != hash(p.qualification.Manifest) || j.QualificationSigHash != hash(p.qualification.Signature)) {
		return errors.New("fresh qualification receipt mismatch")
	}
	if j.ReleaseID != p.id || j.Target != p.manifest.Version || j.BinaryHash != p.digest {
		return errors.New("fresh recovery release identity mismatch")
	}
	targets := map[string]freshPayload{}
	for _, a := range p.plan.Artifacts {
		targets[a.Path] = freshPayload{Target: a.Path, Digest: hash(a.Content), Mode: a.Mode, Owner: a.Owner, Group: a.Group}
	}
	for _, a := range p.payloads {
		targets[a.Target] = a
	}
	targets["/etc/onyx-panel/version"] = freshPayload{Digest: hash([]byte(j.Target + "\n")), Mode: 0644, Owner: "root", Group: "root"}
	for _, a := range []string{"/etc/onyx-panel-xray/tls/domain.crt", "/etc/onyx-panel-xray/tls/domain.key"} {
		targets[a] = freshPayload{Mode: 0640, Owner: "root", Group: "xray"}
	}
	dirs := map[string]bool{}
	ownedDirs := map[string]BootstrapDirectory{}
	addParents := func(path string) {
		for parent := filepath.Dir(path); parent != "/"; parent = filepath.Dir(parent) {
			if dirs[parent] {
				break
			}
			dirs[parent] = true
		}
	}
	for _, d := range p.plan.Directories {
		dirs[d.Path] = true
		ownedDirs[d.Path] = d
		addParents(d.Path)
	}
	for path := range targets {
		addParents(path)
	}
	seen := map[string]bool{}
	for _, f := range j.Files {
		want, ok := targets[f.Path]
		if !ok || seen[f.Path] || !hashValid(f.Hash) || f.Mode != want.Mode || f.Owner != want.Owner || f.Group != want.Group || f.TempPath != freshTemporaryPath(j.ReleaseID, f.Path) || want.Digest != "" && want.Digest != f.Hash || f.UID < 0 || f.GID < 0 {
			return errors.New("fresh recovery file outside signed plan")
		}
		seen[f.Path] = true
	}
	seen = map[string]bool{}
	for _, d := range j.Directories {
		planned, owned := ownedDirs[d.Path]
		if !dirs[d.Path] || seen[d.Path] || d.Mode > 0777 || d.UID < 0 || d.GID < 0 || d.Owned != owned || (owned && (planned.Mode != d.Mode || planned.Owner != d.Owner || planned.Group != d.Group)) || (!owned && (d.Mode != 0755 || d.Owner != "root" || d.Group != "root")) {
			return errors.New("fresh recovery directory outside plan")
		}
		seen[d.Path] = true
	}
	seen = map[string]bool{}
	for _, a := range j.Accounts {
		known := false
		for _, v := range p.plan.Accounts {
			if a.Account == v {
				known = true
			}
		}
		if !known || seen[a.Account.Name] {
			return errors.New("fresh recovery account outside plan")
		}
		seen[a.Account.Name] = true
	}
	for _, u := range append(append([]string{}, j.Started...), j.Enabled...) {
		if !freshUnitAllowed(u) {
			return errors.New("fresh recovery unit outside plan")
		}
	}
	return nil
}
