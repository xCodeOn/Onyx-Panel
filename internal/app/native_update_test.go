package app

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

type updateFixtureController struct{ calls []string }

func (c *updateFixtureController) Validate(_ context.Context, _ string, _ []string) error {
	c.calls = append(c.calls, "validate")
	return nil
}
func (c *updateFixtureController) Activate(_ context.Context, _ string, _ []string) error {
	c.calls = append(c.calls, "activate")
	return nil
}
func (c *updateFixtureController) Health(_ context.Context, _ string, _ []string) error {
	c.calls = append(c.calls, "health")
	return nil
}
func (c *updateFixtureController) Deactivate(_ context.Context, _ []string) error {
	c.calls = append(c.calls, "deactivate")
	return nil
}

type updateFixtureScheduler struct {
	job                   NativeUpdateJob
	queuePhase, pollPhase string
	durable               bool
	down                  bool
	calls                 int
}

func (s *updateFixtureScheduler) Available(context.Context) error {
	if s.down {
		return errors.New("worker unavailable")
	}
	return nil
}
func (s *updateFixtureScheduler) Queue(_ context.Context, path string, job NativeUpdateJob) (NativeUpdateReceipt, error) {
	var persisted NativeUpdateJob
	if e := store.ReadJSON(path, &persisted); e != nil || persisted.ID != job.ID || persisted.ReleaseID != job.ReleaseID {
		return NativeUpdateReceipt{}, errors.New("job not durable before scheduling")
	}
	s.calls++
	s.job = job
	return NativeUpdateReceipt{ID: job.ID, Phase: s.queuePhase, Durable: s.durable}, nil
}
func (s *updateFixtureScheduler) Poll(_ context.Context, id string) (NativeUpdateReceipt, error) {
	if id != s.job.ID {
		return NativeUpdateReceipt{}, errors.New("unknown job")
	}
	return NativeUpdateReceipt{ID: id, Phase: s.pollPhase, Durable: s.durable}, nil
}

type localPackageFixture struct {
	spec   LocalSignedPackage
	signed update.SignedManifest
}

func makeSignedPackage(t *testing.T, private ed25519.PrivateKey, version string, seq uint64, files map[string]string) localPackageFixture {
	t.Helper()
	dir := t.TempDir()
	artifacts := filepath.Join(dir, "files")
	if e := os.MkdirAll(artifacts, 0700); e != nil {
		t.Fatal(e)
	}
	m := update.Manifest{Format: 1, Version: version, Sequence: seq}
	for path, body := range files {
		file := filepath.Join(artifacts, path)
		if e := os.MkdirAll(filepath.Dir(file), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(file, []byte(body), 0600); e != nil {
			t.Fatal(e)
		}
		sum := sha256.Sum256([]byte(body))
		svc := ""
		if strings.HasPrefix(path, "bin/") {
			svc = "onyx-panel"
		}
		m.Files = append(m.Files, update.Artifact{Path: path, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(body)), Mode: 0644, Service: svc})
	}
	signed, e := update.Sign(m, private)
	if e != nil {
		t.Fatal(e)
	}
	manifest, sig := filepath.Join(dir, "manifest.json"), filepath.Join(dir, "manifest.sig")
	if e = os.WriteFile(manifest, signed.Manifest, 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(sig, signed.Signature, 0600); e != nil {
		t.Fatal(e)
	}
	return localPackageFixture{LocalSignedPackage{ManifestFile: manifest, SignatureFile: sig, ArtifactsDir: artifacts}, signed}
}
func nativeUpdateFixture(t *testing.T) (*NativeUpdateCoordinator, *updateFixtureScheduler, *updateFixtureController, localPackageFixture) {
	t.Helper()
	private := ed25519.NewKeyFromSeed([]byte(strings.Repeat("x", 32)))
	pub := private.Public().(ed25519.PublicKey)
	old := makeSignedPackage(t, private, "3.1.5", 1, map[string]string{"bin/panel": "old", "assets/unchanged.css": "reuse", "old.txt": "remove"})
	next := makeSignedPackage(t, private, "3.2.0", 2, map[string]string{"bin/panel": "new version", "assets/unchanged.css": "reuse"})
	ctl := &updateFixtureController{}
	root := filepath.Join(t.TempDir(), "installation")
	engine := update.Engine{Root: root, PublicKey: pub, Fetcher: update.DirectoryFetcher{Directory: old.spec.ArtifactsDir}, Controller: ctl}
	if _, e := engine.Apply(context.Background(), old.signed); e != nil {
		t.Fatal(e)
	}
	ctl.calls = nil
	state := t.TempDir()
	scheduler := &updateFixtureScheduler{queuePhase: "running", pollPhase: "running", durable: true}
	c := &NativeUpdateCoordinator{Engine: update.Engine{Root: root, PublicKey: pub}, Source: LocalNativeUpdateSource{Packages: []LocalSignedPackage{next.spec}}, Scheduler: scheduler, StatusPath: filepath.Join(state, "native-status.json"), JobPath: filepath.Join(state, "native-job.json"), CurrentVersion: "3.1.5", Clock: func() time.Time { return time.Unix(1700000000, 0) }}
	return c, scheduler, ctl, next
}
func TestNativeSignedUpdatePlanAndExternalJob(t *testing.T) {
	c, s, ctl, next := nativeUpdateFixture(t)
	ctx := context.Background()
	d, e := c.Check(ctx)
	if e != nil || d["current"] != "3.1.5" || d["latest"] != "v3.2.0" || d["available"] != true || d["can_install"] != true {
		t.Fatal(d, e)
	}
	p := store.Object(d["plan"])
	if store.Integer(p["download_bytes"]) != int64(len("new version")) || store.Integer(p["changed_files"]) != 1 || store.Integer(p["reused_files"]) != 1 || store.Integer(p["removed_files"]) != 1 {
		t.Fatal("not changed-only plan", p)
	}
	if s.calls != 0 || len(ctl.calls) != 0 {
		t.Fatal("check invoked updater effects")
	}
	if _, e = c.Start(ctx, "v0.1.0"); e == nil {
		t.Fatal("unlisted version accepted")
	}
	d, e = c.Start(ctx, "v3.2.0")
	if e != nil || d["phase"] != "running" || s.calls != 1 || d["can_install"] != false {
		t.Fatal(d, e)
	}
	current, ok, e := c.Engine.Current()
	if e != nil || !ok || current.Version != "3.1.5" || len(ctl.calls) != 0 {
		t.Fatal("panel applied update in-process")
	}
	if _, e = c.Start(ctx, "v3.2.0"); e == nil || s.calls != 1 {
		t.Fatal("parallel start allowed")
	}
	// Fixture external worker performs actual immutable directory transaction
	// with a fake service controller. No live service or network is touched.
	worker := update.Engine{Root: s.job.EngineRoot, PublicKey: c.Engine.PublicKey, Fetcher: update.DirectoryFetcher{Directory: s.job.Release.ArtifactsDir}, Controller: ctl}
	if _, e = worker.Apply(ctx, next.signed); e != nil {
		t.Fatal(e)
	}
	s.pollPhase = "done"
	d, e = c.Status(ctx)
	if e != nil || d["phase"] != "done" || d["current"] != "3.2.0" || d["available"] != false {
		t.Fatal("terminal receipt", d, e)
	}
	d, e = c.Check(ctx)
	if e != nil || d["available"] != false || d["can_install"] != false || d["current"] != "3.2.0" {
		t.Fatal("same version incorrectly offered", d, e)
	}
}
func TestNativeUpdateRefusesUnsafeOrUnconfirmed(t *testing.T) {
	c, s, _, next := nativeUpdateFixture(t)
	ctx := context.Background()
	c.Scheduler = nil
	d, e := c.Check(ctx)
	if e != nil || d["available"] != true || d["can_install"] != false {
		t.Fatal(d, e)
	}
	if _, e = c.Start(ctx, "3.2.0"); e == nil {
		t.Fatal("nil scheduler accepted")
	}
	c.Scheduler = s
	// Signed availability does not imply the package's changed artifacts exist.
	if e = os.WriteFile(filepath.Join(next.spec.ArtifactsDir, "bin/panel"), []byte("corrupt"), 0600); e != nil {
		t.Fatal(e)
	}
	d, e = c.Check(ctx)
	if e != nil || d["available"] != true || d["can_install"] != false {
		t.Fatal("invalid artifact accepted", d, e)
	}
	if _, e = c.Start(ctx, "3.2.0"); e == nil {
		t.Fatal("invalid artifact scheduled")
	}
	if e = os.WriteFile(filepath.Join(next.spec.ArtifactsDir, "bin/panel"), []byte("new version"), 0600); e != nil {
		t.Fatal(e)
	}
	s.durable = false
	if _, e = c.Start(ctx, "3.2.0"); e == nil {
		t.Fatal("non-durable queue accepted")
	}
	d, e = c.Status(ctx)
	if e != nil || d["phase"] != "queued" || d["can_install"] != false {
		t.Fatal("uncertain queue not retained", d, e)
	}
	if _, e = c.Start(ctx, "3.2.0"); e == nil {
		t.Fatal("uncertain queue duplicated")
	}
}
func TestNativeUpdateRejectsFalseDoneAndBadSignature(t *testing.T) {
	c, s, _, next := nativeUpdateFixture(t)
	ctx := context.Background()
	if _, e := c.Start(ctx, "v3.2.0"); e != nil {
		t.Fatal(e)
	}
	s.pollPhase = "done"
	d, e := c.Status(ctx)
	if e != nil || d["phase"] != "failed" || d["current"] != "3.1.5" {
		t.Fatal("false done accepted", d, e)
	}
	if e = os.WriteFile(next.spec.SignatureFile, make([]byte, 64), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := c.Check(ctx); e == nil {
		t.Fatal("invalid signature accepted")
	}
}
func TestNativeUpdateHTTPStatus(t *testing.T) {
	a, _, _, pw := fixture(t)
	cookie := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	c, s, _, _ := nativeUpdateFixture(t)
	a.cfg.Updates = c
	a.cfg.Lifetime = context.Background()
	w := req(a, "POST", "/panel-test/update-check", url.Values{"csrf": {csrf}}.Encode(), cookie, "", "application/x-www-form-urlencoded")
	assertCode(t, w, 200)
	if payload(t, w)["can_install"] != true {
		t.Fatal("install button not enabled")
	}
	w = req(a, "POST", "/panel-test/update-start", url.Values{"csrf": {csrf}, "target": {"v3.2.0"}}.Encode(), cookie, "", "application/x-www-form-urlencoded")
	assertCode(t, w, 200)
	if payload(t, w)["phase"] != "running" || s.calls != 1 {
		t.Fatal("job not started")
	}
	w = req(a, "GET", "/panel-test/update-status", "", cookie, "", "")
	assertCode(t, w, 200)
	if payload(t, w)["phase"] != "running" {
		t.Fatal("dashboard status not wired")
	}
}

func TestNativeUpdateCatalogIntegrityAndBaselineGate(t *testing.T) {
	c, _, _, next := nativeUpdateFixture(t)
	ctx := context.Background()
	if d, e := c.Check(ctx); e != nil || d["can_install"] != true {
		t.Fatal(d, e)
	}
	target, e := os.Readlink(filepath.Join(c.Engine.Root, "current"))
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(c.Engine.Root, target, "bin/panel"), []byte("damaged"), 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = c.Check(ctx); e == nil {
		t.Fatal("damaged active rollback tree advertised")
	}
	d, e := c.Status(ctx)
	if e != nil || d["can_install"] != false || d["phase"] != "unavailable" {
		t.Fatal("stale verified status", d, e)
	}
	// No in-place installation through updater UI when no signed current tree.
	c.Engine.Root = filepath.Join(t.TempDir(), "absent")
	d, e = c.Check(ctx)
	if e != nil || d["can_install"] != false || d["available"] != false || d["phase"] != "unavailable" {
		t.Fatal("bootstrap allowed via updater", d, e)
	}
	// Conflicting signed releases that expose the same selection version must
	// never rely on arbitrary catalog order to choose a target.
	c2, _, _, _ := nativeUpdateFixture(t)
	private := ed25519.NewKeyFromSeed([]byte(strings.Repeat("x", 32)))
	conflict := makeSignedPackage(t, private, "3.2.0", 3, map[string]string{"bin/panel": "another signed version"})
	c2.Source = LocalNativeUpdateSource{Packages: []LocalSignedPackage{next.spec, conflict.spec}}
	if _, e = c2.Check(ctx); e == nil {
		t.Fatal("ambiguous version accepted")
	}
}

type revalidatingUpdateFixture struct {
	*updateFixtureScheduler
	deny    bool
	calls   int
	jobPath string
}

func (s *revalidatingUpdateFixture) RevalidateJob(_ context.Context, job NativeUpdateJob) error {
	s.calls++
	if _, e := os.Lstat(s.jobPath); !os.IsNotExist(e) {
		return errors.New("job was persisted before acceptance revalidation")
	}
	if s.deny || job.ReleaseID != job.Plan.ReleaseID || job.Plan.From != "3.1.5" {
		return errors.New("acceptance no longer pending")
	}
	return nil
}

func TestNativeUpdateRevalidatesBeforeDurableQueue(t *testing.T) {
	c, s, _, _ := nativeUpdateFixture(t)
	recheck := &revalidatingUpdateFixture{updateFixtureScheduler: s, deny: true, jobPath: c.JobPath}
	c.Scheduler = recheck
	if _, e := c.Start(context.Background(), "v3.2.0"); e == nil || recheck.calls != 1 || s.calls != 0 {
		t.Fatal("stale acceptance allowed", e, recheck.calls, s.calls)
	}
	if _, e := os.Lstat(c.JobPath); !os.IsNotExist(e) {
		t.Fatal("unauthorized durable job created", e)
	}
	recheck.deny = false
	if _, e := c.Start(context.Background(), "v3.2.0"); e != nil || recheck.calls != 2 || s.calls != 1 {
		t.Fatal("valid replacement acceptance refused", e, recheck.calls, s.calls)
	}
}

type operatorRecoveryFixture struct {
	*updateFixtureScheduler
	observes bool
}

func (s *operatorRecoveryFixture) OperatorRecoveryRequired(_ context.Context, job NativeUpdateJob) bool {
	return s.observes && job.ID == s.job.ID
}

func TestOperatorTrialRecoveryWarningBlocksRetryUntilReceipt(t *testing.T) {
	c, s, _, _ := nativeUpdateFixture(t)
	recovery := &operatorRecoveryFixture{updateFixtureScheduler: s, observes: true}
	c.Scheduler = recovery
	ctx := context.Background()
	if _, e := c.Start(ctx, "v3.2.0"); e != nil {
		t.Fatal(e)
	}
	s.durable = false // exact dispatched worker failed before writing receipt
	d, e := c.Status(ctx)
	if e != nil || d["phase"] != "recovery_required" || !activeUpdate(d) || d["can_install"] != false {
		t.Fatal("expected blocked recovery warning", d, e)
	}
	// Reconstructed coordinator still reads the same durable block.
	restarted := *c
	recovery.observes = false
	d, e = restarted.Check(ctx)
	if e != nil || d["phase"] != "recovery_required" || d["can_install"] != false || !activeUpdate(d) {
		t.Fatal("Check unlocked or cleared recovery warning", d, e)
	}
	if _, e = restarted.Start(ctx, "v3.2.0"); e == nil || s.calls != 1 {
		t.Fatal("recovery warning allowed a second update", e, s.calls)
	}
	// A later actual durable worker receipt can still reconcile the job.
	s.durable = true
	s.pollPhase = "failed"
	d, e = restarted.Status(ctx)
	if e != nil || d["phase"] != "failed" || activeUpdate(d) || d["operator_update_recovery_required"] != nil {
		t.Fatal("real receipt did not reconcile warning", d, e)
	}
}

func TestOperatorTrialUnconfirmedDispatchDoesNotClaimUnitFailure(t *testing.T) {
	c, s, _, _ := nativeUpdateFixture(t)
	c.Scheduler = &operatorRecoveryFixture{updateFixtureScheduler: s, observes: true}
	ctx := context.Background()
	if _, e := c.Start(ctx, "v3.2.0"); e != nil {
		t.Fatal(e)
	}
	s.durable = false
	if e := store.UpdateObject(c.StatusPath, func(d store.Document) error {
		d["schedule_confirmed"] = false
		d["started"] = c.now().Unix() - 30
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	d, e := c.Status(ctx)
	if e != nil || d["phase"] != "running" || d["operator_update_recovery_required"] != nil {
		t.Fatal("unconfirmed own dispatch inferred failure from prior status", d, e)
	}
	if _, e = c.Start(ctx, "v3.2.0"); e == nil || s.calls != 1 {
		t.Fatal("unconfirmed job unlocked", e, s.calls)
	}
}
