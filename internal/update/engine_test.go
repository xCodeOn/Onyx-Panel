package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type memoryFetch struct {
	files map[string][]byte
	calls []string
}

func (f *memoryFetch) Open(_ context.Context, a Artifact) (io.ReadCloser, error) {
	f.calls = append(f.calls, a.Path)
	b, ok := f.files[a.Path]
	if !ok {
		return nil, errors.New("missing fixture")
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

type recordController struct {
	validate     [][]string
	active       [][]string
	health       [][]string
	stop         [][]string
	dirs         []string
	failHealth   int
	failActivate int
}

func (c *recordController) Validate(_ context.Context, dir string, s []string) error {
	c.validate = append(c.validate, append([]string{}, s...))
	return nil
}
func (c *recordController) Activate(_ context.Context, dir string, s []string) error {
	c.active = append(c.active, append([]string{}, s...))
	c.dirs = append(c.dirs, dir)
	if c.failActivate > 0 {
		c.failActivate--
		return errors.New("fixture activation error")
	}
	return nil
}
func (c *recordController) Health(_ context.Context, _ string, s []string) error {
	c.health = append(c.health, append([]string{}, s...))
	if c.failHealth > 0 {
		c.failHealth--
		return errors.New("fixture health error")
	}
	return nil
}
func (c *recordController) Deactivate(_ context.Context, s []string) error {
	c.stop = append(c.stop, append([]string{}, s...))
	return nil
}

func artifact(path, body, service string) Artifact {
	h := sha256.Sum256([]byte(body))
	return Artifact{Path: path, SHA256: hex.EncodeToString(h[:]), Size: int64(len(body)), Mode: 0755, Service: service}
}
func fixtureKey() (ed25519.PublicKey, ed25519.PrivateKey) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	return key.Public().(ed25519.PublicKey), key
}
func signed(t *testing.T, key ed25519.PrivateKey, version string, seq uint64, files ...Artifact) SignedManifest {
	t.Helper()
	s, e := Sign(Manifest{Format: 1, Version: version, Sequence: seq, Files: files}, key)
	if e != nil {
		t.Fatal(e)
	}
	return s
}
func makeEngine(t *testing.T) (Engine, *memoryFetch, *recordController, ed25519.PrivateKey) {
	t.Helper()
	pub, key := fixtureKey()
	f := &memoryFetch{files: map[string][]byte{}}
	c := &recordController{}
	return Engine{Root: filepath.Join(t.TempDir(), "installation"), PublicKey: pub, Fetcher: f, Controller: c}, f, c, key
}
func ensureContent(t *testing.T, path, expected string) {
	t.Helper()
	b, e := os.ReadFile(path)
	if e != nil || string(b) != expected {
		t.Fatalf("file %s mismatch (%v)", filepath.Base(path), e)
	}
}

func TestChangedOnlyTransactionalUpdate(t *testing.T) {
	e, f, c, key := makeEngine(t)
	ctx := context.Background()
	f.files["bin/panel"] = []byte("panel-v1")
	f.files["bin/xray"] = []byte("xray-core")
	old := signed(t, key, "3.1.5", 1, artifact("bin/panel", "panel-v1", "onyx-panel"), artifact("bin/xray", "xray-core", "xray"))
	p, err := e.Plan(ctx, old)
	if err != nil || len(p.Download) != 2 || p.DownloadBytes != 17 {
		t.Fatal(p, err)
	}
	if _, err := os.Stat(e.Root); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("plan mutated root", err)
	}
	p, err = e.Apply(ctx, old)
	if err != nil || !reflect.DeepEqual(p.Services, []string{"onyx-panel", "xray"}) {
		t.Fatal(p, err)
	}
	oldID := p.ReleaseID
	ensureContent(t, filepath.Join(e.Root, "current/bin/xray"), "xray-core")
	f.calls = nil
	c.active = nil
	f.files["bin/panel"] = []byte("panel-v2")
	delete(f.files, "bin/xray") // unchanged core not even available remotely
	new := signed(t, key, "3.1.6", 2, artifact("bin/panel", "panel-v2", "onyx-panel"), artifact("bin/xray", "xray-core", "xray"))
	p, err = e.Plan(ctx, new)
	if err != nil || len(p.Reuse) != 1 || len(p.Download) != 1 || p.DownloadBytes != 8 {
		t.Fatal(p, err)
	}
	if len(f.calls) != 0 || len(c.active) != 0 {
		t.Fatal("plan ran side effects")
	}
	p, err = e.Apply(ctx, new)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(f.calls, []string{"bin/panel"}) || !reflect.DeepEqual(c.active, [][]string{{"onyx-panel"}}) {
		t.Fatal(f.calls, c.active)
	}
	ensureContent(t, filepath.Join(e.Root, "current/bin/panel"), "panel-v2")
	ensureContent(t, filepath.Join(e.Root, "current/bin/xray"), "xray-core")
	ensureContent(t, filepath.Join(e.dir(oldID), "bin/panel"), "panel-v1")
	f.calls = nil
	c.active = nil
	p, err = e.Apply(ctx, new)
	if err != nil || !p.NoOp || len(f.calls) > 0 || len(c.active) > 0 {
		t.Fatal(p, err)
	}
	if _, err = e.Apply(ctx, old); err == nil {
		t.Fatal("downgrade accepted")
	}
	m, ok, err := e.Current()
	if err != nil || !ok || m.Version != "3.1.6" {
		t.Fatal(m, ok, err)
	}
}

func TestCorruptDownloadCannotSwitch(t *testing.T) {
	e, f, c, key := makeEngine(t)
	ctx := context.Background()
	f.files["panel"] = []byte("good")
	old := signed(t, key, "1.0.0", 1, artifact("panel", "good", "panel"))
	p, err := e.Apply(ctx, old)
	if err != nil {
		t.Fatal(err)
	}
	c.active = nil
	f.files["panel"] = []byte("BAD!") // exact length, incorrect hash
	new := signed(t, key, "1.0.1", 2, artifact("panel", "next", "panel"))
	if _, err = e.Apply(ctx, new); err == nil || !strings.Contains(err.Error(), "integrity") {
		t.Fatal(err)
	}
	id, err := e.currentID()
	if err != nil || id != p.ReleaseID || len(c.active) > 0 {
		t.Fatal(id, err, c.active)
	}
	ensureContent(t, filepath.Join(e.Root, "current/panel"), "good")
	if _, err := os.Stat(filepath.Join(e.Root, journalName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("journal before validation")
	}
}

func TestHealthFailureRollbackAndRecovery(t *testing.T) {
	e, f, c, key := makeEngine(t)
	ctx := context.Background()
	f.files["panel"] = []byte("v1")
	old := signed(t, key, "1.0.0", 1, artifact("panel", "v1", "panel"))
	p, err := e.Apply(ctx, old)
	if err != nil {
		t.Fatal(err)
	}
	oldID := p.ReleaseID
	c.active = nil
	f.files["panel"] = []byte("v2")
	new := signed(t, key, "1.0.1", 2, artifact("panel", "v2", "panel"))
	c.failHealth = 1
	if _, err = e.Apply(ctx, new); err == nil || !strings.Contains(err.Error(), "previous release restored") {
		t.Fatal(err)
	}
	ensureContent(t, filepath.Join(e.Root, "current/panel"), "v1")
	if !reflect.DeepEqual(c.active, [][]string{{"panel"}, {"panel"}}) || c.dirs[len(c.dirs)-1] != e.dir(oldID) {
		t.Fatal(c.active, c.dirs)
	}
	// Simulate failure during rollback health and ensure durable journal.
	c.failHealth = 2
	if _, err = e.Apply(ctx, new); err == nil || !strings.Contains(err.Error(), "rollback pending") {
		t.Fatal(err)
	}
	if _, ok, err := e.readTransaction(); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, err = e.Plan(ctx, new); err == nil {
		t.Fatal("plan ignored interrupted update")
	}
	if err = e.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := e.readTransaction(); err != nil || ok {
		t.Fatal(ok, err)
	}
	ensureContent(t, filepath.Join(e.Root, "current/panel"), "v1")
}

func TestCrashBetweenSwapAndCommit(t *testing.T) {
	e, f, c, key := makeEngine(t)
	ctx := context.Background()
	f.files["panel"] = []byte("old")
	s1 := signed(t, key, "1.0.0", 1, artifact("panel", "old", "panel"))
	p1, err := e.Apply(ctx, s1)
	if err != nil {
		t.Fatal(err)
	}
	f.files["panel"] = []byte("new")
	s2 := signed(t, key, "1.0.1", 2, artifact("panel", "new", "panel"))
	p2, err := e.Plan(ctx, s2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = e.stage(ctx, p2, s2, p1.ReleaseID); err != nil {
		t.Fatal(err)
	}
	if err = e.storeTransaction(transaction{Previous: p1.ReleaseID, Next: p2.ReleaseID, Services: []string{"panel"}}); err != nil {
		t.Fatal(err)
	}
	if err = e.setCurrent(p2.ReleaseID); err != nil {
		t.Fatal(err)
	}
	c.active = nil
	if err = e.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	ensureContent(t, filepath.Join(e.Root, "current/panel"), "old")
	if !reflect.DeepEqual(c.active, [][]string{{"panel"}}) {
		t.Fatal(c.active)
	}
}

func TestFirstInstallFailureStopsOnlyAffectedServices(t *testing.T) {
	e, f, c, key := makeEngine(t)
	ctx := context.Background()
	f.files["panel"] = []byte("v1")
	c.failHealth = 1
	if _, err := e.Apply(ctx, signed(t, key, "1.0.0", 1, artifact("panel", "v1", "panel"))); err == nil {
		t.Fatal("failed health succeeded")
	}
	if id, err := e.currentID(); err != nil || id != "" {
		t.Fatal(id, err)
	}
	if !reflect.DeepEqual(c.stop, [][]string{{"panel"}}) {
		t.Fatal(c.stop)
	}
}

func TestManifestRejectsInvalidTrustAndPaths(t *testing.T) {
	pub, key := fixtureKey()
	a := artifact("panel", "abc", "panel")
	valid := signed(t, key, "1.0.0", 1, a)
	bad := valid
	bad.Manifest = append(append([]byte{}, bad.Manifest...), byte(' '))
	if _, _, err := bad.Verify(pub); err == nil {
		t.Fatal("modified manifest accepted")
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if _, _, err := valid.Verify(other); err == nil {
		t.Fatal("wrong key accepted")
	}
	for _, p := range []string{"../etc/passwd", "/abs", "a/../../b", "a//b", "a\\b", ".onyx-manifest.json", "a/."} {
		item := a
		item.Path = p
		if _, err := Sign(Manifest{Format: 1, Version: "1.0.0", Sequence: 1, Files: []Artifact{item}}, key); err == nil {
			t.Fatalf("accepted %q", p)
		}
	}
	if _, err := Sign(Manifest{Format: 1, Version: "1.0.0", Sequence: 1, Files: []Artifact{a, artifact("panel/child", "a", "")}}, key); err == nil {
		t.Fatal("file/directory collision accepted")
	}
	for _, raw := range []string{
		`{"format":1,"format":1,"version":"1.0.0","sequence":1,"files":[]}`,
		`{"format":1,"version":"1.0.0","sequence":1,"files":[],"unknown":true}`,
		`{"format":1,"version":"1.0.0","sequence":1,"files":[]} {}`,
	} {
		m := SignedManifest{[]byte(raw), ed25519.Sign(key, []byte(raw))}
		if _, _, err := m.Verify(pub); err == nil {
			t.Fatal("ambiguous JSON accepted")
		}
	}
}
func TestSymlinkArtifactAndLockRejected(t *testing.T) {
	d := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(d, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := (DirectoryFetcher{d}).Open(context.Background(), artifact("link", "secret", "")); err == nil {
		t.Fatal("symlink followed")
	}
	e, _, _, _ := makeEngine(t)
	if err := e.rootCheck(true); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(e.Root, ".onyx-update.lock")); err != nil {
		t.Fatal(err)
	}
	if _, err := e.lock(); err == nil {
		t.Fatal("symlink lock accepted")
	}
	ensureContent(t, outside, "secret")
}

func TestMetadataOnlyNoRestartAndRemovedService(t *testing.T) {
	e, f, c, key := makeEngine(t)
	ctx := context.Background()
	f.files["panel"] = []byte("v1")
	f.files["extra"] = []byte("x")
	a := artifact("panel", "v1", "panel")
	b := artifact("extra", "x", "extra")
	if _, err := e.Apply(ctx, signed(t, key, "1.0.0", 1, a, b)); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	c.active = nil
	if p, err := e.Apply(ctx, signed(t, key, "1.0.1", 2, a, b)); err != nil || len(p.Services) != 0 || len(f.calls) != 0 || len(c.active) != 0 {
		t.Fatal(p, err, f.calls, c.active)
	}
	p, err := e.Apply(ctx, signed(t, key, "1.0.2", 3, a))
	if err != nil || !reflect.DeepEqual(p.Remove, []string{"extra"}) || !reflect.DeepEqual(c.active, [][]string{{"extra"}}) {
		t.Fatal(p, err, c.active)
	}
	if _, err := os.Stat(filepath.Join(e.Root, "current/extra")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestStrictJSONBounds(t *testing.T) {
	var v map[string]any
	if err := decodeStrict([]byte(`{"Version":"1","version":"2"}`), &v); err == nil {
		t.Fatal("case-insensitive duplicate accepted")
	}
	if err := decodeStrict([]byte(strings.Repeat("[", 70)+strings.Repeat("]", 70)), &v); err == nil {
		t.Fatal("deep nesting accepted")
	}
}

func TestPrepareStagesWithoutPointerOrActivation(t *testing.T) {
	e, f, c, key := makeEngine(t)
	ctx := context.Background()
	f.files["bin/panel"] = []byte("candidate")
	s := signed(t, key, "4.0.0", 1, artifact("bin/panel", "candidate", "onyx-panel"))
	p, err := e.Prepare(ctx, s)
	if err != nil || len(c.validate) != 1 || len(c.active) != 0 || len(c.health) != 0 || len(c.stop) != 0 {
		t.Fatal(p, err, c)
	}
	if _, err = os.Lstat(filepath.Join(e.Root, "current")); !os.IsNotExist(err) {
		t.Fatal("Prepare selected a release")
	}
	ensureContent(t, filepath.Join(e.Root, "releases", p.ReleaseID, "bin/panel"), "candidate")
	f.calls = nil
	delete(f.files, "bin/panel")
	if _, err = e.Apply(ctx, s); err != nil || len(f.calls) != 0 || len(c.active) != 1 {
		t.Fatal("Apply did not reuse prepared release", err)
	}
}

// A qualified controller must quiesce before swapping, separately validate
// final readiness, and repeat both stages after rollback when readiness fails.
type gatedController struct {
	root      string
	log       []string
	failFinal bool
	t         *testing.T
}

func (g *gatedController) phase(want string) {
	g.t.Helper()
	b, e := os.ReadFile(filepath.Join(g.root, journalName))
	if e != nil {
		g.t.Fatal(e)
	}
	var tx transaction
	if e = json.Unmarshal(b, &tx); e != nil || tx.Phase != want {
		g.t.Fatalf("phase %s, expected %s (%v)", tx.Phase, want, e)
	}
}
func (g *gatedController) Validate(context.Context, string, []string) error {
	g.log = append(g.log, "validate")
	return nil
}
func (g *gatedController) Quiesce(_ context.Context, dir string, _ []string) error {
	active, e := os.Readlink(filepath.Join(g.root, "current"))
	if e != nil || filepath.Base(active) != filepath.Base(dir) {
		g.t.Fatal("pointer changed before quiescence", active, dir, e)
	}
	g.log = append(g.log, "quiesce")
	return nil
}
func (g *gatedController) Activate(context.Context, string, []string) error {
	g.log = append(g.log, "activate")
	return nil
}
func (g *gatedController) Health(context.Context, string, []string) error {
	g.log = append(g.log, "candidate-health")
	return nil
}
func (g *gatedController) FinalHealth(context.Context, string, []string) error {
	g.log = append(g.log, "final-health")
	if g.failFinal {
		g.phase("finalizing")
		g.failFinal = false
		return errors.New("injected final health")
	}
	g.phase("rollback-finalizing")
	return nil
}
func (g *gatedController) Deactivate(context.Context, []string) error {
	return errors.New("unexpected deactivate")
}
func TestQualifiedControllerFinalReadinessRollback(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	pub, key := fixtureKey()
	a := signed(t, key, "4.0.0", 1, artifact("bin/panel", "old", "panel"))
	b := signed(t, key, "4.0.1", 2, artifact("bin/panel", "new", "panel"))
	engine := Engine{Root: root, PublicKey: pub, Controller: &recordController{}, Fetcher: &memoryFetch{files: map[string][]byte{"bin/panel": []byte("old")}}}
	if _, e := engine.Apply(ctx, a); e != nil {
		t.Fatal(e)
	}
	ctl := &gatedController{root: root, t: t, failFinal: true}
	engine.Controller = ctl
	engine.Fetcher = &memoryFetch{files: map[string][]byte{"bin/panel": []byte("new")}}
	if _, e := engine.Apply(ctx, b); e == nil {
		t.Fatal("final health failure committed")
	}
	ensureContent(t, filepath.Join(root, "current/bin/panel"), "old")
	if _, e := os.Lstat(filepath.Join(root, journalName)); !os.IsNotExist(e) {
		t.Fatal("rollback journal not cleared", e)
	}
	want := "validate,quiesce,activate,candidate-health,final-health,quiesce,activate,candidate-health,final-health"
	if strings.Join(ctl.log, ",") != want {
		t.Fatal(ctl.log)
	}
}

func TestNativePanelIdentityChangeRestartsReusedBinary(t *testing.T) {
	e, f, c, key := makeEngine(t)
	ctx := context.Background()
	panel := artifact("bin/onyx-panel", "same-native-panel", "onyx-panel")
	core := artifact("bin/xray", "same-core", "xray")
	f.files[panel.Path] = []byte("same-native-panel")
	f.files[core.Path] = []byte("same-core")
	first := signed(t, key, "4.0.1", 1, panel, core)
	if _, err := e.Apply(ctx, first); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	c.active = nil
	second := signed(t, key, "4.0.2", 2, panel, core)
	p, err := e.Apply(ctx, second)
	if err != nil || len(p.Reuse) != 2 || p.DownloadBytes != 0 || len(f.calls) != 0 || !reflect.DeepEqual(c.active, [][]string{{"onyx-panel"}}) {
		t.Fatalf("metadata update must restart only panel: %+v %v %v %v", p, f.calls, c.active, err)
	}
	c.active = nil
	p, err = e.Apply(ctx, second)
	if err != nil || !p.NoOp || len(c.active) != 0 {
		t.Fatalf("no-op unexpectedly restarts: %+v %v", p, err)
	}
}
