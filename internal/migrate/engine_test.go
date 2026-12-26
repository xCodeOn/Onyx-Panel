package migrate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type mock struct {
	events                        []string
	failPreflight, failNextHealth bool
	failStart                     int
}

func (m *mock) Preflight(_ context.Context, c Candidate) error {
	m.events = append(m.events, "preflight")
	if m.failPreflight {
		return errors.New("private preflight error")
	}
	for _, p := range []string{c.Binary, c.Unit} {
		if _, e := os.Stat(p); e != nil {
			return e
		}
	}
	return nil
}
func (m *mock) StopPanel(context.Context) error { m.events = append(m.events, "stop"); return nil }
func (m *mock) ReloadPanelUnit(context.Context) error {
	m.events = append(m.events, "reload")
	return nil
}
func (m *mock) StartPanel(context.Context) error {
	m.events = append(m.events, "start")
	if m.failStart > 0 {
		m.failStart--
		return errors.New("private start error")
	}
	return nil
}
func (m *mock) Health(_ context.Context, c Candidate) error {
	m.events = append(m.events, "health-"+c.Generation)
	if c.Generation == "next" && m.failNextHealth {
		return errors.New("private health error")
	}
	return nil
}
func setup(t *testing.T) (Engine, *mock, Request, map[string]string) {
	t.Helper()
	root := t.TempDir()
	work := t.TempDir()
	for _, d := range []string{root, work} {
		if err := os.Chmod(d, 0700); err != nil {
			t.Fatal(err)
		}
	}
	old := map[string]string{
		unitRel:                                      "[Unit]\nDescription=Onyx Panel 3.1.5\n[Service]\nWorkingDirectory=/opt/onyx-panel\nExecStart=/usr/bin/python3 /opt/onyx-panel/panel.py\nEnvironment=ONYX_DOMAIN=secret.example\nEnvironment=ONYX_PANEL_PATH=/secret-panel-path\nEnvironment=ONYX_MTPROTO_HOST=secret-mt.example\n[Install]\nWantedBy=multi-user.target\n",
		"etc/onyx-panel/version":                     "3.1.5\n",
		"etc/onyx-panel/primary-secret":              "secret-primary",
		"etc/onyx-panel/users.json":                  `{"users":[{"secret":"client key"}],"subscriptions":[{"key":"subscription key"}]}`,
		"var/lib/onyx-panel/data.json":               `{"admin":{"hash":"private admin hash"},"arbitrary":{"preserve":true}}`,
		"var/lib/onyx-panel/session.key":             "private session key",
		"etc/tproxy-server/profiles.json":            `{"profiles":[{"secret":"private relay key"}]}`,
		"etc/onyx-panel-xray/config.json":            `{"inbounds":[]}`,
		"var/lib/onyx-panel/backups/old.tar.gz":      "private backup",
		"etc/onyx-panel/awg/key":                     "private awg",
		"etc/onyx-panel/openflux/key":                "private openflux",
		"etc/systemd/system/onyx-panel-xray.service": "old core service",
		"etc/systemd/system/tproxy-server.service":   "old relay service",
		"opt/onyx-panel/panel.py":                    "old panel code",
	}
	for p, s := range old {
		f := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(f), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(filepath.Join(root, binaryRel)), 0700); err != nil {
		t.Fatal(err)
	}
	input := filepath.Join(t.TempDir(), "binary")
	binary := []byte("synthetic signed Go binary")
	if err := os.WriteFile(input, binary, 0700); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	m := Manifest{Format: 1, Source: LegacyVersion, Target: "4.0.0-preview", Scope: ScopeFixture, BinarySHA256: hash(binary), Passed: RequiredQualifications()}
	sig, err := Sign(m, priv)
	if err != nil {
		t.Fatal(err)
	}
	fake := &mock{}
	return Engine{Root: root, WorkDir: work, PublicKey: pub, Runner: fake}, fake, Request{BinaryPath: input, Qualification: sig}, old
}
func checkOld(t *testing.T, e Engine, old map[string]string, skipUnit bool) {
	t.Helper()
	for p, s := range old {
		if skipUnit && p == unitRel {
			continue
		}
		b, err := os.ReadFile(filepath.Join(e.Root, p))
		if err != nil || string(b) != s {
			t.Fatalf("legacy data changed: %s: %v", p, err)
		}
	}
}
func TestFixtureMigrationPreservesStateAndCore(t *testing.T) {
	e, m, req, old := setup(t)
	r, err := e.Apply(context.Background(), req)
	if err != nil || !r.Committed || !r.SnapshotVerified || !r.Preflight || !r.Fixture || r.RolledBack {
		t.Fatalf("%+v %v", r, err)
	}
	checkOld(t, e, old, true)
	newUnit, err := os.ReadFile(filepath.Join(e.Root, unitRel))
	if err != nil {
		t.Fatal(err)
	}
	expected := strings.Replace(old[unitRel], "ExecStart=/usr/bin/python3 /opt/onyx-panel/panel.py", "ExecStart=/opt/onyx-next/bin/onyx-panel --root "+e.Root+" --listen 127.0.0.1:8090 --panel-path ${ONYX_PANEL_PATH} --domain ${ONYX_DOMAIN}", 1)
	if string(newUnit) != expected {
		t.Fatal("service options were not exactly preserved")
	}
	for p, s := range old {
		b, err := os.ReadFile(filepath.Join(e.WorkDir, "backup/state", p))
		if err != nil || string(b) != s {
			t.Fatalf("snapshot incomplete: %s %v", p, err)
		}
	}
	if fi, err := os.Stat(filepath.Join(e.WorkDir, "backup")); err != nil || fi.Mode().Perm() != 0700 {
		t.Fatal("snapshot not private")
	}
	if !reflect.DeepEqual(m.events, []string{"preflight", "stop", "reload", "start", "health-next"}) {
		t.Fatal("unexpected service operations", m.events)
	}
	if err = e.Recover(context.Background()); err != nil || len(m.events) != 5 {
		t.Fatal("committed recovery repeated activation")
	}
}
func TestHealthFailureRestoresLegacyUnit(t *testing.T) {
	e, m, req, old := setup(t)
	m.failNextHealth = true
	r, err := e.Apply(context.Background(), req)
	if err == nil || !r.RolledBack || r.Committed || !r.SnapshotVerified || strings.Contains(err.Error(), "private") {
		t.Fatalf("%+v %v", r, err)
	}
	checkOld(t, e, old, false)
	if _, err = os.Stat(filepath.Join(e.Root, binaryRel)); !os.IsNotExist(err) {
		t.Fatal("candidate binary remained after rollback")
	}
	if !reflect.DeepEqual(m.events, []string{"preflight", "stop", "reload", "start", "health-next", "stop", "reload", "start", "health-legacy"}) {
		t.Fatal(m.events)
	}
	if _, err = os.Stat(filepath.Join(e.WorkDir, "backup")); err != nil {
		t.Fatal("private backup lost")
	}
}
func TestStartAndRollbackFailureRecovery(t *testing.T) {
	e, m, req, old := setup(t)
	m.failStart = 2
	r, err := e.Apply(context.Background(), req)
	if err == nil || r.RolledBack || r.Committed {
		t.Fatalf("%+v %v", r, err)
	}
	if err = e.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	checkOld(t, e, old, false)
	if j, err := e.load(); err != nil || j.Phase != "rolledback" {
		t.Fatal("rollback receipt missing", err)
	}
}
func TestPreflightAndSignatureNeverStopPanel(t *testing.T) {
	e, m, req, old := setup(t)
	req.Qualification.Signature[0] ^= 1
	if _, err := e.Apply(context.Background(), req); err == nil || len(m.events) != 0 {
		t.Fatal("untrusted request reached runner")
	}
	req.Qualification.Signature[0] ^= 1
	m.failPreflight = true
	if _, err := e.Apply(context.Background(), req); err == nil || !reflect.DeepEqual(m.events, []string{"preflight"}) {
		t.Fatal("preflight failure changed services")
	}
	checkOld(t, e, old, false)
}
func TestProductionManifestCannotAuthorize(t *testing.T) {
	e, m, req, old := setup(t)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(req.BinaryPath)
	if err != nil {
		t.Fatal(err)
	}
	manifest := Manifest{Format: 1, Source: LegacyVersion, Target: "4.0.0", Scope: ScopeProduction, BinarySHA256: hash(binary), Passed: RequiredQualifications()}
	req.Qualification, err = Sign(manifest, key)
	if err != nil {
		t.Fatal(err)
	}
	e.PublicKey = pub
	if _, err = e.Apply(context.Background(), req); err == nil || len(m.events) != 0 || ProductionAllowed() {
		t.Fatal("preview granted production migration")
	}
	checkOld(t, e, old, false)
	manifest.Passed = manifest.Passed[:len(manifest.Passed)-1]
	if _, err = Sign(manifest, key); err == nil {
		t.Fatal("incomplete qualification accepted")
	}
}
func TestCrashAfterUnitSwitch(t *testing.T) {
	e, m, req, old := setup(t)
	unit := []byte(old[unitRel])
	next, err := renderUnit(unit, e.Root)
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(req.BinaryPath)
	if err != nil {
		t.Fatal(err)
	}
	j := receipt{Format: 1, Phase: "prepared", Target: "4.0.0-preview", OldUnitHash: hash(unit), OldUnitMode: 0600, NewUnitHash: hash(next), BinaryHash: hash(binary)}
	if err = write(e.stage("old.unit"), unit, 0600); err != nil {
		t.Fatal(err)
	}
	if err = e.save(j); err != nil {
		t.Fatal(err)
	}
	if err = write(filepath.Join(e.Root, binaryRel), binary, 0755); err != nil {
		t.Fatal(err)
	}
	if err = write(filepath.Join(e.Root, unitRel), next, 0600); err != nil {
		t.Fatal(err)
	}
	if err = e.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	checkOld(t, e, old, false)
	if !reflect.DeepEqual(m.events, []string{"stop", "reload", "start", "health-legacy"}) {
		t.Fatal(m.events)
	}
}
func TestCustomExecStartAndLiveRootRejected(t *testing.T) {
	e, m, req, old := setup(t)
	custom := strings.Replace(old[unitRel], "ExecStart=/usr/bin/python3 /opt/onyx-panel/panel.py", "ExecStart=/custom/script", 1)
	if err := os.WriteFile(filepath.Join(e.Root, unitRel), []byte(custom), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(context.Background(), req); err == nil || len(m.events) != 0 {
		t.Fatal("custom unit accepted")
	}
	e.Root = "/"
	if _, err := e.Apply(context.Background(), req); err == nil || len(m.events) != 0 {
		t.Fatal("live root accepted")
	}
}

func TestRootLockAcrossWorkDirectories(t *testing.T) {
	e, _, _, _ := setup(t)
	unlock, err := e.lock()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	alternate := e
	alternate.WorkDir = t.TempDir()
	if err = os.Chmod(alternate.WorkDir, 0700); err != nil {
		t.Fatal(err)
	}
	if release, err := alternate.lock(); err == nil {
		release()
		t.Fatal("same legacy root accepted second migration lock")
	}
}

func TestCandidateTamperAndSnapshotFailure(t *testing.T) {
	e, m, req, old := setup(t)
	if err := os.WriteFile(req.BinaryPath, []byte("tampered"), 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(context.Background(), req); err == nil || len(m.events) != 0 {
		t.Fatal("tampered candidate reached runner")
	}
	checkOld(t, e, old, false)
	e, m, req, old = setup(t)
	p := filepath.Join(e.Root, "var/lib/onyx-panel/unexpected-link")
	if err := os.Symlink("/etc/passwd", p); err != nil {
		t.Fatal(err)
	}
	r, err := e.Apply(context.Background(), req)
	if err == nil || r.Committed || !r.RolledBack || r.SnapshotVerified {
		t.Fatalf("%+v %v", r, err)
	}
	checkOld(t, e, old, false)
	if !reflect.DeepEqual(m.events, []string{"preflight", "stop", "stop", "reload", "start", "health-legacy"}) {
		t.Fatal(m.events)
	}
}
