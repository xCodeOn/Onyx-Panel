package host

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

type deployRunner struct {
	validated           int
	steps               []RuntimeStep
	snapshots, restores int
	failAction          protocols.DeploymentAction
	failRestore         bool
	validateHook        func([]StagedConfig)
	executeHook         func(RuntimeStep)
	restoreHook         func()
}

func (r *deployRunner) Validate(_ context.Context, s []StagedConfig) error {
	r.validated += len(s)
	for _, c := range s {
		fi, e := os.Stat(c.File)
		if e != nil || fi.Mode().Perm() != 0600 {
			return errors.New("unsafe stage mode")
		}
	}
	if r.validateHook != nil {
		r.validateHook(s)
	}
	return nil
}
func (r *deployRunner) Snapshot(_ context.Context, _ []RuntimeStep) ([]byte, error) {
	r.snapshots++
	return []byte("old active/enabled/interface state"), nil
}
func (r *deployRunner) Execute(_ context.Context, s RuntimeStep) error {
	r.steps = append(r.steps, s)
	if r.executeHook != nil {
		r.executeHook(s)
	}
	if s.Action == r.failAction {
		return errors.New("private runtime error")
	}
	return nil
}
func (r *deployRunner) Restore(ctx context.Context, b []byte, s []RuntimeStep) error {
	r.restores++
	if ctx.Err() != nil || string(b) != "old active/enabled/interface state" {
		return errors.New("invalid rollback state")
	}
	if r.restoreHook != nil {
		r.restoreHook()
	}
	if r.failRestore {
		return errors.New("simulated restore error")
	}
	return nil
}
func deploySetup(t *testing.T) (DeploymentEngine, *deployRunner) {
	t.Helper()
	e, _ := setup(t)
	for _, p := range []string{"etc/systemd/system", "etc/onyx-panel/awg", "usr/local/sbin"} {
		if err := os.MkdirAll(filepath.Join(e.Root, p), 0700); err != nil {
			t.Fatal(err)
		}
	}
	r := &deployRunner{}
	return DeploymentEngine{Root: e.Root, Runner: r}, r
}
func deployPut(t *testing.T, d DeploymentEngine, path string, content []byte, mode os.FileMode) {
	t.Helper()
	p, e := d.path(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(p, content, mode); e != nil {
		t.Fatal(e)
	}
}
func deployGet(t *testing.T, d DeploymentEngine, path string) (string, os.FileMode) {
	t.Helper()
	p, e := d.path(path)
	if e != nil {
		t.Fatal(e)
	}
	b, m, e := readRegular(p, MaxConfigBytes)
	if e != nil {
		t.Fatal(e)
	}
	return string(b), m
}
func testUser(uid, p string, port, stats int) protocols.Object {
	return protocols.Object{"id": uid, "name": "fixture", "protocol": p, "enabled": true, "secret": strings.Repeat("a", 32), "backend_port": port, "stats_port": stats}
}
func testPlan(t *testing.T, old, next []protocols.Object, state protocols.DeploymentState) protocols.DeploymentPlan {
	t.Helper()
	p, e := protocols.PlanDeployment(state, old, next)
	if e != nil {
		t.Fatal(e)
	}
	return p
}
func configsFor(plan protocols.DeploymentPlan) []Config {
	c := []Config{{Path: Users, Data: []byte(`{"users":["fixture"]}`)}}
	if plan.SyncRelay {
		c = append(c, Config{Path: RelayProfiles, Data: []byte(`{"profiles":[]}`)})
	}
	if plan.SyncXray {
		c = append(c, Config{Path: XrayConfig, Data: []byte(`{"inbounds":[]}`)})
	}
	return c
}
func actions(p protocols.DeploymentPlan) []protocols.DeploymentAction {
	a := []protocols.DeploymentAction{}
	for _, s := range p.Steps {
		if s.Action != protocols.DeployWrite && s.Action != protocols.DeployRemove {
			a = append(a, s.Action)
		}
	}
	return a
}
func executed(r *deployRunner) []protocols.DeploymentAction {
	a := []protocols.DeploymentAction{}
	for _, s := range r.steps {
		a = append(a, s.Action)
	}
	return a
}
func TestDeploymentDirectGeneratedPlanOrder(t *testing.T) {
	d, r := deploySetup(t)
	u := testUser("aabbccddeeff0011", "mtproto", 2400, 8889)
	plan := testPlan(t, nil, []protocols.Object{u}, protocols.DeploymentState{Restart: true})
	artifact, err := protocols.RenderDirectUnit(u)
	if err != nil {
		t.Fatal(err)
	}
	r.validateHook = func(_ []StagedConfig) {
		if _, e := os.Lstat(filepath.Join(d.Root, strings.TrimPrefix(artifact.Path, "/"))); !os.IsNotExist(e) {
			t.Fatal("preflight modified live fixture")
		}
	}
	report, err := d.Apply(context.Background(), plan, configsFor(plan))
	if err != nil || !report.Committed || report.RolledBack || r.snapshots != 1 || r.restores != 0 {
		t.Fatalf("%+v %v", report, err)
	}
	if b, m := deployGet(t, d, artifact.Path); b != artifact.Content || uint32(m) != artifact.Mode {
		t.Fatal("managed unit not exact")
	}
	if !reflect.DeepEqual(actions(plan), executed(r)) {
		t.Fatalf("runtime order %v vs %v", actions(plan), executed(r))
	}
	if plan.SyncFirewall {
		if b, m := deployGet(t, d, firewallPath); b != plan.Firewall.Script.Content || m != 0750 {
			t.Fatal("firewall artifact changed")
		}
	}
	if _, err := os.Lstat(d.dir()); !os.IsNotExist(err) {
		t.Fatal("transaction not cleaned")
	}
}
func TestDeploymentRemoveFailureRestoresOldModeAndRegistry(t *testing.T) {
	d, r := deploySetup(t)
	u := testUser("aabbccddeeff0011", "web", 2400, 8889)
	v := testUser("aabbccddeeff0022", "mtproto", 2401, 8890)
	oldA, _ := protocols.RenderDirectUnit(u)
	newA, _ := protocols.RenderDirectUnit(v)
	deployPut(t, d, oldA.Path, []byte(oldA.Content), 0400)
	deployPut(t, d, Users, []byte(`{"users":["old"]}`), 0600)
	deployPut(t, d, RelayProfiles, []byte(`{"profiles":["old"]}`), 0400)
	plan := testPlan(t, []protocols.Object{u}, []protocols.Object{v}, protocols.DeploymentState{Restart: true})
	r.failAction = protocols.DeployCheckPort
	r.restoreHook = func() {
		if b, m := deployGet(t, d, oldA.Path); b != oldA.Content || m != 0400 {
			t.Fatal("old file not restored before runtime restore")
		}
	}
	report, err := d.Apply(context.Background(), plan, configsFor(plan))
	if err == nil || !report.RolledBack || r.restores != 1 || strings.Contains(err.Error(), "private") {
		t.Fatalf("%+v %v", report, err)
	}
	if _, err = os.Lstat(filepath.Join(d.Root, strings.TrimPrefix(newA.Path, "/"))); !os.IsNotExist(err) {
		t.Fatal("new unit survived rollback")
	}
	if b, _ := deployGet(t, d, Users); b != `{"users":["old"]}` {
		t.Fatal("registry was committed prematurely")
	}
	if b, m := deployGet(t, d, RelayProfiles); b != `{"profiles":["old"]}` || m != 0400 {
		t.Fatal("relay restore incomplete")
	}
}
func TestDeploymentAWGGeneratedPlanNoOpAndRemoval(t *testing.T) {
	d, r := deploySetup(t)
	raw, err := os.ReadFile("../protocols/testdata/deploy.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		AWG struct{ User protocols.Object }
	}
	if err = json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	u := fixture.AWG.User
	plan := testPlan(t, nil, []protocols.Object{u}, protocols.DeploymentState{Restart: true, AWGFiles: map[string]string{}, AWGActive: map[string]bool{}, ExternalInterface: "eth0"})
	report, err := d.Apply(context.Background(), plan, configsFor(plan))
	if err != nil || !report.Committed {
		t.Fatalf("%+v %v", report, err)
	}
	artifacts, err := protocols.RenderAWGArtifacts(u)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, a := range artifacts {
		b, m := deployGet(t, d, a.Path)
		if b != a.Content || m != 0600 {
			t.Fatal("AWG file mismatch")
		}
		files[filepath.Base(a.Path)] = a.Content
	}
	uid := u["id"].(string)
	n := len(r.steps)
	plan = testPlan(t, []protocols.Object{u}, []protocols.Object{u}, protocols.DeploymentState{Restart: true, AWGFiles: files, AWGActive: map[string]bool{uid: true}, ExternalInterface: "eth0"})
	report, err = d.Apply(context.Background(), plan, configsFor(plan))
	if err != nil || !report.NoOp || len(r.steps) != n {
		t.Fatalf("unchanged AWG restarted: %+v %v", report, err)
	}
	plan = testPlan(t, []protocols.Object{u}, nil, protocols.DeploymentState{Restart: true, AWGFiles: files, AWGActive: map[string]bool{uid: true}, ExternalInterface: "eth0"})
	report, err = d.Apply(context.Background(), plan, configsFor(plan))
	if err != nil || !report.Committed {
		t.Fatalf("AWG removal %+v %v", report, err)
	}
	for _, a := range artifacts {
		if _, err = os.Stat(filepath.Join(d.Root, strings.TrimPrefix(a.Path, "/"))); !os.IsNotExist(err) {
			t.Fatal("AWG file not removed")
		}
	}
}
func TestDeploymentRejectsUnsafePathActionAndUnit(t *testing.T) {
	d, r := deploySetup(t)
	u := testUser("aabbccddeeff0011", "mtproto", 2400, 8889)
	a, _ := protocols.RenderDirectUnit(u)
	for _, p := range []protocols.DeploymentPlan{
		{Steps: []protocols.DeploymentStep{{Action: protocols.DeployWrite, Path: "/etc/passwd", Artifact: &protocols.Artifact{Path: "/etc/passwd", Content: "bad", Mode: 0644}}}},
		{Steps: []protocols.DeploymentStep{{Action: protocols.DeployRestart, Unit: "sshd.service"}}},
		{Steps: []protocols.DeploymentStep{{Action: protocols.DeployRemove, Path: a.Path}}},
		{Steps: []protocols.DeploymentStep{{Action: protocols.DeployCheckPort, Port: 1234}}},
		{Steps: []protocols.DeploymentStep{{Action: protocols.DeployWrite, Path: a.Path, Artifact: &protocols.Artifact{Path: a.Path, Content: a.Content + "ExecStartPre=/bin/sh -c evil\n", Mode: a.Mode}}}},
	} {
		if _, err := d.Apply(context.Background(), p, nil); err == nil {
			t.Fatal("unsafe plan accepted")
		}
	}
	if r.validated != 0 || r.snapshots != 0 || len(r.steps) != 0 {
		t.Fatal("unsafe plan reached runner")
	}
}
func TestDeploymentCancellationAndRecovery(t *testing.T) {
	d, r := deploySetup(t)
	u := testUser("aabbccddeeff0011", "mtproto", 2400, 8889)
	plan := testPlan(t, nil, []protocols.Object{u}, protocols.DeploymentState{Restart: true})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.executeHook = func(RuntimeStep) { cancel() }
	r.failRestore = true
	report, err := d.Apply(ctx, plan, configsFor(plan))
	if err == nil || report.RolledBack || r.restores != 1 {
		t.Fatalf("%+v %v", report, err)
	}
	r.failRestore = false
	if err = d.Recover(context.Background()); err != nil || r.restores != 2 {
		t.Fatal("pending rollback not recovered", err)
	}
}
func TestDeploymentCrashRecoveryBlocksLegacyEngine(t *testing.T) {
	d, r := deploySetup(t)
	u := testUser("aabbccddeeff0011", "mtproto", 2400, 8889)
	plan := testPlan(t, nil, []protocols.Object{u}, protocols.DeploymentState{Restart: true})
	files, _, rt, err := compile(plan, configsFor(plan))
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := d.lock()
	if err != nil {
		t.Fatal(err)
	}
	j, _, err := d.prepare(files, rt, plan)
	if err != nil {
		t.Fatal(err)
	}
	state := []byte("old active/enabled/interface state")
	j.RuntimeHash = digest(state)
	if err = atomicWrite(filepath.Join(d.dir(), "runtime.snapshot"), state, 0600); err != nil {
		t.Fatal(err)
	}
	if err = d.save(j); err != nil {
		t.Fatal(err)
	}
	a, err := protocols.RenderDirectUnit(u)
	if err != nil {
		t.Fatal(err)
	}
	p, err := d.path(a.Path)
	if err != nil {
		t.Fatal(err)
	}
	if err = atomicWrite(p, []byte(a.Content), 0644); err != nil {
		t.Fatal(err)
	}
	unlock()
	if err = (Engine{Root: d.Root, Runner: &runner{}}).Recover(context.Background()); err == nil {
		t.Fatal("legacy engine ignored pending typed deployment")
	}
	if err = d.Recover(context.Background()); err != nil || r.restores != 1 {
		t.Fatal(err)
	}
	if _, err = os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("partially published unit survived rollback")
	}
}
