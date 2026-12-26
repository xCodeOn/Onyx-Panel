package host

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type runner struct {
	validated        int
	restarts, checks []string
	validateFail     bool
	healthFail       int
	restartFail      int
	duringValidate   func([]StagedConfig)
}

func (r *runner) Validate(_ context.Context, s []StagedConfig) error {
	r.validated += len(s)
	for _, c := range s {
		fi, e := os.Stat(c.File)
		if e != nil || fi.Mode().Perm() != 0600 {
			return errors.New("unsafe stage mode")
		}
	}
	if r.duringValidate != nil {
		r.duringValidate(s)
	}
	if r.validateFail {
		return errors.New("secret validation details must be hidden")
	}
	return nil
}
func (r *runner) Restart(_ context.Context, u string) error {
	r.restarts = append(r.restarts, u)
	if r.restartFail > 0 {
		r.restartFail--
		return errors.New("secret restart text")
	}
	return nil
}
func (r *runner) Health(_ context.Context, u string) error {
	r.checks = append(r.checks, u)
	if r.healthFail > 0 {
		r.healthFail--
		return errors.New("secret health text")
	}
	return nil
}
func setup(t *testing.T) (Engine, *runner) {
	t.Helper()
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	for path := range whitelist {
		if e := os.MkdirAll(filepath.Dir(filepath.Join(root, strings.TrimPrefix(path, "/"))), 0700); e != nil {
			t.Fatal(e)
		}
	}
	r := &runner{}
	return Engine{Root: root, Runner: r}, r
}
func cfg(path, value string) Config { return Config{Path: path, Data: []byte(value)} }
func put(t *testing.T, e Engine, path, data string, mode os.FileMode) {
	t.Helper()
	p, err := e.path(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(p, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
}
func get(t *testing.T, e Engine, path string) (string, os.FileMode) {
	t.Helper()
	p, err := e.path(path)
	if err != nil {
		t.Fatal(err)
	}
	b, m, err := readRegular(p, MaxConfigBytes)
	if err != nil {
		t.Fatal(err)
	}
	return string(b), m
}
func TestValidateThenChangedOnlyAndNoOp(t *testing.T) {
	e, r := setup(t)
	put(t, e, XrayConfig, `{"old":1}`, 0600)
	put(t, e, RelayProfiles, `[]`, 0600)
	r.duringValidate = func(_ []StagedConfig) {
		if b, _ := get(t, e, XrayConfig); b != `{"old":1}` {
			t.Fatal("validation saw changed live config")
		}
	}
	plan, err := e.Apply(context.Background(), []Config{cfg(XrayConfig, `{"new":2}`), cfg(RelayProfiles, `[]`), cfg(PanelData, `{"users":[]}`)})
	if err != nil || r.validated != 3 || !reflect.DeepEqual(r.restarts, []string{XrayUnit}) || !reflect.DeepEqual(r.checks, r.restarts) || len(plan.Changed) != 2 {
		t.Fatalf("%+v %v %v", plan, err, r)
	}
	if b, m := get(t, e, XrayConfig); b != `{"new":2}` || m != 0600 {
		t.Fatal("candidate not published privately")
	}
	r.duringValidate = nil
	plan, err = e.Apply(context.Background(), []Config{cfg(XrayConfig, `{"new":2}`), cfg(RelayProfiles, `[]`), cfg(PanelData, `{"users":[]}`)})
	if err != nil || !plan.NoOp || len(r.restarts) != 1 || r.validated != 6 {
		t.Fatalf("no-op %+v %v", plan, err)
	}
}
func TestValidationFailureNeverCommitsAndRedacts(t *testing.T) {
	e, r := setup(t)
	put(t, e, XrayConfig, `{}`, 0600)
	r.validateFail = true
	_, err := e.Apply(context.Background(), []Config{cfg(XrayConfig, `{"password":"secret"}`), cfg(RelayProfiles, `[]`)})
	if err == nil || strings.Contains(err.Error(), "secret") || len(r.restarts) != 0 {
		t.Fatalf("bad error %v", err)
	}
	if b, _ := get(t, e, XrayConfig); b != "{}" {
		t.Fatal("mutated old config")
	}
	if _, err = os.Stat(filepath.Join(e.Root, "etc/tproxy-server/profiles.json")); !os.IsNotExist(err) {
		t.Fatal("new file unexpectedly created")
	}
}
func TestRollbackHealthFailureRestoresAll(t *testing.T) {
	e, r := setup(t)
	put(t, e, XrayConfig, `{"old":1}`, 0400)
	put(t, e, RelayProfiles, `[1]`, 0600)
	r.healthFail = 1
	plan, err := e.Apply(context.Background(), []Config{cfg(XrayConfig, `{"new":1}`), cfg(RelayProfiles, `[2]`), cfg(PanelData, `{}`)})
	if err == nil || !plan.RolledBack || strings.Contains(err.Error(), "secret") {
		t.Fatalf("rollback failed %+v %v", plan, err)
	}
	if b, m := get(t, e, XrayConfig); b != `{"old":1}` || m != 0400 {
		t.Fatal("old private mode/bytes lost")
	}
	if b, _ := get(t, e, RelayProfiles); b != `[1]` {
		t.Fatal("relay rollback lost")
	}
	if _, err = os.Stat(filepath.Join(e.Root, "var/lib/onyx-panel/data.json")); !os.IsNotExist(err) {
		t.Fatal("rollback must remove newly created state")
	}
	if !reflect.DeepEqual(r.restarts, []string{XrayUnit, RelayUnit, XrayUnit, RelayUnit}) {
		t.Fatalf("unexpected restarts %v", r.restarts)
	}
}
func TestRestartAndRollbackFailureThenRecovery(t *testing.T) {
	e, r := setup(t)
	put(t, e, XrayConfig, `{}`, 0600)
	r.restartFail = 2
	p, err := e.Apply(context.Background(), []Config{cfg(XrayConfig, `{"new":true}`)})
	if err == nil || p.RolledBack {
		t.Fatal("failed rollback presented as done")
	}
	if _, err = os.Stat(filepath.Join(e.txDir(), "journal.json")); err != nil {
		t.Fatal("recovery receipt missing", err)
	}
	if err = e.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b, _ := get(t, e, XrayConfig); b != "{}" {
		t.Fatal("old config not restored")
	}
	if err = e.Recover(context.Background()); err != nil {
		t.Fatal("recovery should be idempotent", err)
	}
}
func TestCrashBetweenWritesAndRestart(t *testing.T) {
	e, r := setup(t)
	put(t, e, XrayConfig, `{}`, 0600)
	put(t, e, RelayProfiles, `[1]`, 0600)
	unlock, err := e.lock()
	if err != nil {
		t.Fatal(err)
	}
	j, _, err := e.prepare([]Config{cfg(XrayConfig, `{"new":true}`), cfg(RelayProfiles, `[2]`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = e.saveJournal(j); err != nil {
		t.Fatal(err)
	}
	p, _ := e.path(XrayConfig)
	if err = atomicWrite(p, []byte(`{"new":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	unlock()
	if err = e.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if b, _ := get(t, e, XrayConfig); b != "{}" {
		t.Fatal("partial transaction not restored")
	}
	if b, _ := get(t, e, RelayProfiles); b != "[1]" {
		t.Fatal("untouched config damaged")
	}
	if !reflect.DeepEqual(r.restarts, []string{XrayUnit, RelayUnit}) {
		t.Fatal("unexpected recovery service set", r.restarts)
	}
}
func TestWhitelistSymlinkAndConcurrentLock(t *testing.T) {
	e, r := setup(t)
	for _, path := range []string{"/etc/passwd", "../../etc/passwd", "/etc/onyx-panel-xray/../shadow"} {
		if _, err := e.Apply(context.Background(), []Config{cfg(path, `{}`)}); err == nil {
			t.Fatal("path accepted", path)
		}
	}
	p, _ := e.path(XrayConfig)
	if err := os.Symlink("/etc/passwd", p); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Apply(context.Background(), []Config{cfg(XrayConfig, `{}`)}); err == nil {
		t.Fatal("symlink accepted")
	}
	if r.validated != 0 || len(r.restarts) != 0 {
		t.Fatal("runner called on invalid paths")
	}
	unlock, err := e.lock()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, err = e.Apply(context.Background(), []Config{cfg(XrayConfig, `{}`)}); err == nil {
		t.Fatal("concurrent lock accepted")
	}
	if err = (Engine{Root: "/", Runner: r}).Recover(context.Background()); err == nil {
		t.Fatal("production root accepted")
	}
}
func TestValidatorCannotModifyStage(t *testing.T) {
	e, r := setup(t)
	put(t, e, XrayConfig, `{}`, 0600)
	r.duringValidate = func(s []StagedConfig) {
		if err := os.WriteFile(s[0].File, []byte(`{"tamper":true}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.Apply(context.Background(), []Config{cfg(XrayConfig, `{"valid":true}`)}); err == nil {
		t.Fatal("tampered config accepted")
	}
	if len(r.restarts) != 0 {
		t.Fatal("restart occurred")
	}
	if b, _ := get(t, e, XrayConfig); b != "{}" {
		t.Fatal("live config changed")
	}
}
func TestRecoveryRejectsCorruptBackupAndExternalEdits(t *testing.T) {
	e, r := setup(t)
	put(t, e, XrayConfig, `{}`, 0600)
	unlock, err := e.lock()
	if err != nil {
		t.Fatal(err)
	}
	j, _, err := e.prepare([]Config{cfg(XrayConfig, `{"candidate":true}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err = e.saveJournal(j); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(stagedName(e.txDir(), 0, "old"), []byte(`{"tamper":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	unlock()
	if err = e.Recover(context.Background()); err == nil {
		t.Fatal("corrupt backup accepted")
	}
	if err = os.WriteFile(stagedName(e.txDir(), 0, "old"), []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	p, _ := e.path(XrayConfig)
	if err = atomicWrite(p, []byte(`{"external":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err = e.Recover(context.Background()); err == nil {
		t.Fatal("external edit overwritten")
	}
	if b, _ := get(t, e, XrayConfig); b != `{"external":true}` {
		t.Fatal("external edit lost")
	}
	if len(r.restarts) != 0 {
		t.Fatal("restart on ambiguous recovery")
	}
}
