package migrate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

type fakeSystemd struct {
	units          map[string]string
	commands       []CommandSpec
	failStartUnit  string
	failStartCount int
}

func (f *fakeSystemd) Run(_ context.Context, s CommandSpec) (CommandResult, error) {
	f.commands = append(f.commands, s)
	if s.Executable != SystemctlPath || len(s.Args) < 3 || s.Args[0] != "--no-pager" || s.Args[1] != "--no-ask-password" || s.FixtureRoot == "/" {
		return CommandResult{}, errors.New("unexpected command")
	}
	a := s.Args[2:]
	if a[0] == "daemon-reload" && len(a) == 1 {
		return CommandResult{}, nil
	}
	if len(a) == 4 && a[0] == "show" {
		state, ok := f.units[a[3]]
		if a[1] == "--property=LoadState" {
			if ok {
				return CommandResult{Stdout: []byte("loaded\n")}, nil
			}
			return CommandResult{Stdout: []byte("not-found\n")}, nil
		}
		if a[1] == "--property=ActiveState" && ok {
			return CommandResult{Stdout: []byte(state + "\n")}, nil
		}
	}
	if len(a) == 2 && (a[0] == "stop" || a[0] == "start") {
		if _, ok := f.units[a[1]]; !ok {
			return CommandResult{}, errors.New("unknown fake unit")
		}
		if a[0] == "start" && f.failStartUnit == a[1] && f.failStartCount > 0 {
			f.failStartCount--
			return CommandResult{ExitCode: 1}, nil
		}
		if a[0] == "start" {
			f.units[a[1]] = "active"
		} else {
			f.units[a[1]] = "inactive"
		}
		return CommandResult{}, nil
	}
	return CommandResult{}, errors.New("unexpected systemctl args")
}
func releaseFixture(t *testing.T, health CandidateHealth) (ReleaseMigrationEngine, *fakeSystemd, ReleaseMigrationRequest, map[string]string) {
	t.Helper()
	old, _, _, state := setup(t)
	binary := []byte("signed fixture Go panel binary")
	releaseKey, releasePrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	qKey, qPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := update.Sign(update.Manifest{Format: 1, Version: "4.0.0-preview", Sequence: 1, Files: []update.Artifact{{Path: "bin/onyx-panel", SHA256: hash(binary), Size: int64(len(binary)), Mode: 0755, Service: "onyx-panel"}}}, releasePrivate)
	if err != nil {
		t.Fatal(err)
	}
	qualification, err := Sign(Manifest{Format: 1, Source: LegacyVersion, Target: "4.0.0-preview", Scope: ScopeFixture, BinarySHA256: hash(binary), Passed: RequiredQualifications()}, qPrivate)
	if err != nil {
		t.Fatal(err)
	}
	pkg := t.TempDir()
	putDiscovery(t, pkg, "bin/onyx-panel", string(binary), 0755)
	f := &fakeSystemd{units: map[string]string{PanelService: "active", "onyx-panel-traffic.timer": "active", "onyx-panel-metrics.timer": "inactive", "onyx-panel-sync-tls.timer": "active", "onyx-panel-traffic.service": "inactive", "onyx-panel-metrics.service": "inactive", "onyx-panel-sync-tls.service": "inactive", "onyx-panel-web-update.service": "inactive", "onyx-panel-component-update.service": "inactive", "onyx-panel-xray.service": "active", "tproxy-server.service": "active", "mtproxy.service": "active"}}
	r, err := NewFixtureSystemdRunner(old.Root, f, func(_ context.Context, c Candidate) error {
		b, e := os.ReadFile(c.Unit)
		if e != nil || !strings.Contains(string(b), releaseExecStart) {
			return errors.New("wrong candidate unit")
		}
		b, e = os.ReadFile(c.Binary)
		if e != nil || hash(b) != hash(binary) {
			return errors.New("wrong candidate binary")
		}
		if f.units[PanelService] != "active" {
			return errors.New("legacy panel stopped during preflight")
		}
		if _, e := os.Lstat(filepath.Join(old.Root, "opt/onyx-next/current")); !os.IsNotExist(e) {
			return errors.New("candidate pointer selected before old state snapshot")
		}
		return nil
	}, health)
	if err != nil {
		t.Fatal(err)
	}
	return ReleaseMigrationEngine{Root: old.Root, WorkDir: old.WorkDir, ReleaseKey: releaseKey, QualificationKey: qKey, Runner: r}, f, ReleaseMigrationRequest{Release: signed, Qualification: qualification, Fetcher: update.DirectoryFetcher{Directory: pkg}}, state
}
func checkCommands(t *testing.T, f *fakeSystemd) {
	t.Helper()
	for _, c := range f.commands {
		for _, arg := range c.Args {
			if strings.Contains(arg, "xray.service") || arg == "tproxy-server.service" || arg == "mtproxy.service" || strings.Contains(arg, "firewall.service") || strings.Contains(arg, "awg@") {
				t.Fatal("data-plane core operation attempted", arg)
			}
		}
		if len(c.Environment) != 5 {
			t.Fatal("unexpected inherited environment")
		}
	}
	if f.units["onyx-panel-xray.service"] != "active" || f.units["tproxy-server.service"] != "active" || f.units["mtproxy.service"] != "active" {
		t.Fatal("core changed")
	}
}
func assertFinalTimers(t *testing.T, f *fakeSystemd) {
	t.Helper()
	if f.units[PanelService] != "active" || f.units["onyx-panel-traffic.timer"] != "active" || f.units["onyx-panel-sync-tls.timer"] != "active" || f.units["onyx-panel-metrics.timer"] != "inactive" {
		t.Fatal("maintenance or panel state not restored", f.units)
	}
}
func TestReleaseMigrationUsesUpdaterPointerAndPreservesLegacy(t *testing.T) {
	e, f, req, state := releaseFixture(t, func(context.Context, Candidate) error { return nil })
	p, err := e.Apply(context.Background(), req)
	if err != nil || !p.Committed || !p.ReleaseImported || !p.SnapshotVerified || !p.MaintenanceRestored {
		t.Fatalf("%+v %v", p, err)
	}
	target, err := os.Readlink(filepath.Join(e.releaseRoot(), "current"))
	if err != nil || target != "releases/"+p.ReleaseID {
		t.Fatal("release pointer mismatch", err)
	}
	unit, err := os.ReadFile(filepath.Join(e.Root, unitRel))
	if err != nil || string(unit) != strings.Replace(state[unitRel], "ExecStart=/usr/bin/python3 /opt/onyx-panel/panel.py", releaseExecStart, 1) {
		t.Fatal("new unit did not preserve original environment")
	}
	checkOld(t, e.base(), state, true)
	checkCommands(t, f)
	assertFinalTimers(t, f)
	if err = e.Recover(context.Background()); err != nil {
		t.Fatal("committed recovery", err)
	}
}
func TestReleaseMigrationFailureRestoresCandidateMutationsAndPointer(t *testing.T) {
	e, f, req, state := releaseFixture(t, func(_ context.Context, c Candidate) error {
		if c.Generation == "next" {
			if err := os.WriteFile(filepath.Join(c.Root, "etc/onyx-panel/users.json"), []byte(`{"users":["unwanted"]}`), 0600); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(c.Root, "var/lib/onyx-panel/data.json"), []byte(`{"changed":true}`), 0600); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(c.Root, "etc/onyx-panel/new-key"), []byte("candidate key"), 0600); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(c.Root, "etc/caddy/Caddyfile"), []byte("candidate route"), 0644); err != nil {
				return err
			}
			if err := os.Remove(filepath.Join(c.Root, "etc/unbound/unbound.conf.d/onyx-adblock.conf")); err != nil {
				return err
			}
			if err := os.MkdirAll(filepath.Join(c.Root, "etc/onyx-panel-tuic"), 0700); err != nil {
				return err
			}
			if err := os.WriteFile(filepath.Join(c.Root, "etc/onyx-panel-tuic/config.json"), []byte("candidate config"), 0600); err != nil {
				return err
			}
			return errors.New("candidate health failure")
		}
		return nil
	})
	for p, val := range map[string]string{"etc/caddy/Caddyfile": "old Caddy route", "etc/unbound/unbound.conf.d/onyx-adblock.conf": "old blocklist"} {
		putDiscovery(t, e.Root, p, val, 0640)
		state[p] = val
	}
	p, err := e.Apply(context.Background(), req)
	if err == nil || !p.RolledBack || p.Committed || !p.SnapshotVerified {
		t.Fatalf("%+v %v", p, err)
	}
	checkOld(t, e.base(), state, false)
	if fi, err := os.Stat(filepath.Join(e.Root, "etc/caddy/Caddyfile")); err != nil || fi.Mode().Perm() != 0640 {
		t.Fatal("original config mode lost", err)
	}
	if _, err = os.Stat(filepath.Join(e.Root, "etc/onyx-panel-tuic")); !os.IsNotExist(err) {
		t.Fatal("candidate-created TUIC state not rolled back", err)
	}
	if _, err = os.Stat(filepath.Join(e.Root, "etc/onyx-panel/new-key")); !os.IsNotExist(err) {
		t.Fatal("candidate-created state not rolled back")
	}
	if _, err = os.Lstat(filepath.Join(e.releaseRoot(), "current")); !os.IsNotExist(err) {
		t.Fatal("failed current pointer not removed")
	}
	if _, err = os.Stat(filepath.Join(e.releaseRoot(), "releases", p.ReleaseID, "bin/onyx-panel")); err != nil {
		t.Fatal("verified staged release should be retained")
	}
	assertFinalTimers(t, f)
	checkCommands(t, f)
}
func TestActiveWriterPreflightBlocksAnyStop(t *testing.T) {
	e, f, req, state := releaseFixture(t, func(context.Context, Candidate) error { return nil })
	f.units["onyx-panel-component-update.service"] = "active"
	p, err := e.Apply(context.Background(), req)
	if err == nil || p.Committed || !p.RolledBack || p.SnapshotVerified {
		t.Fatalf("%+v %v", p, err)
	}
	for _, c := range f.commands {
		if len(c.Args) > 2 && (c.Args[2] == "start" || c.Args[2] == "stop" || c.Args[2] == "daemon-reload") {
			t.Fatal("service changed despite active background writer")
		}
	}
	if _, err = os.Lstat(filepath.Join(e.releaseRoot(), "current")); !os.IsNotExist(err) {
		t.Fatal("pointer not removed")
	}
	checkOld(t, e.base(), state, false)
}
func TestReleaseMigrationResumeFailureRecoversTimers(t *testing.T) {
	e, f, req, state := releaseFixture(t, func(context.Context, Candidate) error { return nil })
	f.failStartUnit = "onyx-panel-sync-tls.timer"
	f.failStartCount = 1
	p, err := e.Apply(context.Background(), req)
	if err == nil || p.Committed || !p.RolledBack {
		t.Fatalf("%+v %v", p, err)
	}
	assertFinalTimers(t, f)
	checkOld(t, e.base(), state, false)
	checkCommands(t, f)
}
func TestSystemdRunnerRejectsUnapprovedUnitsAndLiveRoot(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0700); err != nil {
		t.Fatal(err)
	}
	f := &fakeSystemd{units: map[string]string{}}
	r, err := NewFixtureSystemdRunner(root, f, func(context.Context, Candidate) error { return nil }, func(context.Context, Candidate) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.call(context.Background(), "stop", "onyx-panel-xray.service"); err == nil || len(f.commands) != 0 {
		t.Fatal("unapproved service accepted")
	}
	if _, err = r.call(context.Background(), "enable", PanelService); err == nil {
		t.Fatal("unapproved verb accepted")
	}
	if _, err = NewFixtureSystemdRunner("/", f, func(context.Context, Candidate) error { return nil }, func(context.Context, Candidate) error { return nil }); err == nil {
		t.Fatal("live root accepted")
	}
	if _, err = NewProductionSystemdRunner(f, nil, nil); err != ErrProductionLocked {
		t.Fatal("production constructor bypassed gate")
	}
}

func TestReleaseMigrationCrashAfterSwitchRecoversSignedPointerAndState(t *testing.T) {
	e, f, req, state := releaseFixture(t, func(context.Context, Candidate) error { return nil })
	manifest, id, err := req.Release.Verify(e.ReleaseKey)
	if err != nil {
		t.Fatal(err)
	}
	oldUnit := []byte(state[unitRel])
	newUnit, err := RenderReleaseUnit(oldUnit)
	if err != nil {
		t.Fatal(err)
	}
	j := releaseReceipt{Format: 1, Phase: "prepared", ReleaseID: id, Target: manifest.Version, BinaryHash: manifest.Files[0].SHA256, OldUnitHash: hash(oldUnit), NewUnitHash: hash(newUnit), OldUnitMode: 0600}
	if err = write(e.stage("old.release.unit"), oldUnit, 0600); err != nil {
		t.Fatal(err)
	}
	if err = write(e.stage("new.release.unit"), newUnit, 0600); err != nil {
		t.Fatal(err)
	}
	if err = e.save(j); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err = e.updater(j, req.Fetcher).Prepare(ctx, req.Release); err != nil {
		t.Fatal(err)
	}
	m, err := e.Runner.CaptureMaintenance(ctx)
	if err != nil {
		t.Fatal(err)
	}
	j.Captured = true
	j.Maintenance = m
	if err = e.save(j); err != nil {
		t.Fatal(err)
	}
	if err = e.Runner.QuiesceMaintenance(ctx, m); err != nil {
		t.Fatal(err)
	}
	j.PanelStopAttempted = true
	if err = e.save(j); err != nil {
		t.Fatal(err)
	}
	if err = e.Runner.StopPanel(ctx); err != nil {
		t.Fatal(err)
	}
	if err = update.SnapshotLegacyFixture(ctx, e.Root, e.stage("backup")); err != nil {
		t.Fatal(err)
	}
	j.SnapshotReady = true
	j.SwitchAttempted = true
	if err = e.save(j); err != nil {
		t.Fatal(err)
	}
	updater := e.updater(j, req.Fetcher)
	updater.Controller = importController{engine: e, receipt: j, preflightDone: true}
	if _, err = updater.Apply(ctx, req.Release); err != nil {
		t.Fatal(err)
	}
	if err = write(filepath.Join(e.Root, unitRel), newUnit, 0600); err != nil {
		t.Fatal(err)
	}
	if err = e.Runner.ReloadPanelUnit(ctx); err != nil {
		t.Fatal(err)
	}
	if err = e.Runner.StartPanel(ctx); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(e.Root, "etc/onyx-panel/users.json"), []byte(`{"users":["uncommitted"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	// Simulates power loss with the first signed Go pointer selected and the
	// panel running, but no committed migration receipt.
	if err = e.Recover(ctx); err != nil {
		t.Fatal(err)
	}
	checkOld(t, e.base(), state, false)
	assertFinalTimers(t, f)
	checkCommands(t, f)
	if _, err = os.Lstat(filepath.Join(e.releaseRoot(), "current")); !os.IsNotExist(err) {
		t.Fatal("crash recovery left candidate pointer")
	}
	restored, err := e.load()
	if err != nil || restored.Phase != "rolledback" {
		t.Fatal("missing terminal recovery receipt")
	}
}
