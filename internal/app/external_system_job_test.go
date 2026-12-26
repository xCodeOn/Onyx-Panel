package app

import (
	"context"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/openflux"
)

func TestFixtureSystemFlushReceiptDelay(t *testing.T) {
	f, r, _ := fixtureSystem(t)
	now := time.Unix(1800000000, 500000000)
	f.Clock = func() time.Time { return now }
	req := SystemRequest{Kind: "service-restart", Target: "modules"}
	ctx := context.Background()
	receipt, e := f.ApplySystem(ctx, req, func(s SystemState) (SystemState, error) { return systemTransition(s, req, "", "") })
	if e != nil || !receipt.Scheduled || receipt.JobID == "" {
		t.Fatal(receipt, e)
	}
	if e = f.ConfirmSystemResponse(ctx, "00000000000000000000000000000000"); e == nil {
		t.Fatal("wrong job acknowledged")
	}
	now = now.Add(4 * time.Second)
	if e = f.ConfirmSystemResponse(ctx, receipt.JobID); e != nil {
		t.Fatal(e)
	}
	if ran, e := f.RunPendingSystemJob(ctx, true); ran || e != nil {
		t.Fatal("ran before actual flush delay", ran, e)
	}
	now = now.Add(1999 * time.Millisecond)
	if ran, e := f.RunPendingSystemJob(ctx, true); ran || e != nil {
		t.Fatal("ran before full 2 seconds", ran, e)
	}
	now = now.Add(time.Millisecond)
	if ran, e := f.RunPendingSystemJob(ctx, true); !ran || e != nil || r.calls != 1 {
		t.Fatal("durable flushed job not dispatched", ran, e)
	}
}
func TestFixtureOpenFluxDynamicServiceOwnership(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	f := FixtureOpenFlux{Root: root, Runtime: &fixtureFluxRuntime{}, ServiceGroup: func(context.Context) (int, error) { return os.Getegid(), nil }}
	ctx := context.Background()
	id := "0123456789abcdef"
	create := func(s OpenFluxState) (OpenFluxState, error) {
		p, e := openflux.CreateProfile(nil, id, "Fixture", "https://docs.yandex.ru/doc", "android", "yandex", "", time.Now())
		if e == nil {
			s.Profiles = append(s.Profiles, p)
		}
		return s, e
	}
	if e := f.ApplyOpenFlux(ctx, create); e != nil {
		t.Fatal(e)
	}
	paths, _ := openflux.ProfilePaths(root, id)
	if e := safeFluxDir(paths.Dir, os.Getegid(), true); e != nil {
		t.Fatal(e)
	}
	_, mode, exists, o, e := readFluxOwned(root, paths.Key)
	if e != nil || !exists || mode != 0640 || !sameFileOwner(o, &fileOwner{os.Geteuid(), os.Getegid()}) {
		t.Fatal("service key ownership mismatch", e)
	}
	if e = os.Chmod(paths.Dir, 0770); e != nil {
		t.Fatal(e)
	}
	if e = f.ApplyOpenFlux(ctx, func(s OpenFluxState) (OpenFluxState, error) {
		p, e := openflux.Rotate(s.Profiles[0], time.Now().Add(time.Hour))
		s.Profiles[0] = p
		return s, e
	}); e == nil {
		t.Fatal("writable service directory accepted")
	}
}

type timerStateFixture struct{ altered bool }

func (t timerStateFixture) Run(_ context.Context, c platform.Command) (platform.Result, error) {
	if c.Executable != platform.Systemctl {
		return platform.Result{}, os.ErrInvalid
	}
	unit := c.Args[len(c.Args)-1]
	common := "LoadState=loaded\nNeedDaemonReload=no\nDropInPaths=\nFragmentPath=/etc/systemd/system/" + unit + "\n"
	if unit == migrate.NativeSystemJobTimerName {
		active := "active"
		if t.altered {
			active = "inactive"
		}
		return platform.Result{Code: 0, Stdout: common + "UnitFileState=enabled\nActiveState=" + active + "\n"}, nil
	}
	if unit != migrate.NativeSystemJobUnitName || !strings.Contains(strings.Join(c.Args, " "), "--property=ExecStart") {
		return platform.Result{}, os.ErrInvalid
	}
	return platform.Result{Code: 0, Stdout: common + "UnitFileState=static\nExecStart={ path=/opt/onyx-next/current/bin/onyx-helper ; argv[]=/opt/onyx-next/current/bin/onyx-helper system-job ; ignore_errors=no ; start_time=[n/a] }\n"}, nil
}
func TestFixtureSystemSupervisorIdentity(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	dir := filepath.Join(root, "etc/systemd/system")
	os.MkdirAll(dir, 0700)
	os.WriteFile(filepath.Join(dir, migrate.NativeSystemJobUnitName), []byte(migrate.NativeSystemJobUnitContent()), 0644)
	os.WriteFile(filepath.Join(dir, migrate.NativeSystemJobTimerName), []byte(migrate.NativeSystemJobTimerContent()), 0644)
	if e := VerifySystemJobSupervisor(context.Background(), root, nil, timerStateFixture{}); e != nil {
		t.Fatal(e)
	}
	if e := VerifySystemJobSupervisor(context.Background(), root, nil, timerStateFixture{altered: true}); e == nil {
		t.Fatal("inactive supervisor accepted")
	}
	os.WriteFile(filepath.Join(dir, migrate.NativeSystemJobUnitName), []byte("[Service]\nExecStart=/bin/true\n"), 0644)
	if e := VerifySystemJobSupervisor(context.Background(), root, nil, timerStateFixture{}); e == nil {
		t.Fatal("substituted unit accepted")
	}
}
