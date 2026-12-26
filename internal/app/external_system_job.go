package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// ConfirmSystemResponse is called only after the server flushes the response.
// It is not an HTTP endpoint and never launches a process.
func (f *FixtureSystem) ConfirmSystemResponse(ctx context.Context, id string) error {
	if !updateHex(id, 16) {
		return errors.New("invalid restart receipt")
	}
	return f.locks(func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		j, e := f.loadJob()
		if e != nil {
			return e
		}
		if j.ID != id || j.Phase != "pending" {
			return errors.New("restart receipt mismatch")
		}
		if f.now().Unix() > j.Created+300 {
			return errors.New("restart receipt expired")
		}
		if j.FlushedAtMS != 0 {
			return nil
		}
		j.FlushedAtMS = f.now().UnixMilli()
		if j.FlushedAtMS/1000 < j.Created {
			return errors.New("restart clock moved backwards")
		}
		return f.saveJob(j)
	})
}

// RunQualifiedSystemJob is dispatched exclusively by the separately signed
// helper (systemd timer), never invoked by an HTTP handler.
func RunQualifiedSystemJob(ctx context.Context, permit *migrate.RuntimePermit) error {
	if e := controllerRoot("/", permit); e != nil {
		return e
	}
	// Only fixed path and exact legacy environment field. The unit is root-owned.
	b, _, exists, owner, e := readSystemOwned("/", systemUnit)
	if e != nil || !exists || owner.UID != 0 {
		return errors.New("installed panel unit identity unavailable")
	}
	domain := ""
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "Environment=ONYX_DOMAIN=") {
			if domain != "" {
				return errors.New("ambiguous panel domain")
			}
			domain = strings.TrimPrefix(line, "Environment=ONYX_DOMAIN=")
		}
	}
	if domain == "" || strings.ContainsAny(domain, " \t\r\n\"'/:@?#\\") {
		return errors.New("invalid panel domain")
	}
	digest := ""
	if b, _, exists, o, e := readAppOwned("/", migrate.TUICDigestPath, 128, 0022); e == nil && exists && o.UID == 0 && updateHex(strings.TrimSpace(string(b)), 32) {
		digest = strings.TrimSpace(string(b))
	}
	xrayDigest := ""
	if b, m, exists, o, e := readAppOwned("/", migrate.XrayDigestPath, 128, 0077); e == nil && exists && m == 0600 && o.UID == 0 && o.GID == 0 && updateHex(strings.TrimSpace(string(b)), 32) {
		xrayDigest = strings.TrimSpace(string(b))
	}
	if xrayDigest == "" {
		return errors.New("trusted Xray executable digest unavailable")
	}
	commands := platform.LinuxExecutor{Root: "/", AllowHost: true, Permit: permit, TUICCoreSHA256: digest, XrayCoreSHA256: xrayDigest}
	if e = VerifySystemJobSupervisor(ctx, "/", permit, commands); e != nil {
		return e
	}
	collector := platform.TrafficCollector{Commands: commands, Paths: store.LegacyPaths(), TUICStatsAddress: "127.0.0.1:10086"}
	services := platform.ServiceJobs{Root: "/", Commands: commands, BeforeCounterReset: func(ctx context.Context, _ []string) error { return collector.Collect(ctx) }, CheckTimeout: 20 * time.Second, TUICCoreSHA256: digest}
	mux := &SystemRuntimeMux{Services: services, PanelProbe: platform.LoopbackPanelProbe{Domain: domain, AllowHost: true}, ExternalWorker: true}
	f := &FixtureSystem{Root: "/", Permit: permit, Runtime: mux, JobWorkerReady: true}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	// Never touch unrelated DNS/firewall/Caddy transactions with this worker.
	j, e := f.loadJob()
	if os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return e
	} else if (j.Phase == "done" || j.Phase == "failed") && !(j.Plan.Request.Kind == "panel-path" || j.Plan.Request.Target == "panel") {
		return nil
	} else if j.FlushedAtMS == 0 && j.Phase != "done" && j.Phase != "failed" {
		return f.locks(func() error {
			pending, e := f.loadJob()
			if e != nil {
				return e
			}
			if pending.ID != j.ID || pending.Phase != "pending" || pending.FlushedAtMS != 0 || f.now().Unix() < pending.Created+300 {
				return nil
			}
			pending.Phase = "failed"
			pending.Files = nil
			pending.Plan.Files = nil
			if e = f.saveJob(pending); e != nil {
				return e
			}
			f.jobStatus(pending, "Ответ не подтверждён; перезапуск отменён.")
			return nil
		})
	}
	if j.Plan.Request.Kind == "panel-path" || j.Plan.Request.Target == "panel" {
		version, panelDigest, e := migrate.VerifyInstalledReleaseArtifact("bin/onyx-panel")
		if e != nil {
			return e
		}
		w := SystemMaintenanceWorker{Controller: f, Runtime: LinuxPanelMaintenance{Services: services, Probe: SystemMaintenanceProbe{Root: "/", Domain: domain, Version: version, BinarySHA256: panelDigest, Permit: permit, Commands: commands}}}
		_, e = w.RunPending(ctx)
		return e
	}
	// Reject active TUIC before any module is restarted unless an approved
	// signed core composition supplies its hash. This helper has no such input.
	if status, e := services.Inspect(ctx, "onyx-panel-tuic.service"); e != nil || status.Active == "active" && digest == "" {
		return errors.New("module restart requires independently approved TUIC identity")
	}
	lock, e := migrate.AcquireInstallerLock(ctx, "/", permit)
	if e != nil {
		return e
	}
	defer lock.Close()
	if e = (&SystemMaintenanceWorker{Controller: f}).otherMaintenance(); e != nil {
		return e
	}
	if _, exists, e := (&SystemMaintenanceWorker{Controller: f}).marker(); e != nil || exists {
		return errors.New("panel maintenance pending")
	}
	_, e = f.RunPendingSystemJob(ctx, true)
	return e
}

// VerifySystemJobSupervisor verifies installed static unit and active timer
// before composition may advertise scheduling availability. No timer start.
func VerifySystemJobSupervisor(ctx context.Context, root string, permit *migrate.RuntimePermit, commands platform.CommandExecutor) error {
	return verifyExternalJobSupervisor(ctx, root, permit, commands, migrate.NativeSystemJobUnitName, migrate.NativeSystemJobUnitContent(), migrate.NativeSystemJobTimerName, migrate.NativeSystemJobTimerContent(), "system-job")
}
func VerifyRestoreJobSupervisor(ctx context.Context, root string, permit *migrate.RuntimePermit, commands platform.CommandExecutor) error {
	return verifyExternalJobSupervisor(ctx, root, permit, commands, migrate.NativeRestoreJobUnitName, migrate.NativeRestoreJobUnitContent(), migrate.NativeRestoreJobTimerName, migrate.NativeRestoreJobTimerContent(), "restore-job")
}
func verifyExternalJobSupervisor(ctx context.Context, root string, permit *migrate.RuntimePermit, commands platform.CommandExecutor, unit, unitContent, timer, timerContent, mode string) error {
	if e := controllerRoot(root, permit); e != nil {
		return e
	}
	if commands == nil {
		return errors.New("system job supervisor unavailable")
	}
	for _, row := range []struct {
		name, content string
		timer         bool
	}{{unit, unitContent, false}, {timer, timerContent, true}} {
		canonical := "/etc/systemd/system/" + row.name
		raw, _, exists, owner, e := readAppOwned(root, filepath.Join(root, canonical), 64<<10, 0022)
		if e != nil || !exists || owner.UID != os.Geteuid() || string(raw) != row.content {
			return errors.New("system job supervisor unit not approved")
		}
		args := []string{"show", "--property=LoadState"}
		if row.timer {
			args = append(args, "--property=ActiveState")
		}
		args = append(args, "--property=UnitFileState", "--property=FragmentPath", "--property=NeedDaemonReload", "--property=DropInPaths")
		if !row.timer {
			args = append(args, "--property=ExecStart")
		}
		args = append(args, row.name)
		sub, cancel := context.WithTimeout(ctx, 5*time.Second)
		result, e := commands.Run(sub, platform.Command{Executable: platform.Systemctl, Args: args})
		cancel()
		if e != nil || result.Code != 0 || len(result.Stdout) > 64<<10 {
			return errors.New("system job supervisor state unavailable")
		}
		fields := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(result.Stdout), "\n") {
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				return errors.New("invalid systemd job metadata")
			}
			if _, seen := fields[k]; seen {
				return errors.New("duplicate systemd property")
			}
			fields[k] = v
		}
		if len(fields) != 6 || fields["LoadState"] != "loaded" || fields["NeedDaemonReload"] != "no" || fields["DropInPaths"] != "" || fields["FragmentPath"] != canonical {
			return errors.New("system job supervisor systemd mismatch")
		}
		if row.timer {
			if fields["UnitFileState"] != "enabled" || fields["ActiveState"] != "active" {
				return errors.New("system job timer not active")
			}
		} else {
			expected := "{ path=/opt/onyx-next/current/bin/onyx-helper ; argv[]=/opt/onyx-next/current/bin/onyx-helper " + mode + " ; ignore_errors=no ;"
			if fields["UnitFileState"] != "static" || !strings.HasPrefix(fields["ExecStart"], expected) || !strings.HasSuffix(fields["ExecStart"], " }") || strings.Count(fields["ExecStart"], "{") != 1 || strings.Count(fields["ExecStart"], "}") != 1 {
				return errors.New("system job executable differs")
			}
		}
	}
	return nil
}
