package platform

import (
	"context"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
)

func TestOperatorTrialTypedCommandPolicy(t *testing.T) {
	for _, unit := range []string{migrate.NativeComponentUnitName, migrate.NativeRestoreJobUnitName, migrate.NativeRestoreJobTimerName, migrate.NativeSystemJobUnitName, migrate.NativeSystemJobTimerName, PanelService} {
		for _, verb := range []string{"start", "restart", "stop", "enable", "disable"} {
			c := Command{Executable: Systemctl, Args: []string{verb, unit}}
			if operatorCommandAllowed(true, c) {
				t.Fatalf("independent mutator allowed %s %s", verb, unit)
			}
			if !operatorCommandAllowed(false, c) {
				t.Fatal("production allowlist unexpectedly changed")
			}
		}
		if !operatorCommandAllowed(true, Command{Executable: Systemctl, Args: []string{"show", "--property=LoadState", unit}}) {
			t.Fatal("read-only service inspection refused")
		}
	}
	for _, c := range []Command{{Executable: Systemctl, Args: []string{"restart", "onyx-panel-xray.service"}}, {Executable: Systemctl, Args: []string{"reload", CaddyService}}, {Executable: Systemctl, Args: []string{"start", "--no-block", migrate.NativeUpdateUnitName}}, {Executable: Xray, Args: []string{"api", "statsquery", "--server=127.0.0.1:10085"}}} {
		if !operatorCommandAllowed(true, c) {
			t.Fatalf("ordinary typed action blocked %+v", c)
		}
	}
}
func TestOperatorTrialNoAuthorityFromBuildOrExecutorFlag(t *testing.T) {
	for _, p := range []*migrate.RuntimePermit{nil, &migrate.RuntimePermit{}} {
		if runtimePermitAllowed(p) {
			t.Fatal("runtime accepted zero authority")
		}
		e := LinuxExecutor{Root: "/", AllowHost: true, Permit: p}
		if _, err := e.Run(context.Background(), Command{Executable: Systemctl, Args: []string{"show", "--property=MainPID", PanelService}}); err == nil {
			t.Fatal("unverified executor accessed host")
		}
	}
}
