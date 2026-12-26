package platform

import (
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"testing"
)

func TestExternalUpdateCommandWhitelist(t *testing.T) {
	valid := []Command{
		{Systemctl, []string{"start", "--no-block", migrate.NativeUpdateUnitName}},
		{Systemctl, []string{"show", "--all", "--property=LoadState", "--property=ActiveState", "--property=UnitFileState", "--property=FragmentPath", "--property=NeedDaemonReload", "--property=DropInPaths", "--property=ExecStart", "--property=Job", migrate.NativeUpdateUnitName}},
	}
	for _, c := range valid {
		if !allowed("/", c) {
			t.Fatal("fixed update command rejected")
		}
		v := append([]string(nil), c.Args...)
		v[len(v)-1] = "user-controlled.service"
		if allowed("/", Command{Systemctl, v}) {
			t.Fatal("arbitrary unit accepted")
		}
	}
	for _, c := range []Command{{Systemctl, []string{"restart", migrate.NativeUpdateUnitName}}, {Systemctl, []string{"start", "--no-block", PanelService}}, {Systemctl, []string{"start", "--no-block", migrate.NativeUpdateUnitName, "extra.service"}}} {
		if allowed("/", c) {
			t.Fatal("unexpected update operation allowed")
		}
	}
}

func TestQualifiedComponentInventoryWhitelist(t *testing.T) {
	for _, pattern := range []string{"onyx-panel-openflux*.service", "onyx-panel-awg@*.service"} {
		args := []string{"list-units", "--all", "--type=service", "--no-legend", "--plain", "--no-pager", pattern}
		if !allowed("/", Command{Systemctl, args}) {
			t.Fatal("fixed component inventory rejected")
		}
		args[len(args)-1] = "*.service"
		if allowed("/", Command{Systemctl, args}) {
			t.Fatal("unrestricted inventory accepted")
		}
	}
}
