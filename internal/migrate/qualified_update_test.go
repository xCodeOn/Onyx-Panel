package migrate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

func TestQualifiedUpdateClosedBeforeHostAccess(t *testing.T) {
	if _, e := RunQualifiedUpdateJob(context.Background()); !errors.Is(e, ErrProductionLocked) {
		t.Fatal(e)
	}
	ctl := &qualifiedUpdateController{permit: &RuntimePermit{}}
	if e := ctl.Activate(context.Background(), "/opt/onyx-next/releases/"+strings.Repeat("a", 64), []string{"onyx-panel"}); !errors.Is(e, ErrProductionLocked) {
		t.Fatal(e)
	}
	if _, e := ctl.command(context.Background(), "stop", PanelService); !errors.Is(e, ErrProductionLocked) {
		t.Fatal(e)
	}
}
func TestQualifiedUpdateIndependentCandidateReceipt(t *testing.T) {
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	d := strings.Repeat("a", 64)
	m := Manifest{Format: 1, Scope: ScopeProduction, Source: "4.0.0", Target: "4.0.1", BinarySHA256: d, Passed: RequiredQualifications()}
	s, e := Sign(m, key)
	if e != nil {
		t.Fatal(e)
	}
	if e = candidateReceipt(s, pub, "4.0.0", "4.0.1", d); e != nil {
		t.Fatal(e)
	}
	for _, x := range [][3]string{{"3.1.5", "4.0.1", d}, {"4.0.0", "4.0.2", d}, {"4.0.0", "4.0.1", strings.Repeat("b", 64)}} {
		if candidateReceipt(s, pub, x[0], x[1], x[2]) == nil {
			t.Fatal("mismatch accepted")
		}
	}
	m.Scope = ScopeFixture
	s, e = Sign(m, key)
	if e != nil {
		t.Fatal(e)
	}
	if candidateReceipt(s, pub, m.Source, m.Target, d) == nil {
		t.Fatal("fixture receipt accepted")
	}
	if qualificationID("4.0.0", d) == qualificationID("4.0.1", d) {
		t.Fatal("different release identities collide")
	}
}
func TestQualifiedUpdateOnlyPanelRuntime(t *testing.T) {
	m := update.Manifest{Version: "4.0.1", Files: []update.Artifact{{Path: "bin/onyx-panel", Size: 1, Mode: 0755, Service: "onyx-panel"}, {Path: "bin/onyx-updater", Size: 1, Mode: 0755}, {Path: "bin/onyx-helper", Size: 1, Mode: 0755}}}
	if _, e := qualifiedUpdateManifest(m); e != nil {
		t.Fatal(e)
	}
	m.Files[1].Service = "xray"
	if _, e := qualifiedUpdateManifest(m); e == nil {
		t.Fatal("unknown service accepted")
	}
	for _, args := range [][]string{{"stop", "xray.service"}, {"restart", PanelService}, {"daemon-reload"}, {"enable", PanelService}} {
		if allowedUpdateSystemctl(args) {
			t.Fatal(args)
		}
	}
	if !allowedUpdateSystemctl([]string{"stop", PanelService}) || !allowedUpdateSystemctl([]string{"start", PanelService}) {
		t.Fatal("approved command rejected")
	}
	if _, e := parseUpdateUnitStatus("LoadState=loaded\nActiveState=active\nMainPID=1\nFragmentPath=/etc/systemd/system/sshd.service"); e == nil {
		t.Fatal("unapproved unit accepted")
	}
}
