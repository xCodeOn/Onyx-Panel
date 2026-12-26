package migrate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type stubRelaySwitch struct {
	root                                                 string
	running                                              bool
	calls                                                []string
	failValidate, failNewHealth, failStart, failRecovery bool
	old, new                                             string
}

func (r *stubRelaySwitch) digest() string {
	p := filepath.Join(r.root, strings.TrimPrefix(WebRelayInstallPath, "/"))
	b, e := os.ReadFile(p)
	if e != nil {
		return ""
	}
	return hash(b)
}
func (r *stubRelaySwitch) ValidateCandidate(_ context.Context, p, digest string) error {
	r.calls = append(r.calls, "validate")
	b, e := os.ReadFile(p)
	if e != nil || hash(b) != digest || r.failValidate {
		return errors.New("candidate invalid")
	}
	if !r.running || r.digest() != r.old {
		return errors.New("old replica interrupted before validation")
	}
	return nil
}
func (r *stubRelaySwitch) StopRelay(context.Context) error {
	r.calls = append(r.calls, "stop")
	r.running = false
	return nil
}
func (r *stubRelaySwitch) StartRelay(context.Context) error {
	r.calls = append(r.calls, "start")
	if (r.failStart && r.digest() == r.new) || (r.failRecovery && r.digest() == r.old) {
		return errors.New("injected restart fault")
	}
	r.running = true
	return nil
}
func (r *stubRelaySwitch) ConfirmRelayHealth(_ context.Context, digest string) error {
	r.calls = append(r.calls, "health:"+digest)
	if !r.running || r.digest() != digest || r.failNewHealth && digest == r.new {
		return errors.New("injected failed traffic or identity")
	}
	return nil
}
func setupRelaySwitchFixture(t *testing.T) (relaySwitchFixture, *stubRelaySwitch, []byte, []byte) {
	t.Helper()
	root, work := t.TempDir(), t.TempDir()
	// Preserve previously qualified private fixture semantics.
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(work, 0700); e != nil {
		t.Fatal(e)
	}
	putDiscovery(t, root, relaySwitchFixtureMarker, relaySwitchFixtureMarkerContents, 0600)
	old, new := []byte("synthetic original fixture payload"), []byte("synthetic native fixture payload")
	putDiscovery(t, root, strings.TrimPrefix(WebRelayInstallPath, "/"), string(old), 0755)
	for i, p := range fixtureProtectedRelayFiles {
		mode := os.FileMode(0640)
		if i == 1 {
			mode = 0400
		}
		if i == 2 {
			mode = 0644
		}
		putDiscovery(t, root, p, "protected "+p, mode)
	}
	runner := &stubRelaySwitch{root: root, running: true, old: hash(old), new: hash(new)}
	return relaySwitchFixture{root, work, runner}, runner, old, new
}
func TestWebRelaySwitchFixtureCommitAndRollback(t *testing.T) {
	for _, scenario := range []string{"commit", "validation refused", "candidate restart fault", "traffic fault", "rollback runtime fault"} {
		t.Run(scenario, func(t *testing.T) {
			s, r, old, new := setupRelaySwitchFixture(t)
			switch scenario {
			case "validation refused":
				r.failValidate = true
			case "candidate restart fault":
				r.failStart = true
			case "traffic fault":
				r.failNewHealth = true
			case "rollback runtime fault":
				r.failNewHealth = true
				r.failRecovery = true
			}
			e := s.apply(context.Background(), hash(old), hash(new), new)
			j, je := s.load()
			if je != nil {
				t.Fatal(je)
			}
			if scenario == "commit" {
				if e != nil || j.Phase != "committed" || r.digest() != hash(new) || !r.running {
					t.Fatalf("commit failed: %v, %v", e, j.Phase)
				}
			} else if scenario == "rollback runtime fault" {
				if e == nil || j.Phase != "switching" || r.digest() != hash(old) || r.running {
					t.Fatalf("rollback failure misreported: %v, %v", e, j.Phase)
				}
				r.failRecovery = false
				if e = s.recover(); e != nil {
					t.Fatal(e)
				}
				j, _ = s.load()
				if j.Phase != "rolledback" || r.digest() != hash(old) || !r.running {
					t.Fatal("explicit recovery failed")
				}
			} else {
				if e == nil || j.Phase != "rolledback" || r.digest() != hash(old) || !r.running {
					t.Fatalf("rollback failed: %v, %v", e, j.Phase)
				}
				if scenario == "validation refused" {
					for _, call := range r.calls {
						if call == "stop" || call == "start" {
							t.Fatal("invalid candidate affected old service")
						}
					}
				}
			}
			if e = s.checkProtected(j); e != nil {
				t.Fatal(e)
			}
			backup, mode, e := read(s.stage("old.bin"), maxWebRelaySize)
			if e != nil || mode != 0600 || string(backup) != string(old) {
				t.Fatal("private exact backup mismatch")
			}
			if e = s.checkExecutable(r.digest()); e != nil {
				t.Fatal(e)
			}
			if e = s.apply(context.Background(), hash(old), hash(new), new); e == nil {
				t.Fatal("terminal transaction replay allowed")
			}
		})
	}
}

func TestWebRelaySwitchFixtureInterruptionAndTamper(t *testing.T) {
	for _, scenario := range []string{"prepared", "stopped", "switched", "started", "backup tampered", "unknown current", "protected altered"} {
		t.Run(scenario, func(t *testing.T) {
			s, r, old, new := setupRelaySwitchFixture(t)
			if e := write(s.stage("old.bin"), old, 0600); e != nil {
				t.Fatal(e)
			}
			if e := write(s.stage("new.bin"), new, 0755); e != nil {
				t.Fatal(e)
			}
			protected, e := s.snapshotProtected()
			if e != nil {
				t.Fatal(e)
			}
			phase := "switching"
			if scenario == "prepared" {
				phase = "prepared"
			}
			j := relaySwitchFixtureJournal{1, phase, hash(old), hash(new), protected}
			if e = s.save(j); e != nil {
				t.Fatal(e)
			}
			p, e := s.path()
			if e != nil {
				t.Fatal(e)
			}
			switch scenario {
			case "stopped":
				r.running = false
			case "switched":
				r.running = false
				e = write(p, new, 0755)
			case "started":
				e = write(p, new, 0755)
			case "backup tampered":
				e = write(s.stage("old.bin"), []byte("bad backup"), 0600)
			case "unknown current":
				e = write(p, []byte("third party changed"), 0755)
			case "protected altered":
				e = write(filepath.Join(s.root, fixtureProtectedRelayFiles[0]), []byte("external edit"), 0640)
			}
			if e != nil {
				t.Fatal(e)
			}
			before := r.digest()
			e = s.recover()
			if scenario == "backup tampered" || scenario == "unknown current" || scenario == "protected altered" {
				if e == nil || r.digest() != before || len(r.calls) != 0 {
					t.Fatal("unsafe recovery wrote or stopped external state")
				}
				j2, _ := s.load()
				if j2.Phase != "switching" {
					t.Fatal("unsafe recovery lost journal")
				}
				return
			}
			if e != nil || r.digest() != hash(old) || !r.running {
				t.Fatalf("interrupted rollback failed: %v", e)
			}
			j2, _ := s.load()
			if j2.Phase != "rolledback" {
				t.Fatal("recovery not terminal")
			}
			if e = s.checkProtected(j2); e != nil {
				t.Fatal(e)
			}
			if scenario == "prepared" {
				for _, call := range r.calls {
					if call == "stop" || call == "start" {
						t.Fatal("prepared recovery interrupted old service")
					}
				}
			}
		})
	}
}

func TestWebRelaySwitchFixtureGate(t *testing.T) {
	s, r, old, new := setupRelaySwitchFixture(t)
	if ProductionAllowed() {
		t.Fatal("production lock opened")
	}
	if e := os.Remove(filepath.Join(s.root, relaySwitchFixtureMarker)); e != nil {
		t.Fatal(e)
	}
	if e := s.apply(context.Background(), hash(old), hash(new), new); e == nil || len(r.calls) != 0 {
		t.Fatal("fixture without explicit marker accepted")
	}
	s.root = "/"
	if e := s.apply(context.Background(), hash(old), hash(new), new); e == nil || len(r.calls) != 0 {
		t.Fatal("live root accepted")
	}
}
