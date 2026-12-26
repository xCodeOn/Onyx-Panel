package protocols

import (
	"strings"
	"testing"
)

func TestDeployGolden(t *testing.T) {
	var gold struct {
		Cases []struct {
			Name     string
			Old, New []Object
			State    DeploymentState
			Units    map[string]string
			Firewall struct {
				Script   string
				TCP, UDP []int
				Routes   []InterfaceRoute
			}
			Calls [][]string
		}
		AWG struct {
			User         Object
			Config, Meta string
		}
	}
	fixture(t, "deploy.json", &gold)
	for _, c := range gold.Cases {
		t.Run(c.Name, func(t *testing.T) {
			for _, u := range c.New {
				if isDirect(u) && isEnabled(u) {
					a, e := RenderDirectUnit(u)
					if e != nil {
						t.Fatal(e)
					}
					if a.Content != c.Units[a.Path] {
						t.Fatalf("unit differs: %s", a.Path)
					}
				}
			}
			f, e := RenderFirewall(c.State, c.New)
			if e != nil {
				t.Fatal(e)
			}
			if f.Script.Content != c.Firewall.Script {
				t.Fatalf("firewall differs:\n%s\nexpected:\n%s", f.Script.Content, c.Firewall.Script)
			}
			equivalent(t, f.TCP, c.Firewall.TCP)
			equivalent(t, f.UDP, c.Firewall.UDP)
			equivalent(t, f.Routes, c.Firewall.Routes)
			plan, e := PlanDeployment(c.State, c.Old, c.New)
			if e != nil {
				t.Fatal(e)
			}
			restart, disable := []string{}, []string{}
			for _, s := range plan.Steps {
				if s.Action == DeployRestart && !strings.HasPrefix(s.Unit, "onyx-panel-awg@") {
					restart = append(restart, s.Unit)
				}
				if s.Action == DeployDisable && !strings.HasPrefix(s.Unit, "onyx-panel-awg@") {
					disable = append(disable, s.Unit)
				}
			}
			wantR, wantD := []string{}, []string{}
			for _, call := range c.Calls {
				if len(call) == 3 && call[0] == "systemctl" && call[1] == "restart" {
					wantR = append(wantR, call[2])
				}
				if len(call) == 4 && call[0] == "systemctl" && call[1] == "disable" {
					wantD = append(wantD, call[3])
				}
			}
			if c.Name == "metadata rename" {
				if len(plan.Steps) != 0 {
					t.Fatalf("metadata-only plan would change runtime: %+v", plan.Steps)
				}
				return
			}
			equivalent(t, restart, wantR)
			equivalent(t, disable, wantD)
		})
	}
	artifacts, e := RenderAWGArtifacts(gold.AWG.User)
	if e != nil {
		t.Fatal(e)
	}
	if artifacts[0].Content != gold.AWG.Config || artifacts[1].Content != gold.AWG.Meta {
		t.Fatalf("AWG artifact mismatch: %+v", artifacts)
	}
	// Actual inventory includes unchanged active AWG and a stale orphan. It
	// must remove the orphan once, not restart the unchanged active AWG.
	uid := str(gold.AWG.User["id"])
	files := map[string]string{uid + ".conf": artifacts[0].Content, uid + ".json": artifacts[1].Content, "aabbccddeeff0011.conf": "old", "aabbccddeeff0011.json": "old"}
	p, e := PlanDeployment(DeploymentState{Restart: true, AWGFiles: files, AWGActive: map[string]bool{uid: true}}, []Object{gold.AWG.User}, []Object{gold.AWG.User})
	if e != nil {
		t.Fatal(e)
	}
	disables, restarts := 0, 0
	for _, s := range p.Steps {
		if s.Action == DeployDisable {
			disables++
		}
		if s.Action == DeployRestart {
			restarts++
		}
	}
	if disables != 1 || restarts != 0 {
		t.Fatalf("unexpected AWG plan %+v", p.Steps)
	}
}
func TestDeployRejectsUnsafeValues(t *testing.T) {
	if _, e := RenderDirectUnit(Object{"id": "unsafe;command", "secret": "00", "backend_port": 1, "stats_port": 2}); e == nil {
		t.Fatal("unsafe unit ID accepted")
	}
	if _, e := RenderFirewall(DeploymentState{ExternalInterface: "eth0;command"}, nil); e == nil {
		t.Fatal("unsafe external interface accepted")
	}
	secret := "dd" + strings.Repeat("a", 30)
	v, e := MTProtoSecrets(Object{"secret": secret})
	if e != nil || len(v) != 1 || v[0] != secret {
		t.Fatalf("32-char dd secret should be preserved: %v %v", v, e)
	}
}
