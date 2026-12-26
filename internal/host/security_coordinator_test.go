package host

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

func putCoordinator(t *testing.T, d DeploymentEngine, id, phase string, variant string) {
	t.Helper()
	plan, _ := json.Marshal(map[string]any{"Request": map[string]any{"Kind": "security-save"}, "Security": map[string]any{"ID": id, "Variant": variant}})
	j := coordinatorReceipt{Version: 2, Phase: phase, Plan: plan, Files: json.RawMessage("[]"), Snapshot: json.RawMessage("null")}
	b, _ := json.Marshal(j)
	p, e := d.base().path(PanelData)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(filepath.Dir(p), "system-transaction.json"), b, 0600); e != nil {
		t.Fatal(e)
	}
}
func TestCoordinatedDeploymentRecoveryFollowsExactOuterReceipt(t *testing.T) {
	for _, phase := range []string{"prepared", "committed"} {
		t.Run(phase, func(t *testing.T) {
			d, r := deploySetup(t)
			ctx := context.Background()
			id := strings.Repeat("a", 32)
			deployPut(t, d, XrayConfig, []byte("{ \"old\": 1 }\n"), 0640)
			putCoordinator(t, d, id, "prepared", "initial")
			p := protocols.DeploymentPlan{SyncXray: true, Steps: []protocols.DeploymentStep{{Action: protocols.DeployXray}}}
			rep, e := d.ApplyCoordinated(ctx, p, []Config{{Path: XrayConfig, Data: []byte(`{"new":2}`)}}, id)
			if e != nil || !rep.AwaitingCoordinator || rep.Committed {
				t.Fatal(rep, e)
			}
			if got, _ := deployGet(t, d, XrayConfig); got != `{"new":2}` {
				t.Fatal(got)
			}
			// Wrong immutable outer bytes with same ID cannot authorize finalization.
			putCoordinator(t, d, id, phase, "tampered")
			if e = d.Recover(ctx); e == nil {
				t.Fatal("mismatched receipt accepted")
			}
			putCoordinator(t, d, id, phase, "initial")
			if e = d.Recover(ctx); e != nil {
				t.Fatal(e)
			}
			got, mode := deployGet(t, d, XrayConfig)
			if mode != 0640 {
				t.Fatal(mode)
			}
			if phase == "prepared" {
				if got != "{ \"old\": 1 }\n" || r.restores != 1 {
					t.Fatal(got, r.restores)
				}
			} else if got != `{"new":2}` || r.restores != 0 {
				t.Fatal(got, r.restores)
			}
			if _, e = os.Stat(d.dir()); !os.IsNotExist(e) {
				t.Fatal("retained journal not finalized", e)
			}
		})
	}
}
