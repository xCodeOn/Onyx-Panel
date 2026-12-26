package host

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

func coordinatorID(v string) bool {
	b, e := hex.DecodeString(v)
	return e == nil && len(b) == 16 && v == strings.ToLower(v)
}
func validateCoordinatedPlan(p protocols.DeploymentPlan, configs []Config) error {
	if p.SyncRelay || p.SyncAWG || len(configs) > 2 {
		return errors.New("invalid coordinated deployment scope")
	}
	for _, s := range p.Steps {
		switch s.Action {
		case protocols.DeployXray, protocols.DeployTUIC, protocols.DeployFirewall:
		default:
			return errors.New("invalid coordinated core step")
		}
	}
	for _, c := range configs {
		if c.Path != XrayConfig && c.Path != TUICConfig {
			return errors.New("invalid coordinated core config")
		}
	}
	return nil
}

// Fixed private System journal schema. Raw fields preserve the exact
// immutable outer receipt bytes while avoiding an app package dependency.
// Only Phase may change when the coordinator commits.
type coordinatorReceipt struct {
	Version               int
	Phase, JobID          string
	Plan, Files, Snapshot json.RawMessage
}

func (d DeploymentEngine) securityCoordinator(id string) (string, string, error) {
	if !coordinatorID(id) {
		return "", "", errors.New("invalid security coordinator")
	}
	data, e := d.base().path(PanelData)
	if e != nil {
		return "", "", e
	}
	raw, mode, e := readStage(filepath.Join(filepath.Dir(data), "system-transaction.json"), 60<<20)
	if e != nil || mode != 0600 {
		return "", "", errors.New("private security coordinator missing")
	}
	var j coordinatorReceipt
	if json.Unmarshal(raw, &j) != nil || j.Version != 2 || j.JobID != "" || (j.Phase != "prepared" && j.Phase != "committed") {
		return "", "", errors.New("invalid security coordinator receipt")
	}
	canon, e := json.Marshal(j)
	if e != nil || !bytes.Equal(canon, raw) {
		return "", "", errors.New("noncanonical security coordinator receipt")
	}
	var p struct {
		Request  struct{ Kind string }
		Security *struct{ ID string }
	}
	if json.Unmarshal(j.Plan, &p) != nil || p.Request.Kind != "security-save" || p.Security == nil || p.Security.ID != id {
		return "", "", errors.New("security coordinator identity mismatch")
	}
	phase := j.Phase
	if phase == "committed" {
		if e = d.verifyCoordinatorAfter(j.Files); e != nil {
			return "", "", e
		}
	}
	j.Phase = "prepared"
	canon, e = json.Marshal(j)
	if e != nil {
		return "", "", e
	}
	return phase, digest(canon), nil
}

// A committed outer record authorizes retaining new runtime only while
// every exact outer candidate is still installed. This check also runs
// during host-first startup recovery, before clearing the inner journal.
func (d DeploymentEngine) verifyCoordinatorAfter(raw json.RawMessage) error {
	var files []struct {
		Path        string
		After       []byte
		AfterMode   uint32
		AfterExists bool
		AfterOwner  *ownerID
	}
	if json.Unmarshal(raw, &files) != nil || len(files) > 2 {
		return errors.New("invalid coordinator file receipt")
	}
	seen := map[string]bool{}
	for _, f := range files {
		if seen[f.Path] {
			return errors.New("duplicate coordinator file")
		}
		seen[f.Path] = true
		var p string
		switch f.Path {
		case PanelData:
			q, e := d.base().path(PanelData)
			if e != nil {
				return e
			}
			p = q
		case "/etc/onyx-panel/unbound.enabled":
			q, e := d.base().path(Users)
			if e != nil {
				return e
			}
			p = filepath.Join(filepath.Dir(q), "unbound.enabled")
		default:
			return errors.New("unexpected coordinator file")
		}
		if f.AfterExists != validOwner(f.AfterOwner) || f.AfterMode > 0777 || !f.AfterExists && (len(f.After) != 0 || f.AfterMode != 0 || f.AfterOwner != nil) {
			return errors.New("invalid coordinator file metadata")
		}
		b, m, o, e := readOwned(p, 16<<20)
		if !f.AfterExists {
			if !os.IsNotExist(e) {
				return errors.New("committed outer marker changed")
			}
		} else if e != nil || !bytes.Equal(b, f.After) || uint32(m) != f.AfterMode || !equalOwner(o, f.AfterOwner) {
			return errors.New("committed outer artifact changed")
		}
	}
	return nil
}

// ResolveCoordinated resolves only the named retained deployment. No journal
// means startup or the failing inner apply already resolved it.
func (d DeploymentEngine) ResolveCoordinated(ctx context.Context, id string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !coordinatorID(id) {
		return errors.New("invalid security coordinator")
	}
	unlock, e := d.lock()
	if e != nil {
		return e
	}
	defer unlock()
	if fi, e := os.Lstat(d.dir()); os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return e
	} else if e = privateTransactionPath(d.dir(), fi); e != nil {
		return e
	}
	raw, m, e := readStage(filepath.Join(d.dir(), "journal.json"), 4<<20)
	if errors.Is(e, os.ErrNotExist) {
		return errors.New("coordinated deployment receipt incomplete")
	}
	var j deploymentJournal
	if e != nil || m != 0600 || json.Unmarshal(raw, &j) != nil || j.Coordinator != id {
		return errors.New("different deployment transaction pending")
	}
	return d.recoverLocked()
}
