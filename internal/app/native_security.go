package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type SecurityPolicyPlan struct {
	ID            string
	Before, After json.RawMessage // exact canonical bypass state, no credential conversion
}
type SecurityRuntimeFinalizer interface {
	FinalizeSecurity(context.Context, SystemPlan) error
}

func (f *FixtureSystem) finalizeSecurity(ctx context.Context, p SystemPlan) error {
	if p.Request.Kind != "security-save" {
		return nil
	}
	r, ok := f.Runtime.(SecurityRuntimeFinalizer)
	if !ok {
		return errors.New("security coordinator finalizer unavailable")
	}
	if e := r.FinalizeSecurity(ctx, p); e != nil {
		return errors.New("security coordinator finalization pending")
	}
	return nil
}
func policyDocument(raw []byte) (store.Document, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var obj store.Document
	if e := d.Decode(&obj); e != nil || obj == nil {
		return nil, errors.New("invalid security policy document")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return nil, errors.New("invalid trailing security policy")
	}
	return obj, nil
}
func securityPlanBypasses(p *SecurityPolicyPlan) (store.Document, store.Document, error) {
	if p == nil {
		return nil, nil, errors.New("security plan missing")
	}
	id, e := hex.DecodeString(p.ID)
	if e != nil || len(id) != 16 || hex.EncodeToString(id) != p.ID || len(p.Before) > 1<<20 || len(p.After) > 1<<20 {
		return nil, nil, errors.New("invalid security plan identity")
	}
	b, e := policyDocument(p.Before)
	if e != nil {
		return nil, nil, e
	}
	n, e := policyDocument(p.After)
	if e != nil {
		return nil, nil, e
	}
	return b, n, nil
}
func validateSecurityPolicyPlan(p SystemPlan, files []systemFile) error {
	before, after, e := securityPlanBypasses(p.Security)
	if e != nil {
		return e
	}
	if e = validateSystemTransition(p.Before, p.After, p.Request); e != nil {
		return e
	}
	markerChanged, dataChanged := p.Before.Unbound != p.After.Unbound, !jsonEqual(before, after)
	markerFound, dataFound := false, false
	for _, f := range files {
		switch f.Path {
		case systemUnbound:
			if markerFound || !markerChanged || f.BeforeExists != p.Before.Unbound || f.AfterExists != p.After.Unbound || f.AfterExists && string(f.After) != "1\n" {
				return errors.New("invalid security marker receipt")
			}
			markerFound = true
		case systemPanelData:
			if dataFound || !dataChanged || !f.BeforeExists || !f.AfterExists {
				return errors.New("invalid security data receipt")
			}
			old, e := policyDocument(f.Before)
			if e != nil {
				return e
			}
			next, e := policyDocument(f.After)
			if e != nil {
				return e
			}
			if !jsonEqual(doc(old["bypass"]), before) || !jsonEqual(doc(next["bypass"]), after) {
				return errors.New("security data receipt mismatch")
			}
			old["bypass"] = after
			if store.Boolean(before["honeypot"]) != store.Boolean(after["honeypot"]) {
				recordDefensePending(old, store.Boolean(after["honeypot"]))
			}
			if !jsonEqual(old, next) {
				return errors.New("unrelated field changed in security receipt")
			}
			dataFound = true
		default:
			return errors.New("unexpected security file")
		}
	}
	if markerChanged != markerFound || dataChanged != dataFound {
		return errors.New("incomplete security receipt")
	}
	return nil
}

// ApplySecuritySave uses one existing outer system transaction plus a retained
// inner host deployment transaction. Lock order: network mutex -> system mutex
// -> Data -> Users -> system-controller -> deployment. No nested Data lock.
func (f *FixtureSystem) ApplySecuritySave(ctx context.Context, n *FixtureNetwork, transition func(NetworkState) (NetworkState, error)) error {
	if f == nil || n == nil || n.Root != f.Root || n.Permit != f.Permit || n.Runtime == nil || f.Runtime == nil || transition == nil {
		return unavailableNetwork()
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return f.locks(func() error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if e := f.recoverLocked(ctx); e != nil {
			return e
		}
		if j, e := f.loadJob(); e == nil && (j.Phase == "pending" || j.Phase == "running") {
			return errors.New("system restart already pending")
		} else if e != nil && !os.IsNotExist(e) {
			return e
		}
		r := SystemRequest{Kind: "security-save"}
		oldSystem, data, e := f.load(ctx, r)
		if e != nil {
			return e
		}
		oldNetwork, _, e := n.load()
		if e != nil {
			return e
		}
		if oldNetwork.Unbound != oldSystem.Unbound {
			return errors.New("security state marker mismatch")
		}
		in, e := cloneNetwork(oldNetwork)
		if e != nil {
			return e
		}
		next, e := transition(in)
		if e != nil {
			return e
		}
		// Only bypass and resolver state may be changed by this form.
		check := next
		check.Bypass = oldNetwork.Bypass
		check.Unbound = oldNetwork.Unbound
		if !jsonEqual(check, oldNetwork) {
			return errors.New("unexpected security network mutation")
		}
		next.Bypass = mergeUnknown(oldNetwork.Bypass, protocols.NormalizeBypass(next.Bypass), "fragment", "fp_rotation", "fp_pool", "least_ping", "hopping_ports", "honeypot", "ipv6")
		if e = checkDefenseTransition(n.DefensePort, oldNetwork, next, data, n.Xray); e != nil {
			return e
		}
		if !next.Unbound && oldSystem.Adblock.Enabled {
			return invalidNetwork("Сначала выключите антирекламу — она работает через этот резолвер.")
		}
		if next.Unbound == oldNetwork.Unbound && jsonEqual(next.Bypass, oldNetwork.Bypass) {
			return nil
		}
		r.Enabled = next.Unbound
		afterSystem := deepSystem(oldSystem)
		afterSystem.Unbound = next.Unbound
		id := make([]byte, 16)
		if _, e = rand.Read(id); e != nil {
			return e
		}
		oldJSON, e := json.Marshal(oldNetwork.Bypass)
		if e != nil {
			return e
		}
		newJSON, e := json.Marshal(next.Bypass)
		if e != nil {
			return e
		}
		plan := SystemPlan{Request: r, Before: oldSystem, After: afterSystem, Security: &SecurityPolicyPlan{hex.EncodeToString(id), oldJSON, newJSON}}
		var files []systemFile
		add := func(path string, b []byte, exists bool) error {
			old, m, ex, owner, e := readSystemOwned(f.Root, path)
			if e != nil {
				return e
			}
			mode, newOwner, e := f.Ownership.selectFile(path, m, 0600, owner, exists, systemForbidden(path))
			if e != nil {
				return e
			}
			if !exists {
				b = nil
				mode = 0
			}
			if ex == exists && (!exists || m == mode && bytes.Equal(old, b)) {
				return nil
			}
			files = append(files, systemFile{path, old, b, m, mode, ex, exists, owner, newOwner})
			plan.Files = append(plan.Files, SystemCandidate{path, b, exists, mode})
			return nil
		}
		if next.Unbound != oldSystem.Unbound {
			if e = add(systemUnbound, []byte("1\n"), next.Unbound); e != nil {
				return e
			}
		}
		if !jsonEqual(next.Bypass, oldNetwork.Bypass) {
			data["bypass"] = next.Bypass
			if store.Boolean(oldNetwork.Bypass["honeypot"]) != store.Boolean(next.Bypass["honeypot"]) {
				recordDefensePending(data, store.Boolean(next.Bypass["honeypot"]))
			}
			b, e := json.MarshalIndent(data, "", "  ")
			if e != nil {
				return e
			}
			if e = add(systemPanelData, append(b, '\n'), true); e != nil {
				return e
			}
		}
		return f.applyLocked(ctx, plan, files, "")
	})
}
