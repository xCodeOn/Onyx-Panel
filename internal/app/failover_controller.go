package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/workers"
)

// networkFailoverController bridges the background worker to the same atomic
// NetworkController used by the interactive routing/Reality/cascade pages.
// It never writes cascade state directly outside that deployment transaction.
type networkFailoverController struct{ a *App }

func (n networkFailoverController) Snapshot(ctx context.Context) (workers.FailoverSnapshot, error) {
	var result workers.FailoverSnapshot
	if n.a == nil {
		return result, errors.New("failover unavailable")
	}
	p := n.a.state
	e := store.WithLock(p.Data+".lock", func() error {
		return store.WithLock(p.Users+".lock", func() error {
			if e := ctx.Err(); e != nil {
				return e
			}
			d, e := store.ReadObject(p.Data)
			if e != nil {
				return e
			}
			result.Enabled = store.Boolean(store.Object(d["failover"])["enabled"])
			e = store.ReadJSON(filepath.Join(p.StateDir, "cascades.json"), &result.Cascades)
			if os.IsNotExist(e) {
				result.Cascades = []store.Document{}
				return nil
			}
			return e
		})
	})
	return result, e
}
func (n networkFailoverController) Probe(ctx context.Context, r store.Document) (workers.CascadeCheck, error) {
	probe, ok := n.a.cfg.Network.(NetworkProber)
	if !ok {
		return workers.CascadeCheck{}, errors.New("cascade probe unavailable")
	}
	out, e := probe.ProbeNetwork(ctx, NetworkProbe{Kind: "cascade-ping", ID: store.String(r["id"]), Record: r})
	if e != nil {
		return workers.CascadeCheck{}, errors.New("cascade probe unavailable")
	}
	healthy, ok := out["ok"].(bool)
	if !ok {
		return workers.CascadeCheck{}, errors.New("invalid cascade probe receipt")
	}
	latency := store.Integer(out["latency_ms"])
	if out["latency_ms"] == nil {
		latency = store.Integer(out["ms"])
	}
	ip := safeExitIP(out["exit_ip"])
	if ip == "?" {
		ip = ""
	}
	return workers.CascadeCheck{OK: healthy, LatencyMS: latency, ExitIP: ip}, nil
}
func snapshotOf(s NetworkState) workers.FailoverSnapshot {
	return workers.FailoverSnapshot{Enabled: store.Boolean(s.Failover["enabled"]), Cascades: s.Cascades}
}
func (n networkFailoverController) RecordCheck(ctx context.Context, rev, id string, c workers.CascadeCheck) error {
	return n.a.cfg.Network.ApplyNetwork(ctx, func(s NetworkState) (NetworkState, error) {
		current, e := workers.FailoverRevision(snapshotOf(s))
		if e != nil || current != rev {
			return s, errors.New("cascade configuration changed")
		}
		for _, r := range s.Cascades {
			if store.String(r["id"]) == id {
				receipt := store.Document{"ok": c.OK, "ms": c.LatencyMS, "checked_at": c.CheckedAt}
				if c.ExitIP != "" {
					receipt["exit_ip"] = c.ExitIP
				}
				if !c.OK {
					receipt["message"] = "Каскад не отвечает."
				}
				r["last_check"] = receipt
				r["pending"] = false
				r["op_error"] = ""
				return s, nil
			}
		}
		return s, errors.New("cascade disappeared")
	})
}
func (n networkFailoverController) Switch(ctx context.Context, intent workers.CascadeSwitch) error {
	return n.a.cfg.Network.ApplyNetwork(ctx, func(s NetworkState) (NetworkState, error) {
		snapshot := snapshotOf(s)
		rev, e := workers.FailoverRevision(snapshot)
		if e != nil || !snapshot.Enabled || rev != intent.ExpectedRevision {
			return s, errors.New("cascade configuration changed")
		}
		var active, standby store.Document
		for _, r := range s.Cascades {
			if store.String(r["mode"]) != "all" {
				continue
			}
			if r["enabled"] == true && active == nil {
				active = r
			}
			if r["enabled"] == false && standby == nil {
				standby = r
			}
		}
		if store.String(active["id"]) != intent.DisableID || store.String(standby["id"]) != intent.EnableID {
			return s, errors.New("cascade selection changed")
		}
		active["enabled"] = false
		standby["enabled"] = true
		return s, nil
	})
}

// FailoverJob returns a real app-level workflow only when the configured
// controller supports live probing. Caller explicitly registers this hook
// under workers.Dependencies.HostJobs["failover_worker"].
func (a *App) FailoverJob(notify func(context.Context, workers.FailoverNotification) error) workers.Task {
	if a == nil || a.cfg.Network == nil {
		return nil
	}
	if _, ok := a.cfg.Network.(NetworkProber); !ok {
		return nil
	}
	w := &workers.FailoverWorkflow{Paths: a.state, Controller: networkFailoverController{a}, Notify: notify}
	return w.Job()
}
