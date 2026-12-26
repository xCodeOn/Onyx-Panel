package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/workers"
)

var skipDNSWorker = errors.New("DNS task no longer due")

func markerExists(path string) (bool, error) {
	st, e := os.Lstat(path)
	if os.IsNotExist(e) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	if !st.Mode().IsRegular() || st.Size() > 4096 {
		return false, errors.New("invalid DNS marker")
	}
	return true, nil
}
func (a *App) dnsWorkerState(ctx context.Context) (workers.DNSState, error) {
	if e := ctx.Err(); e != nil {
		return workers.DNSState{}, e
	}
	// Transaction markers may be temporarily inconsistent while a controller
	// publishes files; read both under the same cooperative panel data lock.
	var state workers.DNSState
	e := store.WithLock(a.state.Data+".lock", func() error {
		d, e := store.ReadObject(a.state.Data)
		if e != nil {
			return e
		}
		state.UpdatedTS = store.Integer(store.Object(d["adblock"])["updated_ts"])
		state.Unbound, e = markerExists(filepath.Join(a.state.ConfigDir, "unbound.enabled"))
		if e != nil {
			return e
		}
		state.Adblock, e = markerExists(filepath.Join(a.state.ConfigDir, "adblock.enabled"))
		return e
	})
	return state, e
}
func (a *App) refreshDNSLists(ctx context.Context, now time.Time) error {
	if a.cfg.System == nil {
		return errors.New("DNS controller unavailable")
	}
	q := SystemRequest{Kind: "adblock-update", Refresh: true}
	receipt, e := a.cfg.System.ApplySystem(ctx, q, func(s SystemState) (SystemState, error) {
		if !s.Adblock.Enabled || !s.Unbound || s.Adblock.UpdatedTS > 0 && now.Unix()-s.Adblock.UpdatedTS < 86400 {
			return s, skipDNSWorker
		}
		return s, nil
	})
	if errors.Is(e, skipDNSWorker) {
		return nil
	}
	if e != nil || !receipt.Applied {
		return errors.New("adblock refresh unconfirmed")
	}
	return nil
}
func (a *App) recordDNSRefreshFailure(ctx context.Context, message string) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	return store.UpdateObject(a.state.Data, func(d store.Document) error {
		// Do not touch controller-owned state while a failed transaction needs recovery.
		if _, e := os.Lstat(filepath.Join(a.state.StateDir, "system-transaction.json")); e == nil {
			return errors.New("DNS transaction recovery pending")
		} else if !os.IsNotExist(e) {
			return e
		}
		active, e := markerExists(filepath.Join(a.state.ConfigDir, "adblock.enabled"))
		if e != nil {
			return e
		}
		if !active {
			return nil
		}
		state := objectOrEmpty(d, "adblock")
		state["error"] = message
		return nil
	})
}
func (a *App) fallbackDNS(ctx context.Context) error {
	if a.cfg.System == nil {
		return errors.New("system DNS fallback unavailable")
	}
	// The controller's adblock-save transaction authorizes changes to both
	// fields. Disable both in one commit; preserve raw downloaded list/cache.
	receipt, e := a.cfg.System.ApplySystem(ctx, SystemRequest{Kind: "adblock-save", Enabled: false}, func(s SystemState) (SystemState, error) {
		if !s.Unbound {
			return s, skipDNSWorker
		}
		s.Unbound = false
		s.Adblock.Enabled = false
		s.Adblock.Error = "DoT-резолвер недоступен. DNS переключён на системный резолвер."
		return s, nil
	})
	if errors.Is(e, skipDNSWorker) {
		return nil
	}
	if e != nil || !receipt.Applied {
		return errors.New("system DNS fallback unconfirmed")
	}
	return nil
}

// NativeDNSHostJobs can be merged into workers.Dependencies.HostJobs by the
// root composition. No job starts here and missing runtime remains unavailable.
func (a *App) NativeDNSHostJobs(resolver workers.DNSResolver) map[string]workers.Task {
	out := map[string]workers.Task{}
	if a.cfg.System == nil {
		return out
	}
	jobs := workers.DNSJobs{Read: a.dnsWorkerState, Refresh: a.refreshDNSLists, RecordRefreshFailure: a.recordDNSRefreshFailure, Resolver: resolver, Failover: a.fallbackDNS}
	out["adblock_worker"] = jobs.AdblockTick
	if resolver != nil {
		out["unbound_worker"] = jobs.UnboundTick
	}
	return out
}
