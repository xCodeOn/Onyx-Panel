package workers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"regexp"
	"sync"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const failoverFailureLimit = 2

var cascadeID = regexp.MustCompile(`^[a-f0-9]{16}$`)

type FailoverSnapshot struct {
	Enabled  bool
	Cascades []store.Document
}
type CascadeCheck struct {
	OK        bool
	LatencyMS int64
	CheckedAt int64
	ExitIP    string
}
type CascadeSwitch struct {
	ExpectedRevision, DisableID, EnableID string
	Check                                 CascadeCheck
}
type FailoverController interface {
	Snapshot(context.Context) (FailoverSnapshot, error)
	// Probe must check the actual configured cascade via a bounded verified
	// transport. An unavailable probe returns an error, not a false health result.
	Probe(context.Context, store.Document) (CascadeCheck, error)
	// RecordCheck durably persists the checked result only if the configuration
	// revision still matches. Check/status metadata never changes config revision.
	RecordCheck(context.Context, string, string, CascadeCheck) error
	// Switch atomically disables/enables the named catch-all records, validates
	// actual runtime routing/health, and commits the configuration. On error
	// restore previous runtime/state or report pending recovery; never return nil
	// solely because a file was written.
	Switch(context.Context, CascadeSwitch) error
}
type FailoverNotification struct {
	DisabledID, EnabledID string
	CheckedAt             int64
}
type failoverRuntime struct {
	Revision   string                `json:"revision"`
	Active     string                `json:"active"`
	Failures   int                   `json:"failures"`
	LastCheck  CascadeCheck          `json:"last_check"`
	LastSwitch *FailoverNotification `json:"last_switch,omitempty"`
}
type FailoverWorkflow struct {
	Paths      store.Paths
	Controller FailoverController
	Notify     func(context.Context, FailoverNotification) error
	mu         sync.Mutex
}

func FailoverRevision(s FailoverSnapshot) (string, error) {
	rows := make([]store.Document, 0, len(s.Cascades))
	seen := map[string]bool{}
	if len(s.Cascades) > 16 {
		return "", errors.New("cascade inventory exceeds limit")
	}
	for _, r := range s.Cascades {
		id := store.String(r["id"])
		if !cascadeID.MatchString(id) || seen[id] {
			return "", errors.New("invalid or duplicate cascade identity")
		}
		seen[id] = true
		if mode := store.String(r["mode"]); mode != "all" && mode != "users" {
			return "", errors.New("invalid cascade mode")
		}
		if _, ok := r["enabled"].(bool); !ok {
			return "", errors.New("invalid cascade state")
		}
		copy := store.Document{}
		for k, v := range r {
			switch k {
			case "check", "last_check", "speed", "pending", "op_error":
				continue
			}
			copy[k] = v
		}
		rows = append(rows, copy)
	}
	b, e := json.Marshal(store.Document{"enabled": s.Enabled, "cascades": rows})
	if e != nil {
		return "", e
	}
	hash := sha256.Sum256(b)
	return hex.EncodeToString(hash[:]), nil
}
func failoverSelect(s FailoverSnapshot) (active, standby store.Document) {
	for _, c := range s.Cascades {
		if store.String(c["mode"]) != "all" {
			continue
		}
		if c["enabled"] == true && active == nil {
			active = c
		}
		if c["enabled"] == false && standby == nil {
			standby = c
		}
	}
	return
}
func (w *FailoverWorkflow) path() string {
	return filepath.Join(w.Paths.StateDir, "failover-runtime.json")
}
func (w *FailoverWorkflow) load() (failoverRuntime, error) {
	var r failoverRuntime
	d, e := store.ReadOrEmpty(w.path())
	if e != nil {
		return r, e
	}
	b, e := json.Marshal(d)
	if e != nil {
		return r, e
	}
	if e = json.Unmarshal(b, &r); e != nil || r.Failures < 0 || r.Failures > failoverFailureLimit {
		return r, errors.New("invalid failover runtime")
	}
	return r, nil
}
func (w *FailoverWorkflow) save(r failoverRuntime) error { return store.AtomicJSON(w.path(), r) }
func (w *FailoverWorkflow) Tick(ctx context.Context, now time.Time) error {
	if w == nil || w.Controller == nil || w.Paths.StateDir == "" || !filepath.IsAbs(w.Paths.StateDir) {
		return errors.New("failover controller unavailable")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return store.WithLock(w.path()+".lock", func() error {
		if e := ctx.Err(); e != nil {
			return e
		}
		s, e := w.Controller.Snapshot(ctx)
		if e != nil {
			return errors.New("cascade inventory unavailable")
		}
		rev, e := FailoverRevision(s)
		if e != nil {
			return e
		}
		rt, e := w.load()
		if e != nil {
			return e
		}
		active, standby := failoverSelect(s)
		id := store.String(active["id"])
		if !s.Enabled || active == nil {
			if rt.Failures != 0 || rt.Active != "" {
				rt.Failures = 0
				rt.Active = ""
				rt.Revision = rev
				return w.save(rt)
			}
			return nil
		}
		if rt.Revision != rev || rt.Active != id {
			rt.Revision = rev
			rt.Active = id
			rt.Failures = 0
			rt.LastCheck = CascadeCheck{}
		}
		check, e := w.Controller.Probe(ctx, active)
		if e != nil {
			rt.Failures = 0
			_ = w.save(rt)
			return errors.New("cascade probe unavailable")
		}
		if check.LatencyMS < 0 || check.LatencyMS > 120000 {
			return errors.New("invalid cascade check receipt")
		}
		if check.ExitIP != "" {
			ip, e := netip.ParseAddr(check.ExitIP)
			if e != nil || ip.Zone() != "" {
				return errors.New("invalid cascade exit receipt")
			}
			check.ExitIP = ip.String()
		}
		check.CheckedAt = now.Unix()
		fresh, e := w.Controller.Snapshot(ctx)
		if e != nil {
			return errors.New("cascade configuration unavailable")
		}
		latest, e := FailoverRevision(fresh)
		if e != nil || latest != rev {
			return errors.New("cascade configuration changed during probe")
		}
		if e = w.Controller.RecordCheck(ctx, rev, id, check); e != nil {
			return errors.New("cascade check not committed")
		}
		rt.LastCheck = check
		if check.OK {
			rt.Failures = 0
			return w.save(rt)
		}
		if rt.Failures < failoverFailureLimit {
			rt.Failures++
		}
		if e = w.save(rt); e != nil {
			return e
		}
		if rt.Failures < failoverFailureLimit || standby == nil {
			return nil
		}
		target := store.String(standby["id"])
		if !cascadeID.MatchString(target) || target == id {
			return errors.New("invalid standby cascade")
		}
		if e = w.Controller.Switch(ctx, CascadeSwitch{rev, id, target, check}); e != nil {
			return errors.New("cascade switch not confirmed")
		}
		// Independently observe committed selection before announcing a switch.
		committed, e := w.Controller.Snapshot(ctx)
		if e != nil {
			return errors.New("switch receipt unavailable")
		}
		newRev, e := FailoverRevision(committed)
		if e != nil {
			return e
		}
		foundOldOff, foundNewOn := false, false
		for _, c := range committed.Cascades {
			switch store.String(c["id"]) {
			case id:
				foundOldOff = c["enabled"] == false && store.String(c["mode"]) == "all"
			case target:
				foundNewOn = c["enabled"] == true && store.String(c["mode"]) == "all"
			}
		}
		if !committed.Enabled || !foundOldOff || !foundNewOn {
			return errors.New("cascade switch not observed")
		}
		nextActive, _ := failoverSelect(committed)
		rt.Revision = newRev
		rt.Active = store.String(nextActive["id"])
		rt.Failures = 0
		notice := FailoverNotification{id, target, now.Unix()}
		rt.LastSwitch = &notice
		if e = w.save(rt); e != nil {
			return e
		}
		if w.Notify != nil {
			if e = w.Notify(ctx, notice); e != nil {
				return errors.New("cascade switched but notification failed")
			}
		}
		return nil
	})
}
func (w *FailoverWorkflow) Job() Task {
	if w == nil || w.Controller == nil {
		return nil
	}
	return w.Tick
}
