package workers

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/securitypolicy"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const maxDefenseEvents = 512
const maxDefenseAddresses = 4096

type DefenseEvent struct {
	Sequence   uint64
	Peer       string
	Port       int
	FirstBytes []byte
	ObservedAt time.Time
}
type PerimeterController interface {
	// SetListener must return actual listener state, not desired state.
	// It binds only the configured decoy TCP port when enabled.
	SetListener(context.Context, bool, int) (running bool, err error)
	// Events returns ordered real observed connections after the supplied
	// cursor. Repeated polls must be safe until the cursor is persisted.
	// Sequence must be process-restart-stable; gaps are permitted on overflow.
	Events(context.Context, uint64, int) ([]DefenseEvent, error)
	// BanOwned accepts only a validated fixed-timeout ban4/ban6 entry,
	// modifies only Onyx's owned nft set, confirms actual success and is
	// idempotent when the same pending ban is repeated after a restart.
	BanOwned(context.Context, securitypolicy.BanRule) error
}
type defenseRuntime struct {
	Cursor       uint64             `json:"cursor"`
	Running      bool               `json:"running"`
	RunningKnown bool               `json:"running_known"`
	Status       string             `json:"status,omitempty"`
	CheckedAt    int64              `json:"checked_at"`
	Port         int                `json:"port"`
	Hits         map[string][]int64 `json:"hits"`
	Banned       map[string]int64   `json:"banned_until"`
	Pending      map[string]int64   `json:"pending"`
	Confirmed    uint64             `json:"confirmed_bans"`
}
type DefenseWorkflow struct {
	Paths      store.Paths
	Controller PerimeterController
	Notify     Bell // optional explicit adapter; invoked only after confirmed ban receipt
	mu         sync.Mutex
}

func decodeDefense(d store.Document) (securitypolicy.DefenseState, defenseRuntime, error) {
	var s securitypolicy.DefenseState
	var rt defenseRuntime
	v := store.Object(d["defense"])
	if v != nil {
		b, e := json.Marshal(v)
		if e != nil {
			return s, rt, e
		}
		if e = json.Unmarshal(b, &s); e != nil {
			return s, rt, errors.New("invalid defense state")
		}
		if raw := v["runtime"]; raw != nil {
			b, e = json.Marshal(raw)
			if e != nil || json.Unmarshal(b, &rt) != nil {
				return s, rt, errors.New("invalid defense runtime")
			}
		}
	}
	s = securitypolicy.NormalizeDefense(s)
	if rt.Hits == nil {
		rt.Hits = map[string][]int64{}
	}
	if rt.Banned == nil {
		rt.Banned = map[string]int64{}
	}
	if rt.Pending == nil {
		rt.Pending = map[string]int64{}
	}
	if len(rt.Hits) > maxDefenseAddresses || len(rt.Banned) > maxDefenseAddresses || len(rt.Pending) > maxDefenseAddresses {
		return s, rt, errors.New("defense runtime exceeds capacity")
	}
	return s, rt, nil
}
func defenseEnabled(d store.Document) bool {
	return store.Boolean(store.Object(d["bypass"])["honeypot"])
}
func putDefense(d store.Document, s securitypolicy.DefenseState, rt defenseRuntime) {
	v := store.Object(d["defense"])
	if v == nil {
		v = store.Document{}
	}
	v["enabled"] = s.Enabled
	v["port"] = s.Port
	v["journal"] = s.Journal
	v["runtime"] = rt
	d["defense"] = v
}
func pruneDefense(rt *defenseRuntime, now int64) {
	for ip, t := range rt.Banned {
		if t <= now {
			delete(rt.Banned, ip)
		}
	}
	for ip, ts := range rt.Pending {
		if ts < now-securitypolicy.WindowSeconds || ts > now {
			delete(rt.Pending, ip)
		}
	}
	for ip, list := range rt.Hits {
		keep := make([]int64, 0, securitypolicy.BanThreshold)
		for _, t := range list {
			if t >= now-securitypolicy.WindowSeconds && t <= now {
				keep = append(keep, t)
			}
		}
		if len(keep) > securitypolicy.BanThreshold {
			keep = keep[len(keep)-securitypolicy.BanThreshold:]
		}
		if len(keep) == 0 {
			delete(rt.Hits, ip)
		} else {
			rt.Hits[ip] = keep
		}
	}
}
func shouldJournal(s securitypolicy.DefenseState, ip string, now int64) bool {
	start := len(s.Journal) - 20
	if start < 0 {
		start = 0
	}
	for _, v := range s.Journal[start:] {
		if v.IP == ip && now-v.TS < 60 && now >= v.TS {
			return false
		}
	}
	return true
}
func validDefenseEvent(ev DefenseEvent, port int, now time.Time) bool {
	return ev.Sequence > 0 && ev.Port == port && !ev.ObservedAt.IsZero() && !ev.ObservedAt.After(now.Add(5*time.Second)) && now.Sub(ev.ObservedAt) <= time.Hour && len(ev.FirstBytes) <= 512
}
func (w *DefenseWorkflow) Tick(ctx context.Context, now time.Time) error {
	if w == nil || w.Controller == nil || w.Paths.Data == "" {
		return errors.New("defense controller unavailable")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return e
	}
	d, e := store.ReadObject(w.Paths.Data)
	if e != nil {
		return e
	}
	state, rt, e := decodeDefense(d)
	if e != nil {
		return e
	}
	want := defenseEnabled(d)
	running, e := w.Controller.SetListener(ctx, want, state.Port)
	if e != nil || running != want {
		_ = store.UpdateObject(w.Paths.Data, func(d store.Document) error {
			s, r, e := decodeDefense(d)
			if e != nil {
				return e
			}
			if defenseEnabled(d) != want || s.Port != state.Port || r.Cursor != rt.Cursor {
				return errors.New("defense configuration changed")
			}
			r.RunningKnown = false
			r.Status = "unconfirmed"
			s.Enabled = want
			r.CheckedAt = now.Unix()
			putDefense(d, s, r)
			return nil
		})
		return errors.New("defense listener state unconfirmed")
	}
	var events []DefenseEvent
	if want {
		events, e = w.Controller.Events(ctx, rt.Cursor, maxDefenseEvents)
		if e != nil || len(events) > maxDefenseEvents {
			return errors.New("defense observations unavailable")
		}
		seq := rt.Cursor
		for _, event := range events {
			if event.Sequence <= seq {
				return errors.New("unordered defense observations")
			}
			seq = event.Sequence
		}
	}
	// Persist observation counters, cursor and pending bans together; no external
	// effect is invoked while the central state file lock is held.
	e = store.UpdateObject(w.Paths.Data, func(d store.Document) error {
		s, r, e := decodeDefense(d)
		if e != nil {
			return e
		}
		if defenseEnabled(d) != want || s.Port != state.Port || r.Cursor != rt.Cursor {
			return errors.New("defense configuration changed")
		}
		s.Enabled = want
		r.Running = running
		r.RunningKnown = true
		if running {
			r.Status = "running"
		} else {
			r.Status = "disabled"
		}
		r.CheckedAt = now.Unix()
		if r.Port != s.Port || !want {
			r.Hits = map[string][]int64{}
			r.Pending = map[string]int64{}
		}
		r.Port = s.Port
		pruneDefense(&r, now.Unix())
		if !want {
			putDefense(d, s, r)
			return nil
		}
		for _, ev := range events {
			r.Cursor = ev.Sequence
			if !validDefenseEvent(ev, s.Port, now) {
				continue
			}
			// Observations received during this tick can follow its timestamp.
			// Clamp the bounded race so sliding-window pruning is consistent.
			if ev.ObservedAt.After(now) {
				ev.ObservedAt = now
			}
			rule, e := securitypolicy.BanFor(strings.TrimSpace(ev.Peer))
			if e != nil {
				continue
			}
			ip := rule.IP
			if shouldJournal(s, ip, ev.ObservedAt.Unix()) {
				s, _, e = securitypolicy.NoteHit(s, ip, ev.Port, securitypolicy.Signature(ev.FirstBytes), ev.ObservedAt)
				if e != nil {
					return e
				}
			}
			if r.Banned[ip] > now.Unix() || r.Pending[ip] > 0 || ev.ObservedAt.Unix() < now.Unix()-securitypolicy.WindowSeconds {
				continue
			}
			list := r.Hits[ip]
			if len(list) == 0 && len(r.Hits) >= maxDefenseAddresses {
				continue
			}
			list = append(list, ev.ObservedAt.Unix())
			if len(list) >= securitypolicy.BanThreshold {
				if len(r.Pending) < maxDefenseAddresses {
					r.Pending[ip] = ev.ObservedAt.Unix()
				}
				delete(r.Hits, ip)
			} else {
				r.Hits[ip] = list
			}
		}
		putDefense(d, s, r)
		return nil
	})
	if e != nil {
		return e
	}
	if !want {
		return nil
	}
	// Re-check live toggle before every ban. Failures leave the durable intent
	// pending; only a verified owned-set update counts as banned.
	d, e = store.ReadObject(w.Paths.Data)
	if e != nil {
		return e
	}
	_, rt, e = decodeDefense(d)
	if e != nil {
		return e
	}
	count := 0
	var pending, notifyFailed bool
	for ip := range rt.Pending {
		if count >= 32 || len(rt.Banned)+count >= maxDefenseAddresses {
			pending = true
			break
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		fresh, e := store.ReadObject(w.Paths.Data)
		if e != nil {
			return e
		}
		if !defenseEnabled(fresh) {
			return nil
		}
		freshState, _, e := decodeDefense(fresh)
		if e != nil || freshState.Port != state.Port {
			return errors.New("defense configuration changed")
		}
		rule, e := securitypolicy.BanFor(ip)
		if e != nil {
			return errors.New("invalid pending defense ban")
		}
		if _, e = netip.ParseAddr(rule.IP); e != nil {
			return e
		}
		count++
		if e = w.Controller.BanOwned(ctx, rule); e != nil {
			pending = true
			continue
		}
		confirmed := false
		e = store.UpdateObject(w.Paths.Data, func(d store.Document) error {
			s, r, e := decodeDefense(d)
			if e != nil {
				return e
			}
			if r.Pending[ip] > 0 {
				delete(r.Pending, ip)
				r.Banned[ip] = now.Unix() + int64(rule.Timeout/time.Second)
				r.Confirmed++
				confirmed = true
			}
			putDefense(d, s, r)
			return nil
		})
		if e != nil {
			return e
		}
		if confirmed && w.Notify != nil {
			if e := w.Notify(ctx, "scanners", ip, "Подтверждена временная блокировка адреса на 24 часа: "+ip); e != nil {
				notifyFailed = true
			}
		}
	}
	if pending {
		return errors.New("defense ban confirmation pending")
	}
	if notifyFailed {
		return errors.New("defense notification delivery unconfirmed")
	}
	return nil
}
func (w *DefenseWorkflow) Job() Task {
	if w == nil || w.Controller == nil {
		return nil
	}
	return w.Tick
}

// PerimeterAdapter composes a real listener/event source with an independently
// verified owned-ban effect (for example platform.OwnedBanController).
type DefenseListener interface {
	SetListener(context.Context, bool, int) (bool, error)
	Events(context.Context, uint64, int) ([]DefenseEvent, error)
}
type OwnedBanEffect interface {
	BanOwned(context.Context, securitypolicy.BanRule) error
}
type PerimeterAdapter struct {
	Listener DefenseListener
	Bans     OwnedBanEffect
}

func (p PerimeterAdapter) SetListener(ctx context.Context, on bool, port int) (bool, error) {
	if p.Listener == nil || p.Bans == nil {
		return false, errors.New("defense effects unavailable")
	}
	return p.Listener.SetListener(ctx, on, port)
}
func (p PerimeterAdapter) Events(ctx context.Context, after uint64, max int) ([]DefenseEvent, error) {
	if p.Listener == nil {
		return nil, errors.New("defense listener unavailable")
	}
	return p.Listener.Events(ctx, after, max)
}
func (p PerimeterAdapter) BanOwned(ctx context.Context, r securitypolicy.BanRule) error {
	if p.Bans == nil {
		return errors.New("owned ban effect unavailable")
	}
	return p.Bans.BanOwned(ctx, r)
}
