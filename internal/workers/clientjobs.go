package workers

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/metrics"
	"github.com/xCodeOn/Onyx-Panel/next/internal/notify"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func records(s ClientState) map[string]store.Document {
	out := map[string]store.Document{}
	for _, it := range s.Users {
		d := store.Object(it)
		if id := store.String(d["id"]); id != "" && id != "primary" {
			out[id] = d
		}
	}
	for _, it := range s.Subscriptions {
		d := store.Object(it)
		if id := store.String(d["id"]); id != "" && id != "primary" {
			out[id] = d
		}
	}
	return out
}
func active(d store.Document) bool { v, ok := d["enabled"]; return !ok || store.Boolean(v) }
func (w WorkerSet) Expiry(ctx context.Context, now time.Time) error {
	s, e := w.Deps.Clients.Snapshot(ctx)
	if e != nil {
		return e
	}
	state, e := store.ReadOrEmpty(w.Deps.Paths.Data)
	if e != nil {
		return e
	}
	all := records(s)
	expires := store.Object(state["expires"])
	var errs []error
	for id, ts := range expires {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		stamp := store.Integer(ts)
		if stamp <= 0 || stamp > now.Unix() {
			continue
		}
		d, exists := all[id]
		if !exists || !active(d) {
			continue
		}
		// Re-check the current expiration before a service effect.
		fresh, e := store.ReadOrEmpty(w.Deps.Paths.Data)
		if e != nil {
			return e
		}
		if store.Integer(store.Object(fresh["expires"])[id]) != stamp {
			continue
		}
		if e = w.Deps.Clients.SetEnabled(ctx, id, false); e != nil {
			errs = append(errs, errors.New("expiry disable failed"))
			continue
		}
		name := store.String(d["name"])
		if name == "" {
			name = id
		}
		if _, e = w.send(ctx, "expiry", id, "Доступ отключён (истёк срок): "+name, now); e != nil {
			errs = append(errs, e)
		}
	}
	return errors.Join(errs...)
}
func (w WorkerSet) ExpiryNotifications(ctx context.Context, now time.Time) error {
	if w.Deps.Telegram == nil {
		return errors.New("Telegram adapter unavailable")
	}
	state, e := store.ReadOrEmpty(w.Deps.Paths.Data)
	if e != nil {
		return e
	}
	cfg := notify.Normalize(store.Object(state["telegram"]))
	if !cfg.Configured() || !cfg.Events["expiry"] || cfg.Quiet(now) {
		return nil
	}
	s, e := w.Deps.Clients.Snapshot(ctx)
	if e != nil {
		return e
	}
	all := records(s)
	exp := store.Object(state["expires"])
	marks := store.Object(state["notify_marks"])
	day := now.Format("2006-01-02")
	ids := []string{}
	lines := []string{}
	for id, v := range exp {
		stamp := store.Integer(v)
		if stamp < now.Unix() || stamp > now.Add(72*time.Hour).Unix() || store.String(store.Object(marks[id])["day"]) == day {
			continue
		}
		ids = append(ids, id)
	}
	sort.Strings(ids)
	// Send bounded individual batches; only mark a delivered batch.
	for start := 0; start < len(ids); {
		end := start
		lines = lines[:0]
		n := 0
		for end < len(ids) {
			id := ids[end]
			name := store.String(all[id]["name"])
			if name == "" {
				name = id
			}
			r := []rune(name)
			if len(r) > 128 {
				name = string(r[:128])
			}
			stamp := store.Integer(exp[id])
			left := (stamp - now.Unix()) / 86400
			if left < 1 {
				left = 1
			}
			line := fmt.Sprintf("• %s — доступ истекает через %d дн. (%s)", name, left, time.Unix(stamp, 0).In(now.Location()).Format("02.01.2006 15:04"))
			if n+len([]rune(line))+1 > 3000 && end > start {
				break
			}
			lines = append(lines, line)
			n += len([]rune(line)) + 1
			end++
		}
		ok, e := w.Deps.Telegram.Notify(ctx, cfg, "expiry", "Истекающие доступы:\n"+strings.Join(lines, "\n"), now)
		if e != nil {
			return e
		}
		if !ok {
			return nil
		}
		e = store.UpdateObject(w.Deps.Paths.Data, func(d store.Document) error {
			m := store.Object(d["notify_marks"])
			if m == nil {
				m = store.Document{}
				d["notify_marks"] = m
			}
			current := store.Object(d["expires"])
			for _, id := range ids[start:end] {
				if reflect.DeepEqual(current[id], exp[id]) {
					m[id] = store.Document{"day": day}
				}
			}
			for id := range m {
				if _, ok := current[id]; !ok {
					delete(m, id)
				}
			}
			return nil
		})
		if e != nil {
			return e
		}
		start = end
	}
	return nil
}
func clone(v any) any {
	switch x := v.(type) {
	case map[string]any:
		y := store.Document{}
		for k, a := range x {
			y[k] = clone(a)
		}
		return y
	case []any:
		y := make([]any, len(x))
		for i, a := range x {
			y[i] = clone(a)
		}
		return y
	default:
		return v
	}
}
func (w WorkerSet) Limits(ctx context.Context, now time.Time) error {
	s, e := w.Deps.Clients.Snapshot(ctx)
	if e != nil {
		return e
	}
	state, e := store.ReadOrEmpty(w.Deps.Paths.Data)
	if e != nil {
		return e
	}
	bases := store.Document{}
	ids := []string{}
	for _, u := range s.Users {
		if id := store.String(store.Object(u)["id"]); id != "" {
			ids = append(ids, id)
		}
	}
	for _, x := range s.Subscriptions {
		for _, id := range store.Array(store.Object(x)["profile_ids"]) {
			if id := store.String(id); id != "" {
				ids = append(ids, id)
			}
		}
	}
	if e = store.UpdateObject(w.LimitFile(), func(d store.Document) error {
		metrics.RollBases(d, s.Traffic, ids, now)
		bases = clone(d).(store.Document)
		return nil
	}); e != nil {
		return e
	}
	candidate := clone(state).(store.Document)
	plan := metrics.PlanLimits(candidate, bases, s.Traffic, s.Subscriptions, s.Users, now)
	if !plan.Changed {
		return nil
	}
	failed := map[string]bool{}
	var errs []error
	success := map[string]bool{}
	for _, op := range plan.Operations {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if success[op.ClientID] || failed[op.ClientID] {
			continue
		}
		// A changed administrator quota invalidates the plan. Fail closed and retry
		// next round; do not mark disabled/reenabled until the real adapter succeeds.
		fresh, e := store.ReadOrEmpty(w.Deps.Paths.Data)
		if e != nil {
			return e
		}
		if metrics.Limits(fresh)[op.ClientID] != metrics.Limits(state)[op.ClientID] {
			failed[op.ClientID] = true
			errs = append(errs, errors.New("quota changed during plan"))
			continue
		}
		if e = w.Deps.Clients.SetEnabled(ctx, op.ClientID, op.Enable); e != nil {
			failed[op.ClientID] = true
			errs = append(errs, errors.New("quota service operation failed"))
			continue
		}
		success[op.ClientID] = true
	}
	// Merge only touched per-client marks into the latest state. Never replace
	// unrelated keys or a concurrently edited mark.
	committed := map[string]bool{}
	e = store.UpdateObject(w.Deps.Paths.Data, func(d store.Document) error {
		fields := []string{"limit_marks", "limit_disabled"}
		// Check both fields before applying either field for a given client.
		for _, field := range fields {
			before, after, cur := store.Object(state[field]), store.Object(candidate[field]), store.Object(d[field])
			keys := map[string]bool{}
			for k := range before {
				keys[k] = true
			}
			for k := range after {
				keys[k] = true
			}
			for k := range keys {
				if !failed[k] && !reflect.DeepEqual(before[k], after[k]) && !reflect.DeepEqual(cur[k], before[k]) {
					failed[k] = true
					errs = append(errs, errors.New("quota state changed during plan"))
				}
			}
		}
		for _, field := range fields {
			before, after, cur := store.Object(state[field]), store.Object(candidate[field]), store.Object(d[field])
			if cur == nil {
				cur = store.Document{}
				d[field] = cur
			}
			keys := map[string]bool{}
			for k := range before {
				keys[k] = true
			}
			for k := range after {
				keys[k] = true
			}
			for k := range keys {
				if failed[k] || reflect.DeepEqual(before[k], after[k]) {
					continue
				}
				if !reflect.DeepEqual(cur[k], before[k]) {
					failed[k] = true
					errs = append(errs, errors.New("quota state changed during plan"))
					continue
				}
				if value, ok := after[k]; ok {
					cur[k] = value
				} else {
					delete(cur, k)
				}
				committed[k] = true
			}
		}
		return nil
	})
	if e != nil {
		return e
	}
	for _, n := range plan.Notices {
		if failed[n.ClientID] || !committed[n.ClientID] {
			continue
		}
		if _, e = w.send(ctx, "limits", n.ClientID, n.Text, now); e != nil {
			errs = append(errs, e)
		}
	}
	return errors.Join(errs...)
}
