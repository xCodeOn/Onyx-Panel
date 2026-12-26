package app

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strconv"

	"github.com/xCodeOn/Onyx-Panel/next/internal/backup"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func defenseRestorePort(d store.Document) (int, error) {
	cfg := store.Object(d["defense"])
	if raw, ok := cfg["port"]; ok {
		b, e := json.Marshal(raw)
		parsed, err := strconv.ParseUint(string(b), 10, 16)
		p := int(parsed)
		if e != nil || err != nil || p < 1 || p > 65535 {
			return 0, errors.New("invalid archived defense port")
		}
		return p, nil
	}
	return configuredDefensePort(d), nil
}
func defenseMap(d store.Document) store.Document {
	if d == nil {
		return store.Document{}
	}
	return d
}
func emptyIntent(v any) bool {
	if v == nil {
		return true
	}
	if d := store.Object(v); d != nil {
		return len(d) == 0
	}
	return false
}
func equivalentIntent(a, b any) bool {
	return jsonEqual(a, b) || emptyIntent(a) && emptyIntent(b)
}

// Imported metadata cannot provide kernel-ban authority. Desired config may
// change only with no new/removed hit/pending/ban ownership and a truthful
// pending runtime receipt, until the newly bound worker observes the listener.
func (r *QualifiedRestoreRuntime) validateDefenseRestore(ctx context.Context, data store.Document, p backup.RestorePlan, s qualifiedRestoreSnapshot) error {
	oldEnabled := store.Boolean(s.DataPolicies["honeypot"])
	enabled := store.Boolean(store.Object(data["bypass"])["honeypot"])
	if v, ok := store.Object(data["bypass"])["honeypot"]; ok {
		if _, ok = v.(bool); !ok {
			return errors.New("invalid archived honeypot toggle")
		}
	}
	old := defenseMap(store.Object(s.DataPolicies["defense"]))
	next := defenseMap(store.Object(data["defense"]))
	oldRT, nextRT := defenseMap(store.Object(old["runtime"])), defenseMap(store.Object(next["runtime"]))
	oldPort, e := defenseRestorePort(store.Document{"defense": old})
	if e != nil {
		return e
	}
	newPort, e := defenseRestorePort(data)
	if e != nil {
		return e
	}
	changed := oldEnabled != enabled || oldPort != newPort
	for _, field := range []string{"pending", "hits", "banned", "banned_until", "cursor", "confirmed", "confirmed_bans"} {
		a, b := oldRT[field], nextRT[field]
		equivalent := equivalentIntent(a, b)
		if field == "cursor" || field == "confirmed" || field == "confirmed_bans" {
			equivalent = equivalent || a == nil && store.Integer(b) == 0 || b == nil && store.Integer(a) == 0
		}
		if !equivalent {
			return errors.New("archive changes defense ban ownership or pending observation")
		}
	}
	keys := map[string]bool{}
	for k := range oldRT {
		keys[k] = true
	}
	for k := range nextRT {
		keys[k] = true
	}
	for k := range keys {
		switch k {
		case "pending", "hits", "banned", "banned_until", "cursor", "confirmed", "confirmed_bans", "running", "running_known", "status", "checked_at", "port":
			continue
		}
		if !jsonEqual(nextRT[k], oldRT[k]) {
			return errors.New("archive changes unsupported defense runtime metadata")
		}
	}
	if flag, ok := next["enabled"]; ok {
		v, ok := flag.(bool)
		if !ok || v != enabled {
			return errors.New("defense desired state conflicts with archived metadata")
		}
	}
	if changed {
		if !r.DefenseReady {
			return errors.New("qualified perimeter worker unavailable")
		}
		if !emptyIntent(oldRT["pending"]) || !emptyIntent(oldRT["hits"]) {
			return errors.New("desired defense change would discard pending observations")
		}
		if store.Boolean(nextRT["running"]) || store.Boolean(nextRT["running_known"]) || store.String(nextRT["status"]) != "pending" {
			return errors.New("changed defense must carry pending, not active, runtime receipt")
		}
		if v, ok := next["enabled"]; ok {
			flag, ok := v.(bool)
			if !ok || flag != enabled {
				return errors.New("defense desired state conflicts with archived metadata")
			}
		}
		if enabled {
			// Use actual candidate routing/profile inventory, not stale prior state.
			var registry store.Document
			if b, ok := p.Files["onyx-panel/users.json"]; ok {
				if json.Unmarshal(b, &registry) != nil {
					return errors.New("invalid defense candidate registry")
				}
			} else {
				var e error
				registry, e = store.ReadObject(store.Under(r.Root).Users)
				if e != nil {
					return e
				}
			}
			var reality store.Document
			if b, ok := p.Files["panel/reality.json"]; ok {
				if json.Unmarshal(b, &reality) != nil {
					return errors.New("invalid defense candidate Reality")
				}
			} else {
				var e error
				reality, e = store.ReadOrEmpty(filepath.Join(store.Under(r.Root).StateDir, "reality.json"))
				if e != nil {
					return e
				}
			}
			state := NetworkState{Bypass: store.Object(data["bypass"]), Reality: reality}
			for _, v := range store.Array(registry["users"]) {
				u := store.Object(v)
				if u == nil {
					return errors.New("invalid defense candidate profile")
				}
				state.Users = append(state.Users, u)
			}
			if defensePortCollision(newPort, state, r.DefenseXray) {
				return errors.New("archived defense port conflicts with restored runtime profile")
			}
			if r.DefensePorts == nil {
				return errors.New("exclusive defense port inventory unavailable")
			}
			occupied, e := r.DefensePorts(ctx)
			if e != nil {
				return e
			}
			for _, port := range occupied {
				if port == newPort {
					return errors.New("archived defense port already occupied")
				}
			}
		}
		r.deferredDefense = true
	} else if !jsonEqual(oldRT, nextRT) {
		// Equivalent desired config may restore metadata, but never a new active
		// runtime receipt claiming a listener or owning a ban from another host.
		if store.Boolean(nextRT["running"]) || store.Boolean(nextRT["running_known"]) && enabled {
			return errors.New("unverified imported defense active receipt")
		}
	}
	// Unknown non-runtime configuration may be user-defined legacy settings;
	// imported unrecognized side-effectful state is never consumed by native worker.
	return nil
}
func (r *QualifiedRestoreRuntime) RestoreDeferredDefense() bool { return r.deferredDefense }
