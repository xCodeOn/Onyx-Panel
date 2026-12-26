package metrics

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const GB int64 = 1 << 30
const MaxLimitGB int64 = 1_000_000
const MaxAuditEntries = 500

// MonthKey matches the former UTC monthly accounting boundary.
func MonthKey(now time.Time) string { return now.UTC().Format("2006-01") }
func ValidateLimit(input string) (int64, error) {
	n, e := strconv.ParseInt(strings.TrimSpace(input), 10, 64)
	if e != nil {
		return 0, fmt.Errorf("Лимит должен быть целым числом гигабайтов.")
	}
	if n < 0 || n > MaxLimitGB {
		return 0, fmt.Errorf("Лимит должен быть от 0 до %d ГБ; 0 — без лимита.", MaxLimitGB)
	}
	return n, nil
}

func nonnegative(v any) int64 {
	n := store.Integer(v)
	if n < 0 {
		return 0
	}
	return n
}
func saturatingAdd(a, b int64) int64 {
	if b > math.MaxInt64-a {
		return math.MaxInt64
	}
	return a + b
}
func counters(item any) (int64, int64) {
	d := store.Object(item)
	return nonnegative(d["up"]), nonnegative(d["down"])
}
func UsageFor(bases, traffic store.Document, ids []string, now time.Time) int64 {
	var total int64
	month := MonthKey(now)
	for _, pid := range ids {
		up, down := counters(traffic[pid])
		base := store.Object(bases[pid])
		if store.String(base["month"]) == month {
			bu, bd := counters(base)
			up = max(0, up-bu)
			down = max(0, down-bd)
		}
		total = saturatingAdd(total, saturatingAdd(up, down))
	}
	return total
}
func RollBases(bases, traffic store.Document, ids []string, now time.Time) bool {
	month := MonthKey(now)
	keep := make(map[string]bool, len(ids))
	changed := false
	for _, pid := range ids {
		if pid == "" {
			continue
		}
		keep[pid] = true
		entry := store.Object(bases[pid])
		if store.String(entry["month"]) != month {
			up, down := counters(traffic[pid])
			bases[pid] = store.Document{"month": month, "up": up, "down": down}
			changed = true
		}
	}
	for id := range bases {
		if !keep[id] {
			delete(bases, id)
			changed = true
		}
	}
	return changed
}
func Evaluate(gb, usage int64) string {
	if gb <= 0 {
		return ""
	}
	if gb > MaxLimitGB {
		return ""
	}
	ceiling := gb * GB
	if usage >= ceiling {
		return "stop"
	}
	// ceiling*4 fits int64 for valid limits. Exact integer threshold avoids
	// losing precision around large byte counts.
	if usage >= (ceiling*4+4)/5 {
		return "warn"
	}
	return ""
}
func Limits(state store.Document) map[string]int64 {
	out := map[string]int64{}
	for id, v := range store.Object(state["traffic_limits"]) {
		switch n := v.(type) {
		case string:
			if i, e := ValidateLimit(n); e == nil {
				out[id] = i
			}
		default:
			if v != nil {
				if i, e := ValidateLimit(fmt.Sprint(v)); e == nil {
					out[id] = i
				}
			}
		}
	}
	return out
}
func ExpiredMarks(state store.Document, now time.Time) (staleMarks, staleDisabled []string) {
	month := MonthKey(now)
	marks := store.Object(state["limit_marks"])
	disabled := store.Object(state["limit_disabled"])
	for id, v := range marks {
		if store.String(store.Object(v)["month"]) != month {
			staleMarks = append(staleMarks, id)
			delete(marks, id)
		}
	}
	for id, v := range disabled {
		if store.String(store.Object(v)["month"]) != month {
			staleDisabled = append(staleDisabled, id)
		}
	}
	sort.Strings(staleMarks)
	sort.Strings(staleDisabled)
	return
}
func ProfileIDs(clientID string, subs, users []any) []string {
	for _, v := range subs {
		s := store.Object(v)
		if store.String(s["id"]) == clientID {
			result := []string{}
			for _, p := range store.Array(s["profile_ids"]) {
				if id := store.String(p); id != "" {
					result = append(result, id)
				}
			}
			return result
		}
	}
	for _, v := range users {
		if store.String(store.Object(v)["id"]) == clientID {
			return []string{clientID}
		}
	}
	return []string{}
}
func ClientName(clientID string, subs, users []any) string {
	for _, group := range [][]any{subs, users} {
		for _, v := range group {
			c := store.Object(v)
			if store.String(c["id"]) == clientID {
				if n := store.String(c["name"]); n != "" {
					return n
				}
				return clientID
			}
		}
	}
	return clientID
}
func IsEnabled(clientID string, subs, users []any) bool {
	for _, group := range [][]any{subs, users} {
		for _, v := range group {
			c := store.Object(v)
			if store.String(c["id"]) == clientID {
				enabled, ok := c["enabled"]
				if !ok {
					return true
				}
				return store.Boolean(enabled)
			}
		}
	}
	return false
}
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

// RecordAudit mutates an in-memory transaction document; commit with
// store.UpdateObject to avoid conflicting writers. Like baseline, caller
// selects safe details; never pass raw credential data to this function.
func RecordAudit(state store.Document, now time.Time, action, target, details, actor string) {
	if state == nil {
		return
	}
	if actor == "" {
		actor = "admin"
	}
	items := store.Array(state["audit"])
	items = append(items, store.Document{"ts": now.Unix(), "actor": truncate(actor, 64), "action": truncate(action, 64), "target": truncate(target, 120), "details": truncate(details, 300)})
	if len(items) > MaxAuditEntries {
		items = append([]any(nil), items[len(items)-MaxAuditEntries:]...)
	}
	state["audit"] = items
}
func AuditEntries(state store.Document, limit int, action string) []any {
	result := []any{}
	if limit <= 0 {
		return result
	}
	items := store.Array(state["audit"])
	for i := len(items) - 1; i >= 0 && len(result) < limit; i-- {
		item := store.Object(items[i])
		if item != nil && (action == "" || store.String(item["action"]) == action) {
			result = append(result, item)
		}
	}
	return result
}
