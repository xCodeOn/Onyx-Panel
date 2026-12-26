package metrics

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type LimitOperation struct {
	ClientID string
	Enable   bool
}
type LimitNotice struct{ ClientID, Text string }
type LimitPlan struct {
	Operations []LimitOperation
	Notices    []LimitNotice
	Changed    bool
}

func ensureObject(d store.Document, k string) store.Document {
	item := store.Object(d[k])
	if item == nil {
		item = store.Document{}
		d[k] = item
	}
	return item
}
func humanBytes(v int64) string {
	units := []string{"Б", "КБ", "МБ", "ГБ", "ТБ"}
	f := float64(max(0, v))
	for i, u := range units {
		if f < 1024 || i == len(units)-1 {
			if i == 0 {
				return fmt.Sprintf("%.0f %s", f, u)
			}
			return fmt.Sprintf("%.1f %s", f, u)
		}
		f /= 1024
	}
	return ""
}

// PlanLimits mirrors the legacy quota worker's state transitions. Persist
// state within a transaction, then execute only the returned bounded,
// typed operations through the service layer. It never mutates services.
// Caller must report/reconcile a failed enable or disable operation.
func PlanLimits(state, bases, traffic store.Document, subs, users []any, now time.Time) LimitPlan {
	plan := LimitPlan{}
	month := MonthKey(now)
	staleMarks, _ := ExpiredMarks(state, now)
	if len(staleMarks) > 0 {
		plan.Changed = true
	}
	marks := ensureObject(state, "limit_marks")
	disabled := ensureObject(state, "limit_disabled")
	limits := Limits(state)
	ids := []string{}
	for k := range limits {
		ids = append(ids, k)
	}
	sort.Strings(ids)
	for _, cid := range ids {
		gb := limits[cid]
		profileIDs := ProfileIDs(cid, subs, users)
		if len(profileIDs) == 0 {
			continue
		}
		usage := UsageFor(bases, traffic, profileIDs, now)
		verdict := Evaluate(gb, usage)
		name := ClientName(cid, subs, users)
		mark := store.Object(marks[cid])
		if mark == nil {
			mark = store.Document{}
		}
		switch {
		case verdict == "stop" && IsEnabled(cid, subs, users):
			mark["month"] = month
			mark["warned"] = true
			mark["stopped"] = true
			marks[cid] = mark
			disabled[cid] = store.Document{"month": month, "usage": usage}
			plan.Changed = true
			plan.Operations = append(plan.Operations, LimitOperation{cid, false})
			plan.Notices = append(plan.Notices, LimitNotice{cid, fmt.Sprintf("⛔ Клиент «%s» исчерпал месячный лимит %d ГБ и отключён до нового месяца.", name, gb)})
		case verdict == "warn" && !store.Boolean(mark["warned"]):
			mark["month"] = month
			mark["warned"] = true
			marks[cid] = mark
			plan.Changed = true
			plan.Notices = append(plan.Notices, LimitNotice{cid, fmt.Sprintf("⚠️ Клиент «%s» израсходовал 80%% месячного лимита (%s из %d ГБ).", name, humanBytes(usage), gb)})
		case verdict == "":
			if store.String(mark["month"]) == month && (store.Boolean(mark["warned"]) || store.Boolean(mark["stopped"])) {
				delete(mark, "warned")
				delete(mark, "stopped")
				plan.Changed = true
			}
			if store.String(store.Object(disabled[cid])["month"]) == month {
				delete(disabled, cid)
				plan.Changed = true
				plan.Operations = append(plan.Operations, LimitOperation{cid, true})
				plan.Notices = append(plan.Notices, LimitNotice{cid, fmt.Sprintf("✅ Клиенту «%s» возвращён доступ: потребление ниже лимита.", name)})
			}
		}
	}
	ids = ids[:0]
	for id := range disabled {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, cid := range ids {
		if store.String(store.Object(disabled[cid])["month"]) == month {
			continue
		}
		delete(disabled, cid)
		plan.Changed = true
		if len(ProfileIDs(cid, subs, users)) > 0 {
			plan.Operations = append(plan.Operations, LimitOperation{cid, true})
			plan.Notices = append(plan.Notices, LimitNotice{cid, fmt.Sprintf("✅ Клиенту «%s» возвращён доступ: начался новый месяц.", ClientName(cid, subs, users))})
		}
	}
	return plan
}

type AlertPlan struct {
	Fired, Recovered []string
	Changed          bool
}

func ratio(used, total any) any {
	u, uok := number(used)
	t, tok := number(total)
	if !uok || !tok || t <= 0 {
		return nil
	}
	return 100 * u / t
}
func floatSetting(v any) (float64, bool) {
	if n, ok := number(v); ok {
		return n, true
	}
	if s, ok := v.(string); ok {
		return stringFloat(s)
	}
	return 0, false
}
func stringFloat(s string) (float64, bool) {
	n, e := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if e != nil {
		return 0, false
	}
	return number(n)
}
func load1(v any) any {
	switch a := v.(type) {
	case []any:
		if len(a) > 0 {
			return a[0]
		}
	case []float64:
		if len(a) > 0 {
			return a[0]
		}
	}
	return nil
}

// PlanAlerts is the pure decision portion of the old alerts worker. Callers
// persist alert_marks and send the returned messages through bell/Telegram.
// Unavailable metrics do not produce fabricated alert or recovery events.
func PlanAlerts(state, latest store.Document, now time.Time) AlertPlan {
	p := AlertPlan{}
	cfg := store.Object(state["alerts"])
	if !store.Boolean(cfg["enabled"]) {
		return p
	}
	values := store.Document{"cpu": latest["cpu"], "ram": ratio(latest["ram_used"], latest["ram_total"]), "disk": ratio(latest["disk_used"], latest["disk_total"]), "load": load1(latest["load"])}
	marks := ensureObject(state, "alert_marks")
	cooldown := int64(3600)
	if v, ok := cfg["cooldown"]; ok {
		cooldown = max(600, store.Integer(v))
	}
	keys := []struct{ key, label, unit string }{{"cpu", "Процессор", "%"}, {"ram", "Память", "%"}, {"disk", "Диск", "%"}, {"load", "Нагрузка (1 мин)", ""}}
	for _, k := range keys {
		threshold, ok := floatSetting(cfg[k.key])
		if !ok {
			continue
		}
		val, ok := number(values[k.key])
		if !ok {
			continue
		}
		mark := store.Object(marks[k.key])
		since := store.Integer(mark["since"])
		valueText := fmt.Sprintf("%.2f", val)
		if k.unit != "" {
			valueText = fmt.Sprintf("%.1f%%", val)
		}
		if val >= threshold {
			if since == 0 || now.Unix()-since >= cooldown {
				marks[k.key] = store.Document{"since": now.Unix()}
				p.Changed = true
				p.Fired = append(p.Fired, fmt.Sprintf("%s: %s при пороге %.0f%s", k.label, valueText, threshold, k.unit))
			}
		} else if since != 0 {
			delete(marks, k.key)
			p.Changed = true
			p.Recovered = append(p.Recovered, fmt.Sprintf("%s вернулся в норму: %s", k.label, valueText))
		}
	}
	return p
}
