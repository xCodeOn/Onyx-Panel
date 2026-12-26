// Package clients implements native, server-independent account composition.
package clients

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/xCodeOn/Onyx-Panel/next/internal/metrics"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type AccountRequest struct {
	Name, Kind, Plan, MaxDevices, MTProtoPort, MTProtoDevices, Expiry, Limit string
	Protocols                                                                []string
}
type AccountDraft struct {
	Registry, Panel, Result store.Document
	RuntimeChanged          bool
}

// DraftAccount creates an account plus its expiry/quota/audit in a single draft.
// The caller must persist both documents and any generated runtime config atomically.
func DraftAccount(m *protocols.ClientManager, registry, state store.Document, req AccountRequest, now time.Time) (AccountDraft, error) {
	name := strings.TrimSpace(req.Name)
	if utf8.RuneCountInString(name) < 1 || utf8.RuneCountInString(name) > 80 || strings.IndexFunc(name, func(r rune) bool { return r < 32 }) >= 0 {
		return AccountDraft{}, errors.New("Укажите имя длиной от 1 до 80 символов.")
	}
	if m == nil {
		return AccountDraft{}, errors.New("client manager unavailable")
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return AccountDraft{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var stateCopy store.Document
	if err = decoder.Decode(&stateCopy); err != nil || stateCopy == nil {
		return AccountDraft{}, errors.New("invalid panel state")
	}
	state = stateCopy
	plan := store.Document(nil)
	if req.Kind == "subscription" && req.Plan != "" {
		if req.Plan == "trial" {
			trial := store.Object(state["trial"])
			if store.Boolean(trial["enabled"]) {
				plan = store.Document{"days": trial["days"], "max_devices": trial["max_devices"], "protocols": []string{"vless"}}
			}
		} else {
			for _, v := range store.Array(state["plans"]) {
				p := store.Object(v)
				if store.String(p["id"]) == req.Plan && (!has(p, "enabled") || store.Boolean(p["enabled"])) {
					plan = p
					break
				}
			}
		}
		if plan == nil {
			return AccountDraft{}, errors.New("Выбранный тариф недоступен.")
		}
	}
	var expiry int64
	days := store.Integer(plan["days"])
	if days > 3650 || days < 0 {
		return AccountDraft{}, errors.New("Некорректный срок тарифа.")
	}
	if days > 0 {
		expiry = now.Add(time.Duration(days) * 24 * time.Hour).Unix()
	} else if req.Expiry != "" {
		day, e := time.ParseInLocation("2006-01-02", req.Expiry, now.Location())
		if e != nil {
			return AccountDraft{}, errors.New("Некорректная дата.")
		}
		expiry = day.AddDate(0, 0, 1).Add(-time.Second).Unix()
		if expiry <= now.Unix() {
			return AccountDraft{}, errors.New("Срок доступа уже истёк.")
		}
	}
	limitInput := req.Limit
	if limitInput == "" {
		limitInput = "0"
	}
	if p := store.Integer(plan["limit_gb"]); p != 0 {
		limitInput = strconv.FormatInt(p, 10)
	}
	limit, e := metrics.ValidateLimit(limitInput)
	if e != nil {
		return AccountDraft{}, e
	}
	out := AccountDraft{Panel: state}
	if req.Kind == "subscription" {
		selection := req.Protocols
		devices := any(req.MaxDevices)
		if req.MaxDevices == "" {
			devices = "2"
		}
		if plan != nil {
			devices = plan["max_devices"]
			if devices == nil {
				devices = 0
			}
			selection = nil
			switch ps := plan["protocols"].(type) {
			case []string:
				selection = append(selection, ps...)
			case []any:
				for _, v := range ps {
					selection = append(selection, store.String(v))
				}
			}
			if len(selection) == 0 {
				selection = []string{"vless"}
			}
		}
		// Reuse the native subscription model and deterministic clock.
		before, e := protocols.NormalizeManagerState(registry)
		if e != nil {
			return AccountDraft{}, e
		}
		eng := protocols.SubscriptionEngine{RandomBytes: m.RandomBytes, Now: func() time.Time { return now }}
		out.Registry, out.Result, e = eng.Mutate(before, store.Document{"operation": "create", "name": name, "max_devices": devices, "protocols": selection})
		if e != nil {
			return AccountDraft{}, e
		}
	} else {
		input := store.Document{"name": name, "protocol": req.Kind, "operation": "add"}
		if req.Kind == "mtproto" {
			input["port"] = req.MTProtoPort
			if req.MTProtoDevices != "" {
				input["devices"] = req.MTProtoDevices
			}
		}
		d, e := m.DraftAdd(registry, input)
		if e != nil {
			return AccountDraft{}, e
		}
		out.Registry, out.Result, out.RuntimeChanged = d.After, d.Result, d.RuntimeChanged
	}
	id := store.String(out.Result["id"])
	if id == "" {
		return AccountDraft{}, errors.New("created account has no ID")
	}
	set := func(key string, value int64) {
		if value <= 0 {
			return
		}
		v := store.Object(state[key])
		if v == nil {
			v = store.Document{}
			state[key] = v
		}
		v[id] = value
	}
	set("expires", expiry)
	set("traffic_limits", limit)
	note := name + " · " + req.Kind
	if limit > 0 {
		note += fmt.Sprintf(" · лимит %d ГБ/мес", limit)
	}
	metrics.RecordAudit(state, now, "client-create", id, note, "admin")
	return out, nil
}
func has(m store.Document, key string) bool { _, ok := m[key]; return ok }
