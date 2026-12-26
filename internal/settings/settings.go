// Package settings implements deterministic legacy settings mutations. No I/O,
// no privileged commands, and no outbound effects occur in this package.
package settings

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type Form = map[string]string
type Document = store.Document
type Audit struct{ Action, Target, Details string }
type Result struct {
	Body     Document
	Redirect string
	Audit    *Audit
	Effect   string
}
type HTTPError struct {
	Status int
	Body   Document
	HTML   string
}

func (e *HTTPError) Error() string {
	if e.HTML != "" {
		return e.HTML
	}
	return stringValue(e.Body["message"])
}

type Options struct {
	Now time.Time
	Hex func(int) (string, error)
}

func opts(o Options) Options {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if o.Hex == nil {
		o.Hex = func(n int) (string, error) {
			b := make([]byte, n)
			_, e := rand.Read(b)
			return hex.EncodeToString(b), e
		}
	}
	return o
}
func success(message string, audit *Audit) Result {
	body := Document{"ok": true}
	if message != "" {
		body["message"] = message
	}
	return Result{Body: body, Audit: audit}
}
func bad(message string, withOK bool) error {
	body := Document{"message": message}
	if withOK {
		body["ok"] = false
	}
	return &HTTPError{Status: 400, Body: body}
}
func htmlError(message string) error { return &HTTPError{Status: 400, HTML: message} }
func get(f Form, k, d string) string {
	if v, ok := f[k]; ok {
		return v
	}
	return d
}
func intForm(s string) (int64, error) { return strconv.ParseInt(strings.TrimSpace(s), 10, 64) }
func clamp(v, min, max int64) int64 {
	if v < min {
		return min
	}
	if v > max {
		return max
	}
	return v
}
func stringValue(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	default:
		return fmt.Sprint(x)
	}
}
func intValue(v any, d int64) int64 {
	if n, e := intForm(stringValue(v)); e == nil {
		return n
	}
	switch x := v.(type) {
	case float64:
		if x >= math.MinInt64 && x < math.MaxInt64 {
			return int64(x)
		}
	case bool:
		if x {
			return 1
		}
		return 0
	}
	return d
}
func legalInt(v any) (int64, bool) {
	if n, e := intForm(stringValue(v)); e == nil {
		return n, true
	}
	switch x := v.(type) {
	case float64:
		if x >= math.MinInt64 && x < math.MaxInt64 {
			return int64(x), true
		}
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}
func truth(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case int:
		return x != 0
	case int64:
		return x != 0
	case float64:
		return x != 0
	case json.Number:
		return x != "0" && x != "0.0"
	case []any:
		return len(x) > 0
	case Document:
		return len(x) > 0
	default:
		return true
	}
}
func object(v any) Document {
	if d, ok := v.(map[string]any); ok && d != nil {
		return d
	}
	return Document{}
}
func asArray(v any) ([]any, bool) {
	switch x := v.(type) {
	case []any:
		return x, true
	case []Document:
		a := make([]any, len(x))
		for i, d := range x {
			a[i] = d
		}
		return a, true
	default:
		return nil, false
	}
}
func array(v any) []any {
	a, _ := asArray(v)
	if a == nil {
		return []any{}
	}
	return a
}
func clone(v any) any {
	switch x := v.(type) {
	case map[string]any:
		o := Document{}
		for k, v := range x {
			o[k] = clone(v)
		}
		return o
	case []any:
		o := make([]any, len(x))
		for i, v := range x {
			o[i] = clone(v)
		}
		return o
	case []Document:
		o := make([]Document, len(x))
		for i, v := range x {
			o[i] = clone(v).(Document)
		}
		return o
	case []string:
		return append([]string{}, x...)
	default:
		return x
	}
}
func cloneDoc(d Document) Document {
	if d == nil {
		return Document{}
	}
	return clone(d).(Document)
}
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
func goodName(s string, n int) bool {
	return s != "" && len([]rune(s)) <= n && !strings.ContainsFunc(s, func(r rune) bool { return r < 32 })
}
func AppendAudit(d Document, a Audit, now time.Time) {
	items := array(d["audit"])
	items = append(items, Document{"ts": now.Unix(), "actor": "admin", "action": clip(a.Action, 64), "target": clip(a.Target, 120), "details": clip(a.Details, 300)})
	if len(items) > 500 {
		items = items[len(items)-500:]
	}
	d["audit"] = items
}

// Apply validates and commits only in memory. Persist with store.UpdateObject
// for same-transaction data and audit; do not append Result.Audit again.
func Apply(state Document, action string, form Form) (Result, error) {
	return ApplyWith(state, action, form, Options{})
}
func ApplyWith(state Document, action string, form Form, options Options) (Result, error) {
	if state == nil {
		return Result{}, errors.New("state is nil")
	}
	o := opts(options)
	d := cloneDoc(state)
	var r Result
	var e error
	switch strings.TrimPrefix(action, "/") {
	case "alerts-save":
		r, e = alerts(d, form)
	case "backups-save":
		r, e = backups(d, form)
	case "plans-save":
		r, e = plans(d, form, o)
	case "audit-clear":
		delete(d, "audit")
		r = success("", nil)
	case "promo-create":
		r, e = promoCreate(d, form)
	case "promo-delete":
		r, e = promoDelete(d, form)
	case "invite-action":
		r, e = invites(d, form, o)
	default:
		return Result{}, errors.New("unsupported pure settings action")
	}
	if e != nil {
		return Result{}, e
	}
	if r.Audit != nil {
		AppendAudit(d, *r.Audit, o.Now)
	}
	for k := range state {
		delete(state, k)
	}
	for k, v := range d {
		state[k] = v
	}
	return r, nil
}
func alerts(d Document, f Form) (Result, error) {
	enabled := f["enabled"] == "1"
	cfg := Document{"enabled": enabled}
	for _, x := range []struct{ k, def, min, max string }{{"cpu", "90", "10", "100"}, {"ram", "90", "10", "100"}, {"disk", "85", "10", "100"}, {"load", "4", "0.1", "64"}} {
		v, e := strconv.ParseFloat(strings.ReplaceAll(strings.TrimSpace(get(f, x.k, x.def)), ",", "."), 64)
		if e != nil {
			return Result{}, bad(fmt.Sprintf("Порог «%s» — число.", x.k), false)
		}
		lo, _ := strconv.ParseFloat(x.min, 64)
		hi, _ := strconv.ParseFloat(x.max, 64)
		if !(lo <= v && v <= hi) {
			return Result{}, bad(fmt.Sprintf("Порог «%s» — от %s до %s.", x.k, x.min, x.max), false)
		}
		cfg[x.k] = v
	}
	raw := get(f, "cooldown", "3600")
	if raw == "" {
		raw = "3600"
	}
	v, e := intForm(raw)
	if e != nil {
		return Result{}, bad(fmt.Sprintf("invalid literal for int() with base 10: '%s'", raw), false)
	}
	cfg["cooldown"] = clamp(v, 600, 86400)
	d["alerts"] = cfg
	if !enabled {
		delete(d, "alert_marks")
	}
	details := "выключены"
	if enabled {
		details = fmt.Sprintf("включены: CPU %.0f%%, RAM %.0f%%, диск %.0f%%, load %.1f", cfg["cpu"], cfg["ram"], cfg["disk"], cfg["load"])
	}
	return success("Пороги сохранены.", &Audit{"alerts-save", "", details}), nil
}
func backups(d Document, f Form) (Result, error) {
	mode := get(f, "mode", "off")
	hour, e := intForm(get(f, "hour", "4"))
	keep, e2 := intForm(get(f, "keep", "7"))
	if e != nil || e2 != nil || (mode != "off" && mode != "telegram") || hour < 0 || hour > 23 || keep < 3 || keep > 30 {
		return Result{}, bad("Некорректные параметры расписания.", true)
	}
	b := object(d["backups"])
	b["mode"] = mode
	b["hour"] = hour
	b["keep"] = keep
	d["backups"] = b
	message := "Автобэкап выключен."
	if mode != "off" {
		message = "Расписание автобэкапа сохранено."
	}
	r := success(message, &Audit{"backups-save", "", fmt.Sprintf("%s · %d:00", mode, hour)})
	r.Effect = "scheduler_reloads_persisted_backup_config"
	return r, nil
}
func plans(d Document, f Form, o Options) (Result, error) {
	items := array(d["plans"])
	trial := object(d["trial"])
	d["plans"] = items
	d["trial"] = trial
	var audit Audit
	switch f["operation"] {
	case "create":
		name := strings.TrimSpace(f["name"])
		if !goodName(name, 80) {
			return Result{}, htmlError("Укажите название тарифа длиной от 1 до 80 символов.")
		}
		days, e := intForm(get(f, "days", "30"))
		if e != nil || days < 1 || days > 3650 {
			return Result{}, htmlError("Срок тарифа: число дней от 1 до 3650.")
		}
		devices, e := intForm(get(f, "max_devices", "2"))
		if e != nil || devices < 0 || devices > 20 {
			return Result{}, htmlError("Устройства: число от 0 до 20.")
		}
		proto := []string{}
		for _, p := range []string{"vless", "hysteria", "tuic"} {
			if f[p] == "1" {
				proto = append(proto, p)
			}
		}
		if len(proto) == 0 {
			return Result{}, htmlError("Выберите хотя бы один протокол.")
		}
		limit, e := intForm(get(f, "limit_gb", "0"))
		if e != nil {
			return Result{}, htmlError("Лимит должен быть целым числом гигабайтов.")
		}
		if limit < 0 || limit > 1000000 {
			return Result{}, htmlError("Лимит должен быть от 0 до 1000000 ГБ; 0 — без лимита.")
		}
		if len(items) >= 32 {
			return Result{}, htmlError("Слишком много тарифов (максимум 32).")
		}
		id, e := o.Hex(4)
		if e != nil {
			return Result{}, e
		}
		d["plans"] = append(items, Document{"id": id, "name": name, "days": days, "max_devices": devices, "protocols": proto, "limit_gb": limit, "enabled": true, "created_at": o.Now.Unix()})
		audit = Audit{"plans-save", name, fmt.Sprintf("%d дн. · %d устр.", days, devices)}
	case "delete":
		out := []any{}
		for _, p := range items {
			if stringValue(object(p)["id"]) != f["id"] {
				out = append(out, p)
			}
		}
		d["plans"] = out
		audit = Audit{"plans-save", f["id"], "тариф удалён"}
	case "trial":
		days, e := intForm(get(f, "days", "3"))
		if e != nil || days < 1 || days > 365 {
			return Result{}, htmlError("Триал: срок числом от 1 до 365 дней.")
		}
		devices, e := intForm(get(f, "max_devices", "1"))
		if e != nil || devices < 0 || devices > 20 {
			return Result{}, htmlError("Триал: устройства числом от 0 до 20.")
		}
		enabled := f["enabled"] == "1"
		trial["enabled"] = enabled
		trial["days"] = days
		trial["max_devices"] = devices
		text := "выкл"
		if enabled {
			text = "вкл"
		}
		audit = Audit{"plans-save", "trial", fmt.Sprintf("триал: %s, %d дн.", text, days)}
	default:
		return Result{}, htmlError("Неизвестная операция.")
	}
	return Result{Redirect: "/settings", Audit: &audit}, nil
}

var codeRE = regexp.MustCompile("^[A-Za-z0-9_-]{3,32}$")

func promoCode(v string) (string, error) {
	v = strings.ToUpper(strings.TrimSpace(v))
	if !codeRE.MatchString(v) {
		return "", bad("Код: 3-32 символа, латиница, цифры, дефис и подчёркивание.", true)
	}
	return v, nil
}

// NormalizePromo implements legacy bounds. Over-limit historical malformed
// maps are pruned deterministically (JSON member order has no semantics).
func NormalizePromo(v any) Document {
	raw := object(object(v)["codes"])
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > 50 {
		keys = keys[:50]
	}
	codes := Document{}
	for _, k := range keys {
		r, ok := raw[k].(map[string]any)
		if !ok {
			continue
		}
		code, e := promoCode(k)
		if e != nil {
			continue
		}
		bonus := int64(0)
		if v, ok := r["bonus_days"]; ok {
			var valid bool
			bonus, valid = legalInt(v)
			if !valid {
				continue
			}
		}
		codes[code] = Document{"bonus_days": clamp(bonus, 1, 3650), "max_uses": clamp(intValue(r["max_uses"], 0), 0, 1000000), "used": clamp(intValue(r["used"], 0), 0, math.MaxInt64), "expires_ts": clamp(intValue(r["expires_ts"], 0), 0, math.MaxInt64), "note": clip(stringValue(r["note"]), 120)}
	}
	return Document{"codes": codes}
}
func promoCreate(d Document, f Form) (Result, error) {
	rawExpires := get(f, "expires_ts", "0")
	if rawExpires == "" {
		rawExpires = "0"
	}
	bonus, e := intForm(get(f, "bonus_days", "0"))
	max, e2 := intForm(get(f, "max_uses", "0"))
	expires, e3 := intForm(rawExpires)
	if e != nil || e2 != nil || e3 != nil {
		return Result{}, bad("Бонус и лимиты должны быть числами.", true)
	}
	rawCode := strings.TrimSpace(f["code"])
	code, e := promoCode(rawCode)
	if e != nil {
		return Result{}, e
	}
	if bonus < 1 || bonus > 3650 {
		return Result{}, bad("Бонус: от 1 до 3650 дней.", true)
	}
	state := NormalizePromo(d["promo"])
	codes := object(state["codes"])
	if _, exists := codes[code]; !exists && len(codes) >= 50 {
		return Result{}, bad("Достигнут лимит промокодов (50).", true)
	}
	used := intValue(object(codes[code])["used"], 0)
	codes[code] = Document{"bonus_days": bonus, "max_uses": clamp(max, 0, math.MaxInt64), "used": used, "expires_ts": clamp(expires, 0, math.MaxInt64), "note": clip(f["note"], 120)}
	d["promo"] = state
	return success("Промокод "+rawCode+" создан.", &Audit{"promo-create", rawCode, fmt.Sprintf("+%d дней", bonus)}), nil
}
func promoDelete(d Document, f Form) (Result, error) {
	code, e := promoCode(f["code"])
	if e != nil {
		return Result{}, e
	}
	state := NormalizePromo(d["promo"])
	delete(object(state["codes"]), code)
	d["promo"] = state
	return success("Промокод удалён.", &Audit{"promo-delete", f["code"], ""}), nil
}

func invites(d Document, f Form, o Options) (Result, error) {
	// Validate fields in legacy order; existing non-list registry fails closed.
	var items []any
	load := func() error {
		if v, exists := d["invites"]; exists {
			var ok bool
			items, ok = asArray(v)
			if !ok {
				return bad("Повреждён реестр приглашений.", false)
			}
		} else {
			items = []any{}
		}
		return nil
	}
	switch f["operation"] {
	case "create":
		name := strings.TrimSpace(f["name"])
		if !goodName(name, 80) {
			return Result{}, bad("Укажите имя длиной от 1 до 80 символов.", false)
		}
		protocols := []string{}
		for _, p := range []string{"vless", "hysteria"} {
			if f[p] == "1" {
				protocols = append(protocols, p)
			}
		}
		if len(protocols) == 0 {
			protocols = []string{"vless", "hysteria"}
		}
		devices, e := intForm(get(f, "max_devices", "1"))
		if e != nil {
			return Result{}, bad("Лимит должен быть целым числом от 0 до 20.", false)
		}
		if devices < 0 || devices > 20 {
			return Result{}, bad("Лимит должен быть от 0 до 20; 0 — без HWID-привязки.", false)
		}
		rawTTL, rawUses := get(f, "ttl_days", "7"), get(f, "max_uses", "1")
		if rawTTL == "" {
			rawTTL = "7"
		}
		if rawUses == "" {
			rawUses = "1"
		}
		ttl, e := intForm(rawTTL)
		if e != nil {
			return Result{}, bad(fmt.Sprintf("invalid literal for int() with base 10: '%s'", rawTTL), false)
		}
		uses, e := intForm(rawUses)
		if e != nil {
			return Result{}, bad(fmt.Sprintf("invalid literal for int() with base 10: '%s'", rawUses), false)
		}
		ttl = clamp(ttl, 1, 365)
		uses = clamp(uses, 0, 50)
		if e = load(); e != nil {
			return Result{}, e
		}
		if len(items) >= 64 {
			return Result{}, bad("Достигнут лимит приглашений (64).", false)
		}
		id, e := o.Hex(8)
		if e != nil {
			return Result{}, e
		}
		token, e := o.Hex(16)
		if e != nil {
			return Result{}, e
		}
		invite := Document{"id": id, "token": token, "name": name, "protocols": protocols, "max_devices": devices, "ttl_days": ttl, "max_uses": uses, "uses": 0, "enabled": true, "created_at": o.Now.Unix(), "expires_at": o.Now.Unix() + ttl*86400, "claimed": []any{}}
		d["invites"] = append(items, invite)
		return Result{Body: Document{"ok": true, "invite": Document{"id": id, "token": token}}, Audit: &Audit{"invite-create", id, fmt.Sprintf("%s · %d дн.", name, ttl)}}, nil
	case "delete", "toggle":
		if e := load(); e != nil {
			return Result{}, e
		}
		id := f["id"]
		for i, v := range items {
			r := object(v)
			if r["id"] != id {
				continue
			}
			action := "invite-toggle"
			if f["operation"] == "delete" {
				items = append(items[:i], items[i+1:]...)
				action = "invite-delete"
			} else {
				enabled, exists := r["enabled"]
				if !exists {
					enabled = true
				}
				r["enabled"] = !truth(enabled)
			}
			d["invites"] = items
			return success("", &Audit{action, id, stringValue(r["name"])}), nil
		}
		return Result{}, bad("Приглашение не найдено.", false)
	default:
		return Result{}, bad("Неизвестная операция.", false)
	}
}
