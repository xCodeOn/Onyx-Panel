package app

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/xCodeOn/Onyx-Panel/next/internal/auth"
	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/metrics"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/ui"
)

type ClientEditor interface {
	Rename(context.Context, string, string) error
}
type SubscriptionEditor interface {
	MutateSubscription(context.Context, store.Document) (store.Document, error)
}

func objectOrEmpty(m store.Document, k string) store.Document {
	v := store.Object(m[k])
	if v == nil {
		v = store.Document{}
		m[k] = v
	}
	return v
}
func (a *App) usersView(q *httpcore.Request) {
	panel, e := store.ReadObject(a.state.Data)
	if e != nil {
		a.replyError(q, 503, "Данные недоступны.")
		return
	}
	registry, e := store.ReadObject(a.state.Users)
	if e != nil {
		a.replyError(q, 503, "Данные клиентов недоступны.")
		return
	}
	tr, e := store.ReadOrEmpty(a.state.Traffic)
	if e != nil {
		a.replyError(q, 503, "Статистика недоступна.")
		return
	}
	clients := store.Array(registry["users"])
	profiles := maps(clients)
	primary := smallText(a.state.PrimarySecret)
	if primary != "" {
		profiles = append([]map[string]any{{"id": "primary", "name": "Основной WEB Proxy", "protocol": "web", "enabled": true, "secret": primary, "backend_port": 443}}, profiles...)
	}
	traffic := map[string]map[string]any{}
	for k, v := range tr {
		if m := store.Object(v); m != nil {
			traffic[k] = m
		}
	}
	expiry := map[string]int64{}
	for k, v := range store.Object(panel["expires"]) {
		expiry[k] = store.Integer(v)
	}
	warp, _ := store.ReadOrEmpty(filepath.Join(a.state.StateDir, "warp.json"))
	wi := map[string]bool{}
	for _, v := range store.Array(warp["users"]) {
		wi[store.String(v)] = true
	}
	reality, _ := store.ReadOrEmpty(filepath.Join(a.state.StateDir, "reality.json"))
	rl := map[string]string{}
	if protocols.RealityEnabled(reality) {
		for _, p := range profiles {
			if protocol(p) == "vless" {
				id := store.String(p["id"])
				fp := protocols.FingerprintFor(id, protocols.NormalizeBypass(store.Object(panel["bypass"])), a.now())
				if l, e := protocols.RealityLink(reality, store.String(p["secret"]), store.String(p["name"]), a.cfg.Domain, fp); e == nil {
					rl[id] = l
				}
			}
		}
	}
	links := map[string]string{}
	linkFn := func(p map[string]any) string {
		if a.cfg.Links == nil {
			return ""
		}
		l, e := a.cfg.Links.Link(q.HTTP.Context(), p, panel, clients)
		if e != nil {
			return ""
		}
		return l
	}
	for _, p := range profiles {
		links[store.String(p["id"])] = linkFn(p)
	}
	csrf := a.sessions.CSRF(q.Principal.Session)
	live, _ := a.liveNodes().Read(a.now(), 0)
	monthly := map[string]int64{}
	sparks := map[string][]int64{}
	bases, be := store.ReadOrEmpty(a.state.TrafficMonth)
	history, he := store.ReadOrEmpty(a.state.TrafficHistory)
	now := a.now()
	fill := func(id string, ids []string) {
		if id == "" || id == "primary" {
			return
		}
		if be == nil && len(ids) > 0 {
			monthly[id] = metrics.UsageFor(bases, tr, ids, now)
		}
		if he == nil {
			if points := metrics.Sparkline(id, store.Array(history["points"])); len(points) > 0 {
				sparks[id] = points
			}
		}
	}
	for _, s := range store.Array(registry["subscriptions"]) {
		m := store.Object(s)
		ids := []string{}
		for _, p := range store.Array(m["profile_ids"]) {
			ids = append(ids, store.String(p))
		}
		fill(store.String(m["id"]), ids)
	}
	for _, v := range clients {
		m := store.Object(v)
		id := store.String(m["id"])
		if store.String(m["subscription_id"]) == "" {
			fill(id, []string{id})
		}
	}
	flux, _ := a.uiFluxProfiles(q.HTTP.Context(), now)
	data := ui.UsersData{DashboardData: ui.DashboardData{Profiles: profiles, Subscriptions: maps(store.Array(registry["subscriptions"])), Traffic: traffic, NodeSummary: live.Summary, Domain: a.cfg.Domain, Now: a.now()}, CSRF: csrf, Links: links, Link: linkFn, RealityLinks: rl, Expiry: expiry, LimitGB: metrics.Limits(panel), MonthlyUsed: monthly, Sparks: sparks, OpenFlux: flux, Plans: maps(store.Array(panel["plans"])), Invites: maps(store.Array(panel["invites"])), Trial: store.Object(panel["trial"]), WarpIDs: wi, WarpReady: store.String(warp["private_key"]) != ""}
	a.html(q, 200, a.ui.Layout("Клиенты", a.ui.Users(data), "users", a.cfg.Domain, csrf, string(q.Principal.Role)))
}
func (a *App) buildClientsState(now time.Time) (store.Document, time.Time, bool, error) {
	cacheable := true
	d, e := store.ReadObject(a.state.Users)
	if e != nil {
		return nil, time.Time{}, false, e
	}
	s, e := store.ReadObject(a.state.Data)
	if e != nil {
		return nil, time.Time{}, false, e
	}
	tr, e := store.ReadOrEmpty(a.state.Traffic)
	if e != nil {
		return nil, time.Time{}, false, e
	}
	history, he := store.ReadOrEmpty(a.state.TrafficHistory)
	bases, be := store.ReadOrEmpty(a.state.TrafficMonth)
	if he != nil || be != nil {
		cacheable = false
	}
	users, subs := store.Array(d["users"]), store.Array(d["subscriptions"])
	limits := metrics.Limits(s)
	warp, we := store.ReadOrEmpty(filepath.Join(a.state.StateDir, "warp.json"))
	if we != nil {
		cacheable = false
	}
	warpIDs := map[string]bool{}
	for _, v := range store.Array(warp["users"]) {
		warpIDs[store.String(v)] = true
	}
	live, le := a.liveNodes().Read(now, 0)
	if le != nil || !live.Cacheable {
		cacheable = false
	}
	rows := []store.Document{}
	add := func(id, name, kind string, enable bool, ps []string, ids []string, devices, limit int64) {
		if id == "" || id == "primary" {
			return
		}
		var up, down int64
		active, w := false, false
		for _, id := range ids {
			info := metrics.TrafficInfo(tr, id, now)
			u, d := store.Integer(info["up"]), store.Integer(info["down"])
			if u > 0 && up <= 1<<63-1-u {
				up += u
			}
			if d > 0 && down <= 1<<63-1-d {
				down += d
			}
			active = active || store.Boolean(info["active"])
			w = w || warpIDs[id]
		}
		if kind == "subscription" {
			n := live.Summary[id]
			u, d := store.Integer(n["up"]), store.Integer(n["down"])
			if u > 0 && up <= 1<<63-1-u {
				up += u
			}
			if d > 0 && down <= 1<<63-1-d {
				down += d
			}
			active = active || store.Boolean(n["active"])
		}
		m := store.Document{"id": id, "name": name, "kind": kind, "enabled": enable, "protocols": ps, "devices": devices, "limit": limit, "up": up, "down": down, "active": active, "warp": w, "limit_gb": limits[id]}
		if limits[id] > 0 {
			m["month_used"] = metrics.UsageFor(bases, tr, ids, now)
		}
		if points := metrics.Sparkline(id, store.Array(history["points"])); len(points) > 0 {
			m["spark"] = points
		}
		rows = append(rows, m)
	}
	for _, u := range users {
		m := store.Object(u)
		if store.String(m["subscription_id"]) != "" {
			continue
		}
		id := store.String(m["id"])
		devices := store.Integer(m["device_count"])
		if devices == 0 {
			devices = 1
		}
		add(id, store.String(m["name"]), "direct", enabled(m), []string{protocol(m)}, []string{id}, devices, devices)
	}
	for _, v := range subs {
		m := store.Object(v)
		ps, ids := []string{}, []string{}
		for _, x := range store.Array(m["protocols"]) {
			ps = append(ps, store.String(x))
		}
		for _, x := range store.Array(m["profile_ids"]) {
			ids = append(ids, store.String(x))
		}
		var devices int64
		for _, v := range store.Array(m["devices"]) {
			if !store.Boolean(store.Object(v)["revoked"]) {
				devices++
			}
		}
		add(store.String(m["id"]), store.String(m["name"]), "subscription", enabled(m), ps, ids, devices, store.Integer(m["max_devices"]))
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	flux, fe := a.uiFluxProfiles(ctx, now)
	cancel()
	if fe != nil || !a.fluxStateCacheSafe() {
		cacheable = false
	}
	for _, p := range flux {
		rows = append(rows, store.Document{"id": "openflux-" + store.String(p["id"]), "name": p["name"], "kind": "openflux", "enabled": p["enabled"], "protocols": []string{"openflux"}, "devices": 0, "limit": 0, "up": 0, "down": 0, "active": p["active"], "activity_known": p["activity_known"]})
	}
	deadline := clientStateDeadline(now, s, tr)
	if !live.Deadline.IsZero() && live.Deadline.Before(deadline) {
		deadline = live.Deadline
	}
	return store.Document{"clients": rows}, deadline, cacheable, nil
}
func (a *App) formReply(q *httpcore.Request, status int, result store.Document) {
	if status >= 400 || q.HTTP.Header.Get("X-Onyx-Async") == "1" {
		a.writeJSON(q, status, result)
		return
	}
	httpcore.Redirect(q.Writer, a.cfg.Prefix+"/users")
}
func (a *App) addUser(q *httpcore.Request) {
	name, protocol, devices, e := auth.CheckCreate(store.Document{"name": q.Form.Get("name"), "protocol": q.Form.Get("protocol"), "devices": q.Form.Get("devices")})
	if e != nil {
		a.replyError(q, 400, e.Error())
		return
	}
	if a.cfg.Clients == nil {
		a.replyError(q, 503, "Управление протоколами ещё не подключено к новому ядру.")
		return
	}
	_, e = a.cfg.Clients.Create(q.HTTP.Context(), name, protocol, devices)
	if e != nil {
		a.replyError(q, 503, "Не удалось создать клиента.")
		return
	}
	a.formReply(q, 200, store.Document{"ok": true})
}
func (a *App) deleteUser(q *httpcore.Request) {
	user, e := a.findClient(q.Form.Get("id"))
	if e != nil {
		a.replyError(q, 400, "Клиент не найден.")
		return
	}
	if a.cfg.Clients == nil {
		a.replyError(q, 503, "Управление протоколами ещё не подключено к новому ядру.")
		return
	}
	id := store.String(user["id"])
	if e = a.cfg.Clients.Delete(q.HTTP.Context(), id); e != nil {
		a.replyError(q, 503, "Не удалось удалить клиента.")
		return
	}
	if e = store.UpdateObject(a.state.Data, func(d store.Document) error { delete(objectOrEmpty(d, "expires"), id); return nil }); e != nil {
		a.replyError(q, 503, "Клиент удалён, но срок не удалось удалить из состояния.")
		return
	}
	a.formReply(q, 200, store.Document{"ok": true})
}
func (a *App) clientAction(q *httpcore.Request) {
	id, kind, op := q.Form.Get("id"), q.Form.Get("kind"), q.Form.Get("operation")
	if _, e := auth.NormalizeUID(id); e != nil || id == "primary" {
		a.replyError(q, 400, "Подключение не найдено.")
		return
	}
	if kind != "subscription" && kind != "direct" {
		a.replyError(q, 400, "Недопустимая операция.")
		return
	}
	registry, e := store.ReadObject(a.state.Users)
	if e != nil {
		a.replyError(q, 503, "Данные недоступны.")
		return
	}
	rows := store.Array(registry["users"])
	if kind == "subscription" {
		rows = store.Array(registry["subscriptions"])
	}
	exists := false
	for _, v := range rows {
		if store.String(store.Object(v)["id"]) == id {
			exists = true
			break
		}
	}
	if !exists {
		a.replyError(q, 400, "Подключение не найдено.")
		return
	}
	switch op {
	case "limit":
		gb, e := metrics.ValidateLimit(q.Form.Get("limit_gb"))
		if e != nil {
			a.replyError(q, 400, e.Error())
			return
		}
		e = store.UpdateObject(a.state.Data, func(d store.Document) error {
			limits := objectOrEmpty(d, "traffic_limits")
			if gb > 0 {
				limits[id] = gb
			} else {
				delete(limits, id)
			}
			metrics.RecordAudit(d, a.now(), "client-limit", id, fmt.Sprintf("%d ГБ/мес", gb), "admin")
			return nil
		})
		if e != nil {
			a.replyError(q, 503, "Не удалось сохранить лимит.")
			return
		}
		message := "Лимит снят."
		if gb > 0 {
			message = fmt.Sprintf("Лимит %d ГБ в месяц сохранён.", gb)
		}
		a.writeJSON(q, 200, store.Document{"ok": true, "message": message})
	case "expiry":
		raw := strings.TrimSpace(q.Form.Get("expires"))
		var unix int64
		if raw != "" {
			date, e := time.ParseInLocation("2006-01-02", raw, time.Local)
			if e != nil || date.Format("2006-01-02") != raw {
				a.replyError(q, 400, "Некорректная дата. Формат ГГГГ-ММ-ДД.")
				return
			}
			unix = date.AddDate(0, 0, 1).Add(-time.Second).Unix()
		}
		e = store.UpdateObject(a.state.Data, func(d store.Document) error {
			expires := objectOrEmpty(d, "expires")
			if raw == "" {
				delete(expires, id)
			} else {
				expires[id] = unix
			}
			return nil
		})
		if e != nil {
			a.replyError(q, 503, "Не удалось сохранить срок.")
			return
		}
		a.writeJSON(q, 200, store.Document{"ok": true})
	case "state", "rename":
		name := strings.TrimSpace(q.Form.Get("name"))
		if op == "rename" && (name == "" || utf8.RuneCountInString(name) > 80 || strings.IndexFunc(name, unicode.IsControl) >= 0) {
			a.replyError(q, 400, "Имя должно содержать от 1 до 80 символов без управляющих знаков.")
			return
		}
		raw := q.Form.Get("enabled")
		if op == "state" && raw != "0" && raw != "1" {
			a.replyError(q, 400, "Некорректное состояние доступа.")
			return
		}
		if kind == "subscription" {
			manager, ok := a.cfg.Clients.(SubscriptionEditor)
			if !ok {
				a.replyError(q, 503, "Управление подписками ещё не подключено к новому ядру.")
				return
			}
			request := store.Document{"id": id, "operation": "update", "name": name}
			if op == "state" {
				request = store.Document{"id": id, "operation": "set-enabled", "enabled": raw == "1"}
			}
			_, e = a.mutateSubscriptionWithRemote(q.HTTP.Context(), manager, request)
		} else if op == "state" {
			if a.cfg.Clients == nil {
				a.replyError(q, 503, "Управление протоколами ещё не подключено к новому ядру.")
				return
			}
			e = a.cfg.Clients.Toggle(q.HTTP.Context(), id, raw == "1")
		} else {
			manager, ok := a.cfg.Clients.(ClientEditor)
			if !ok {
				a.replyError(q, 503, "Управление профилями ещё не подключено к новому ядру.")
				return
			}
			e = manager.Rename(q.HTTP.Context(), id, name)
		}
		if e != nil {
			if a.replySubscriptionCleanup(q, e) {
				return
			}
			a.replyError(q, 503, "Изменение не применено.")
			return
		}
		if op == "state" {
			e = store.UpdateObject(a.state.Data, func(d store.Document) error {
				if raw == "1" {
					delete(objectOrEmpty(d, "expires"), id)
				} else {
					delete(objectOrEmpty(d, "limit_disabled"), id)
				}
				return nil
			})
			if e != nil {
				a.replyError(q, 503, "Изменение применено, но состояние панели не сохранилось.")
				return
			}
		}
		a.writeJSON(q, 200, store.Document{"ok": true})
	default:
		a.replyError(q, 503, "Операция пока не перенесена в Go.")
	}
}
func (a *App) subscriptionAction(q *httpcore.Request) {
	manager, ok := a.cfg.Clients.(SubscriptionEditor)
	if !ok {
		a.replyError(q, 503, "Управление подписками ещё не подключено к новому ядру.")
		return
	}
	// Original browser posts individual vless/hysteria checkbox values;
	// do not accept arbitrary request fields or silently discard selections.
	request := store.Document{}
	for _, key := range []string{"operation", "id", "device_id", "name", "max_devices"} {
		if v, ok := q.Form[key]; ok && len(v) > 0 {
			request[key] = v[len(v)-1]
		}
	}
	op := store.String(request["operation"])
	switch op {
	case "create", "update":
		ps := []string{}
		for _, protocol := range []string{"vless", "hysteria"} {
			if q.Form.Get(protocol) == "1" {
				ps = append(ps, protocol)
			}
		}
		request["protocols"] = ps
	case "toggle", "rotate", "delete", "revoke", "allow":
	default:
		a.replyError(q, 400, "Недопустимая операция.")
		return
	}
	result, e := a.mutateSubscriptionWithRemote(q.HTTP.Context(), manager, request)
	if e != nil {
		if a.replySubscriptionCleanup(q, e) {
			return
		}
		a.replyError(q, 400, "Изменение подписки не применено.")
		return
	}
	if !store.Boolean(result["ok"]) {
		a.replyError(q, 400, "Изменение подписки не применено.")
		return
	}
	a.formReply(q, 200, store.Document{"ok": true})
}
