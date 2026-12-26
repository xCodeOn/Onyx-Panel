package app

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/auth"
	"github.com/xCodeOn/Onyx-Panel/next/internal/cascade"
	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/metrics"
	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/openflux"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/ui"
)

func (a *App) settingsPage(q *httpcore.Request) {
	panel, e := store.ReadObject(a.state.Data)
	if e != nil {
		a.replyError(q, 503, "Состояние недоступно.")
		return
	}
	// Render exactly the existing settings cards using stored data, not mocks.
	extras := store.Document{"alerts": store.Object(panel["alerts"]), "audit": metrics.AuditEntries(panel, 60, ""), "gdrive_redirect": "https://" + a.cfg.Domain + a.cfg.Prefix + "/gdrive-callback"}
	users, _ := store.ReadOrEmpty(a.state.Users)
	extras["fw_owned"] = users["ufw_owned"]
	extras["fw_extra"] = users["firewall_extra"]
	unbound, adblock := a.settingsRuntimeExtras(panel, extras)
	presets := a.landingPresets()
	hasDraft := false
	if a.cfg.Landing != nil {
		_, exists, e := a.cfg.Landing.Draft()
		hasDraft = e == nil && exists
	} else {
		// In read-only preview the actual private draft presence is still
		// informative; never load/render its author content here.
		if info, e := os.Lstat(filepath.Join(a.state.StateDir, "site-draft.html")); e == nil && info.Mode().IsRegular() {
			hasDraft = true
		}
	}
	csrf := a.sessions.CSRF(q.Principal.Session)
	_, asyncRestore := a.cfg.Restore.(AsyncRestoreController)
	data := ui.SettingsData{RestoreStatusAvailable: asyncRestore, CSRF: csrf, Domain: a.cfg.Domain, State: panel, Extra: extras, Presets: presets, HasDraft: hasDraft, UnboundOn: unbound, AdblockOn: adblock, APIKeys: auth.PublicKeys(panel["api_keys"]), Logins: auth.LastLogins(panel, 60, nil)}
	a.html(q, 200, protectLandingPresetPayloads(a.ui.Layout("Настройки", a.ui.Settings(data), "settings", a.cfg.Domain, csrf, string(q.Principal.Role))))
}
func (a *App) nodesPage(q *httpcore.Request) {
	list, e := nodes.LoadNodes(filepath.Join(a.state.StateDir, "nodes.json"))
	if e != nil {
		a.replyError(q, 503, "Реестр нод недоступен.")
		return
	}
	public := make([]map[string]any, 0, len(list))
	for _, n := range list {
		public = append(public, nodes.PublicNode(n))
	}
	local := nodes.LoadLocation(filepath.Join(a.state.StateDir, "location.json"))
	token := ""
	// Observer is read-only and must not gain the controller bearer key.
	if q.Principal.Role == httpcore.Admin && a.nodeKey != "" {
		token, _ = auth.MakeConnectionToken(a.cfg.Domain, a.nodeKey)
	}
	csrf := a.sessions.CSRF(q.Principal.Session)
	a.html(q, 200, a.ui.Layout("Ноды", a.ui.Nodes(public, local, token, csrf), "nodes", a.cfg.Domain, csrf, string(q.Principal.Role)))
}
func (a *App) liveNodes() nodes.Live {
	registry := a.nodeRegistry()
	return nodes.Live{Registry: registry.Path, StateDir: a.state.StateDir, Users: a.state.Users, Domain: a.cfg.Domain, Version: a.cfg.Version, Client: registry.Client}
}
func (a *App) nodesState(q *httpcore.Request) {
	view, e := a.liveNodes().Read(a.now(), 24)
	if e != nil {
		a.replyError(q, 503, "Реестр нод недоступен.")
		return
	}
	public := make([]store.Document, 0, len(view.Nodes))
	for _, n := range view.Nodes {
		var uptime any
		if v, ok := view.Uptime[store.String(n["id"])]; ok {
			uptime = v
		}
		public = append(public, store.Document{"id": n["id"], "enabled": n["enabled"], "online": n["online"], "outdated": n["outdated"], "version": n["version"], "html": a.ui.NodeLiveBlock(n, uptime)})
	}
	a.writeJSON(q, 200, store.Document{"ok": true, "age": view.Age, "nodes": public})
}
func (a *App) routingPage(q *httpcore.Request) {
	routing, e := store.ReadOrEmpty(filepath.Join(a.state.StateDir, "routing.json"))
	if e != nil {
		a.replyError(q, 503, "Маршрутизация недоступна.")
		return
	}
	warp, _ := store.ReadOrEmpty(filepath.Join(a.state.StateDir, "warp.json"))
	reality, _ := store.ReadOrEmpty(filepath.Join(a.state.StateDir, "reality.json"))
	csrf := a.sessions.CSRF(q.Principal.Session)
	a.html(q, 200, a.ui.Layout("Маршрутизация", a.ui.Routing(routing, warp, reality, a.cfg.Domain, csrf), "routing", a.cfg.Domain, csrf, string(q.Principal.Role)))
}
func (a *App) cascadePage(q *httpcore.Request) {
	list := cascade.Load(filepath.Join(a.state.StateDir, "cascades.json"))
	users, e := a.readClients()
	if e != nil {
		a.replyError(q, 503, "Клиенты недоступны.")
		return
	}
	d, e := store.ReadObject(a.state.Data)
	if e != nil {
		a.replyError(q, 503, "Настройки недоступны.")
		return
	}
	csrf := a.sessions.CSRF(q.Principal.Session)
	a.html(q, 200, a.ui.Layout("Каскад", a.ui.Cascade(cascadeUIRows(list, maps(users)), maps(users), csrf, a.cfg.Domain, store.Boolean(d["cascade_failover"])), "cascade", a.cfg.Domain, csrf, string(q.Principal.Role)))
}

// Do not persist these UI-only labels or trust stale imported labels.
func cascadeUIRows(list, users []map[string]any) []map[string]any {
	_, _, carries := cascade.RouteAssignment(list, users)
	out := make([]map[string]any, 0, len(list))
	for _, item := range list {
		row := map[string]any{}
		for k, v := range item {
			row[k] = v
		}
		row["transport"] = cascade.TransportLabel(item)
		row["carries"] = carries[store.String(item["id"])]
		out = append(out, row)
	}
	return out
}
func (a *App) cascadeState(q *httpcore.Request) {
	list := cascade.Load(filepath.Join(a.state.StateDir, "cascades.json"))
	users, e := a.readClients()
	if e != nil {
		a.replyError(q, 503, "Клиенты недоступны.")
		return
	}
	result := make([]map[string]any, 0, len(list))
	for _, item := range cascadeUIRows(list, maps(users)) {
		result = append(result, ui.CascadeState(item))
	}
	a.writeJSON(q, 200, store.Document{"ok": true, "cascades": result})
}
func (a *App) nodeProfiles(q *httpcore.Request) {
	users, e := a.readClients()
	if e != nil {
		a.replyError(q, 503, "Клиенты недоступны.")
		return
	}
	state, e := store.ReadObject(a.state.Data)
	if e != nil {
		a.replyError(q, 503, "Данные недоступны.")
		return
	}
	if a.cfg.Links == nil && len(users) > 0 {
		a.replyError(q, 503, "Генератор ссылок недоступен.")
		return
	}
	result := []store.Document{}
	for _, v := range users {
		u := store.Object(v)
		if store.String(u["subscription_id"]) != "" {
			continue
		}
		link, e := a.cfg.Links.Link(q.HTTP.Context(), u, state, users)
		if e != nil {
			a.replyError(q, 503, "Ссылки недоступны.")
			return
		}
		result = append(result, store.Document{"id": u["id"], "name": u["name"], "protocol": protocol(u), "enabled": enabled(u), "link": link})
	}
	a.writeJSON(q, 200, store.Document{"ok": true, "profiles": result})
}
func (a *App) nodeMetrics(q *httpcore.Request) {
	users, e := a.readClients()
	if e != nil {
		a.replyError(q, 503, "Клиенты недоступны.")
		return
	}
	traffic, e := store.ReadOrEmpty(a.state.Traffic)
	if e != nil {
		a.replyError(q, 503, "Статистика недоступна.")
		return
	}
	data, e := a.metrics.DashboardData(1, a.now())
	if e != nil {
		a.replyError(q, 503, "Метрики недоступны.")
		return
	}
	latest := store.Object(data["latest"])
	profiles := []store.Document{}
	for _, v := range users {
		u := store.Object(v)
		id := store.String(u["id"])
		inf := metrics.TrafficInfo(traffic, id, a.now())
		profiles = append(profiles, store.Document{"id": id, "federation_id": store.String(u["federation_id"]), "protocol": protocol(u), "enabled": enabled(u), "up": inf["up"], "down": inf["down"], "active": inf["active"]})
	}
	a.writeJSON(q, 200, store.Document{"ok": true, "version": a.cfg.Version, "totals": store.Document{"up": store.Integer(latest["up"]), "down": store.Integer(latest["down"]), "up_rate": latest["up_rate"], "down_rate": latest["down_rate"], "fresh": store.Boolean(latest["traffic_fresh"]), "time": store.Integer(latest["time"])}, "profiles": profiles})
}
func (a *App) publicStatus(q *httpcore.Request) {
	online, total, e := a.liveNodes().Status(a.now())
	if e != nil {
		httpcore.WriteText(q.Writer, q.HTTP, 503, "text/plain; charset=utf-8", "Статус временно недоступен.")
		return
	}
	a.html(q, 200, a.ui.Status(online, total))
}

// OpenFlux status only returns credential-free fields from explicitly supplied
// config records; a configured document is not reported as an active service.
func (a *App) openFluxStatus(q *httpcore.Request) {
	if a.cfg.Root == "" {
		a.replyError(q, 503, "Корень состояния не настроен.")
		return
	}
	entries, e := openflux.ExtraConfigs(a.cfg.Root)
	if e != nil {
		a.replyError(q, 503, "Конфигурации недоступны.")
		return
	}
	out := make([]store.Document, 0, len(entries))
	for _, v := range entries {
		out = append(out, store.Document{"id": v["id"], "name": v["name"], "transport": v["transport"], "enabled": v["enabled"], "active": false})
	}
	a.writeJSON(q, 200, store.Document{"profiles": out, "migration_preview": true})
}

var _ = strings.TrimSpace
var _ = http.MethodGet
