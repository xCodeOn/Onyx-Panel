package app

import (
	"context"
	"errors"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/metrics"
	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// Controllers must perform real validated and rollback-safe effects. A nil
// controller returns 503 rather than changing files or inventing a profile.
type NodeFederationController interface {
	SyncFederation(context.Context, string, string, []string) ([]store.Document, error)
	DeleteFederation(context.Context, string) (bool, error)
	PurgeFederation(context.Context) (int, error)
}
type NodeRoutingController interface {
	ApplyNodeRouting(context.Context, store.Document) error
}
type NodePortProfileController interface {
	CreateWithPort(context.Context, string, string, int, int) (store.Document, error)
}
type NodeActions struct {
	Registry     *nodes.Registry
	Federation   NodeFederationController
	Routing      NodeRoutingController
	PortProfiles NodePortProfileController
}

var nodeProfileID = regexp.MustCompile("^[a-f0-9]{16}$")
var nodeFederationID = regexp.MustCompile("^[a-f0-9]{32,64}$")

func (a *App) registerNodeActions() error {
	if e := a.router.Add("POST", "/node-action", httpcore.AdminOnly, 32768, a.nodeAction); e != nil {
		return e
	}
	for _, p := range []string{"/federation/sync", "/federation/delete", "/federation/purge", "/routing", "/profiles/create", "/profiles/delete", "/panel-update"} {
		if e := a.router.AddGlobal("POST", nodes.APIPrefix+p, httpcore.NodeBearer, a.nodeAPIWrite); e != nil {
			return e
		}
	}
	return nil
}
func (a *App) nodeRegistry() *nodes.Registry {
	if a.cfg.NodeActions != nil && a.cfg.NodeActions.Registry != nil {
		return a.cfg.NodeActions.Registry
	}
	return nodes.NewRegistry(filepath.Join(a.state.StateDir, "nodes.json"), nil)
}
func (a *App) nodeAudit(action, target, detail string) error {
	return store.UpdateObject(a.state.Data, func(d store.Document) error {
		metrics.RecordAudit(d, a.now(), action, target, detail, "admin")
		return nil
	})
}
func (a *App) nodeFormReply(q *httpcore.Request, status int, d store.Document) {
	if status >= 400 || q.HTTP.Header.Get("X-Onyx-Async") == "1" {
		a.writeJSON(q, status, d)
		return
	}
	httpcore.Redirect(q.Writer, a.cfg.Prefix+"/nodes")
}
func (a *App) nodeAction(q *httpcore.Request) {
	ctx := q.HTTP.Context()
	reg := a.nodeRegistry()
	operation := q.Form.Get("operation")
	switch operation {
	case "location":
		form := store.Document{"country_code": q.Form.Get("country_code"), "country_name": q.Form.Get("country_name"), "name": q.Form.Get("name")}
		if _, e := nodes.SaveLocation(filepath.Join(a.state.StateDir, "location.json"), form); e != nil {
			a.replyError(q, 400, "Некорректная локация.")
			return
		}
		a.nodeFormReply(q, 200, store.Document{"ok": true})
	case "add":
		if reg.Client == nil {
			a.replyError(q, 503, "Соединение с нодами не настроено.")
			return
		}
		token := q.Form.Get("connection_token")
		p, e := nodes.ParseConnectionToken(token)
		if e != nil {
			a.replyError(q, 400, "Некорректный Node API token.")
			return
		}
		candidate, _ := url.Parse(store.String(p["url"]))
		if candidate == nil || strings.EqualFold(candidate.Hostname(), a.cfg.Domain) {
			a.replyError(q, 400, "Нельзя добавить эту же панель как ноду.")
			return
		}
		added, e := reg.Add(ctx, store.Document{"connection_token": token})
		if e != nil {
			a.replyError(q, 400, "Не удалось добавить ноду.")
			return
		}
		// The token is fetched privately from registry, never returned to the UI.
		for k, v := range added {
			if s, ok := v.(string); ok {
				added[k] = strings.ReplaceAll(strings.ReplaceAll(s, store.String(p["token"]), "[redacted]"), token, "[redacted]")
			}
		}
		list, e := reg.Load()
		if e != nil {
			a.nodeFormReply(q, 200, store.Document{"ok": true, "node": nodes.PublicNode(added), "routing_synced": false})
			return
		}
		var synched bool
		for _, record := range list {
			if record["id"] == added["id"] {
				policy, e := store.ReadOrEmpty(filepath.Join(a.state.StateDir, "routing.json"))
				if e == nil {
					norm, e := protocols.NormalizeRouting(policy)
					if e == nil {
						_, e = reg.Client.Request(ctx, record, "POST", nodes.APIPrefix+"/routing", norm, 90*time.Second)
						synched = e == nil
					}
				}
				break
			}
		}
		audit := a.nodeAudit("node-add", store.String(added["id"]), "нода добавлена") == nil
		a.nodeFormReply(q, 200, store.Document{"ok": true, "node": nodes.PublicNode(added), "routing_synced": synched, "audit_saved": audit})
	case "delete", "update":
		id := q.Form.Get("id")
		if !nodeProfileID.MatchString(id) {
			a.replyError(q, 400, "Нода не найдена.")
			return
		}
		list, e := reg.Load()
		if e != nil {
			a.replyError(q, 503, "Реестр нод недоступен.")
			return
		}
		var node store.Document
		for _, n := range list {
			if store.String(n["id"]) == id {
				node = n
				break
			}
		}
		if node == nil {
			a.replyError(q, 400, "Нода не найдена.")
			return
		}
		if operation == "delete" {
			force := q.Form.Get("force") == "1"
			ok, e := reg.Delete(id)
			if e != nil || !ok {
				a.replyError(q, 503, "Не удалось удалить ноду.")
				return
			}
			// Local deletion must never depend on an offline remote. Report whether
			// remote cleanup actually completed instead of claiming unconditional success.
			clean := false
			if !force && reg.Client != nil {
				_, e = reg.Client.PurgeProfiles(ctx, node)
				clean = e == nil
			}
			audit := a.nodeAudit("node-delete", id, "операция с нодой") == nil
			a.nodeFormReply(q, 200, store.Document{"ok": true, "remote_purged": clean, "forced": force, "audit_saved": audit})
			return
		}
		if reg.Client == nil {
			a.replyError(q, 503, "Соединение с нодами не настроено.")
			return
		}
		if _, e = reg.Client.Request(ctx, node, "POST", nodes.APIPrefix+"/panel-update", nodes.Record{"version": a.cfg.Version}, 40*time.Second); e != nil {
			a.replyError(q, 502, "Нода не подтвердила запуск обновления.")
			return
		}
		audit := a.nodeAudit("node-update", id, "операция с нодой") == nil
		a.nodeFormReply(q, 200, store.Document{"ok": true, "message": "Нода подтвердила запрос обновления.", "audit_saved": audit})
	default:
		a.replyError(q, 400, "Неизвестная операция с нодой.")
	}
}
func (a *App) federationController() NodeFederationController {
	if a.cfg.NodeActions != nil && a.cfg.NodeActions.Federation != nil {
		return a.cfg.NodeActions.Federation
	}
	c, _ := a.cfg.Clients.(NodeFederationController)
	return c
}
func (a *App) routingController() NodeRoutingController {
	if a.cfg.NodeActions != nil && a.cfg.NodeActions.Routing != nil {
		return a.cfg.NodeActions.Routing
	}
	c, _ := a.cfg.Clients.(NodeRoutingController)
	return c
}
func (a *App) portController() NodePortProfileController {
	if a.cfg.NodeActions != nil && a.cfg.NodeActions.PortProfiles != nil {
		return a.cfg.NodeActions.PortProfiles
	}
	c, _ := a.cfg.Clients.(NodePortProfileController)
	return c
}
func validFederationRequest(d store.Document) (id, name string, p []string, e error) {
	id = store.String(d["external_id"])
	if !nodeFederationID.MatchString(id) {
		e = errors.New("Invalid federation id")
		return
	}
	name, e = nodes.CleanText(store.String(d["name"]), "Name", 80)
	if e != nil {
		return
	}
	items := store.Array(d["protocols"])
	if len(items) == 0 || len(items) > 64 {
		e = errors.New("Invalid federation protocols")
		return
	}
	seen := map[string]bool{}
	for _, v := range items {
		k := store.String(v)
		if k != "vless" && k != "hysteria" {
			e = errors.New("Invalid federation protocols")
			return
		}
		if !seen[k] {
			p = append(p, k)
			seen[k] = true
		}
	}
	return
}
func nodeInt(v any, min, max int, def int) (int, error) {
	if v == nil {
		return def, nil
	}
	n, e := strconv.Atoi(strings.TrimSpace(strconvValue(v)))
	if e != nil || n < min || n > max {
		return 0, errors.New("invalid numeric field")
	}
	return n, nil
}
func strconvValue(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if i, ok := v.(interface{ String() string }); ok {
		return i.String()
	}
	if i, ok := v.(int); ok {
		return strconv.Itoa(i)
	}
	return ""
}
func (a *App) nodeLink(ctx context.Context, u store.Document) (string, error) {
	if a.cfg.Links == nil {
		return "", errors.New("link provider unavailable")
	}
	state, e := store.ReadObject(a.state.Data)
	if e != nil {
		return "", e
	}
	all, e := a.readClients()
	if e != nil {
		return "", e
	}
	return a.cfg.Links.Link(ctx, u, state, all)
}
func (a *App) nodeAPIWrite(q *httpcore.Request) {
	// Router enforces dedicated federation bearer, not operator cookie or
	// external REST token. Bounded JSON parsing is explicit for global routes.
	d, e := httpcore.ReadObject(q.Writer, q.HTTP, 1<<20)
	if e != nil {
		a.replyError(q, 400, "Invalid JSON request")
		return
	}
	ctx := q.HTTP.Context()
	switch strings.TrimPrefix(q.HTTP.URL.Path, nodes.APIPrefix) {
	case "/federation/sync":
		id, name, wanted, e := validFederationRequest(d)
		if e != nil {
			a.replyError(q, 400, "Invalid federation request")
			return
		}
		ctl := a.federationController()
		if ctl == nil || a.cfg.Links == nil {
			a.replyError(q, 503, "Federation controller unavailable")
			return
		}
		profiles, e := ctl.SyncFederation(ctx, id, name, wanted)
		if e != nil {
			a.replyError(q, 503, "Node operation failed")
			return
		}
		allowed := map[string]bool{}
		for _, k := range wanted {
			allowed[k] = true
		}
		out := []store.Document{}
		seen := map[string]bool{}
		seenIDs := map[string]bool{}
		for _, p := range profiles {
			pid, k := store.String(p["id"]), store.String(p["protocol"])
			if !nodeProfileID.MatchString(pid) || store.String(p["federation_id"]) != id || !allowed[k] || seen[k] || seenIDs[pid] || !enabled(p) {
				a.replyError(q, 503, "Invalid federation receipt")
				return
			}
			seen[k] = true
			seenIDs[pid] = true
			link, e := a.nodeLink(ctx, p)
			if e != nil || link == "" {
				a.replyError(q, 503, "Federation links unavailable")
				return
			}
			out = append(out, store.Document{"id": pid, "protocol": k, "link": link})
		}
		if len(out) != len(wanted) {
			a.replyError(q, 503, "Incomplete federation receipt")
			return
		}
		a.writeJSON(q, 200, store.Document{"ok": true, "profiles": out})
	case "/federation/delete":
		id := store.String(d["external_id"])
		if !nodeFederationID.MatchString(id) {
			a.replyError(q, 400, "Invalid federation id")
			return
		}
		ctl := a.federationController()
		if ctl == nil {
			a.replyError(q, 503, "Federation controller unavailable")
			return
		}
		deleted, e := ctl.DeleteFederation(ctx, id)
		if e != nil {
			a.replyError(q, 503, "Node operation failed")
			return
		}
		a.writeJSON(q, 200, store.Document{"ok": true, "deleted": deleted})
	case "/federation/purge":
		ctl := a.federationController()
		if ctl == nil {
			a.replyError(q, 503, "Federation controller unavailable")
			return
		}
		deleted, e := ctl.PurgeFederation(ctx)
		if e != nil || deleted < 0 {
			a.replyError(q, 503, "Node operation failed")
			return
		}
		a.writeJSON(q, 200, store.Document{"ok": true, "deleted": deleted})
	case "/routing":
		for _, k := range []string{"direct_ips", "direct_domains", "ipv4_domains"} {
			if v, exists := d[k]; exists {
				vals, ok := v.([]any)
				if !ok {
					a.replyError(q, 400, "Invalid routing rule")
					return
				}
				for _, x := range vals {
					if _, ok := x.(string); !ok {
						a.replyError(q, 400, "Invalid routing rule")
						return
					}
				}
			}
		}
		policy, e := protocols.NormalizeRouting(d)
		if e != nil {
			a.replyError(q, 400, "Invalid routing rule")
			return
		}
		ctl := a.routingController()
		if ctl == nil {
			a.replyError(q, 503, "Routing controller unavailable")
			return
		}
		if e = ctl.ApplyNodeRouting(ctx, policy); e != nil {
			a.replyError(q, 503, "Routing apply failed")
			return
		}
		a.writeJSON(q, 200, store.Document{"ok": true})
	case "/profiles/create":
		name, e := nodes.CleanText(store.String(d["name"]), "Name", 80)
		kind := store.String(d["protocol"])
		if e != nil || !(kind == "web" || kind == "mtproto" || kind == "vless" || kind == "hysteria" || kind == "awg20" || kind == "awg31") {
			a.replyError(q, 400, "Invalid profile")
			return
		}
		if a.cfg.Clients == nil || a.cfg.Links == nil {
			a.replyError(q, 503, "Profile controller unavailable")
			return
		}
		devices, port := 1, 0
		if kind == "mtproto" {
			devices, e = nodeInt(d["devices"], 1, 20, 1)
			if e != nil {
				a.replyError(q, 400, "Invalid profile devices")
				return
			}
			port, e = nodeInt(d["port"], 1, 65535, 0)
			if e != nil {
				a.replyError(q, 400, "Invalid profile port")
				return
			}
		}
		var u store.Document
		if kind == "mtproto" && port != 0 {
			ctl := a.portController()
			if ctl == nil {
				a.replyError(q, 503, "Custom-port controller unavailable")
				return
			}
			u, e = ctl.CreateWithPort(ctx, name, kind, devices, port)
		} else {
			u, e = a.cfg.Clients.Create(ctx, name, kind, devices)
		}
		if e != nil {
			a.replyError(q, 503, "Node operation failed")
			return
		}
		id := store.String(u["id"])
		if !nodeProfileID.MatchString(id) || store.String(u["protocol"]) != kind {
			a.replyError(q, 503, "Invalid profile receipt")
			return
		}
		link, e := a.nodeLink(ctx, u)
		if e != nil || link == "" {
			// A client disconnect may be the reason link generation failed.
			// Revoke the newly committed profile with an independent, bounded
			// cleanup context; never report successful rollback on an error.
			cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
			rollbackErr := a.cfg.Clients.Delete(cleanupCtx, id)
			cancel()
			if rollbackErr != nil {
				a.writeJSON(q, 503, store.Document{"ok": false, "message": "Profile link unavailable; profile rollback not confirmed", "profile_id": id, "rollback_complete": false})
				return
			}
			a.writeJSON(q, 503, store.Document{"ok": false, "message": "Profile link unavailable", "rollback_complete": true})
			return
		}
		a.writeJSON(q, 201, store.Document{"ok": true, "profile": store.Document{"id": id, "name": u["name"], "protocol": kind, "link": link}})
	case "/profiles/delete":
		id := store.String(d["id"])
		if !nodeProfileID.MatchString(id) {
			a.replyError(q, 400, "Invalid profile id")
			return
		}
		if a.cfg.Clients == nil {
			a.replyError(q, 503, "Profile controller unavailable")
			return
		}
		u, e := a.findClient(id)
		if e != nil || store.String(u["subscription_id"]) != "" {
			a.replyError(q, 400, "Invalid profile id")
			return
		}
		if e = a.cfg.Clients.Delete(ctx, id); e != nil {
			a.replyError(q, 503, "Node operation failed")
			return
		}
		a.writeJSON(q, 200, store.Document{"ok": true})
	case "/panel-update":
		if a.cfg.Updates == nil || a.cfg.Lifetime == nil {
			a.replyError(q, 503, "Update controller unavailable")
			return
		}
		catalog, e := a.cfg.Updates.Check(ctx)
		if e != nil {
			a.replyError(q, 503, "Update catalog unavailable")
			return
		}
		wanted := strings.TrimSpace(store.String(d["version"]))
		target := store.String(catalog["latest"])
		switch releases := catalog["releases"].(type) {
		case []any:
			for _, v := range releases {
				if store.String(v) == wanted {
					target = wanted
					break
				}
			}
		case []string:
			for _, v := range releases {
				if v == wanted {
					target = wanted
					break
				}
			}
		}
		if target == "" {
			a.replyError(q, 503, "Update catalog unavailable")
			return
		}
		if target == a.cfg.Version {
			a.writeJSON(q, 200, store.Document{"ok": true, "message": "Нода уже на этой версии."})
			return
		}
		result, e := a.cfg.Updates.Start(a.cfg.Lifetime, target)
		if e != nil || !store.Boolean(result["ok"]) {
			a.replyError(q, 409, "Update not started")
			return
		}
		audit := a.nodeAudit("node-remote-update", target, "запущено обновление панели на ноде") == nil
		a.writeJSON(q, 200, store.Document{"ok": true, "message": "Обновление ноды запущено", "target": target, "audit_saved": audit})
	default:
		a.replyError(q, 404, "Not found")
	}
}
