package app

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/auth"
	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/metrics"
	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/publicsub"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/ui"
)

type SubscriptionIssuer interface {
	IssueSubscription(context.Context, store.Document) (store.Document, error)
}
type InviteClaimer interface {
	ClaimInvite(context.Context, string, time.Time) (store.Document, error)
}

func (a *App) publicHandler() *publicsub.Handler {
	deps := publicsub.Dependencies{
		Domain: a.cfg.Domain, Clock: a.cfg.Clock,
		ClientID: func(r *http.Request) string { return auth.ClientID(r, a.cfg.TrustedLoopbackProxy) },
		Load: func(context.Context) (publicsub.Snapshot, error) {
			d, e := store.ReadObject(a.state.Data)
			if e != nil {
				return publicsub.Snapshot{}, e
			}
			u, e := store.ReadObject(a.state.Users)
			if e != nil {
				return publicsub.Snapshot{}, e
			}
			t, e := store.ReadOrEmpty(a.state.Traffic)
			if e != nil {
				return publicsub.Snapshot{}, e
			}
			nr, e := nodes.LoadNodes(filepath.Join(a.state.StateDir, "nodes.json"))
			if e != nil {
				return publicsub.Snapshot{}, e
			}
			enabledNodes := []publicsub.Node{}
			for _, n := range nr {
				if enabled(n) {
					// Cache identity is a digest of the actual registry record, not
					// an optional timestamp which may be unchanged or absent.
					// No raw node token is included in the publicsub snapshot.
					raw, err := json.Marshal(n)
					if err != nil {
						return publicsub.Snapshot{}, err
					}
					digest := sha256.Sum256(raw)
					enabledNodes = append(enabledNodes, publicsub.Node{ID: store.String(n["id"]), Revision: hex.EncodeToString(digest[:]), Label: store.String(n["name"])})
				}
			}
			return publicsub.Snapshot{State: d, Registry: u, Traffic: t, Nodes: enabledNodes}, nil
		},
		Usage: func(s publicsub.Snapshot, id string) (uint64, uint64, error) {
			gb := metrics.Limits(s.State)[id]
			if gb < 0 {
				return 0, 0, errors.New("invalid quota")
			}
			bases, e := store.ReadOrEmpty(a.state.TrafficMonth)
			if e != nil {
				return 0, 0, e
			}
			ids := metrics.ProfileIDs(id, store.Array(s.Registry["subscriptions"]), store.Array(s.Registry["users"]))
			used := metrics.UsageFor(bases, s.Traffic, ids, a.now())
			if used < 0 {
				return 0, 0, errors.New("invalid usage")
			}
			return uint64(used), uint64(gb), nil
		},
		Link: func(ctx context.Context, u store.Document, s publicsub.Snapshot) (string, error) {
			if a.cfg.Links == nil {
				return "", errors.New("link provider unavailable")
			}
			return a.cfg.Links.Link(ctx, u, s.State, store.Array(s.Registry["users"]))
		},
		Reality: func(_ context.Context, u store.Document, s publicsub.Snapshot) (string, error) {
			v, e := store.ReadOrEmpty(filepath.Join(a.state.StateDir, "reality.json"))
			if e != nil {
				return "", e
			}
			if !protocols.RealityEnabled(v) {
				return "", nil
			}
			fp := protocols.FingerprintFor(store.String(u["id"]), protocols.NormalizeBypass(store.Object(s.State["bypass"])), a.now())
			return protocols.RealityLink(v, store.String(u["secret"]), store.String(u["name"]), a.cfg.Domain, fp)
		},
		RenderSubscription: func(_ context.Context, d publicsub.PageData) (string, error) {
			link := "https://" + a.cfg.Domain + "/onyx-sub/" + d.Token
			img, e := a.qr.PNG(link)
			if e != nil {
				return "", e
			}
			return a.ui.Subscription(d.Subscription, int64(d.UsedBytes), int64(d.QuotaGiB), int64(d.ExpiresAt), []ui.PublicQR{{Label: "Подписка", Hint: "Сканируйте в VPN-клиенте", Link: link, PNG: base64.StdEncoding.EncodeToString(img)}}), nil
		},
		RenderInvite: func(_ context.Context, d publicsub.PageData) (string, error) {
			png := ""
			if d.ClaimedSubscription != nil {
				link := "https://" + a.cfg.Domain + "/onyx-sub/" + store.String(d.ClaimedSubscription["token"])
				b, e := a.qr.PNG(link)
				if e != nil {
					return "", e
				}
				png = base64.StdEncoding.EncodeToString(b)
			}
			return a.ui.Invite(d.Invite, d.ClaimedSubscription, a.cfg.Domain, "/onyx-invite/"+d.Token, png), nil
		},
	}
	if manager, ok := a.cfg.Clients.(SubscriptionIssuer); ok {
		deps.Issue = manager.IssueSubscription
	}
	if a.cfg.Claim != nil {
		deps.Claim = a.cfg.Claim.ClaimInvite
	} else if claimer, ok := a.cfg.Clients.(InviteClaimer); ok {
		deps.Claim = claimer.ClaimInvite
	}
	if a.cfg.RemoteLinks != nil {
		deps.Remote = a.cfg.RemoteLinks
	}
	return publicsub.New(deps)
}
func (a *App) registerPublic() error {
	h := a.publicHandler()
	a.public = h
	handle := func(q *httpcore.Request) { h.ServeHTTP(q.Writer, q.HTTP) }
	for _, p := range []struct{ m, path, suffix string }{{"GET", "/onyx-sub/", ""}, {"GET", "/onyx-invite/", ""}, {"POST", "/onyx-invite/", "/claim"}} {
		if e := a.router.AddGlobalPattern(p.m, p.path, p.suffix, httpcore.Public, handle); e != nil {
			return e
		}
	}
	return nil
}
func (a *App) sendQR(q *httpcore.Request, link string) {
	if link == "" {
		a.replyError(q, 503, "Ссылка недоступна.")
		return
	}
	png, e := a.qr.PNG(link)
	if e != nil {
		a.replyError(q, 503, "Не удалось сформировать QR.")
		return
	}
	q.Writer.Header().Set("Content-Type", "image/png")
	q.Writer.Header().Set("Cache-Control", "no-store, private")
	q.Writer.WriteHeader(200)
	_, _ = q.Writer.Write(png)
}
func (a *App) qrForSubscription(q *httpcore.Request) {
	id := q.HTTP.URL.Query().Get("id")
	d, e := store.ReadObject(a.state.Users)
	if e != nil {
		a.replyError(q, 503, "Данные недоступны.")
		return
	}
	for _, v := range store.Array(d["subscriptions"]) {
		m := store.Object(v)
		if store.String(m["id"]) == id {
			a.sendQR(q, "https://"+a.cfg.Domain+"/onyx-sub/"+store.String(m["token"]))
			return
		}
	}
	http.NotFound(q.Writer, q.HTTP)
}
func (a *App) qrForInvite(q *httpcore.Request) {
	id := q.HTTP.URL.Query().Get("id")
	d, e := store.ReadObject(a.state.Data)
	if e != nil {
		a.replyError(q, 503, "Данные недоступны.")
		return
	}
	for _, v := range store.Array(d["invites"]) {
		m := store.Object(v)
		if store.String(m["id"]) == id {
			a.sendQR(q, "https://"+a.cfg.Domain+"/onyx-invite/"+store.String(m["token"]))
			return
		}
	}
	http.NotFound(q.Writer, q.HTTP)
}
func (a *App) qrForProfile(q *httpcore.Request) {
	vals := q.HTTP.URL.Query()
	id, secret, ptype, port := vals.Get("id"), vals.Get("secret"), vals.Get("protocol"), vals.Get("port")
	if ptype == "" {
		ptype = "web"
	}
	if port == "" {
		port = "443"
	}
	users, e := a.readClients()
	if e != nil {
		a.replyError(q, 503, "Данные недоступны.")
		return
	}
	var matched store.Document
	for _, v := range users {
		u := store.Object(v)
		p := protocol(u)
		if id != "" && (p == "awg20" || p == "awg31") && store.String(u["id"]) == id {
			matched = u
			secret = store.String(u["secret"])
			ptype = p
			port = strings.TrimSpace(stringValue(u["backend_port"]))
			break
		}
		if id == "" && secret != "" && store.String(u["secret"]) == secret {
			matched = u
			break
		}
		if id == "" && ptype == "mtproto" {
			for _, ds := range store.Array(u["device_secrets"]) {
				if secret != "" && store.String(ds) == secret {
					matched = u
					break
				}
			}
		}
	}
	if primary := smallText(a.state.PrimarySecret); primary != "" && secret == primary {
		matched = store.Document{"id": "primary", "protocol": "web", "secret": primary, "backend_port": 443, "name": "Основной WEB Proxy"}
	}
	if matched == nil || protocol(matched) != ptype {
		http.NotFound(q.Writer, q.HTTP)
		return
	}
	expected := stringValue(matched["backend_port"])
	if expected == "" {
		expected = "443"
	}
	if (ptype == "mtproto" || ptype == "hysteria" || ptype == "awg20" || ptype == "awg31") && port != expected {
		http.NotFound(q.Writer, q.HTTP)
		return
	}
	if (ptype == "web" || ptype == "vless") && port != "443" {
		http.NotFound(q.Writer, q.HTTP)
		return
	}
	state, e := store.ReadObject(a.state.Data)
	if e != nil || a.cfg.Links == nil {
		a.replyError(q, 503, "Данные недоступны.")
		return
	}
	profile := store.Document{}
	for k, v := range matched {
		profile[k] = v
	}
	profile["secret"] = secret
	l, e := a.cfg.Links.Link(q.HTTP.Context(), profile, state, users)
	if e != nil {
		a.replyError(q, 503, "Ссылка недоступна.")
		return
	}
	a.sendQR(q, l)
}
func stringValue(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}
func (a *App) awgConfig(q *httpcore.Request) {
	id := q.HTTP.URL.Query().Get("id")
	u, e := a.findClient(id)
	if e != nil || (protocol(u) != "awg20" && protocol(u) != "awg31") {
		http.NotFound(q.Writer, q.HTTP)
		return
	}
	users, e := a.readClients()
	if e != nil {
		a.replyError(q, 503, "Данные недоступны.")
		return
	}
	state, e := store.ReadObject(a.state.Data)
	if e != nil || a.cfg.Links == nil {
		a.replyError(q, 503, "Данные недоступны.")
		return
	}
	config, e := a.cfg.Links.Link(q.HTTP.Context(), u, state, users)
	if e != nil {
		a.replyError(q, 503, "Не удалось сформировать конфигурацию AWG.")
		return
	}
	q.Writer.Header().Set("Content-Disposition", "attachment; filename=\"onyx-"+id+".conf\"")
	httpcore.WriteText(q.Writer, q.HTTP, 200, "text/plain; charset=utf-8", config)
}
