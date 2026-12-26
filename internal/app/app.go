// MIT — Onyx Panel Next application composition.
// In development mode only explicitly implemented native capabilities can run.
package app

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/auth"
	"github.com/xCodeOn/Onyx-Panel/next/internal/backup"
	"github.com/xCodeOn/Onyx-Panel/next/internal/components"
	"github.com/xCodeOn/Onyx-Panel/next/internal/diagnostics"
	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/landing"
	"github.com/xCodeOn/Onyx-Panel/next/internal/metrics"
	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/notify"
	"github.com/xCodeOn/Onyx-Panel/next/internal/publicsub"
	"github.com/xCodeOn/Onyx-Panel/next/internal/qr"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/ui"
)

type Config struct {
	Paths                   store.Paths
	Prefix, Domain, Version string
	Root                    string
	Diagnostics             *diagnostics.Manager
	Logs                    *diagnostics.LogService
	Lifetime                context.Context
	Restore                 RestoreController
	Updates                 UpdateController
	Claim                   InviteClaimer
	RemoteLinks             func(context.Context, publicsub.Node, string, []string) ([]string, error)
	Telegram                *notify.Client
	Landing                 *landing.Editor
	Network                 NetworkController
	NodeActions             *NodeActions
	Components              *components.Manager
	Cloud                   *backup.Cloud
	OpenFlux                OpenFluxController
	OpenFluxProvider        OpenFluxProvider
	System                  SystemController
	ClientCheck             func(context.Context, string) (ClientCheckResult, error)
	RemoteCleanup           func(context.Context, nodes.Record, string) error
	TrustedLoopbackProxy    bool
	OperatorTrial           bool
	Clock                   func() time.Time
	// A production manager must implement verified atomic protocol operations.
	// No shell/legacy manager fallback is installed by this application.
	Clients ClientManager
	Links   LinkProvider
}

// A trial has the same exact internal version/manifest identity, but its
// visible dashboard label must never imply independent qualification.
func (c Config) displayVersion() string {
	if c.OperatorTrial {
		return c.Version + "+operator-trial"
	}
	return c.Version
}

type ClientManager interface {
	Create(context.Context, string, string, int) (store.Document, error)
	Toggle(context.Context, string, bool) error
	Delete(context.Context, string) error
}
type LinkProvider interface {
	Link(context.Context, store.Document, store.Document, []any) (string, error)
}
type App struct {
	cfg              Config
	state            store.Paths
	sessions         *auth.Sessions
	limiter          *auth.LoginLimiter
	ui               *ui.Renderer
	metrics          *metrics.Sampler
	router           *httpcore.Router
	nodeKey          string
	streams          chan struct{}
	qr               qr.Cache
	public           *publicsub.Handler
	clientStateCache clientStateCache
	mutationGate     chan struct{}
}

func New(c Config) (*App, error) {
	return newWithRenderer(c, func(path, version string) (*ui.Renderer, error) { return ui.NewForRoot(path, version, c.Root) })
}

// Renderer injection is private; only the fixed root-based constructor is
// reachable by the production/preview entrypoints. Isolated tests can verify
// production node-credential branches without reading the real host fonts.
func newWithRenderer(c Config, newRenderer func(string, string) (*ui.Renderer, error)) (*App, error) {
	if c.Clock == nil {
		c.Clock = time.Now
	}
	if c.Paths.Data == "" || c.Paths.SessionKey == "" {
		return nil, errors.New("state paths missing")
	}
	if c.Domain == "" || strings.ContainsAny(c.Domain, "/\\\x00\r\n") {
		return nil, errors.New("invalid domain")
	}
	// Exact dashboard fonts must be admitted before any runtime or state setup.
	view, e := newRenderer(c.Prefix, c.displayVersion())
	if e != nil {
		return nil, e
	}
	// Existing state must be valid; do not generate default credentials.
	state, e := store.ReadObject(c.Paths.Data)
	if e != nil {
		return nil, fmt.Errorf("read administrator state: %w", e)
	}
	if store.String(store.Object(state["admin"])["hash"]) == "" {
		return nil, errors.New("administrator credential missing")
	}
	// Existing key is preserved. New key creation is allowed only in isolated fixture root, decided by caller.
	if st, e := os.Lstat(c.Paths.SessionKey); e != nil || !st.Mode().IsRegular() {
		return nil, errors.New("existing session key required")
	}
	key, e := auth.LoadOrCreateSessionKey(c.Paths.SessionKey)
	if e != nil {
		return nil, fmt.Errorf("read existing session key: %w", e)
	}
	s, e := auth.NewSessions(key)
	if e != nil {
		return nil, e
	}
	lim, e := auth.NewLoginLimiter(c.Paths.LoginBans)
	if e != nil {
		return nil, e
	}
	a := &App{cfg: c, state: c.Paths, sessions: s, limiter: lim, ui: view, metrics: metrics.NewSampler(c.Paths), streams: make(chan struct{}, 32), mutationGate: make(chan struct{}, 1)}
	// Qualified startup requires the already provisioned bearer; only isolated
	// fixtures may intentionally omit it. No startup path generates a key.
	if key, err := auth.ReadExistingNodeAPIKey(filepath.Join(c.Paths.StateDir, "api.key")); err == nil {
		a.nodeKey = key
	} else if c.Root == "/" || !os.IsNotExist(err) {
		return nil, errors.New("existing node API credential unavailable")
	}
	router, e := httpcore.New(httpcore.Config{Prefix: c.Prefix, Auth: a, Admission: a.admitHTTPMutation, PublicAsset: view.ServeAsset, Translate: func(header, body string) string { return ui.TranslateHTML(ui.NegotiateLanguage(header), body) }})
	if e != nil {
		return nil, e
	}
	a.router = router
	if e = a.register(); e != nil {
		return nil, e
	}
	if e = a.registerNetworkActions(); e != nil {
		return nil, e
	}
	if e = a.registerPublic(); e != nil {
		return nil, e
	}
	if e = a.registerNodeActions(); e != nil {
		return nil, e
	}
	if e = a.registerComponents(); e != nil {
		return nil, e
	}
	if e = a.registerCloudBackup(); e != nil {
		return nil, e
	}
	if e = a.registerRestoreStatus(); e != nil {
		return nil, e
	}
	if e = a.registerOpenFluxActions(); e != nil {
		return nil, e
	}
	if e = a.registerPushActions(); e != nil {
		return nil, e
	}
	if e = a.registerSystemActions(); e != nil {
		return nil, e
	}
	if e = a.registerClientJobs(); e != nil {
		return nil, e
	}
	router.Seal()
	return a, nil
}
func (a *App) Handler() http.Handler { return a.router }
func (a *App) now() time.Time        { return a.cfg.Clock() }
func (a *App) Session(r *http.Request) (httpcore.Principal, bool) {
	cookie, e := r.Cookie("sid")
	if e != nil {
		return httpcore.Principal{}, false
	}
	role, binding, ok := a.sessions.VerifyClaims(cookie.Value, a.now())
	if !ok {
		return httpcore.Principal{}, false
	}
	if role == auth.RoleObserver {
		if binding == "" {
			return httpcore.Principal{}, false
		}
		d, err := store.ReadObject(a.state.Data)
		if err != nil || subtle.ConstantTimeCompare([]byte(binding), []byte(auth.ObserverBinding(d))) != 1 {
			return httpcore.Principal{}, false
		}
	}
	return httpcore.Principal{Role: httpcore.Role(role), Session: cookie.Value}, true
}
func (a *App) CSRF(p httpcore.Principal, t string) bool { return a.sessions.ValidateCSRF(p.Session, t) }
func (a *App) External(r *http.Request) bool {
	var accepted bool
	e := store.UpdateObject(a.state.Data, func(d store.Document) error {
		accepted = auth.AuthenticateAPIKey(d, r.Header.Get("Authorization"), a.now())
		if !accepted {
			return errInvalidAPIKey
		}
		return nil
	})
	return e == nil && accepted
}

var errInvalidAPIKey = errors.New("invalid API key")

func (a *App) Node(r *http.Request) bool {
	return a.nodeKey != "" && auth.NodeBearerValid(r.Header.Get("Authorization"), a.nodeKey)
}
func (a *App) register() error {
	add := a.router.Add
	public := httpcore.Public
	session := httpcore.Session
	admin := httpcore.AdminOnly
	bearer := httpcore.ExternalBearer
	// Explicit native routes only; unported endpoints cannot claim success.
	routes := []struct {
		method, path string
		access       httpcore.Access
		limit        int64
		handler      httpcore.Handler
	}{
		{"GET", "/login", public, 0, a.loginPage}, {"POST", "/login", public, 8192, a.login},
		{"GET", "/logout", public, 0, a.logout}, {"POST", "/logout", session, 8192, a.logout},
		{"GET", "/", session, 0, a.home},
		{"GET", "/dashboard", session, 0, a.dashboard},
		{"GET", "/users", session, 0, a.usersView},
		{"GET", "/settings", admin, 0, a.settingsPage},
		{"POST", "/alerts-save", admin, 8192, a.pureSettings}, {"POST", "/backups-save", admin, 8192, a.pureSettings}, {"POST", "/plans-save", admin, 1 << 20, a.pureSettings}, {"POST", "/audit-clear", admin, 8192, a.pureSettings}, {"POST", "/promo-create", admin, 8192, a.pureSettings}, {"POST", "/promo-delete", admin, 8192, a.pureSettings}, {"POST", "/invite-action", admin, 8192, a.pureSettings},
		{"POST", "/custom-preset", admin, 3 << 20, a.customPreset},
		{"POST", "/preview-html", admin, landingFormLimit, a.landingDraft},
		{"POST", "/save-draft", admin, landingFormLimit, a.landingDraft},
		{"POST", "/draft-preset", admin, landingFormLimit, a.landingDraft},
		{"POST", "/discard-draft", admin, landingFormLimit, a.landingDraft},
		{"POST", "/site-html", admin, landingFormLimit, a.landingPublish},
		{"POST", "/apply-preset", admin, landingFormLimit, a.landingApplyPreset}, {"GET", "/notifications", admin, 0, a.notifications}, {"POST", "/notifications-read", admin, 8192, a.notifications}, {"POST", "/notifications-clear", admin, 8192, a.notifications},
		{"POST", "/telegram-save", admin, 8192, a.telegramSave}, {"POST", "/panel-password", admin, 8192, a.panelPassword}, {"POST", "/panel-login", admin, 8192, a.panelLogin},
		{"GET", "/subscription-qr", admin, 0, a.qrForSubscription}, {"GET", "/invite-qr", admin, 0, a.qrForInvite}, {"GET", "/__qr", admin, 0, a.qrForProfile}, {"GET", "/awg-config", admin, 0, a.awgConfig},
		{"GET", "/nodes", session, 0, a.nodesPage},
		{"GET", "/nodes-state", session, 0, a.nodesState},
		{"GET", "/routing", session, 0, a.routingPage},
		{"GET", "/cascade", session, 0, a.cascadePage},
		{"GET", "/cascade-state", session, 0, a.cascadeState},
		{"GET", "/export", admin, 0, a.backupExport},
		{"POST", "/import-preview", admin, 24 << 20, a.backupPreview},
		{"POST", "/import", admin, 24 << 20, a.backupImport},
		{"GET", "/logs-stream", admin, 0, a.logsStream},
		{"POST", "/diagnostics-run", admin, 8192, a.runDiagnostics},
		{"POST", "/update-check", admin, 8192, a.updateCheck},
		{"POST", "/update-start", admin, 8192, a.updateStart},
		{"GET", "/clients-state", session, 0, a.clientsState},
		{"POST", "/create-account", admin, 32768, a.createAccount},
		{"GET", "/subscriptions", session, 0, func(q *httpcore.Request) { httpcore.Redirect(q.Writer, a.cfg.Prefix+"/users") }},
		{"POST", "/add-user", admin, 8192, a.addUser},
		{"POST", "/delete-user", admin, 8192, a.deleteUser},
		{"POST", "/client-action", admin, 8192, a.clientAction},
		{"POST", "/subscription-action", admin, 32768, a.subscriptionAction},
		{"GET", "/dashboard-data", session, 0, a.dashboardData},
		{"GET", "/dashboard-stream", admin, 0, a.dashboardStream},
		{"GET", "/updates", session, 0, a.updatesPage},
		{"GET", "/update-status", admin, 0, a.updateStatusHandler},
		{"GET", "/logs", admin, 0, a.logsPage},
		{"GET", "/restart-status", session, 0, a.restartStatus},
		{"GET", "/diagnostics", admin, 0, a.diagnostics},
		{"GET", "/diagnostics-status", admin, 0, a.diagnosticsState},
		{"GET", "/api/v1/ping", bearer, 0, a.apiPing},
		{"GET", "/api/v1/clients", bearer, 0, a.apiClients},
		{"POST", "/api/v1/clients", bearer, 0, a.apiCreate},
		{"POST", "/totp-setup", admin, 8192, a.setupTOTP},
		{"POST", "/totp-enable", admin, 8192, a.enableTOTP},
		{"POST", "/totp-disable", admin, 8192, a.disableTOTP},
		{"POST", "/api-keys-create", admin, 8192, a.createAPIKey},
		{"POST", "/api-keys-delete", admin, 8192, a.deleteAPIKey},
		{"POST", "/observer-save", admin, 8192, a.observerSave},
	}
	for _, r := range routes {
		if e := add(r.method, r.path, r.access, r.limit, r.handler); e != nil {
			return e
		}
	}
	for _, p := range []struct {
		m, s    string
		handler httpcore.Handler
	}{{"GET", "/link", a.apiLink}, {"POST", "/renew", a.apiRenew}, {"POST", "/toggle", a.apiToggle}, {"POST", "/delete", a.apiDelete}} {
		if e := a.router.AddPattern(p.m, "/api/v1/clients/", p.s, bearer, 0, p.handler); e != nil {
			return e
		}
	}
	for _, g := range []struct {
		p string
		a httpcore.Access
		h httpcore.Handler
	}{{"/onyx-api/v1/status", httpcore.NodeBearer, a.nodeStatus}, {"/onyx-api/v1/profiles", httpcore.NodeBearer, a.nodeProfiles}, {"/onyx-api/v1/metrics", httpcore.NodeBearer, a.nodeMetrics}, {"/onyx-status", public, a.publicStatus}, {"/onyx-status/", public, a.publicStatus}} {
		if e := a.router.AddGlobal("GET", g.p, g.a, g.h); e != nil {
			return e
		}
	}
	return nil
}
func (a *App) writeJSON(q *httpcore.Request, status int, v store.Document) {
	lang := ui.NegotiateLanguage(q.HTTP.Header.Get("Accept-Language"))
	httpcore.WriteJSON(q.Writer, q.HTTP, status, ui.TranslateJSON(lang, v))
}
func (a *App) replyError(q *httpcore.Request, status int, msg string) {
	a.writeJSON(q, status, store.Document{"ok": false, "message": msg})
}
func (a *App) html(q *httpcore.Request, status int, body string) {
	a.router.HTML(q.Writer, q.HTTP, status, body)
}
func (a *App) loginPage(q *httpcore.Request) {
	d, e := store.ReadObject(a.state.Data)
	if e != nil {
		a.replyError(q, 503, "Состояние панели недоступно.")
		return
	}
	a.html(q, 200, a.ui.Login(store.Boolean(store.Object(d["totp"])["enabled"])))
}
func (a *App) home(q *httpcore.Request) { httpcore.Redirect(q.Writer, a.cfg.Prefix+"/dashboard") }
func (a *App) login(q *httpcore.Request) {
	now := a.now()
	ip := auth.ClientID(q.HTTP, a.cfg.TrustedLoopbackProxy)
	finish, allowed := a.limiter.Begin(ip, now)
	if !allowed {
		q.Writer.Header().Set("Retry-After", "600")
		a.replyError(q, 429, "Слишком много попыток входа. Повторите позже.")
		return
	}
	defer func() { _ = finish(auth.LoginAborted, a.now()) }()
	var result auth.LoginResult
	var sid string
	e := store.UpdateObject(a.state.Data, func(d store.Document) error {
		var err error
		result, err = auth.Login(d, q.Form.Get("user"), q.Form.Get("password"), q.Form.Get("code"), ip, q.HTTP.UserAgent(), now)
		if err != nil || !result.OK {
			return err
		}
		// Password rotation takes the same state transaction lock. Sign with
		// its current session key here, never after releasing that lock.
		// Do not return this candidate to the client until the state commits.
		if result.Role == auth.RoleObserver {
			sid, err = a.sessions.IssueBoundObserver(auth.ObserverBinding(d), now)
		} else {
			sid, err = a.sessions.Issue(result.Role, now)
		}
		return err
	})
	if e != nil {
		a.replyError(q, 503, "Не удалось проверить вход.")
		return
	}
	if !result.OK {
		_ = finish(auth.LoginFailed, a.now())
		if q.HTTP.Header.Get("X-Onyx-Async") == "1" {
			a.writeJSON(q, result.Status, store.Document{"ok": false, "message": result.Message, "field": result.Field})
		} else {
			a.html(q, result.Status, ui.Escape(result.Message))
		}
		return
	}
	if e = finish(auth.LoginSucceeded, a.now()); e != nil {
		a.replyError(q, 503, "Не удалось подтвердить вход.")
		return
	}
	http.SetCookie(q.Writer, auth.Cookie(a.cfg.Prefix, sid, 86400, auth.SecureRequest(q.HTTP, a.cfg.TrustedLoopbackProxy)))
	if q.HTTP.Header.Get("X-Onyx-Async") == "1" {
		a.writeJSON(q, 200, store.Document{"ok": true, "redirect": a.cfg.Prefix + "/dashboard"})
	} else {
		httpcore.Redirect(q.Writer, a.cfg.Prefix+"/dashboard")
	}
}
func (a *App) logout(q *httpcore.Request) {
	http.SetCookie(q.Writer, auth.Cookie(a.cfg.Prefix, "", 0, auth.SecureRequest(q.HTTP, a.cfg.TrustedLoopbackProxy)))
	httpcore.Redirect(q.Writer, a.cfg.Prefix+"/login")
}
func (a *App) restartStatus(q *httpcore.Request) {
	d, e := store.ReadOrEmpty(filepath.Join(a.state.StateDir, "restart-status.json"))
	if e != nil {
		a.replyError(q, 503, "Статус недоступен.")
		return
	}
	if len(d) == 0 {
		d = store.Document{"phase": "idle"}
	}
	a.writeJSON(q, 200, d)
}
func (a *App) diagnosticsState(q *httpcore.Request) {
	if a.cfg.Diagnostics != nil {
		httpcore.WriteJSON(q.Writer, q.HTTP, 200, a.cfg.Diagnostics.Status())
		return
	}
	d, e := store.ReadOrEmpty(a.state.Diagnostics)
	if e != nil {
		a.replyError(q, 503, "Диагностика недоступна.")
		return
	}
	ts := store.Integer(d["started"])
	if ts == 0 || a.now().Unix()-ts > 1800 {
		d = store.Document{"phase": "idle"}
	}
	a.writeJSON(q, 200, d)
}
func (a *App) diagnostics(q *httpcore.Request) {
	d, e := store.ReadOrEmpty(a.state.Diagnostics)
	if e != nil {
		a.replyError(q, 503, "Диагностика недоступна.")
		return
	}
	csrf := a.sessions.CSRF(q.Principal.Session)
	a.html(q, 200, a.ui.Layout("Диагностика", a.ui.Diagnostics(csrf, d), "settings", a.cfg.Domain, csrf, string(q.Principal.Role)))
}
func (a *App) apiPing(q *httpcore.Request) {
	a.writeJSON(q, 200, store.Document{"ok": true, "panel": a.cfg.Domain, "time": a.now().Unix()})
}
func (a *App) readClients() ([]any, error) {
	d, e := store.ReadObject(a.state.Users)
	if e != nil {
		return nil, e
	}
	return store.Array(d["users"]), nil
}
func (a *App) findClient(id string) (store.Document, error) {
	uid, e := auth.NormalizeUID(id)
	if e != nil {
		return nil, e
	}
	users, e := a.readClients()
	if e != nil {
		return nil, e
	}
	for _, u := range users {
		d := store.Object(u)
		if store.String(d["id"]) == uid {
			return d, nil
		}
	}
	return nil, errors.New("Клиент не найден.")
}
func protocol(d store.Document) string {
	p := store.String(d["protocol"])
	if p == "" {
		return "web"
	}
	return p
}
func enabled(d store.Document) bool {
	v, ok := d["enabled"]
	if !ok {
		return true
	}
	return store.Boolean(v)
}
func (a *App) apiClients(q *httpcore.Request) {
	state, e := store.ReadObject(a.state.Data)
	if e != nil {
		a.replyError(q, 503, "Данные недоступны.")
		return
	}
	clients, e := a.readClients()
	if e != nil {
		a.replyError(q, 503, "Данные недоступны.")
		return
	}
	traffic, e := store.ReadOrEmpty(a.state.Traffic)
	if e != nil {
		a.replyError(q, 503, "Статистика недоступна.")
		return
	}
	if a.cfg.Links == nil && len(clients) > 0 {
		a.replyError(q, 503, "Генератор ссылок ещё не подключён к новому ядру.")
		return
	}
	expires := store.Object(state["expires"])
	out := make([]store.Document, 0, len(clients))
	for _, u := range clients {
		user := store.Object(u)
		id := store.String(user["id"])
		if id == "" {
			continue
		}
		info := metrics.TrafficInfo(traffic, id, a.now())
		link, e := a.cfg.Links.Link(q.HTTP.Context(), user, state, clients)
		if e != nil {
			link = ""
		}
		out = append(out, store.Document{"id": id, "name": store.String(user["name"]), "protocol": protocol(user), "enabled": enabled(user), "up": info["up"], "down": info["down"], "total": info["total"], "expires": expires[id], "link": link})
	}
	a.writeJSON(q, 200, store.Document{"ok": true, "clients": out})
}
func (a *App) apiLink(q *httpcore.Request) {
	id := strings.TrimSuffix(strings.TrimPrefix(q.Path, "/api/v1/clients/"), "/link")
	user, e := a.findClient(id)
	if e != nil {
		a.replyError(q, 400, "Клиент не найден.")
		return
	}
	if a.cfg.Links == nil {
		a.replyError(q, 503, "Генератор ссылок недоступен.")
		return
	}
	users, e := a.readClients()
	if e != nil {
		a.replyError(q, 503, "Данные недоступны.")
		return
	}
	state, e := store.ReadObject(a.state.Data)
	if e != nil {
		a.replyError(q, 503, "Данные недоступны.")
		return
	}
	link, e := a.cfg.Links.Link(q.HTTP.Context(), user, state, users)
	if e != nil {
		a.replyError(q, 503, "Ссылка недоступна.")
		return
	}
	a.writeJSON(q, 200, store.Document{"ok": true, "link": link})
}
func (a *App) payload(q *httpcore.Request) (store.Document, bool) {
	v, e := httpcore.ReadObject(q.Writer, q.HTTP, 65536)
	if e != nil {
		a.replyError(q, 400, "Некорректный запрос.")
		return nil, false
	}
	return v, true
}
func (a *App) apiCreate(q *httpcore.Request) {
	p, ok := a.payload(q)
	if !ok {
		return
	}
	name, protocol, devices, e := auth.CheckCreate(p)
	if e != nil {
		a.replyError(q, 400, e.Error())
		return
	}
	if a.cfg.Clients == nil {
		a.replyError(q, 503, "Управление протоколами ещё не подключено к новому ядру.")
		return
	}
	user, e := a.cfg.Clients.Create(q.HTTP.Context(), name, protocol, devices)
	if e != nil {
		a.replyError(q, 503, "Операция не выполнена.")
		return
	}
	a.writeJSON(q, 201, store.Document{"ok": true, "client": store.Document{"id": user["id"], "name": user["name"], "protocol": protocol}})
}
func uidFor(q *httpcore.Request, suffix string) string {
	return strings.TrimSuffix(strings.TrimPrefix(q.Path, "/api/v1/clients/"), suffix)
}
func (a *App) apiRenew(q *httpcore.Request) {
	user, e := a.findClient(uidFor(q, "/renew"))
	if e != nil {
		a.replyError(q, 400, "Клиент не найден.")
		return
	}
	p, ok := a.payload(q)
	if !ok {
		return
	}
	days, e := auth.CheckRenew(p)
	if e != nil {
		a.replyError(q, 400, e.Error())
		return
	}
	expire := a.now().Unix() + int64(days)*86400
	id := store.String(user["id"])
	e = store.UpdateObject(a.state.Data, func(d store.Document) error {
		m := store.Object(d["expires"])
		if m == nil {
			m = store.Document{}
		}
		m[id] = expire
		d["expires"] = m
		return nil
	})
	if e != nil {
		a.replyError(q, 503, "Не удалось сохранить срок.")
		return
	}
	a.writeJSON(q, 200, store.Document{"ok": true, "expires": expire})
}
func (a *App) apiToggle(q *httpcore.Request) {
	user, e := a.findClient(uidFor(q, "/toggle"))
	if e != nil {
		a.replyError(q, 400, "Клиент не найден.")
		return
	}
	p, ok := a.payload(q)
	if !ok {
		return
	}
	v := true
	// Reject non-boolean values to avoid surprising unintended activation.
	if raw, exists := p["enabled"]; exists {
		if b, ok := raw.(bool); ok {
			v = b
		} else {
			a.replyError(q, 400, "enabled должен быть boolean.")
			return
		}
	}
	if a.cfg.Clients == nil {
		a.replyError(q, 503, "Управление протоколами ещё не подключено к новому ядру.")
		return
	}
	if e = a.cfg.Clients.Toggle(q.HTTP.Context(), store.String(user["id"]), v); e != nil {
		a.replyError(q, 503, "Операция не выполнена.")
		return
	}
	a.writeJSON(q, 200, store.Document{"ok": true, "enabled": v})
}
func (a *App) apiDelete(q *httpcore.Request) {
	user, e := a.findClient(uidFor(q, "/delete"))
	if e != nil {
		a.replyError(q, 400, "Клиент не найден.")
		return
	}
	if a.cfg.Clients == nil {
		a.replyError(q, 503, "Управление протоколами ещё не подключено к новому ядру.")
		return
	}
	if e = a.cfg.Clients.Delete(q.HTTP.Context(), store.String(user["id"])); e != nil {
		a.replyError(q, 503, "Операция не выполнена.")
		return
	}
	if e = store.UpdateObject(a.state.Data, func(d store.Document) error {
		if m := store.Object(d["expires"]); m != nil {
			delete(m, store.String(user["id"]))
		}
		return nil
	}); e != nil {
		a.replyError(q, 503, "Клиент удалён, но срок не удалось удалить из состояния.")
		return
	}
	a.writeJSON(q, 200, store.Document{"ok": true})
}
func (a *App) nodeStatus(q *httpcore.Request) {
	// Advertise only explicit capabilities of the composed controller. The
	// generic ClientManager interface does not itself guarantee any protocol.
	loc := nodes.LoadLocation(filepath.Join(a.state.StateDir, "location.json"))
	capabilities := []string{}
	if a.cfg.Clients != nil && a.cfg.Links != nil {
		if p, ok := a.cfg.Clients.(interface{ NodeCapabilities() []string }); ok {
			allowed := map[string]bool{}
			for _, name := range p.NodeCapabilities() {
				allowed[name] = true
			}
			for _, name := range []string{"vless", "hysteria", "awg20", "awg31", "tuic", "web", "mtproto"} {
				if allowed[name] {
					capabilities = append(capabilities, name)
				}
			}
		}
	}
	if a.cfg.NodeActions != nil && a.cfg.NodeActions.Federation != nil && a.cfg.Links != nil {
		capabilities = append(capabilities, "federation")
	}
	a.writeJSON(q, 200, store.Document{"ok": true, "api_version": 1, "version": a.cfg.Version, "domain": a.cfg.Domain, "location": loc, "capabilities": capabilities})
}
func (a *App) mutate(q *httpcore.Request, fn func(store.Document) error) {
	e := store.UpdateObject(a.state.Data, fn)
	if e != nil {
		a.replyError(q, 400, e.Error())
		return
	}
	a.writeJSON(q, 200, store.Document{"ok": true})
}
func (a *App) setupTOTP(q *httpcore.Request) {
	var secret, uri string
	e := store.UpdateObject(a.state.Data, func(d store.Document) error {
		var err error
		secret, uri, err = auth.SetupTOTP(d, q.Form.Get("code"), a.now())
		return err
	})
	if e != nil {
		a.replyError(q, 400, e.Error())
		return
	}
	a.writeJSON(q, 200, store.Document{"ok": true, "secret": secret, "uri": uri})
}
func (a *App) enableTOTP(q *httpcore.Request) {
	a.mutate(q, func(d store.Document) error { return auth.EnableTOTP(d, q.Form.Get("code"), a.now()) })
}
func (a *App) disableTOTP(q *httpcore.Request) {
	a.mutate(q, func(d store.Document) error { return auth.DisableTOTP(d, q.Form.Get("code"), a.now()) })
}
func (a *App) createAPIKey(q *httpcore.Request) {
	var token string
	e := store.UpdateObject(a.state.Data, func(d store.Document) error {
		var err error
		token, err = auth.AddAPIKey(d, q.Form.Get("name"), a.now())
		return err
	})
	if e != nil {
		a.replyError(q, 400, e.Error())
		return
	}
	a.writeJSON(q, 200, store.Document{"ok": true, "token": token, "message": "Ключ создан. Токен показывается один раз — скопируйте его."})
}
func (a *App) deleteAPIKey(q *httpcore.Request) {
	a.mutate(q, func(d store.Document) error { auth.DeleteAPIKey(d, q.Form.Get("id"), a.now()); return nil })
}
func (a *App) observerSave(q *httpcore.Request) {
	a.mutate(q, func(d store.Document) error {
		return auth.SaveObserver(d, q.Form.Get("user"), q.Form.Get("password"), a.now())
	})
}

var _ httpcore.Authorizer = (*App)(nil)
