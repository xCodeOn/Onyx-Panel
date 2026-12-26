// Package publicsub implements the public subscription HTTP flow and invitation
// drafts. It never writes state, applies host configuration, or calls a network
// unless an explicitly supplied dependency does so.
package publicsub

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/auth"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

type Object = map[string]any
type Snapshot struct {
	State, Registry, Traffic Object
	Nodes                    []Node
}
type Node struct {
	ID, Revision, Label string
	LatencyMS           *int64
}
type PageData struct {
	Token, Domain                  string
	UsedBytes, QuotaGiB, ExpiresAt uint64
	Subscription                   Object
	Invite                         Object
	ClaimedSubscription            Object
}
type Dependencies struct {
	Load func(context.Context) (Snapshot, error)
	// Issue must durably commit registry and apply protocol changes, before return.
	Issue func(context.Context, Object) (Object, error)
	// Claim must atomically validate and commit invite+new subscription via DraftClaim.
	Claim              func(context.Context, string, time.Time) (Object, error)
	Link               func(context.Context, Object, Snapshot) (string, error)
	Reality            func(context.Context, Object, Snapshot) (string, error)
	Remote             func(context.Context, Node, string, []string) ([]string, error)
	Usage              func(Snapshot, string) (uint64, uint64, error) // bytes used and quota GiB
	RenderSubscription func(context.Context, PageData) (string, error)
	RenderInvite       func(context.Context, PageData) (string, error)
	ClientID           func(*http.Request) string
	Clock              func() time.Time
	Domain             string
}
type Handler struct {
	d     Dependencies
	limit auth.SubscriptionLimiter
	slots chan struct{}
	cache *RemoteCache
}

func New(d Dependencies) *Handler {
	return &Handler{d: d, slots: make(chan struct{}, 4), cache: NewRemoteCache()}
}
func (h *Handler) now() time.Time {
	if h.d.Clock != nil {
		return h.d.Clock()
	}
	return time.Now()
}

var subToken = regexp.MustCompile(`^[a-f0-9]{64}$`)
var inviteToken = regexp.MustCompile(`^[a-f0-9]{32}$`)

func obj(v any) Object { m, _ := v.(map[string]any); return m }
func str(v any) string { s, _ := v.(string); return s }
func number(v any) (uint64, bool) {
	if v == nil {
		return 0, true
	}
	s := fmt.Sprint(v)
	n, e := strconv.ParseUint(s, 10, 64)
	return n, e == nil
}
func list(v any) ([]Object, bool) {
	switch a := v.(type) {
	case nil:
		return []Object{}, true
	case []Object:
		return a, true
	case []any:
		o := make([]Object, 0, len(a))
		for _, x := range a {
			m := obj(x)
			if m == nil {
				return nil, false
			}
			o = append(o, m)
		}
		return o, true
	default:
		return nil, false
	}
}
func enabled(v Object, defaultValue bool) bool {
	val, has := v["enabled"]
	if !has {
		return defaultValue
	}
	b, ok := val.(bool)
	return ok && b
}
func findToken(rows []Object, token string, pattern *regexp.Regexp) Object {
	if !pattern.MatchString(token) {
		return nil
	}
	var found Object
	count := 0
	for _, r := range rows {
		candidate := str(r["token"])
		if pattern.MatchString(candidate) && subtle.ConstantTimeCompare([]byte(candidate), []byte(token)) == 1 {
			found = r
			count++
		}
	}
	if count != 1 {
		return nil
	}
	return found
}
func findSub(s Snapshot, token string) Object {
	a, ok := list(s.Registry["subscriptions"])
	if !ok || len(a) > protocols.MaxAccounts {
		return nil
	}
	v := findToken(a, token, subToken)
	if v != nil && enabled(v, false) {
		return v
	}
	return nil
}
func validLink(v string) bool {
	if len(v) < 8 || len(v) > 8192 || strings.ContainsAny(v, "\r\n\x00\t ") {
		return false
	}
	for _, p := range []string{"vless://", "hysteria2://", "hy2://", "tuic://"} {
		if strings.HasPrefix(v, p) {
			return true
		}
	}
	return false
}
func federationID(domain, sid, did string) string {
	b := sha256.Sum256([]byte(domain + ":" + sid + ":" + did))
	return hex.EncodeToString(b[:])
}
func common(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store, private")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
}
func send(w http.ResponseWriter, status int, text string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(text))
}
func sendHTML(w http.ResponseWriter, status int, text string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(text))
}
func retry(w http.ResponseWriter, status int, sec string, text string) {
	w.Header().Set("Retry-After", sec)
	send(w, status, text)
}
func (h *Handler) enter(w http.ResponseWriter, r *http.Request) bool {
	client := auth.ClientID(r, false)
	if h.d.ClientID != nil {
		client = h.d.ClientID(r)
	}
	if !h.limit.Allow(client, h.now()) {
		retry(w, 429, "60", "Слишком много запросов. Повторите через минуту.")
		return false
	}
	select {
	case h.slots <- struct{}{}:
		return true
	default:
		retry(w, 503, "15", "Сервис занят. Повторите позже.")
		return false
	}
}
func unavailable(w http.ResponseWriter) {
	send(w, 503, "Подписка временно недоступна.")
}
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	common(w)
	switch {
	case strings.HasPrefix(r.URL.Path, "/onyx-sub/"):
		if r.Method != "GET" {
			w.Header().Set("Allow", "GET")
			send(w, 405, "Method not allowed")
			return
		}
		h.serve(w, r, strings.TrimPrefix(r.URL.Path, "/onyx-sub/"))
	case strings.HasPrefix(r.URL.Path, "/onyx-invite/"):
		rest := strings.TrimPrefix(r.URL.Path, "/onyx-invite/")
		if r.Method == "POST" && strings.HasSuffix(rest, "/claim") {
			h.claim(w, r, strings.TrimSuffix(rest, "/claim"))
			return
		}
		if r.Method == "GET" && !strings.Contains(rest, "/") {
			h.invite(w, r, rest)
			return
		}
		send(w, 404, "Не найдено")
	default:
		send(w, 404, "Not found")
	}
}
func (h *Handler) serve(w http.ResponseWriter, r *http.Request, token string) {
	if !subToken.MatchString(token) {
		send(w, 404, "Not found")
		return
	}
	if !h.enter(w, r) {
		return
	}
	defer func() { <-h.slots }()
	if h.d.Load == nil {
		unavailable(w)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 180*time.Second)
	defer cancel()
	snapshot, e := h.d.Load(ctx)
	if e != nil {
		unavailable(w)
		return
	}
	sub := findSub(snapshot, token)
	if sub == nil {
		send(w, 404, "Not found")
		return
	}
	if strings.Contains(r.Header.Get("Accept"), "text/html") {
		if h.d.RenderSubscription == nil {
			send(w, 503, "Страница временно недоступна.")
			return
		}
		var used, quota uint64
		if h.d.Usage != nil {
			used, quota, e = h.d.Usage(snapshot, str(sub["id"]))
			if e != nil {
				send(w, 503, "Страница временно недоступна.")
				return
			}
		}
		expiry, ok := number(obj(snapshot.State["expires"])[str(sub["id"])])
		if !ok {
			send(w, 503, "Страница временно недоступна.")
			return
		}
		page, e := h.d.RenderSubscription(ctx, PageData{Token: token, Domain: h.d.Domain, Subscription: publicSub(sub), UsedBytes: used, QuotaGiB: quota, ExpiresAt: expiry})
		if e != nil || len(page) > 2<<20 {
			send(w, 503, "Страница временно недоступна.")
			return
		}
		sendHTML(w, 200, page)
		return
	}
	if h.d.Issue == nil || h.d.Link == nil || h.d.Usage == nil {
		unavailable(w)
		return
	}
	used, limit, e := h.d.Usage(snapshot, str(sub["id"]))
	if e != nil || limit > math.MaxUint64/(1<<30) {
		unavailable(w)
		return
	}
	expiry, ok := number(obj(snapshot.State["expires"])[str(sub["id"])])
	if !ok {
		unavailable(w)
		return
	}
	if (expiry > 0 && h.now().Unix() > 0 && uint64(h.now().Unix()) >= expiry) || (limit > 0 && used >= limit*(1<<30)) {
		send(w, 403, "Доступ к подписке ограничен.")
		return
	}
	result, e := h.d.Issue(ctx, Object{"operation": "fetch", "token": token, "hwid": r.Header.Get("X-HWID")})
	if e != nil {
		h.issueError(w, e)
		return
	}
	if result["ok"] != true {
		unavailable(w)
		return
	}
	profiles, ok := list(result["users"])
	if !ok || len(profiles) < 1 || len(profiles) > 3 {
		unavailable(w)
		return
	}
	fresh, e := h.d.Load(ctx)
	if e != nil || findSub(fresh, token) == nil {
		unavailable(w)
		return
	}
	sid, did := str(profiles[0]["subscription_id"]), str(profiles[0]["device_id"])
	if sid == "" || did == "" || sid != str(sub["id"]) {
		unavailable(w)
		return
	}
	lines := []string{}
	wanted := []string{}
	seen := map[string]bool{}
	for _, u := range profiles {
		p := str(u["protocol"])
		if str(u["subscription_id"]) != sid || str(u["device_id"]) != did || !enabled(u, true) || seen[p] || p != "vless" && p != "hysteria" && p != "tuic" {
			unavailable(w)
			return
		}
		seen[p] = true
		link, e := h.d.Link(ctx, u, fresh)
		if e != nil || !validLink(link) {
			unavailable(w)
			return
		}
		lines = append(lines, link)
		if p == "vless" || p == "hysteria" {
			wanted = append(wanted, p)
		}
	}
	for _, u := range profiles {
		if str(u["protocol"]) == "vless" && h.d.Reality != nil {
			link, e := h.d.Reality(ctx, u, fresh)
			if e != nil || link != "" && !validLink(link) {
				unavailable(w)
				return
			}
			if link != "" {
				lines = append(lines, link)
			}
		}
	}
	if len(fresh.Nodes) > 128 {
		unavailable(w)
		return
	}
	if len(fresh.Nodes) > 0 && len(wanted) > 0 {
		if h.d.Remote == nil {
			unavailable(w)
			return
		}
		for _, node := range sortNodes(fresh.Nodes) {
			links, e := h.cache.get(ctx, h.now(), node, federationID(h.d.Domain, sid, did), wanted, h.d.Remote)
			if e != nil {
				continue
			}
			lines = append(lines, links...)
			if len(lines) > 1024 {
				unavailable(w)
				return
			}
		}
	}
	var up, down uint64
	for _, u := range profiles {
		t := obj(fresh.Traffic[str(u["id"])])
		a, ok := number(t["up"])
		b, ok2 := number(t["down"])
		if !ok || !ok2 || a > math.MaxUint64-up || b > math.MaxUint64-down {
			unavailable(w)
			return
		}
		up += a
		down += b
	}
	_, quota, e := h.d.Usage(fresh, sid)
	if e != nil || quota > math.MaxUint64/(1<<30) {
		unavailable(w)
		return
	}
	// Reject a revocation or account change observed while generating remote links.
	latest, e := h.d.Load(ctx)
	if e != nil || !profilesCurrent(latest, token, profiles) || !sameNodeConfig(latest.Nodes, fresh.Nodes) {
		unavailable(w)
		return
	}
	used, limit, e = h.d.Usage(latest, sid)
	expiry, ok = number(obj(latest.State["expires"])[sid])
	if e != nil || !ok || limit > math.MaxUint64/(1<<30) {
		unavailable(w)
		return
	}
	if (expiry > 0 && h.now().Unix() > 0 && uint64(h.now().Unix()) >= expiry) || (limit > 0 && used >= limit*(1<<30)) {
		send(w, 403, "Доступ к подписке ограничен.")
		return
	}
	name := str(result["name"])
	if name == "" || len(name) > 320 {
		unavailable(w)
		return
	}
	w.Header().Set("profile-title", "base64:"+base64.StdEncoding.EncodeToString([]byte(name)))
	w.Header().Set("profile-update-interval", "6")
	w.Header().Set("subscription-userinfo", fmt.Sprintf("upload=%d; download=%d; total=%d; expire=0", up, down, quota*(1<<30)))
	if result["limited"] == true {
		hwidHeaders(w)
	}
	body := strings.Join(lines, "\n") + "\n"
	if len(body) > 4<<20 {
		unavailable(w)
		return
	}
	send(w, 200, base64.StdEncoding.EncodeToString([]byte(body)))
}
func hwidHeaders(w http.ResponseWriter) {
	w.Header().Set("X-Hwid-Active", "true")
	w.Header().Set("subscription-always-hwid-enable", "true")
}
func (h *Handler) issueError(w http.ResponseWriter, e error) {
	hwidHeaders(w)
	var se *protocols.SubscriptionError
	if errors.As(e, &se) {
		switch se.Code {
		case "hwid_required":
			w.Header().Set("X-Hwid-Not-Supported", "true")
			send(w, 403, "Нужен клиент, передающий X-HWID (например, Happ).")
			return
		case "device_limit":
			w.Header().Set("X-Hwid-Limit", "true")
			w.Header().Set("X-Hwid-Max-Devices-Reached", "true")
			send(w, 403, "Лимит устройств исчерпан. Обратитесь к администратору.")
			return
		case "revoked":
			send(w, 403, "Доступ этого устройства отозван.")
			return
		case "not_found":
			send(w, 404, "Подписка не найдена или отключена.")
			return
		}
	}
	unavailable(w)
}

// Never expose raw per-device key material or HWID hashes to a bearer page.
func publicSub(s Object) Object {
	if s == nil {
		return nil
	}
	return Object{"id": s["id"], "token": s["token"], "name": s["name"], "max_devices": s["max_devices"], "protocols": s["protocols"], "enabled": s["enabled"], "created_at": s["created_at"]}
}

func profilesCurrent(s Snapshot, token string, profiles []Object) bool {
	sub := findSub(s, token)
	if sub == nil {
		return false
	}
	users, ok := list(s.Registry["users"])
	if !ok {
		return false
	}
	for _, u := range profiles {
		found := 0
		for _, v := range users {
			if str(v["id"]) == str(u["id"]) && str(v["subscription_id"]) == str(sub["id"]) && str(v["device_id"]) == str(u["device_id"]) && str(v["protocol"]) == str(u["protocol"]) && enabled(v, true) && subtle.ConstantTimeCompare([]byte(str(v["secret"])), []byte(str(u["secret"]))) == 1 && str(u["secret"]) != "" {
				found++
			}
		}
		if found != 1 {
			return false
		}
	}
	return true
}

func sameNodeConfig(a, b []Node) bool {
	if len(a) != len(b) {
		return false
	}
	m := map[string]string{}
	for _, n := range a {
		m[n.ID] = n.Revision
	}
	if len(m) != len(a) {
		return false
	}
	for _, n := range b {
		if v, ok := m[n.ID]; !ok || v != n.Revision {
			return false
		}
	}
	return true
}
