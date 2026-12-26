package publicsub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

type InviteError struct{ Message string }

func (e *InviteError) Error() string { return e.Message }
func inviteErr(text string) error    { return &InviteError{text} }
func InviteProblem(inv Object, now time.Time) string {
	if inv == nil {
		return "Приглашение не найдено."
	}
	if !enabled(inv, true) {
		return "Приглашение отключено администратором."
	}
	expires, ok := number(inv["expires_at"])
	if !ok {
		return "Повреждён реестр приглашений."
	}
	if expires > 0 && now.Unix() > 0 && uint64(now.Unix()) > expires {
		return "Срок действия приглашения истёк."
	}
	max := uint64(1)
	if v, has := inv["max_uses"]; has {
		var ok bool
		max, ok = number(v)
		if !ok {
			return "Повреждён реестр приглашений."
		}
	}
	uses, ok := number(inv["uses"])
	if !ok {
		return "Повреждён реестр приглашений."
	}
	if max > 0 && uses >= max {
		return "Лимит активаций приглашения исчерпан."
	}
	return ""
}
func cloneObject(in Object) (Object, error) {
	b, e := json.Marshal(in)
	if e != nil {
		return nil, e
	}
	var out Object
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.UseNumber()
	e = d.Decode(&out)
	if e != nil || out == nil {
		return nil, errors.New("invalid state")
	}
	return out, nil
}

type ClaimDraft struct{ State, Registry, Subscription Object }

// DraftClaim returns new documents, never mutates the inputs. The caller must
// serialize both stores and commit together (including native apply if needed).
// Retrying concurrent claims from the same stale snapshot is not authorized.
func DraftClaim(state, registry Object, token string, now time.Time) (ClaimDraft, error) {
	return DraftClaimWithEngine(state, registry, token, now, protocols.SubscriptionEngine{Now: func() time.Time { return now }})
}
func DraftClaimWithEngine(state, registry Object, token string, now time.Time, engine protocols.SubscriptionEngine) (ClaimDraft, error) {
	var draft ClaimDraft
	if !inviteToken.MatchString(token) {
		return draft, inviteErr("Приглашение не найдено.")
	}
	s, e := cloneObject(state)
	if e != nil {
		return draft, e
	}
	invites, ok := list(s["invites"])
	if !ok || len(invites) > 4096 {
		return draft, errors.New("invalid invitation registry")
	}
	inv := findToken(invites, token, inviteToken)
	if p := InviteProblem(inv, now); p != "" {
		return draft, inviteErr(p)
	}
	if str(inv["id"]) == "" {
		return draft, errors.New("invalid invitation identity")
	}
	name := strings.TrimSpace(str(inv["name"]))
	if name == "" {
		name = "Гость"
	}
	nr := []rune(name)
	if len(nr) > 80 {
		name = string(nr[:80])
	}
	max, ok := number(inv["max_devices"])
	if !ok || max > 20 {
		return draft, inviteErr("Некорректный лимит устройств.")
	}
	if max == 0 {
		max = 1
	}
	allowed := map[string]bool{}
	switch p := inv["protocols"].(type) {
	case nil:
		allowed["vless"] = true
		allowed["hysteria"] = true
	case []any:
		if len(p) == 0 {
			allowed["vless"] = true
			allowed["hysteria"] = true
		}
		for _, v := range p {
			allowed[str(v)] = true
		}
	default:
		return draft, inviteErr("Некорректные протоколы.")
	}
	protos := []any{}
	for _, p := range []string{"vless", "hysteria"} {
		if allowed[p] {
			protos = append(protos, p)
		}
	}
	if len(protos) == 0 {
		return draft, inviteErr("Выберите поддерживаемый протокол.")
	}
	r, res, e := engine.Mutate(registry, Object{"operation": "create", "name": name, "max_devices": int(max), "protocols": protos})
	if e != nil {
		return draft, e
	}
	sid := str(res["id"])
	subs, ok := list(r["subscriptions"])
	if !ok {
		return draft, errors.New("invalid created subscription")
	}
	var sub Object
	for _, v := range subs {
		if str(v["id"]) == sid {
			sub = v
			break
		}
	}
	if sub == nil || !subToken.MatchString(str(sub["token"])) {
		return draft, errors.New("invalid created subscription")
	}
	uses, ok := number(inv["uses"])
	if !ok || uses == ^uint64(0) {
		return draft, errors.New("invalid invitation uses")
	}
	claimed, ok := list(inv["claimed"])
	if !ok {
		return draft, errors.New("invalid claim registry")
	}
	claimed = append(claimed, Object{"ts": now.Unix(), "sub": sid})
	if len(claimed) > 50 {
		claimed = claimed[len(claimed)-50:]
	}
	inv["uses"] = uses + 1
	inv["claimed"] = claimed
	draft = ClaimDraft{s, r, sub}
	return draft, nil
}
func publicInvite(v Object, now time.Time) Object {
	if v == nil {
		return nil
	}
	return Object{"id": v["id"], "name": v["name"], "max_devices": v["max_devices"], "protocols": v["protocols"], "expires_at": v["expires_at"], "enabled": enabled(v, true), "max_uses": v["max_uses"], "uses": v["uses"], "problem": InviteProblem(v, now)}
}
func belongs(inv, sub Object) bool {
	if inv == nil || sub == nil {
		return false
	}
	claims, ok := list(inv["claimed"])
	if !ok || len(claims) > 50 {
		return false
	}
	id := str(sub["id"])
	if id == "" {
		return false
	}
	for _, c := range claims {
		if str(c["sub"]) == id {
			return true
		}
	}
	return false
}
func (h *Handler) invite(w http.ResponseWriter, r *http.Request, token string) {
	if !h.enter(w, r) {
		return
	}
	defer func() { <-h.slots }()
	if h.d.Load == nil || h.d.RenderInvite == nil {
		send(w, 503, "Страница временно недоступна.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	s, e := h.d.Load(ctx)
	if e != nil {
		send(w, 503, "Страница временно недоступна.")
		return
	}
	rows, ok := list(s.State["invites"])
	if !ok || len(rows) > 4096 {
		send(w, 503, "Страница временно недоступна.")
		return
	}
	inv := findToken(rows, token, inviteToken)
	sub := findSub(s, r.URL.Query().Get("sub"))
	if !belongs(inv, sub) {
		sub = nil
	}
	page, e := h.d.RenderInvite(ctx, PageData{Token: token, Domain: h.d.Domain, Invite: publicInvite(inv, h.now()), ClaimedSubscription: publicSub(sub)})
	if e != nil || len(page) > 2<<20 {
		send(w, 503, "Страница временно недоступна.")
		return
	}
	sendHTML(w, 200, page)
}
func (h *Handler) claim(w http.ResponseWriter, r *http.Request, token string) {
	if !inviteToken.MatchString(token) {
		send(w, 404, "Приглашение не найдено.")
		return
	}
	if !h.enter(w, r) {
		return
	}
	defer func() { <-h.slots }()
	if h.d.Claim == nil {
		send(w, 503, "Не удалось активировать приглашение. Попробуйте позже.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 180*time.Second)
	defer cancel()
	sub, e := h.d.Claim(ctx, token, h.now())
	if e != nil {
		var ie *InviteError
		if errors.As(e, &ie) {
			msg := html.EscapeString(ie.Message)
			sendHTML(w, 403, "<!doctype html><meta charset=utf-8><h2>Приглашение не активировано</h2><p>"+msg+"</p><a href=\"/onyx-invite/"+token+"\">Вернуться</a>")
			return
		}
		send(w, 503, "Не удалось активировать приглашение. Попробуйте позже.")
		return
	}
	if !subToken.MatchString(str(sub["token"])) || !enabled(sub, false) {
		send(w, 503, "Не удалось активировать приглашение. Попробуйте позже.")
		return
	}
	w.Header().Set("Location", fmt.Sprintf("/onyx-invite/%s?sub=%s", token, str(sub["token"])))
	w.WriteHeader(303)
}
