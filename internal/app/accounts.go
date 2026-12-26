package app

import (
	"context"
	"html"
	"strings"
	"unicode/utf8"

	"github.com/xCodeOn/Onyx-Panel/next/internal/clients"
	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type AccountCreator interface {
	CreateAccount(context.Context, clients.AccountRequest) (store.Document, error)
}

func (a *App) createAccount(q *httpcore.Request) {
	fail := func(code int, msg string) {
		if q.HTTP.Header.Get("X-Onyx-Async") == "1" {
			a.replyError(q, code, msg)
		} else {
			a.html(q, code, html.EscapeString(msg))
		}
	}
	req := clients.AccountRequest{Name: strings.TrimSpace(q.Form.Get("name")), Kind: q.Form.Get("kind"), Plan: q.Form.Get("plan_id"), MaxDevices: q.Form.Get("max_devices"), MTProtoPort: q.Form.Get("mtproto_port"), MTProtoDevices: q.Form.Get("mtproto_devices"), Expiry: strings.TrimSpace(q.Form.Get("expires")), Limit: q.Form.Get("limit_gb")}
	if n := utf8.RuneCountInString(req.Name); n < 1 || n > 80 || strings.IndexFunc(req.Name, func(r rune) bool { return r < 32 }) >= 0 {
		fail(400, "Укажите имя длиной от 1 до 80 символов.")
		return
	}
	switch req.Kind {
	case "subscription":
		for _, p := range []string{"vless", "hysteria", "tuic"} {
			if q.Form.Get(p) == "1" {
				req.Protocols = append(req.Protocols, p)
			}
		}
	case "web", "mtproto", "vless", "hysteria", "tuic", "awg20", "awg31":
	default:
		fail(400, "Неизвестный тип доступа")
		return
	}
	m, ok := a.cfg.Clients.(AccountCreator)
	if !ok {
		fail(503, "Создание подключения пока не подключено к новому ядру.")
		return
	}
	if _, err := m.CreateAccount(q.HTTP.Context(), req); err != nil {
		fail(503, "Не удалось создать подключение. Проверьте службы через SSH и повторите попытку.")
		return
	}
	a.formReply(q, 200, store.Document{"ok": true})
}
