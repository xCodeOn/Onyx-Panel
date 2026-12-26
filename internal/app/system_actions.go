package app

import (
	"context"
	"errors"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/securitypolicy"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// SystemController is the privileged transaction boundary. It loads actual
// ownership and policy state under a shared lock, validates the candidate,
// applies real operations, records results, and commits atomically or rolls
// back. Restart/path jobs must be durably accepted and start after the HTTP
// response can flush; no operation may claim success without a receipt.
type SystemController interface {
	ApplySystem(context.Context, SystemRequest, func(SystemState) (SystemState, error)) (SystemReceipt, error)
}
type SystemState struct {
	Unbound                                                   bool
	Adblock                                                   securitypolicy.AdblockState
	ManagedFirewall, ExistingFirewall, VerifiedManualFirewall securitypolicy.FirewallState
	ManualPorts                                               []string
	Prefix                                                    string
}
type SystemRequest struct {
	Kind, Target, Protocol, OldPath, NewPath string
	Port                                     int
	Enabled, Refresh                         bool
}
type SystemReceipt struct {
	Applied, Scheduled bool
	Domains            int
	JobID              string
}
type systemActionError struct {
	status  int
	message string
}

func (e *systemActionError) Error() string { return e.message }
func invalidSystem(message string) error   { return &systemActionError{400, message} }
func unavailableSystem() error {
	return &systemActionError{503, "Системный контроллер в этой сборке не активирован."}
}

func (a *App) registerSystemActions() error {
	for _, path := range []string{"/unbound-toggle", "/adblock-save", "/adblock-update", "/firewall-port", "/service-restart", "/panel-path"} {
		limit := int64(8192)
		if path == "/adblock-save" {
			limit = 1 << 20
		}
		if e := a.router.Add("POST", path, httpcore.AdminOnly, limit, a.systemAction); e != nil {
			return e
		}
	}
	return nil
}

var panelPathPattern = regexp.MustCompile("^/[a-z0-9][a-z0-9-]{2,58}[a-z0-9]$")

func normalizedPanelPath(old, value string) (string, error) {
	path := strings.ToLower(strings.TrimRight(strings.TrimSpace(value), "/"))
	if !panelPathPattern.MatchString(path) {
		return "", invalidSystem("Путь — от 4 до 60 символов после /: латиница, цифры и дефис, без дефиса по краям. Например /xray или /my-vpn.")
	}
	if path == "/onyx-sub" || path == "/onyx-invite" || path == "/wpp-sub" {
		return "", invalidSystem("Этот путь занят маршрутами подписок. Выберите другой.")
	}
	if path == old {
		return "", invalidSystem("Этот путь уже используется.")
	}
	return path, nil
}

// RenderPanelPath returns isolated candidate text. It never writes files or
// invokes Caddy. Fail closed if the managed route or unit environment cannot
// be identified uniquely. Controller must run caddy validation and preserve
// file ownership, unit state, locks and the actual restart/rollback protocol.
func RenderPanelPath(old, newPath, caddy, unit string) (string, string, error) {
	if !panelPathPattern.MatchString(old) {
		return "", "", invalidSystem("Некорректный текущий путь панели.")
	}
	p, e := normalizedPanelPath(old, newPath)
	if e != nil {
		return "", "", e
	}
	if p != newPath {
		return "", "", invalidSystem("Некорректный новый путь панели.")
	}
	if len(caddy) > 2<<20 || len(unit) > 128<<10 {
		return "", "", invalidSystem("Конфигурация слишком велика.")
	}
	oldRoute := regexp.MustCompile(`(?m)^[ \t]*handle(?:_path)?[ \t]+` + regexp.QuoteMeta(old) + `/\*[ \t]*\{[ \t\r\n]*reverse_proxy[ \t]+127\.0\.0\.1:8090[ \t\r\n]*\}[ \t]*\r?$`)
	matches := oldRoute.FindAllStringIndex(caddy, -1)
	if len(matches) != 1 {
		return "", "", invalidSystem("Не найден однозначный текущий маршрут панели в Caddy. Смените путь через консольную команду ONYX.")
	}
	collision := regexp.MustCompile(`(?m)^\s*handle(?:_path)?\s+` + regexp.QuoteMeta(p) + `(?:/\*)?\s*\{`)
	if collision.MatchString(caddy) {
		return "", "", invalidSystem("Новый путь уже используется в Caddy.")
	}
	// Preserve all unmanaged Caddy text; replace only the matched route in-place
	// rather than repositioning a route across potentially unrelated site blocks.
	route := "    handle " + p + "/* {\n        reverse_proxy 127.0.0.1:8090\n    }\n\n"
	index := matches[0]
	replacement := strings.TrimRight(route, "\n")
	nextCaddy := caddy[:index[0]] + replacement + caddy[index[1]:]
	edge := regexp.MustCompile(`(?m)^Environment=ONYX_PANEL_PATH=.*$`)
	env := edge.FindAllStringIndex(unit, -1)
	if len(env) != 1 || unit[env[0][0]:env[0][1]] != "Environment=ONYX_PANEL_PATH="+old {
		return "", "", invalidSystem("Не найден путь панели в systemd-службе. Смените путь через консольную команду ONYX.")
	}
	nextUnit := unit[:env[0][0]] + "Environment=ONYX_PANEL_PATH=" + p + unit[env[0][1]:]
	return nextCaddy, nextUnit, nil
}
func hasRule(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
func cloneSystem(s SystemState) SystemState {
	s.Adblock.Allow = append([]string{}, s.Adblock.Allow...)
	s.Adblock.Deny = append([]string{}, s.Adblock.Deny...)
	s.ManualPorts = append([]string{}, s.ManualPorts...)
	return s
}
func (a *App) systemAction(q *httpcore.Request) {
	if a.cfg.System == nil {
		a.systemReplyError(q, unavailableSystem())
		return
	}
	f := q.Form
	r := SystemRequest{Kind: strings.TrimPrefix(q.Path, "/")}
	switch q.Path {
	case "/unbound-toggle":
		r.Enabled = f.Get("enable") == "1"
	case "/adblock-save":
		r.Enabled = f.Get("enabled") == "1"
	case "/adblock-update":
		r.Refresh = true
	case "/firewall-port":
		port := strings.TrimSpace(f.Get("port"))
		if !regexp.MustCompile("^[0-9]{1,5}$").MatchString(port) {
			a.systemReplyError(q, invalidSystem("Некорректный порт."))
			return
		}
		n, e := strconv.Atoi(port)
		if e != nil || n < 1 || n > 65535 {
			a.systemReplyError(q, invalidSystem("Некорректный порт."))
			return
		}
		r.Port = n
		r.Protocol = "tcp"
		if f.Get("proto") == "udp" {
			r.Protocol = "udp"
		}
		operation := optional(f.Get("operation"), "open")
		if operation != "open" && operation != "close" {
			a.systemReplyError(q, invalidSystem("Неизвестная операция."))
			return
		}
		r.Enabled = operation == "open"
	case "/service-restart":
		r.Target = f.Get("target")
		if r.Target != "panel" && r.Target != "modules" {
			a.systemReplyError(q, invalidSystem("Неизвестная цель перезапуска."))
			return
		}
	case "/panel-path":
		r.OldPath = a.cfg.Prefix
		newPath, e := normalizedPanelPath(r.OldPath, f.Get("path"))
		if e != nil {
			a.systemReplyError(q, e)
			return
		}
		r.NewPath = newPath
	}
	receipt, e := a.cfg.System.ApplySystem(q.HTTP.Context(), r, func(input SystemState) (SystemState, error) {
		s := cloneSystem(input)
		next, e := systemTransition(s, r, f.Get("allow"), f.Get("deny"))
		if e != nil {
			return input, e
		}
		return next, nil
	})
	if e != nil {
		a.systemReplyError(q, e)
		return
	}
	// Real service/path work may have been accepted as a durable background job,
	// but policy changes must be applied and confirmed before HTTP success.
	if q.Path == "/service-restart" || q.Path == "/panel-path" {
		if !receipt.Scheduled {
			a.systemReplyError(q, &systemActionError{503, "Не удалось запланировать перезапуск."})
			return
		}
	} else if !receipt.Applied {
		a.systemReplyError(q, &systemActionError{503, "Не удалось применить изменения."})
		return
	}
	response := store.Document{"ok": true}
	switch q.Path {
	case "/unbound-toggle":
		message := "DoT-резолвер выключен: системный резолвер."
		if r.Enabled {
			message = "DoT-резолвер включён: Xray резолвит через 127.0.0.1."
		}
		response["message"] = message
	case "/adblock-save":
		message := "Антиреклама выключена."
		if r.Enabled {
			if receipt.Domains < 0 || receipt.Domains > securitypolicy.MaxDomains+securitypolicy.MaxCustom {
				a.systemReplyError(q, &systemActionError{503, "Некорректный результат обновления списков."})
				return
			}
			message = "Антиреклама включена."
			response["domains"] = receipt.Domains
		}
		response["message"] = message
	case "/adblock-update":
		if receipt.Domains < 0 || receipt.Domains > securitypolicy.MaxDomains+securitypolicy.MaxCustom {
			a.systemReplyError(q, &systemActionError{503, "Некорректный результат обновления списков."})
			return
		}
		response["message"] = fmt.Sprintf("Блоклист обновлён: %d доменов.", receipt.Domains)
	case "/firewall-port":
		action := "закрыт"
		if r.Enabled {
			action = "открыт"
		}
		response["message"] = fmt.Sprintf("Порт %d/%s %s.", r.Port, r.Protocol, action)
	case "/panel-path":
		newURL := "https://" + a.cfg.Domain + r.NewPath + "/login"
		if q.HTTP.Header.Get("X-Onyx-Async") != "1" {
			httpcore.Redirect(q.Writer, newURL)
			a.confirmSystemFlush(q, receipt)
			return
		}
		response["message"] = "Адрес панели изменён. Службы перезапускаются."
		response["newPath"] = r.NewPath
		response["newUrl"] = newURL
	}
	a.writeJSON(q, 200, response)
	if receipt.Scheduled {
		a.confirmSystemFlush(q, receipt)
	}
}
func (a *App) systemReplyError(q *httpcore.Request, e error) {
	status, msg := 503, "Операция не выполнена. Проверьте службы панели."
	var se *systemActionError
	if errors.As(e, &se) {
		status, msg = se.status, se.message
	}
	if q.Path == "/panel-path" && q.HTTP.Header.Get("X-Onyx-Async") != "1" {
		a.html(q, status, html.EscapeString(msg))
		return
	}
	if q.Path == "/firewall-port" {
		a.writeJSON(q, status, store.Document{"message": msg})
		return
	}
	a.replyError(q, status, msg)
}
func systemTransition(s SystemState, r SystemRequest, allow, deny string) (SystemState, error) {
	switch r.Kind {
	case "unbound-toggle":
		if !r.Enabled && s.Adblock.Enabled {
			return s, invalidSystem("Сначала выключите антирекламу — она работает через этот резолвер.")
		}
		s.Unbound = r.Enabled
	case "adblock-save":
		state := securitypolicy.NormalizeAdblock(s.Adblock)
		state.Allow = securitypolicy.ParseCustom(allow)
		state.Deny = securitypolicy.ParseCustom(deny)
		state.Enabled = r.Enabled
		state.Error = ""
		s.Adblock = securitypolicy.NormalizeAdblock(state)
		if r.Enabled {
			s.Unbound = true
		}
	case "adblock-update":
		if !s.Adblock.Enabled {
			return s, invalidSystem("Антиреклама выключена.")
		}
		// Runtime adapter fetches the real list, renders with gateway addresses,
		// validates Unbound, and writes confirmed domain count/timestamp on commit.
		s.Adblock = securitypolicy.NormalizeAdblock(s.Adblock)
	case "firewall-port":
		managed, e := securitypolicy.NormalizeFirewall(s.ManagedFirewall)
		if e != nil {
			return s, e
		}
		existing, e := securitypolicy.NormalizeFirewall(s.ExistingFirewall)
		if e != nil {
			return s, e
		}
		verified, e := securitypolicy.NormalizeFirewall(s.VerifiedManualFirewall)
		if e != nil {
			return s, e
		}
		manual, e := securitypolicy.NormalizeFirewall(securitypolicy.FirewallState{Rules: s.ManualPorts})
		if e != nil {
			return s, e
		}
		spec := fmt.Sprintf("%d/%s", r.Port, r.Protocol)
		if r.Enabled {
			if hasRule(managed.Rules, spec) || hasRule(manual.Rules, spec) {
				return s, invalidSystem("Порт уже открыт панелью.")
			}
			// Never claim a pre-existing administrator-owned rule as manual Onyx
			// ownership merely because the user requested the same port.
			if hasRule(existing.Rules, spec) {
				return s, invalidSystem("Порт уже открыт существующим правилом firewall.")
			}
			s.ManualPorts = append(manual.Rules, spec)
		} else {
			if !hasRule(manual.Rules, spec) {
				return s, invalidSystem("Порт не найден среди открытых вручную.")
			}
			if hasRule(managed.Rules, spec) || !hasRule(existing.Rules, spec) || !hasRule(verified.Rules, spec) {
				return s, invalidSystem("Нельзя безопасно подтвердить принадлежность правила панели.")
			}
			next := []string{}
			for _, p := range manual.Rules {
				if p != spec {
					next = append(next, p)
				}
			}
			s.ManualPorts = next
		}
		m, e := securitypolicy.NormalizeFirewall(securitypolicy.FirewallState{Rules: s.ManualPorts})
		if e != nil {
			return s, e
		}
		s.ManualPorts = m.Rules
	case "service-restart":
		if r.Target != "panel" && r.Target != "modules" {
			return s, invalidSystem("Неизвестная цель перезапуска.")
		}
	case "panel-path":
		if s.Prefix != r.OldPath {
			return s, invalidSystem("Текущий адрес панели уже изменился. Обновите страницу.")
		}
		p, e := normalizedPanelPath(s.Prefix, r.NewPath)
		if e != nil {
			return s, e
		}
		s.Prefix = p
	default:
		return s, invalidSystem("Неизвестная операция.")
	}
	return s, nil
}

func (a *App) confirmSystemFlush(q *httpcore.Request, receipt SystemReceipt) {
	controller, ok := a.cfg.System.(interface {
		ConfirmSystemResponse(context.Context, string) error
	})
	if !ok || receipt.JobID == "" {
		return
	}
	if e := http.NewResponseController(q.Writer).Flush(); e != nil {
		return
	}
	// No process launch here: the supervised timer observes only durable flushed receipts.
	_ = controller.ConfirmSystemResponse(q.HTTP.Context(), receipt.JobID)
}
