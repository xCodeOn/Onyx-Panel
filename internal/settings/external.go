package settings

import (
	"errors"
	"strings"
	"time"
)

// ValidCustomPresets filters damaged/built-in entries the same way the legacy
// custom-presets.json reader does. Existing entries are copied.
func ValidCustomPresets(items []Document) []Document {
	out := []Document{}
	for _, p := range items {
		id, idok := p["id"].(string)
		_, nameok := p["name"].(string)
		_, descok := p["description"].(string)
		_, htmlok := p["html"].(string)
		if idok && strings.HasPrefix(id, "custom-") && nameok && descok && htmlok {
			out = append(out, cloneDoc(p))
		}
	}
	return out
}
func ValidateHTML(source string) error {
	if strings.TrimSpace(source) == "" {
		return errors.New("HTML не может быть пустым")
	}
	if len(source) > 1024*1024 {
		return errors.New("HTML превышает лимит 1 МБ")
	}
	return nil
}
func CustomPreset(items []Document, f Form) ([]Document, Result, error) {
	return CustomPresetWith(items, f, Options{})
}
func CustomPresetWith(items []Document, f Form, options Options) ([]Document, Result, error) {
	o := opts(options)
	out := ValidCustomPresets(items)
	badPreset := func(m string) ([]Document, Result, error) {
		return nil, Result{}, htmlError("Ошибка сохранения заглушки: " + m)
	}
	op := f["operation"]
	id := f["preset"]
	index := -1
	switch op {
	case "create":
	case "delete", "save":
		if !strings.HasPrefix(id, "custom-") {
			if op == "delete" {
				return badPreset("Встроенный пресет удалить нельзя.")
			}
			return badPreset("Встроенную заглушку изменить нельзя — создайте свою.")
		}
		for i, v := range out {
			if v["id"] == id {
				index = i
				break
			}
		}
		if index < 0 {
			return badPreset("Заглушка не найдена.")
		}
		if op == "delete" {
			retained := []Document{}
			for _, v := range out {
				if v["id"] != id {
					retained = append(retained, v)
				}
			}
			return retained, Result{Redirect: "/settings"}, nil
		}
	default:
		return badPreset("Неизвестная операция.")
	}
	name := strings.TrimSpace(f["name"])
	desc := strings.TrimSpace(f["description"])
	if desc == "" {
		desc = "Пользовательская заглушка"
	}
	if len([]rune(name)) < 1 || len([]rune(name)) > 80 {
		return badPreset("Название должно содержать от 1 до 80 символов.")
	}
	if len([]rune(desc)) > 180 {
		return badPreset("Описание не должно превышать 180 символов.")
	}
	if op == "create" && len(out) >= 20 {
		return badPreset("Можно сохранить не более 20 своих заглушек.")
	}
	if e := ValidateHTML(f["html"]); e != nil {
		return badPreset(e.Error())
	}
	if op == "create" {
		id, e := o.Hex(8)
		if e != nil {
			return nil, Result{}, e
		}
		out = append(out, Document{"id": "custom-" + id, "name": name, "description": desc, "html": f["html"], "custom": true})
	} else {
		out[index]["name"] = name
		out[index]["description"] = desc
		out[index]["html"] = f["html"]
	}
	return out, Result{Redirect: "/settings"}, nil
}

func noteItems(doc Document) []Document {
	out := []Document{}
	for _, v := range array(doc["items"]) {
		if n, ok := v.(map[string]any); ok && n != nil && n["kind"] != "node" {
			out = append(out, cloneDoc(n))
		}
	}
	return out
}

// Notifications operates on notifications.json, not data.json. GET is
// unchanged. read/clear discard hidden legacy node notifications and retain
// only the newest 50, exactly as the old writer did.
func Notifications(doc Document, action string) (Document, Result, error) {
	items := noteItems(doc)
	switch strings.TrimPrefix(action, "/") {
	case "notifications", "get":
		unread := 0
		for _, n := range items {
			if !truth(n["read"]) {
				unread++
			}
		}
		return cloneDoc(doc), Result{Body: Document{"ok": true, "items": items, "unread": unread}}, nil
	case "notifications-read", "read":
		for _, v := range items {
			v["read"] = true
		}
		if len(items) > 50 {
			items = items[len(items)-50:]
		}
		return Document{"items": items}, success("", nil), nil
	case "notifications-clear", "clear":
		return Document{"items": []Document{}}, success("", nil), nil
	default:
		return nil, Result{}, errors.New("unsupported notifications action")
	}
}

var telegramEvents = []string{"expiry", "logins", "cascades", "backups", "openflux", "alerts", "limits", "censorship", "scanners"}

const TelegramTestText = "✅ Onyx Panel: тест уведомлений. Канал работает."

type TelegramPlan struct {
	Config                                       Document
	Token, Chat, Action, RequiredEffect, Message string
}

func PlanTelegram(f Form) (TelegramPlan, error) {
	token := strings.TrimSpace(f["token"])
	chat := strings.TrimSpace(f["chat"])
	action := get(f, "action", "save")
	events := Document{}
	for _, k := range telegramEvents {
		events[k] = f["event_"+k] == "1"
	}
	from, e := intForm(get(f, "quiet_from", "23"))
	to, e2 := intForm(get(f, "quiet_to", "7"))
	if e != nil || e2 != nil {
		from, to = 0, 0
	}
	cfg := Document{"token": token, "chat": chat, "events": events, "quiet": Document{"enabled": f["quiet_enabled"] == "1", "from": clamp(from, 0, 23), "to": clamp(to, 0, 23)}}
	plan := TelegramPlan{Config: cfg, Token: token, Chat: chat, Action: action}
	if token == "" {
		plan.Message = "Уведомления выключены: токен не задан."
	} else if action == "test" {
		if chat == "" {
			return TelegramPlan{}, bad("Укажите Chat ID — некуда отправлять проверку.", true)
		}
		plan.RequiredEffect = "telegram_send_test"
		plan.Message = "Тестовое сообщение отправлено в Telegram."
	} else {
		plan.RequiredEffect = "telegram_get_me"
		plan.Message = "Настройки уведомлений сохранены."
	}
	return plan, nil
}

// CommitTelegram requires caller to perform/verify the exact effect described by
// PlanTelegram before saving. For a disabled token no external effect is needed.
// Never allow externalVerified to be supplied by an HTTP form.
func CommitTelegram(state Document, plan TelegramPlan, externalVerified bool) (Result, error) {
	return CommitTelegramWith(state, plan, externalVerified, time.Now())
}
func CommitTelegramWith(state Document, plan TelegramPlan, externalVerified bool, now time.Time) (Result, error) {
	if state == nil || plan.Config == nil {
		return Result{}, errors.New("invalid Telegram plan")
	}
	if plan.RequiredEffect != "" && !externalVerified {
		return Result{}, errors.New("telegram runtime effect not confirmed")
	}
	state["telegram"] = cloneDoc(plan.Config)
	var audit *Audit
	if plan.Action != "test" {
		audit = &Audit{"telegram-save", "", plan.Message}
		AppendAudit(state, *audit, now)
	}
	return success(plan.Message, audit), nil
}
