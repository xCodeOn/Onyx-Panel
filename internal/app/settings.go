package app

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/auth"
	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/settings"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func formMap(q *httpcore.Request) settings.Form {
	f := settings.Form{}
	for k, v := range q.Form {
		if len(v) > 0 && k != "csrf" {
			f[k] = v[len(v)-1]
		}
	}
	return f
}
func (a *App) settingsResult(q *httpcore.Request, r settings.Result, e error) {
	if e != nil {
		var h *settings.HTTPError
		if errors.As(e, &h) {
			if h.HTML != "" {
				a.html(q, h.Status, h.HTML)
			} else {
				a.writeJSON(q, h.Status, h.Body)
			}
			return
		}
		a.replyError(q, 503, "Не удалось сохранить настройки.")
		return
	}
	if r.Redirect != "" {
		httpcore.Redirect(q.Writer, a.cfg.Prefix+r.Redirect)
		return
	}
	a.writeJSON(q, 200, r.Body)
}
func (a *App) pureSettings(q *httpcore.Request) {
	var result settings.Result
	e := store.UpdateObject(a.state.Data, func(d store.Document) error {
		var err error
		result, err = settings.ApplyWith(d, q.Path, formMap(q), settings.Options{Now: a.now()})
		return err
	})
	a.settingsResult(q, result, e)
}
func (a *App) customPreset(q *httpcore.Request) {
	path := filepath.Join(a.state.StateDir, "custom-presets.json")
	var r settings.Result
	e := store.WithLock(path+".lock", func() error {
		var collection []map[string]any
		if err := store.ReadJSON(path, &collection); err != nil && !os.IsNotExist(err) {
			return err
		}
		next, result, err := settings.CustomPresetWith(collection, formMap(q), settings.Options{Now: a.now()})
		if err != nil {
			return err
		}
		r = result
		return store.AtomicJSON(path, next)
	})
	a.settingsResult(q, r, e)
}
func (a *App) notifications(q *httpcore.Request) {
	path := filepath.Join(filepath.Dir(a.state.StateDir), "onyx-panel-update", "notifications.json")
	if q.HTTP.Method == http.MethodGet {
		d, e := store.ReadOrEmpty(path)
		if e != nil {
			a.settingsResult(q, settings.Result{}, e)
			return
		}
		_, r, e := settings.Notifications(d, q.Path)
		a.settingsResult(q, r, e)
		return
	}
	// No pseudo notifications; update state persists to the existing notification schema.
	if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		a.replyError(q, 503, "Уведомления недоступны.")
		return
	}
	var r settings.Result
	e := store.WithLock(path+".lock", func() error {
		d, e := store.ReadOrEmpty(path)
		if e != nil {
			return e
		}
		next, result, e := settings.Notifications(d, q.Path)
		if e != nil {
			return e
		}
		r = result
		return store.AtomicJSON(path, next)
	})
	a.settingsResult(q, r, e)
}
func (a *App) telegramSave(q *httpcore.Request) {
	plan, e := settings.PlanTelegram(formMap(q))
	if e != nil {
		a.settingsResult(q, settings.Result{}, e)
		return
	}
	verified := false
	if plan.RequiredEffect != "" {
		if a.cfg.Telegram == nil {
			a.replyError(q, 503, "Подключение к Telegram в этой сборке не активировано.")
			return
		}
		switch plan.RequiredEffect {
		case "telegram_get_me":
			_, e = a.cfg.Telegram.GetMe(q.HTTP.Context(), plan.Token)
		case "telegram_send_test":
			e = a.cfg.Telegram.SendMessage(q.HTTP.Context(), plan.Token, plan.Chat, settings.TelegramTestText)
		default:
			e = errors.New("unknown telegram effect")
		}
		if e != nil {
			a.replyError(q, 400, "Не удалось проверить Telegram.")
			return
		}
		verified = true
	}
	var result settings.Result
	e = store.UpdateObject(a.state.Data, func(d store.Document) error {
		var err error
		result, err = settings.CommitTelegramWith(d, plan, verified, a.now())
		return err
	})
	a.settingsResult(q, result, e)
}
func (a *App) panelPassword(q *httpcore.Request) {
	var valid bool
	e := store.UpdateObject(a.state.Data, func(d store.Document) error {
		if err := auth.ChangeAdminPassword(d, q.Form.Get("a"), a.now()); err != nil {
			return err
		}
		// Invalidate sessions before committing the password. On disk failure
		// existing password survives, but old sessions remain invalidated.
		if err := a.sessions.Rotate(a.state.SessionKey); err != nil {
			return err
		}
		valid = true
		return nil
	})
	if e != nil || !valid {
		a.replyError(q, 400, "Не удалось изменить пароль администратора.")
		return
	}
	http.SetCookie(q.Writer, auth.Cookie(a.cfg.Prefix, "", 0, auth.SecureRequest(q.HTTP, a.cfg.TrustedLoopbackProxy)))
	if q.HTTP.Header.Get("X-Onyx-Async") == "1" {
		a.writeJSON(q, 200, store.Document{"ok": true, "message": "Пароль изменён. Все сессии завершены — открываем страницу входа."})
	} else {
		httpcore.Redirect(q.Writer, a.cfg.Prefix+"/login")
	}
}
func (a *App) panelLogin(q *httpcore.Request) {
	user := strings.TrimSpace(q.Form.Get("user"))
	e := store.UpdateObject(a.state.Data, func(d store.Document) error { return auth.ChangeAdminLogin(d, user, a.now()) })
	if e != nil {
		a.replyError(q, 400, "Не удалось изменить логин.")
		return
	}
	if q.HTTP.Header.Get("X-Onyx-Async") == "1" {
		a.writeJSON(q, 200, store.Document{"ok": true, "message": "Логин изменён. Используйте его при следующем входе.", "login": user})
	} else {
		httpcore.Redirect(q.Writer, a.cfg.Prefix+"/settings")
	}
}
