package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/openflux"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type OpenFluxState struct {
	Main     store.Document
	Profiles []store.Document
}

// OpenFluxController owns the lock, actual runtime apply, and atomic state
// commit/rollback for profiles. Callbacks must not expose raw credentials.
type OpenFluxController interface {
	ReadOpenFlux(context.Context) (OpenFluxState, error)
	ApplyOpenFlux(context.Context, func(OpenFluxState) (OpenFluxState, error)) error
}

// Provider adapter owns all live fetches, account credential storage and
// document creation. It must restrict redirects to public provider hosts,
// protect credentials at rest, and execute only the named operation.
type OpenFluxProviderRequest struct {
	Operation, Provider, URL, Name, Email, Password, Code, Token, Captcha, CaptchaToken string
}
type OpenFluxProviderResult struct {
	Status, URL, Email, CaptchaToken string
	Connected, NeedCaptcha           bool
	CaptchaImage                     []byte
}
type OpenFluxProvider interface {
	OpenFluxOperation(context.Context, OpenFluxProviderRequest) (OpenFluxProviderResult, error)
}
type fluxError struct {
	status  int
	message string
}

func (e *fluxError) Error() string     { return e.message }
func fluxInvalid(message string) error { return &fluxError{400, message} }
func fluxUnavailable() error {
	return &fluxError{503, "Служба OpenFlux в этой сборке не активирована."}
}
func (a *App) registerOpenFluxActions() error {
	for _, r := range []struct {
		method, path string
		limit        int64
		handler      httpcore.Handler
	}{
		{"POST", "/openflux", 8192, a.openFluxMutation},
		{"POST", "/openflux-profile", 16384, a.openFluxMutation},
		{"POST", "/openflux-document", 32768, a.openFluxDocument},
		{"POST", "/openflux-mailru-disconnect", 8192, a.openFluxDisconnect},
		{"GET", "/openflux-mailru-status", 0, a.openFluxMailruStatus},
		{"GET", "/openflux-qr", 0, a.openFluxQR},
	} {
		if e := a.router.Add(r.method, r.path, httpcore.AdminOnly, r.limit, r.handler); e != nil {
			return e
		}
	}
	return nil
}
func cloneFlux(s OpenFluxState) (OpenFluxState, error) {
	b, e := json.Marshal(s)
	if e != nil {
		return OpenFluxState{}, e
	}
	var out OpenFluxState
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.UseNumber()
	e = d.Decode(&out)
	return out, e
}
func fluxProfiles(s OpenFluxState) []store.Document {
	all := []store.Document{}
	if openflux.Configured(s.Main) {
		all = append(all, s.Main)
	}
	return append(all, s.Profiles...)
}
func fluxFind(s OpenFluxState, id string) (int, store.Document) {
	if id == "main" && openflux.Configured(s.Main) {
		return -1, s.Main
	}
	if id != "main" {
		for i, p := range s.Profiles {
			if store.String(p["id"]) == id && openflux.Configured(p) {
				return i, p
			}
		}
	}
	return -2, nil
}
func (a *App) fluxProvider(ctx context.Context, p OpenFluxProviderRequest) (OpenFluxProviderResult, error) {
	if a.cfg.OpenFluxProvider == nil {
		return OpenFluxProviderResult{}, fluxUnavailable()
	}
	result, e := a.cfg.OpenFluxProvider.OpenFluxOperation(ctx, p)
	// Adapter errors can contain tokens/URLs. Never expose them to the client.
	if e != nil {
		return OpenFluxProviderResult{}, &fluxError{502, "Не удалось выполнить операцию у провайдера."}
	}
	return result, nil
}
func (a *App) fluxCheck(ctx context.Context, d store.Document, fallback bool) error {
	transport, value := openflux.Transport(d), store.String(d["url"])
	if fallback {
		transport = store.String(d["fallback_transport"])
		value = store.String(d["fallback_url"])
	}
	result, e := a.fluxProvider(ctx, OpenFluxProviderRequest{Operation: "check-document", Provider: transport, URL: value})
	if e != nil {
		return e
	}
	// Match original semantics: a confirmed 404/410 rejects. A real network
	// check that is inconclusive (unknown) may allow save; no adapter never does.
	switch result.Status {
	case "ok", "unknown":
		return nil
	case "dead":
		return fluxInvalid("Документ не отвечает как публичный. Проверьте ссылку.")
	default:
		return &fluxError{502, "Провайдер не вернул результат проверки."}
	}
}
func fluxMessage(e error) string {
	// All pure openflux errors are constant strings and may be translated safely.
	switch e.Error() {
	case "invalid OpenFlux transport":
		return "Неизвестный транспорт OpenFlux."
	case "invalid document URL", "invalid public HTTPS document URL", "invalid provider document URL":
		return "Некорректная публичная HTTPS-ссылка на документ."
	case "invalid profile name":
		return "Имя профиля: от 1 до 80 символов."
	case "invalid platform":
		return "Выберите iOS или Android."
	case "invalid expiry date":
		return "Некорректная дата окончания."
	case "too many profiles":
		return "Достигнут лимит профилей OpenFlux."
	case "document already in use":
		return "Этот документ уже используется другим профилем OpenFlux."
	case "profile unconfigured":
		return "Сначала сохраните ссылку на документ."
	case "fallback must use another provider and document":
		return "Резервный транспорт и документ должны отличаться от основного."
	default:
		return "Некорректные данные OpenFlux."
	}
}
func (a *App) openFluxMutation(q *httpcore.Request) {
	if a.cfg.OpenFlux == nil {
		a.fluxReplyError(q, fluxUnavailable())
		return
	}
	e := a.cfg.OpenFlux.ApplyOpenFlux(q.HTTP.Context(), func(input OpenFluxState) (OpenFluxState, error) {
		s, e := cloneFlux(input)
		if e != nil {
			return input, e
		}
		e = a.fluxTransition(q, &s)
		if e != nil {
			return input, e
		}
		return s, nil
	})
	if e != nil {
		a.fluxReplyError(q, e)
		return
	}
	// Legacy main settings route always redirects, profile forms can be async.
	if q.Path == "/openflux" {
		httpcore.Redirect(q.Writer, a.cfg.Prefix+"/settings")
		return
	}
	if q.HTTP.Header.Get("X-Onyx-Async") != "1" {
		httpcore.Redirect(q.Writer, a.cfg.Prefix+"/users")
		return
	}
	a.writeJSON(q, 200, store.Document{"ok": true})
}
func (a *App) fluxReplyError(q *httpcore.Request, e error) {
	status, msg := 503, "Не удалось применить конфигурацию OpenFlux."
	var n *fluxError
	if errors.As(e, &n) {
		status, msg = n.status, n.message
	}
	if q.Path == "/openflux" || q.Path == "/openflux-profile" && q.HTTP.Header.Get("X-Onyx-Async") != "1" {
		a.html(q, status, "Ошибка OpenFlux: "+html.EscapeString(msg))
		return
	}
	a.replyError(q, status, msg)
}
func (a *App) fluxTransition(q *httpcore.Request, s *OpenFluxState) error {
	f := q.Form
	op := f.Get("operation")
	now := a.now()
	ctx := q.HTTP.Context()
	if q.Path == "/openflux" {
		var next store.Document
		var e error
		switch op {
		case "save":
			// The original main form only accepts Yandex; extra profiles select a
			// transport explicitly.
			next, e = openflux.MainConfig(s.Main, f.Get("url"), "yandex", f.Get("ios_compatible") == "1", now)
			if e == nil {
				if openflux.UsedURL(fluxProfiles(*s), "main", store.String(next["url"])) {
					return fluxInvalid("Этот документ уже используется другим профилем OpenFlux.")
				}
				if e = a.fluxCheck(ctx, next, false); e != nil {
					return e
				}
			}
		case "enable", "disable":
			next, e = openflux.SetEnabled(s.Main, op == "enable", now)
		case "rotate":
			next, e = openflux.Rotate(s.Main, now)
		default:
			return fluxInvalid("Неизвестная операция OpenFlux.")
		}
		if e != nil {
			return fluxInvalid(fluxMessage(e))
		}
		s.Main = next
		return nil
	}
	if op == "create" {
		d, e := openflux.CreateProfile(fluxProfiles(*s), "", f.Get("name"), f.Get("url"), f.Get("platform"), f.Get("transport"), f.Get("expires"), now)
		if e != nil {
			return fluxInvalid(fluxMessage(e))
		}
		if e = a.fluxCheck(ctx, d, false); e != nil {
			return e
		}
		s.Profiles = append(s.Profiles, d)
		return nil
	}
	switch op {
	case "enable", "disable", "rotate", "delete", "set-fallback", "clear-fallback":
	default:
		return fluxInvalid("Неизвестная операция OpenFlux.")
	}
	id := f.Get("id")
	if !openflux.ProfileID(id) {
		return fluxInvalid("Профиль OpenFlux не найден.")
	}
	i, d := fluxFind(*s, id)
	if d == nil {
		return fluxInvalid("Профиль OpenFlux не найден.")
	}
	var next store.Document
	var e error
	switch op {
	case "enable", "disable":
		next, e = openflux.SetEnabled(d, op == "enable", now)
	case "rotate":
		next, e = openflux.Rotate(d, now)
	case "delete":
		if i == -1 {
			s.Main = store.Document{}
		} else {
			s.Profiles = append(s.Profiles[:i], s.Profiles[i+1:]...)
		}
		return nil
	case "set-fallback":
		next, e = openflux.SetFallback(d, fluxProfiles(*s), f.Get("fallback_url"), f.Get("fallback_transport"), now)
		if e == nil {
			if e = a.fluxCheck(ctx, next, true); e != nil {
				return e
			}
		}
	case "clear-fallback":
		next = d
		if store.String(d["fallback_url"]) != "" {
			next = openflux.ClearFallback(d, now)
		}
	}
	if e != nil {
		return fluxInvalid(fluxMessage(e))
	}
	if i == -1 {
		s.Main = next
	} else {
		s.Profiles[i] = next
	}
	return nil
}
func (a *App) openFluxQR(q *httpcore.Request) {
	id := q.HTTP.URL.Query().Get("id")
	if !openflux.ProfileID(id) {
		a.html(q, 404, "Not found")
		return
	}
	var record store.Document
	if a.cfg.OpenFlux != nil {
		s, e := a.cfg.OpenFlux.ReadOpenFlux(q.HTTP.Context())
		if e != nil {
			a.fluxReplyError(q, e)
			return
		}
		_, record = fluxFind(s, id)
	} else if a.cfg.Root != "" {
		// Read-only QR needs no deployment or provider. Resolve only the validated ID
		// under the explicitly configured root, not an arbitrary production path.
		d, e := openflux.Load(a.cfg.Root, id)
		if e != nil {
			a.fluxReplyError(q, e)
			return
		}
		if openflux.Configured(d) && (id == "main" || store.String(d["id"]) == id) {
			record = d
		}
	} else {
		a.fluxReplyError(q, fluxUnavailable())
		return
	}
	if record == nil {
		a.html(q, 404, "Not found")
		return
	}
	value, e := openflux.ValidateURL(store.String(record["url"]), openflux.Transport(record))
	if e != nil {
		a.replyError(q, 503, "Ссылка недоступна.")
		return
	}
	a.sendQR(q, value)
}
func (a *App) openFluxMailruStatus(q *httpcore.Request) {
	r, e := a.fluxProvider(q.HTTP.Context(), OpenFluxProviderRequest{Operation: "mailru-status", Provider: "mailru"})
	if e != nil {
		a.fluxReplyError(q, e)
		return
	}
	var email any
	if r.Connected {
		email = r.Email
	}
	a.writeJSON(q, 200, store.Document{"connected": r.Connected, "email": email})
}
func (a *App) openFluxDisconnect(q *httpcore.Request) {
	_, e := a.fluxProvider(q.HTTP.Context(), OpenFluxProviderRequest{Operation: "mailru-disconnect", Provider: "mailru"})
	if e != nil {
		a.fluxReplyError(q, e)
		return
	}
	a.writeJSON(q, 200, store.Document{"ok": true, "connected": false, "email": nil})
}
func (a *App) openFluxDocument(q *httpcore.Request) {
	if q.HTTP.Header.Get("X-Onyx-Async") != "1" {
		httpcore.Redirect(q.Writer, a.cfg.Prefix+"/users")
		return
	}
	f := q.Form
	provider, e := openflux.CleanTransport(f.Get("provider"))
	if e != nil {
		a.fluxReplyError(q, fluxInvalid(fluxMessage(e)))
		return
	}
	request := OpenFluxProviderRequest{Provider: provider, Operation: "create-document", Name: optional(f.Get("name"), "OpenFlux")}
	if provider == "mailru" {
		request.Email = strings.TrimSpace(f.Get("mailru_email"))
		request.Password = f.Get("mailru_password")
		request.Code = strings.TrimSpace(f.Get("mailru_code"))
		request.Captcha = f.Get("mailru_captcha")
		request.CaptchaToken = f.Get("mailru_captcha_token")
		if f.Get("action") == "connect" {
			request.Operation = "mailru-connect"
		}
	} else {
		request.Token = strings.TrimSpace(f.Get("token"))
	}
	if request.Operation == "create-document" {
		if _, e = openflux.CleanName(request.Name); e != nil {
			a.fluxReplyError(q, fluxInvalid(fluxMessage(e)))
			return
		}
	}
	r, e := a.fluxProvider(q.HTTP.Context(), request)
	if e != nil {
		a.fluxReplyError(q, e)
		return
	}
	if r.NeedCaptcha {
		// Only surface a real challenge supplied by the adapter. Do not solve it,
		// guess credentials or create a synthetic challenge.
		image := r.CaptchaImage
		if len(image) < 3 || len(image) > 512*1024 || image[0] != 0xff || image[1] != 0xd8 || image[2] != 0xff || r.CaptchaToken == "" || len(r.CaptchaToken) > 4096 {
			a.fluxReplyError(q, &fluxError{502, "Провайдер вернул некорректный запрос проверки."})
			return
		}
		a.writeJSON(q, 400, store.Document{"ok": false, "need_captcha": true, "captcha_token": r.CaptchaToken, "captcha_image": "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(image), "message": "Требуется проверка CAPTCHA."})
		return
	}
	if request.Operation == "mailru-connect" {
		if !r.Connected {
			a.fluxReplyError(q, &fluxError{502, "Не удалось подключить аккаунт."})
			return
		}
		a.writeJSON(q, 200, store.Document{"ok": true, "connected": true, "email": r.Email})
		return
	}
	value, e := openflux.ValidateURL(r.URL, provider)
	if e != nil {
		a.fluxReplyError(q, &fluxError{502, "Провайдер не вернул корректную ссылку."})
		return
	}
	a.writeJSON(q, 200, store.Document{"ok": true, "url": value})
}
