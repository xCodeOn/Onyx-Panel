package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/landing"
	"github.com/xCodeOn/Onyx-Panel/next/internal/settings"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/ui"
)

// Legacy form accepts up to 3 encoded bytes per input byte plus CSRF and keys.
const landingFormLimit int64 = landing.MaxHTMLBytes*3 + 8192

func presetDocument(p landing.Preset) store.Document {
	return store.Document{"id": p.ID, "name": p.Name, "description": p.Description, "html": p.HTML}
}
func (a *App) landingPresets() []store.Document {
	out := []store.Document{presetDocument(landing.StandardPreset())}
	var custom []any
	if store.ReadJSON(filepath.Join(a.state.StateDir, "custom-presets.json"), &custom) == nil {
		out = append(out, settings.ValidCustomPresets(maps(custom))...)
	}
	return out
}
func (a *App) landingPreset(id string) (landing.Preset, error) {
	// Built-in preset never depends on the state file or user-submitted HTML.
	if id == "standard" {
		return landing.StandardPreset(), nil
	}
	if !strings.HasPrefix(id, "custom-") {
		return landing.Preset{}, errors.New("Пресет не найден")
	}
	for _, p := range a.landingPresets() {
		if store.String(p["id"]) == id {
			return landing.Preset{ID: id, Name: store.String(p["name"]), Description: store.String(p["description"]), HTML: store.String(p["html"])}, nil
		}
	}
	return landing.Preset{}, errors.New("Пресет не найден")
}
func (a *App) landingDraft(q *httpcore.Request) {
	if q.Path == "/discard-draft" {
		if a.cfg.Landing == nil || a.cfg.Landing.ClearDraft() != nil {
			a.writeJSON(q, 503, store.Document{"message": "Не удалось обработать черновик. Проверьте службы через SSH."})
			return
		}
		httpcore.Redirect(q.Writer, a.cfg.Prefix+"/settings")
		return
	}
	source := q.Form.Get("html")
	if q.Path == "/draft-preset" {
		p, e := a.landingPreset(q.Form.Get("preset"))
		if e != nil {
			a.writeJSON(q, 400, store.Document{"message": e.Error()})
			return
		}
		source = p.HTML
	}
	if e := landing.ValidateHTML(source); e != nil {
		a.writeJSON(q, 400, store.Document{"message": e.Error()})
		return
	}
	if q.Path == "/preview-html" {
		preview, e := landing.PreviewDocument(source)
		if e != nil {
			a.writeJSON(q, 400, store.Document{"message": e.Error()})
			return
		}
		// Never run source text through interface translation or admin HTML rendering.
		// Existing UI sets this as srcdoc of sandbox="allow-scripts" iframe.
		httpcore.WriteJSON(q.Writer, q.HTTP, 200, store.Document{"document": preview})
		return
	}
	if a.cfg.Landing == nil || a.cfg.Landing.SaveDraft(source) != nil {
		a.writeJSON(q, 503, store.Document{"message": "Не удалось обработать черновик. Проверьте службы через SSH."})
		return
	}
	httpcore.Redirect(q.Writer, a.cfg.Prefix+"/settings")
}

// Audit is best-effort after the verified publish, like legacy. A failed
// audit write must not imply that a committed public page was rolled back.
func (a *App) landingAudit(action, target, details string) {
	if e := store.UpdateObject(a.state.Data, func(d store.Document) error {
		settings.AppendAudit(d, settings.Audit{Action: action, Target: target, Details: details}, a.now())
		return nil
	}); e != nil {
		log.Print("landing audit persistence failed")
	}
}
func (a *App) landingPublish(q *httpcore.Request) {
	source := q.Form.Get("html")
	if e := landing.ValidateHTML(source); e != nil {
		a.html(q, 400, "Ошибка сохранения HTML: "+ui.Escape(e.Error()))
		return
	}
	if a.cfg.Landing == nil {
		a.html(q, 503, "Не удалось опубликовать HTML. Предыдущая страница сохранена; проверьте службы через SSH.")
		return
	}
	if _, e := a.cfg.Landing.PublishHTML(q.HTTP.Context(), source); e != nil {
		msg := "Не удалось опубликовать HTML. Предыдущая страница сохранена; проверьте службы через SSH."
		if strings.Contains(e.Error(), "rollback requires recovery") {
			msg = "Не удалось опубликовать HTML. Восстановление предыдущей страницы не подтверждено; проверьте службы через SSH."
		}
		a.html(q, 503, msg)
		return
	}
	a.landingAudit("site-html", "", "опубликована заглушка главной страницы")
	httpcore.Redirect(q.Writer, a.cfg.Prefix+"/settings")
}
func (a *App) landingApplyPreset(q *httpcore.Request) {
	async := q.HTTP.Header.Get("X-Onyx-Async") == "1"
	fail := func(status int, msg string) {
		if async {
			a.writeJSON(q, status, store.Document{"ok": false, "message": msg})
		} else {
			a.html(q, status, ui.Escape(msg))
		}
	}
	preset, e := a.landingPreset(q.Form.Get("preset"))
	if e == nil {
		e = landing.ValidateHTML(preset.HTML)
	}
	if e != nil {
		fail(400, "Ошибка применения пресета: "+e.Error())
		return
	}
	failure := "Не удалось применить пресет. Предыдущая страница сохранена; проверьте службы через SSH."
	if a.cfg.Landing == nil {
		fail(503, failure)
		return
	}
	// No posted HTML is honored by apply-preset, only the server-side preset.
	if _, e = a.cfg.Landing.ApplyPreset(q.HTTP.Context(), preset); e != nil {
		if strings.Contains(e.Error(), "rollback requires recovery") {
			failure = "Не удалось применить пресет. Восстановление предыдущей страницы не подтверждено; проверьте службы через SSH."
		}
		fail(503, failure)
		return
	}
	a.landingAudit("preset-apply", preset.ID, preset.Name)
	if async {
		a.writeJSON(q, 200, store.Document{"ok": true, "message": "Заглушка применена и опубликована."})
		return
	}
	httpcore.Redirect(q.Writer, a.cfg.Prefix+"/settings")
}

// The existing layout translator works on interface HTML as a string. Escape
// non-ASCII in the preset JSON literal before translating, preserving author
// bytes when JavaScript decodes it (including built-in Russian labels/text).
func protectLandingPresetPayloads(body string) string {
	const marker = "const presets="
	var out strings.Builder
	for {
		at := strings.Index(body, marker)
		if at < 0 {
			out.WriteString(body)
			break
		}
		pos := at + len(marker)
		out.WriteString(body[:pos])
		body = body[pos:]
		dec := json.NewDecoder(strings.NewReader(body))
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			continue
		}
		end := int(dec.InputOffset())
		for _, r := range body[:end] {
			if r < 128 {
				out.WriteRune(r)
			} else if r <= 0xffff {
				fmt.Fprintf(&out, "\\u%04x", r)
			} else {
				high, low := utf16.EncodeRune(r)
				fmt.Fprintf(&out, "\\u%04x\\u%04x", high, low)
			}
		}
		body = body[end:]
	}
	return out.String()
}
