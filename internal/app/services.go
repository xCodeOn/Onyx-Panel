package app

import (
	"context"
	"net/http"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// UpdateController owns a signed manifest source and version transaction.
// Native update engine exists independently; this interface is not given a
// production implementation before the qualification gate is satisfied.
type UpdateController interface {
	Check(context.Context) (store.Document, error)
	Start(context.Context, string) (store.Document, error)
}

func (a *App) runDiagnostics(q *httpcore.Request) {
	if a.cfg.Diagnostics == nil {
		a.replyError(q, 503, "Диагностический контроллер недоступен.")
		return
	}
	life := a.cfg.Lifetime
	if life == nil {
		a.replyError(q, 503, "Диагностическая служба недоступна.")
		return
	}
	a.cfg.Diagnostics.Start(life)
	httpcore.WriteJSON(q.Writer, q.HTTP, 200, a.cfg.Diagnostics.Status())
}
func (a *App) logsStream(q *httpcore.Request) {
	if a.cfg.Logs == nil {
		a.replyError(q, 503, "Журналы служб недоступны.")
		return
	}
	unit := q.HTTP.URL.Query().Get("unit")
	if e := a.cfg.Logs.ValidateUnit(unit); e != nil {
		a.replyError(q, 400, "Неизвестный журнал.")
		return
	}
	flush, ok := q.Writer.(http.Flusher)
	if !ok {
		a.replyError(q, 503, "Поток недоступен.")
		return
	}
	q.Writer.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	q.Writer.Header().Set("Cache-Control", "no-store")
	q.Writer.Header().Set("X-Accel-Buffering", "no")
	q.Writer.WriteHeader(200)
	// Set a bounded deadline before the first write and refresh on each flush.
	if e := http.NewResponseController(q.Writer).SetWriteDeadline(time.Now().Add(45 * time.Second)); e != nil {
		return
	}
	_ = a.cfg.Logs.Follow(q.HTTP.Context(), unit, q.Writer, func() error {
		if e := http.NewResponseController(q.Writer).SetWriteDeadline(time.Now().Add(45 * time.Second)); e != nil {
			return e
		}
		flush.Flush()
		return nil
	})
}
func (a *App) updateCheck(q *httpcore.Request) {
	if a.cfg.Updates == nil {
		a.replyError(q, 503, "Подписанный каталог обновлений не настроен.")
		return
	}
	result, e := a.cfg.Updates.Check(q.HTTP.Context())
	if e != nil {
		a.replyError(q, 503, "Служба обновлений недоступна.")
		return
	}
	a.writeJSON(q, 200, result)
}
func (a *App) updateStart(q *httpcore.Request) {
	if a.cfg.Updates == nil {
		a.replyError(q, 503, "Обновление не разрешено до проверки совместимости.")
		return
	}
	life := a.cfg.Lifetime
	if life == nil {
		a.replyError(q, 503, "Служба обновлений недоступна.")
		return
	}
	result, e := a.cfg.Updates.Start(life, q.Form.Get("target"))
	if e != nil {
		a.writeJSON(q, 400, store.Document{"message": "Обновление не запущено."})
		return
	}
	a.writeJSON(q, 200, result)
}
