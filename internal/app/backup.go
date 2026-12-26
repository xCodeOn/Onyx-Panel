package app

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"unicode"

	"github.com/xCodeOn/Onyx-Panel/next/internal/backup"
	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/metrics"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// RestoreController is supplied only by the qualified deployment integrator.
// Restore must include service config reconciliation and rollback. Import is
// explicitly unavailable until that integration is supplied.
type RestoreController interface {
	Restore(context.Context, *backup.Archive) (string, error)
}

func (a *App) backupExport(q *httpcore.Request) {
	if a.cfg.Root == "" {
		a.replyError(q, 503, "Корень состояния не настроен.")
		return
	}
	blob, e := backup.Build(a.cfg.Root, a.cfg.Domain, a.cfg.Version, a.now())
	if e != nil {
		a.replyError(q, 503, "Не удалось собрать резервную копию.")
		return
	}
	_ = store.UpdateObject(a.state.Data, func(d store.Document) error {
		metrics.RecordAudit(d, a.now(), "export", "", "скачан архив", "admin")
		return nil
	})
	h := q.Writer.Header()
	h.Set("Content-Type", "application/gzip")
	h.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="onyx-panel-backup-%s.tar.gz"`, a.now().Format("20060102-150405")))
	h.Set("Content-Length", strconv.Itoa(len(blob)))
	h.Set("Cache-Control", "no-store, private")
	q.Writer.WriteHeader(200)
	_, _ = q.Writer.Write(blob)
}
func readBackup(s string) (*backup.Archive, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "data:") {
		_, s, _ = strings.Cut(s, ",")
	}
	s = strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
	if s == "" || len(s) > 17<<20 {
		return nil, errors.New("invalid archive size")
	}
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	if e != nil || len(b) > 12<<20 {
		return nil, errors.New("invalid archive")
	}
	return backup.Parse(b)
}
func (a *App) backupPreview(q *httpcore.Request) {
	archive, e := readBackup(q.Form.Get("backup"))
	if e != nil {
		a.replyError(q, 400, "Архив не читается или повреждён.")
		return
	}
	d, e := store.ReadObject(a.state.Data)
	if e != nil {
		a.replyError(q, 503, "Данные недоступны.")
		return
	}
	u, e := store.ReadObject(a.state.Users)
	if e != nil {
		a.replyError(q, 503, "Данные недоступны.")
		return
	}
	a.writeJSON(q, 200, store.Document{"ok": true, "preview": backup.Preview(archive, a.cfg.Domain, d, u)})
}
func (a *App) backupImport(q *httpcore.Request) {
	archive, e := readBackup(q.Form.Get("backup"))
	if e != nil {
		a.replyError(q, 400, "Архив не читается или повреждён.")
		return
	}
	if a.cfg.Restore == nil {
		a.replyError(q, 503, "Восстановление отключено до проверки миграции и служб.")
		return
	}
	if async, ok := a.cfg.Restore.(AsyncRestoreController); ok {
		receipt, e := async.QueueRestore(q.HTTP.Context(), archive)
		if e != nil || !receipt.Durable || receipt.Phase != "pending" || !validRestoreID(receipt.ID) {
			a.replyError(q, 503, "Не удалось поставить восстановление в очередь.")
			return
		}
		a.writeJSON(q, http.StatusAccepted, store.Document{"ok": true, "job_id": receipt.ID, "phase": receipt.Phase, "message": restoreJobReceipt(externalRestoreJob{ID: receipt.ID, Phase: receipt.Phase}).Message})
		if e = http.NewResponseController(q.Writer).Flush(); e == nil {
			_ = async.ConfirmRestoreResponse(q.HTTP.Context(), receipt.ID)
		}
		return
	}
	if a.cfg.Root == "/" {
		a.replyError(q, 503, "Синхронное восстановление рабочего сервера запрещено.")
		return
	}
	_, e = a.cfg.Restore.Restore(q.HTTP.Context(), archive)
	if e != nil {
		a.replyError(q, 503, "Восстановление не выполнено.")
		return
	}
	a.writeJSON(q, 200, store.Document{"ok": true})
}
func (a *App) registerRestoreStatus() error {
	return a.router.Add("GET", "/import-status", httpcore.AdminOnly, 0, a.restoreJobStatus)
}
func (a *App) restoreJobStatus(q *httpcore.Request) {
	controller, ok := a.cfg.Restore.(AsyncRestoreController)
	if !ok {
		a.replyError(q, 503, "Внешнее восстановление недоступно.")
		return
	}
	receipt, e := controller.RestoreStatus(q.HTTP.Context())
	if os.IsNotExist(e) {
		a.replyError(q, 404, "Заданий восстановления нет.")
		return
	}
	if e != nil || !receipt.Durable || !validRestoreID(receipt.ID) {
		a.replyError(q, 503, "Статус восстановления недоступен.")
		return
	}
	canonical := restoreJobReceipt(externalRestoreJob{ID: receipt.ID, Phase: receipt.Phase})
	if canonical.Message == "" {
		a.replyError(q, 503, "Статус восстановления недоступен.")
		return
	}
	a.writeJSON(q, 200, store.Document{"ok": true, "job_id": receipt.ID, "phase": receipt.Phase, "message": canonical.Message})
}
