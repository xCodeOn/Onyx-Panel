package app

import (
	"errors"
	"path/filepath"

	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/webpush"
)

// The update directory is a sibling of the legacy /var/lib/onyx-panel
// state directory. Isolated fixture roots use the corresponding sibling.
func (a *App) pushStore() *webpush.Store {
	return webpush.New(filepath.Join(filepath.Dir(a.state.StateDir), "onyx-panel-update"), a.cfg.Clock)
}
func (a *App) registerPushActions() error {
	p := a.pushStore()
	config := func(q *httpcore.Request) {
		key, e := p.PublicKey()
		if e != nil {
			a.replyError(q, 503, "Web Push недоступен.")
			return
		}
		a.writeJSON(q, 200, store.Document{"ok": true, "publicKey": key})
	}
	respond := func(q *httpcore.Request, e error) {
		if e != nil {
			var ve *webpush.ValidationError
			if errors.As(e, &ve) {
				a.replyError(q, 400, ve.Message)
			} else {
				a.replyError(q, 503, "Хранилище Web Push недоступно.")
			}
			return
		}
		a.writeJSON(q, 200, store.Document{"ok": true})
	}
	sub := func(q *httpcore.Request) {
		keys, e := webpush.ParseKeys(q.Form.Get("keys"))
		if e == nil {
			e = p.Subscribe(q.Form.Get("endpoint"), keys)
		}
		respond(q, e)
	}
	unsub := func(q *httpcore.Request) { respond(q, p.Unsubscribe(q.Form.Get("endpoint"))) }
	for _, x := range []struct {
		m, path string
		limit   int64
		h       httpcore.Handler
	}{{"GET", "/push-config", 0, config}, {"POST", "/push-subscribe", 16384, sub}, {"POST", "/push-unsubscribe", 8192, unsub}} {
		if e := a.router.Add(x.m, x.path, httpcore.AdminOnly, x.limit, x.h); e != nil {
			return e
		}
	}
	return nil
}
