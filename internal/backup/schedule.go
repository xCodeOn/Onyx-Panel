package backup

import (
	"context"
	"path/filepath"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/notify"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type Scheduled struct {
	Root, Domain, Version string
	Cloud                 *Cloud
	Telegram              *notify.Client
}

// Tick runs only once a configured local calendar day. Effects are explicit,
// injected through clients; state results remain compatible with data.json.
func (s Scheduled) Tick(ctx context.Context, now time.Time, force bool) (bool, error) {
	path := filepath.Join(s.Root, "var/lib/onyx-panel/data.json")
	ran := false
	err := store.WithLock(filepath.Join(s.Root, "var/lib/onyx-panel/backup-worker.lock"), func() error {
		state, e := store.ReadObject(path)
		if e != nil {
			return e
		}
		if !force && !Due(state, now) {
			return nil
		}
		blob, e := Build(s.Root, s.Domain, s.Version, now)
		if e != nil {
			return e
		}
		local, e := SaveLocal(filepath.Join(s.Root, "var/lib/onyx-panel/backups"), blob, now, Keep(state))
		if e != nil {
			return e
		}
		ran = true
		ok := true
		results := map[string]bool{}
		cfg := notify.Normalize(store.Object(state["telegram"]))
		note := "сохранён локально"
		if cfg.Configured() && s.Telegram != nil && !force {
			if e = s.Telegram.SendDocument(ctx, cfg.Token, cfg.Chat, filepath.Base(local), blob); e != nil {
				ok = false
				note = "ошибка отправки в Telegram"
			} else {
				note = "отправлен в Telegram"
			}
		}
		for _, target := range Targets(state) {
			success := s.Cloud != nil && s.Cloud.Upload(ctx, target, filepath.Base(local), blob, Keep(state)) == nil
			results[target] = success
			ok = ok && success
		}
		if e = store.UpdateObject(path, func(d store.Document) error { RecordResult(d, now, len(blob), ok, note, results); return nil }); e != nil {
			return e
		}
		if s.Telegram != nil && !force {
			_, _ = s.Telegram.Notify(ctx, cfg, "backups", note, now)
		}
		return nil
	})
	return ran, err
}
