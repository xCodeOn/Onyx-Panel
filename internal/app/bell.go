package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/notify"
	"github.com/xCodeOn/Onyx-Panel/next/internal/workers"
)

// NotificationBell writes to the same bounded legacy file consumed by
// GET /notifications, and uses the same lock as read/clear. It never sends
// an external message; configure Telegram or Web Push separately.
func (a *App) NotificationBell() workers.Bell {
	n := notify.NoteStore{Path: filepath.Join(filepath.Dir(a.state.StateDir), "onyx-panel-update", "notifications.json"), Version: a.cfg.Version}
	return func(ctx context.Context, event, target, text string) error {
		now := a.now()
		kind := event
		switch event {
		case "alerts":
			kind = "alert"
			if target == "server" {
				sum := sha256.Sum256([]byte(text))
				target = "alert:" + strconv.FormatInt(now.Unix()/3600, 10) + ":" + hex.EncodeToString(sum[:6])
			}
		case "limits":
			kind = "limit"
		}
		// These are repeatable transition notifications; use a time-qualified
		// identity rather than suppressing unread alerts for the same target forever.
		if event == "cascades" || event == "censorship" || event == "scanners" {
			target = target + ":" + strconv.FormatInt(now.Unix(), 10)
		}
		// The legacy certificate warning uses [cert], preserving its UI rendering.
		if event == "alert" && strings.HasPrefix(target, "cert:") {
			text = "cert"
		}
		_, e := n.AddNote(ctx, kind, target, []string{text}, now)
		return e
	}
}
