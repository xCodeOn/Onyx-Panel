package notify

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const maxNotes = 50

type NoteStore struct{ Path, Version string }

// AddNote matches the legacy notifications.json contract and deduplicates
// (kind,version) while retaining the original timestamp and read flag.
func (n NoteStore) AddNote(ctx context.Context, kind, version string, changes []string, now time.Time) (bool, error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	switch kind {
	case "alert", "limit", "openflux", "expiry", "cascades", "censorship", "scanners":
	default:
		return false, errors.New("invalid panel event")
	}
	if n.Path == "" || len(version) == 0 || len(version) > 200 || strings.ContainsAny(version, "\r\n\x00") || len(n.Version) > 128 || len(changes) == 0 || len(changes) > 16 || now.Unix() <= 0 {
		return false, errors.New("invalid panel notification")
	}
	lines := append([]string(nil), changes...)
	for _, v := range lines {
		if len(v) > 4096 || !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
			return false, errors.New("invalid panel notification text")
		}
	}
	isNew := false
	e := store.UpdateObject(n.Path, func(d store.Document) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		before := store.Array(d["items"])
		rows := make([]store.Document, 0, maxNotes+1)
		for _, v := range before {
			s := store.Object(v)
			if s != nil && store.String(s["kind"]) != "node" {
				rows = append(rows, s)
			}
		}
		record := store.Document{"kind": kind, "version": version, "created": now.Unix(), "read": false, "changes": lines, "link": "", "current": n.Version}
		found := false
		for i, s := range rows {
			if store.String(s["kind"]) == kind && store.String(s["version"]) == version {
				record["read"] = store.Boolean(s["read"])
				if ts := store.Integer(s["created"]); ts > 0 {
					record["created"] = ts
				}
				rows[i] = record
				found = true
				break
			}
		}
		if !found {
			rows = append(rows, record)
			isNew = true
		}
		if len(rows) > maxNotes {
			rows = rows[len(rows)-maxNotes:]
		}
		d["items"] = rows
		return nil
	})
	return isNew && e == nil, e
}
