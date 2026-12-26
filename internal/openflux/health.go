package openflux

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type Check struct{ Status, Detail string }

// ErrProfileChanged distinguishes a stale observation from a real runtime
// failure, so watchdog must not send a notification about a replaced profile.
var ErrProfileChanged = errors.New("OpenFlux profile changed during observation")

func HealthIdentity(p store.Document) string {
	b, _ := json.Marshal([]string{store.String(p["url"]), Transport(p), store.String(p["fallback_url"]), store.String(p["fallback_transport"])})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

type Fetch func(context.Context, string, time.Duration) (int, error)

func pageResult(code int, e error) Check {
	if e != nil {
		return Check{"unknown", "Нет связи с провайдером"}
	}
	switch code {
	case 200:
		return Check{"ok", "Документ отвечает."}
	case 404, 410:
		return Check{"dead", "Документ не найден."}
	default:
		return Check{"unknown", fmt.Sprintf("Провайдер ответил кодом %d.", code)}
	}
}

// CheckDocument requires injection of a caller-controlled, redirect-safe fetch.
func CheckDocument(ctx context.Context, value, transport string, fetch Fetch) (Check, error) {
	u, e := ValidateURL(value, transport)
	if e != nil {
		return Check{}, e
	}
	if fetch == nil {
		return Check{"unknown", "Проверка не подключена"}, nil
	}
	t, _ := CleanTransport(transport)
	if t == "yandex" {
		q := "https://cloud-api.yandex.net/v1/disk/resources?" + url.Values{"public_key": {u}}.Encode()
		code, e := fetch(ctx, q, 8*time.Second)
		if e == nil && code == 200 {
			return Check{"ok", "Яндекс Диск подтверждает публичный файл."}, nil
		}
		if e == nil && code == 404 {
			return Check{"dead", "Яндекс не находит файл."}, nil
		}
	}
	code, e := fetch(ctx, u, 8*time.Second)
	return pageResult(code, e), nil
}

type Event struct{ ID, Name, Event, Message string }
type Operation struct {
	ID     string
	Kind   string
	Config store.Document
}
type Plan struct {
	Events     []Event
	Operations []Operation
	Health     store.Document
}

func Expired(profiles []store.Document, now time.Time) []store.Document {
	var out []store.Document
	for _, p := range profiles {
		n := store.Integer(p["expires_at"])
		if n > 0 && Enabled(p) && now.Unix() > n {
			out = append(out, p)
		}
	}
	return out
}

// Watchdog plans effects and does not assert a restart or revoke succeeded.
// Caller must execute and reconcile the emitted operations, then commit health.
func Watchdog(profiles []store.Document, health store.Document, checks map[string]Check, now time.Time) Plan {
	plan := Plan{Health: copyDoc(health)}
	for _, p := range profiles {
		id := store.String(p["id"])
		if id == "" {
			id = "main"
		}
		name := store.String(p["name"])
		if name == "" {
			name = "OpenFlux"
		}
		if !ProfileID(id) || !Enabled(p) {
			continue
		}
		if exp := store.Integer(p["expires_at"]); exp > 0 && now.Unix() > exp {
			if n, e := SetEnabled(p, false, now); e == nil {
				plan.Operations = append(plan.Operations, Operation{id, "revoke", n})
			}
			continue
		}
		if !store.Boolean(p["active"]) {
			continue
		}
		check, ok := checks[id]
		if !ok {
			continue
		}
		h := copyDoc(store.Object(plan.Health[id]))
		identity := HealthIdentity(p)
		if store.String(h["document_identity"]) != identity {
			h = store.Document{"document_identity": identity}
		}
		plan.Health[id] = h
		h["checked_at"] = now.Unix()
		h["detail"] = check.Detail
		h["status"] = check.Status
		event := func(kind, msg string) { plan.Events = append(plan.Events, Event{id, name, kind, msg}) }
		switch check.Status {
		case "ok":
			if store.Boolean(h["alerted"]) {
				h["alerted"] = false
				event("recovered", "Документ снова доступен.")
			}
			h["failures"] = 0
		case "dead":
			n := store.Integer(h["failures"]) + 1
			h["failures"] = n
			if n == DeadAfter && !store.Boolean(h["alerted"]) {
				h["alerted"] = true
				event("dead", "Транспорт потерял документ.")
				if store.String(p["fallback_url"]) != "" && now.Unix()-store.Integer(h["swapped_at"]) >= SwapCooldown {
					if swapped, e := SwapFallback(p, now); e == nil {
						plan.Operations = append(plan.Operations, Operation{id, "switch", swapped})
					}
				}
			}
		}
	}
	return plan
}
func Reconcile(plan *Plan, op Operation, ok bool, now time.Time) {
	h := copyDoc(store.Object(plan.Health[op.ID]))
	plan.Health[op.ID] = h
	kind := ""
	if op.Kind == "switch" {
		if ok {
			h["swapped_at"] = now.Unix()
			h["document_identity"] = HealthIdentity(op.Config)
			h["failures"] = 0
			h["alerted"] = false
			kind = "switched"
		} else {
			kind = "swap-failed"
		}
	} else if op.Kind == "revoke" && ok {
		kind = "revoked"
	}
	if kind != "" {
		plan.Events = append(plan.Events, Event{ID: op.ID, Name: store.String(op.Config["name"]), Event: kind})
	}
}
