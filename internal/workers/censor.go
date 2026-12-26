package workers

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type CensorTarget struct {
	Host  string `json:"host"`
	Port  int    `json:"port"`
	SNI   string `json:"sni"`
	Label string `json:"label"`
}
type CensorReceipt struct {
	// Only authenticated transport success is "ok". Unreachable is not proof
	// of censorship. "blocked" is reserved for independently verified evidence.
	Verdict           string
	Elapsed           time.Duration
	ConfirmedBlocking bool
}
type CensorProbe interface {
	ProbeCensor(context.Context, CensorTarget) (CensorReceipt, error)
}
type CensorWorkflow struct {
	Paths    store.Paths
	Approved []CensorTarget
	Probe    CensorProbe
	Notify   func(context.Context, string) error
	mu       sync.Mutex
}
type censorResult struct {
	CensorTarget
	Verdict string `json:"verdict"`
	Status  string `json:"status"`
	Detail  string `json:"detail,omitempty"`
	Elapsed int64  `json:"elapsed_ms"`
	TS      int64  `json:"ts"`
}

var censorHost = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]{0,251}[a-zA-Z0-9]$`)

func targetID(t CensorTarget) string {
	return strings.ToLower(t.Host) + ":" + strconv.Itoa(t.Port) + "|" + strings.ToLower(t.SNI)
}
func validTarget(t CensorTarget) bool {
	if t.Port < 1 || t.Port > 65535 || len(t.Host) > 253 || len(t.Label) > 160 || strings.ContainsAny(t.Label, "\r\n\x00") {
		return false
	}
	if _, e := netip.ParseAddr(t.Host); e != nil && !censorHost.MatchString(t.Host) {
		return false
	}
	return t.SNI == "" || (censorHost.MatchString(t.SNI) && strings.EqualFold(t.Host, t.SNI))
}
func (w *CensorWorkflow) targets(d store.Document) ([]CensorTarget, error) {
	approved := map[string]CensorTarget{}
	if len(w.Approved) == 0 || len(w.Approved) > 16 {
		return nil, errors.New("approved censor targets required")
	}
	for _, t := range w.Approved {
		if !validTarget(t) {
			return nil, errors.New("invalid approved censor target")
		}
		if t.Label == "" {
			t.Label = t.Host
		}
		if _, ok := approved[targetID(t)]; ok {
			return nil, errors.New("duplicate approved target")
		}
		approved[targetID(t)] = t
	}
	cfg := store.Object(d["censor"])
	rows := store.Array(cfg["targets"])
	if len(rows) == 0 {
		return append([]CensorTarget(nil), w.Approved...), nil
	}
	if len(rows) > 16 {
		return nil, errors.New("too many censor targets")
	}
	out := []CensorTarget{}
	seen := map[string]bool{}
	for _, row := range rows {
		raw := store.Object(row)
		t := CensorTarget{Host: store.String(raw["host"]), Port: int(store.Integer(raw["port"])), SNI: store.String(raw["sni"])}
		key := targetID(t)
		approvedTarget, ok := approved[key]
		if !ok || seen[key] || !validTarget(t) {
			return nil, errors.New("unapproved censor target")
		}
		seen[key] = true
		out = append(out, approvedTarget)
	}
	return out, nil
}
func (w *CensorWorkflow) Tick(ctx context.Context, now time.Time) error {
	if w == nil || w.Probe == nil || w.Paths.Data == "" {
		return errors.New("censor probe unavailable")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	d, e := store.ReadObject(w.Paths.Data)
	if e != nil {
		return e
	}
	targets, e := w.targets(d)
	if e != nil {
		return e
	}
	before, _ := json.Marshal(targets)
	results := make([]censorResult, 0, len(targets))
	var uncertain bool
	for _, t := range targets {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		pc, cancel := context.WithTimeout(ctx, 6*time.Second)
		r, e := w.Probe.ProbeCensor(pc, t)
		cancel()
		out := censorResult{CensorTarget: t, TS: now.Unix(), Verdict: "timeout", Status: "unknown"}
		if r.Elapsed >= 0 && r.Elapsed <= 6*time.Second {
			out.Elapsed = r.Elapsed.Milliseconds()
		}
		if e != nil {
			out.Detail = "Проверка недоступна"
			uncertain = true
		} else if r.Verdict == "ok" {
			out.Verdict = "ok"
			out.Status = "up"
		} else if r.Verdict == "blocked" && r.ConfirmedBlocking {
			out.Verdict = "blocked"
			out.Status = "blocked"
		} else if r.Verdict == "timeout" {
			out.Detail = "Нет подтверждённого ответа"
		} else {
			out.Detail = "Причина недоступности не подтверждена"
			uncertain = true
		}
		results = append(results, out)
	}
	var messages []string
	e = store.UpdateObject(w.Paths.Data, func(d store.Document) error {
		fresh, e := w.targets(d)
		if e != nil {
			return e
		}
		after, _ := json.Marshal(fresh)
		if string(before) != string(after) {
			return errors.New("censor configuration changed")
		}
		cfg := store.Object(d["censor"])
		if cfg == nil {
			cfg = store.Document{}
		}
		old := map[string]string{}
		for _, row := range store.Array(cfg["results"]) {
			v := store.Object(row)
			key := strings.ToLower(store.String(v["host"])) + ":" + strconv.FormatInt(store.Integer(v["port"]), 10) + "|" + strings.ToLower(store.String(v["sni"]))
			old[key] = store.String(v["verdict"])
		}
		history := store.Array(cfg["history"])
		for _, r := range results {
			// Old baseline results did not contain SNI; do not infer transitions from ambiguous data.
			if prev := old[targetID(r.CensorTarget)]; prev != "" && prev != r.Verdict {
				switch r.Verdict {
				case "ok":
					messages = append(messages, "Порт снова доступен: "+r.Label)
				case "blocked":
					messages = append(messages, "Блокировка подтверждена: "+r.Label)
				case "timeout":
					messages = append(messages, "Нет ответа от порта: "+r.Label+" (причина не установлена)")
				}
			}
			h := r
			h.Detail = ""
			history = append(history, h)
		}
		if len(history) > 200 {
			history = history[len(history)-200:]
		}
		shown := make([]store.Document, 0, len(results))
		for _, r := range results {
			shown = append(shown, store.Document{"host": r.Host, "port": r.Port, "sni": r.SNI, "label": r.Label, "status": r.Status})
		}
		cfg["targets"] = shown
		cfg["results"] = results
		cfg["history"] = history
		cfg["last_checked"] = now.Unix()
		d["censor"] = cfg
		return nil
	})
	if e != nil {
		return e
	}
	if len(messages) > 0 && w.Notify != nil {
		if e = w.Notify(ctx, strings.Join(messages, "\n")); e != nil {
			return errors.New("censor alert delivery failed")
		}
	}
	if uncertain {
		return errors.New("one or more censor probes unconfirmed")
	}
	return nil
}
func (w *CensorWorkflow) Job() Task {
	if w == nil || w.Probe == nil {
		return nil
	}
	return w.Tick
}
