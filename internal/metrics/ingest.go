// Native counter parsing/accumulation for legacy Onyx traffic.json.
package metrics

import (
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type CounterSample struct {
	Up, Down   *int64
	Generation string
}

var nftCounterName = regexp.MustCompile(`^onyx:([A-Za-z0-9_-]{1,80}):(up|down)$`)
var proxyCounterName = regexp.MustCompile(`^user>>>panel:([a-f0-9]{16})>>>traffic>>>(uplink|downlink)$`)

func positiveCounter(v any) (int64, bool) {
	switch x := v.(type) {
	case json.Number:
		n, e := x.Int64()
		return n, e == nil && n >= 0
	case string:
		n, e := strconv.ParseInt(x, 10, 64)
		return n, e == nil && n >= 0
	case int64:
		return x, x >= 0
	case int:
		return int64(x), x >= 0
	default:
		return 0, false
	}
}
func counterSet(m map[string]CounterSample, id, direction string, n int64) {
	v := m[id]
	if direction == "up" || direction == "uplink" {
		v.Up = &n
	} else {
		v.Down = &n
	}
	m[id] = v
}
func parseCounterDoc(raw []byte) (store.Document, error) {
	if len(raw) > 16<<20 {
		return nil, errors.New("counter response too large")
	}
	var d store.Document
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if e := dec.Decode(&d); e != nil || d == nil {
		return nil, errors.New("invalid counter response")
	}
	return d, nil
}
func ParseNFTCounters(raw []byte) (map[string]CounterSample, error) {
	d, e := parseCounterDoc(raw)
	if e != nil {
		return nil, e
	}
	out := map[string]CounterSample{}
	for _, p := range store.Array(d["nftables"]) {
		r := store.Object(store.Object(p)["rule"])
		match := nftCounterName.FindStringSubmatch(store.String(r["comment"]))
		if len(match) != 3 {
			continue
		}
		for _, x := range store.Array(r["expr"]) {
			m := store.Object(store.Object(x)["counter"])
			if m == nil {
				continue
			}
			if n, ok := positiveCounter(m["bytes"]); ok {
				counterSet(out, match[1], match[2], n)
			}
			break
		}
	}
	return out, nil
}
func ParseXrayCounters(raw []byte) (map[string]CounterSample, error) {
	if i := strings.IndexByte(string(raw), '{'); i >= 0 {
		raw = raw[i:]
	}
	d, e := parseCounterDoc(raw)
	if e != nil {
		return nil, e
	}
	out := map[string]CounterSample{}
	for _, v := range store.Array(d["stat"]) {
		r := store.Object(v)
		m := proxyCounterName.FindStringSubmatch(store.String(r["name"]))
		if len(m) != 3 {
			continue
		}
		if n, ok := positiveCounter(r["value"]); ok {
			counterSet(out, m[1], m[2], n)
		}
	}
	return out, nil
}
func ParseAWGCounters(raw []byte, users []any) (map[string]CounterSample, error) {
	if len(raw) > 16<<20 {
		return nil, errors.New("AWG dump too large")
	}
	keys := map[string]string{}
	for _, v := range users {
		u := store.Object(v)
		p := store.String(u["protocol"])
		key := store.String(u["public_key"])
		if (p == "awg20" || p == "awg31") && key != "" {
			keys[key] = store.String(u["id"])
		}
	}
	out := map[string]CounterSample{}
	for _, line := range strings.Split(string(raw), "\n") {
		cols := strings.Split(line, "\t")
		if len(cols) < 9 {
			continue
		}
		id := keys[cols[1]]
		if id == "" {
			continue
		}
		if n, e := strconv.ParseInt(cols[6], 10, 64); e == nil && n >= 0 {
			counterSet(out, id, "up", n)
		}
		if n, e := strconv.ParseInt(cols[7], 10, 64); e == nil && n >= 0 {
			counterSet(out, id, "down", n)
		}
	}
	return out, nil
}

// MergeCounters only accepts samples for known profiles and the primary WEB
// profile. Missing samples (including missing one direction) retain baseline.
// A known changed service invocation is an explicit reset even if the new raw
// value exceeds the prior counter. Preserve unknown fields and total history.
func MergeCounters(state store.Document, users []any, samples map[string]CounterSample, active map[string]bool, now time.Time) error {
	if state == nil {
		return errors.New("traffic state missing")
	}
	targets := map[string]store.Document{"primary": {"protocol": "web", "enabled": true}}
	for _, v := range users {
		u := store.Object(v)
		if id := store.String(u["id"]); id != "" && id != "primary" {
			targets[id] = u
		}
	}
	for id, u := range targets {
		m := store.Object(state[id])
		if m == nil {
			m = store.Document{"up": int64(0), "down": int64(0), "raw_up": int64(0), "raw_down": int64(0), "last_change": int64(0)}
			state[id] = m
		}
		if s, ok := samples[id]; ok {
			changed := false
			for dir, x := range map[string]*int64{"up": s.Up, "down": s.Down} {
				if x == nil || *x < 0 {
					continue
				}
				old := max(0, store.Integer(m["raw_"+dir]))
				delta := *x - old
				generation := store.String(m["onyx_generation_"+dir])
				if *x < old || (s.Generation != "" && generation != "" && generation != s.Generation) {
					delta = *x
				}
				if delta > 0 {
					total := max(0, store.Integer(m[dir]))
					if total > math.MaxInt64-delta {
						total = math.MaxInt64
					} else {
						total += delta
					}
					m[dir] = total
					changed = true
				}
				m["raw_"+dir] = *x
				if s.Generation != "" {
					m["onyx_generation_"+dir] = s.Generation
				}
				m["updated_at"] = now.Unix()
			}
			if changed {
				m["last_change"] = now.Unix()
			}
		}
		if x, ok := active[id]; ok {
			v, enabled := u["enabled"]
			m["service_active"] = x && (!enabled || store.Boolean(v))
		}
		p := store.String(u["protocol"])
		if p == "" {
			p = "web"
		}
		m["protocol"] = p
	}
	return nil
}
