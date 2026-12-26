package nodes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const maxLiveProfiles = 2048
const maxHistoryPoints = 2880
const liveFresh = 45 * time.Second

var liveColors = []string{"#41c78d", "#f06f75", "#a78bfa", "#22d3ee", "#f472b6", "#fb923c", "#34d399", "#60a5fa", "#e879f9", "#fbbf24"}

// Live has no request-triggered fetches. Refresh is run by a single bounded
// background worker; Read consumes private persisted snapshots, rechecking
// current identity and local device ownership before exposing any profile.
type Live struct {
	Registry, StateDir, Users, Domain, Version string
	Client                                     *Client
}
type LiveView struct {
	Deadline  time.Time
	Cacheable bool
	Nodes     []Record
	Age       any
	Summary   map[string]Record
	Series    []Record
	Uptime    map[string]int
}

func (l Live) livePath() string    { return filepath.Join(l.StateDir, "nodes-live.json") }
func (l Live) historyPath() string { return filepath.Join(l.StateDir, "nodes-traffic.json") }
func peerIdentity(n Record) string {
	h := sha256.Sum256([]byte(str(n["id"]) + "\x00" + str(n["url"]) + "\x00" + str(n["token"])))
	return hex.EncodeToString(h[:])
}
func on(n Record) bool { v, ok := n["enabled"].(bool); return !ok || v }
func federationKey(domain, sid, did string) string {
	h := sha256.Sum256([]byte(domain + ":" + sid + ":" + did))
	return hex.EncodeToString(h[:])
}
func versionOlder(a, b string) bool {
	parse := func(v string) []int {
		v = strings.TrimPrefix(v, "v")
		v = strings.SplitN(v, "-", 2)[0]
		p := strings.Split(v, ".")
		if len(p) < 2 || len(p) > 4 {
			return nil
		}
		out := make([]int, 4)
		for i, s := range p {
			n, e := strconv.Atoi(s)
			if e != nil || n < 0 {
				return nil
			}
			out[i] = n
		}
		return out
	}
	x, y := parse(a), parse(b)
	if x == nil || y == nil {
		return false
	}
	for i := range x {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return false
}
func counter(v any) int64 {
	n := store.Integer(v)
	if n < 0 {
		return 0
	}
	return n
}
func sum(a, b int64) int64 {
	if b > math.MaxInt64-a {
		return math.MaxInt64
	}
	return a + b
}
func rate(v any) any {
	switch n := v.(type) {
	case float64:
		if n >= 0 && !math.IsNaN(n) && !math.IsInf(n, 0) {
			return n
		}
	case int64:
		if n >= 0 {
			return n
		}
	case nil:
	}
	// persisted store uses json.Number
	if x, e := strconv.ParseFloat(str(v), 64); e == nil && x >= 0 && !math.IsNaN(x) && !math.IsInf(x, 0) {
		return x
	}
	return nil
}

var liveVersionRE = regexp.MustCompile(`^v?[0-9]{1,6}\.[0-9]{1,6}(\.[0-9]{1,6}){0,2}([-+][A-Za-z0-9.-]{1,24})?$`)

func strictVersion(v any) string {
	s, ok := v.(string)
	if !ok || !liveVersionRE.MatchString(s) {
		return ""
	}
	return s
}
func (l Live) fetch(ctx context.Context, n Record) Record {
	p := Record{"id": str(n["id"]), "identity": peerIdentity(n), "online": false, "outdated": false, "version": strictVersion(n["version"]), "error": "", "rates": Record{"up": nil, "down": nil}, "totals": Record{"up": int64(0), "down": int64(0)}, "profiles": []any{}}
	if !on(n) {
		p["error"] = "Нода отключена в этой панели."
		return p
	}
	started := time.Now()
	data, e := l.Client.Metrics(ctx, n)
	p["latency_ms"] = time.Since(started).Milliseconds()
	totals := store.Object(data["totals"])
	// Do not infer valid telemetry from a reachable server with malformed metrics.
	if e != nil || data["ok"] != true || totals == nil {
		if status, se := l.Client.Status(ctx, n); se == nil && status["ok"] == true {
			if v := strictVersion(status["version"]); v != "" {
				p["version"] = v
			}
			p["outdated"] = errors.Is(e, ErrEndpointNotFound) || versionOlder(str(p["version"]), l.Version)
		}
		if errors.Is(e, ErrEndpointNotFound) && p["outdated"] == true {
			p["error"] = "Нода на версии " + str(p["version"]) + " без статистики — обновите Onyx Panel на ноде: SSH → onyx-panel-update."
		} else {
			p["error"] = "Нода не отвечает или отклонила API-токен."
		}
		return p
	}
	p["online"] = true
	if v := strictVersion(data["version"]); v != "" {
		p["version"] = v
	}
	p["outdated"] = versionOlder(str(p["version"]), l.Version)
	if totals["fresh"] != false {
		p["rates"] = Record{"up": rate(totals["up_rate"]), "down": rate(totals["down_rate"])}
	}
	p["totals"] = Record{"up": counter(totals["up"]), "down": counter(totals["down"])}
	rows := []any{}
	seen := map[string]bool{}
	for _, v := range store.Array(data["profiles"]) {
		x := store.Object(v)
		id := str(x["federation_id"])
		proto := str(x["protocol"])
		if !extIDRE.MatchString(id) || (proto != "vless" && proto != "hysteria" && proto != "tuic" && proto != "awg20" && proto != "awg31" && proto != "web" && proto != "mtproto") {
			continue
		}
		// A repeated federation/protocol row may be an actual duplicate profile; use
		// explicit profile id when available, otherwise reject duplicate metrics.
		key := id + ":" + proto + ":" + clip(str(x["id"]), 64)
		if seen[key] {
			continue
		}
		seen[key] = true
		rows = append(rows, Record{"federation_id": id, "protocol": proto, "active": x["active"] == true, "up": counter(x["up"]), "down": counter(x["down"])})
		if len(rows) >= maxLiveProfiles {
			break
		}
	}
	p["profiles"] = rows
	return p
}
func (l Live) Refresh(ctx context.Context, now time.Time) error {
	if l.Client == nil {
		return errors.New("node metrics client unavailable")
	}
	list, e := LoadNodes(l.Registry)
	if e != nil {
		return e
	}
	if len(list) > MaxNodes {
		return errors.New("node registry exceeds limit")
	}
	if len(list) == 0 {
		return nil
	}
	out := make([]Record, len(list))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, n := range list {
		wg.Add(1)
		go func(i int, n Record) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			out[i] = l.fetch(ctx, n)
		}(i, n)
	}
	wg.Wait()
	if e = ctx.Err(); e != nil {
		return e
	}
	// Discard a poll if the credentials/registry changed while it was running.
	current, e := LoadNodes(l.Registry)
	if e != nil {
		return e
	}
	identities := map[string]string{}
	for _, n := range current {
		if on(n) {
			identities[str(n["id"])] = peerIdentity(n)
		}
	}
	points := []any{}
	valid := []any{}
	for _, p := range out {
		if identities[str(p["id"])] != str(p["identity"]) {
			continue
		}
		valid = append(valid, p)
		if p["online"] == true {
			r := store.Object(p["rates"])
			points = append(points, Record{"id": p["id"], "up": r["up"], "down": r["down"]})
		}
	}
	stamp := now.Unix()
	if e = store.AtomicJSON(l.livePath(), Record{"stamp": stamp, "nodes": valid}); e != nil {
		return e
	}
	return store.UpdateObject(l.historyPath(), func(d store.Document) error {
		pts := history(d, now)
		if len(pts) > 0 && stamp-store.Integer(store.Object(pts[len(pts)-1])["time"]) < 10 {
			return nil
		}
		pts = append(pts, Record{"time": stamp, "nodes": points})
		if len(pts) > maxHistoryPoints {
			pts = pts[len(pts)-maxHistoryPoints:]
		}
		d["points"] = pts
		delete(d, "nodes")
		return nil
	})
}
func history(d Record, now time.Time) []any {
	pts := []any{}
	for _, v := range store.Array(d["points"]) {
		p := store.Object(v)
		t := store.Integer(p["time"])
		if t > 0 && t <= now.Unix() && now.Unix()-t < 86400 {
			pts = append(pts, p)
		}
	}
	sort.SliceStable(pts, func(i, j int) bool {
		return store.Integer(store.Object(pts[i])["time"]) < store.Integer(store.Object(pts[j])["time"])
	})
	if len(pts) > maxHistoryPoints {
		pts = pts[len(pts)-maxHistoryPoints:]
	}
	return pts
}
func (l Live) Read(now time.Time, hours int) (LiveView, error) { return l.read(now, hours, true) }

// Status never reads local user names or history for the public count.
func (l Live) Status(now time.Time) (int, int, error) {
	v, e := l.read(now, 0, false)
	online := 0
	for _, p := range v.Nodes {
		if p["online"] == true {
			online++
		}
	}
	return online, len(v.Nodes), e
}
func (l Live) read(now time.Time, hours int, includeProfiles bool) (LiveView, error) {
	view := LiveView{Cacheable: true, Nodes: []Record{}, Summary: map[string]Record{}, Series: []Record{}, Uptime: map[string]int{}}
	list, e := LoadNodes(l.Registry)
	if e != nil {
		return view, e
	}
	if len(list) > MaxNodes {
		return view, errors.New("node registry exceeds limit")
	}
	if len(list) == 0 {
		return view, nil
	}
	data, e := store.ReadOrEmpty(l.livePath())
	if e != nil {
		view.Cacheable = false
		data = Record{}
	}
	stamp := store.Integer(data["stamp"])
	age := now.Unix() - stamp
	fresh := stamp > 0 && age >= 0 && age <= int64(liveFresh/time.Second)
	if fresh {
		view.Deadline = time.Unix(stamp+int64(liveFresh/time.Second)+1, 0)
	}
	if stamp > 0 && age >= 0 {
		view.Age = age
	}
	byID := map[string]Record{}
	if fresh {
		for _, v := range store.Array(data["nodes"]) {
			p := store.Object(v)
			byID[str(p["id"])] = p
		}
	}
	users := Record{}
	if includeProfiles {
		users, e = store.ReadObject(l.Users)
		if e != nil {
			view.Cacheable = false
			users = Record{}
		}
	}
	labels := map[string]Record{}
	for _, s := range store.Array(users["subscriptions"]) {
		sub := store.Object(s)
		sid := str(sub["id"])
		if sid == "" {
			continue
		}
		for _, d := range store.Array(sub["devices"]) {
			dev := store.Object(d)
			did := str(dev["id"])
			if did == "" || store.Boolean(dev["revoked"]) {
				continue
			}
			labels[federationKey(l.Domain, sid, did)] = Record{"name": clip(str(sub["name"]), 80), "device": clip(str(dev["name"]), 80), "sub_id": sid}
		}
	}
	for _, n := range list {
		id := str(n["id"])
		p := byID[id]
		if str(p["identity"]) != peerIdentity(n) || !on(n) {
			p = nil
		}
		s := Record{"id": id, "url": str(n["url"]), "country_code": str(n["country_code"]), "country_name": str(n["country_name"]), "location": str(n["name"]), "registry_version": strictVersion(n["version"]), "version": strictVersion(n["version"]), "enabled": on(n), "online": false, "outdated": false, "error": "Свежие данные ноды недоступны.", "rates": Record{"up": nil, "down": nil}, "totals": Record{"up": int64(0), "down": int64(0)}, "users": []any{}}
		if p != nil {
			for _, k := range []string{"online", "outdated", "version", "error", "latency_ms", "rates", "totals"} {
				if v, ok := p[k]; ok {
					s[k] = v
				}
			}
			if includeProfiles && p["online"] == true {
				rows := []Record{}
				for _, v := range store.Array(p["profiles"]) {
					x := store.Object(v)
					label := labels[str(x["federation_id"])]
					if label == nil {
						continue
					}
					row := Record{"name": label["name"], "device": label["device"], "sub_id": label["sub_id"], "protocol": x["protocol"], "active": x["active"] == true, "up": counter(x["up"]), "down": counter(x["down"])}
					rows = append(rows, row)
					if len(rows) >= maxLiveProfiles {
						break
					}
				}
				sort.SliceStable(rows, func(i, j int) bool {
					if rows[i]["active"] != rows[j]["active"] {
						return rows[i]["active"] == true
					}
					return sum(counter(rows[i]["up"]), counter(rows[i]["down"])) > sum(counter(rows[j]["up"]), counter(rows[j]["down"]))
				})
				anyRows := []any{}
				where := str(s["location"])
				if where == "" {
					where = str(s["country_name"])
				}
				if where == "" {
					where = str(s["url"])
				}
				for _, row := range rows {
					anyRows = append(anyRows, row)
					sid := str(row["sub_id"])
					rec := view.Summary[sid]
					if rec == nil {
						rec = Record{"active": false, "up": int64(0), "down": int64(0), "nodes": []any{}}
						view.Summary[sid] = rec
					}
					rec["up"] = sum(counter(rec["up"]), counter(row["up"]))
					rec["down"] = sum(counter(rec["down"]), counter(row["down"]))
					if row["active"] == true {
						rec["active"] = true
					}
					found := false
					for _, x := range store.Array(rec["nodes"]) {
						if x == where {
							found = true
						}
					}
					if !found {
						rec["nodes"] = append(store.Array(rec["nodes"]), where)
					}
				}
				s["users"] = anyRows
			}
		}
		view.Nodes = append(view.Nodes, s)
	}
	if hours <= 0 {
		return view, nil
	}
	d, e := store.ReadOrEmpty(l.historyPath())
	if e != nil {
		return view, nil
	}
	pts := history(d, now)
	counts := map[string]int{}
	by := map[string][]any{}
	cutoff := now.Unix() - int64(hours)*3600
	for _, v := range pts {
		p := store.Object(v)
		t := store.Integer(p["time"])
		seen := map[string]bool{}
		for _, x := range store.Array(p["nodes"]) {
			n := store.Object(x)
			id := str(n["id"])
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			counts[id]++
			if t >= cutoff {
				by[id] = append(by[id], Record{"time": t, "up": rate(n["up"]), "down": rate(n["down"])})
			}
		}
	}
	for i, n := range list {
		id := str(n["id"])
		if c := counts[id]; c > 0 && len(pts) > 0 {
			view.Uptime[id] = int(math.Round(float64(c) * 100 / float64(len(pts))))
		}
		if len(by[id]) > 0 {
			name := str(n["name"])
			if name == "" {
				name = str(n["country_name"])
			}
			if name == "" {
				name = str(n["url"])
			}
			view.Series = append(view.Series, Record{"id": id, "name": name, "color": liveColors[i%len(liveColors)], "points": by[id]})
		}
	}
	return view, nil
}
