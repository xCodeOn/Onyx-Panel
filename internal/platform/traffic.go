package platform

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/metrics"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// TrafficCollector uses only fixed read-only command argv. Missing or failed
// observations are not resets; partial known observations can still be saved
// atomically without falsely reporting a complete collection.
type TrafficCollector struct {
	Commands         CommandExecutor
	Paths            store.Paths
	Clock            func() time.Time
	TUICStatsAddress string
	TUICQuery        func(context.Context, string, []protocols.Object) (protocols.Object, error)
}

const counterNFTExecutable = "/usr/sbin/nft"
const primaryService = "mtproxy.service"

func (t TrafficCollector) Collect(ctx context.Context) error {
	if t.Commands == nil || t.Paths.Users == "" || t.Paths.Traffic == "" {
		return errors.New("traffic collector unavailable")
	}
	return store.WithLock(filepath.Join(t.Paths.StateDir, "traffic.lock"), func() error {
		registry, e := store.ReadObject(t.Paths.Users)
		if e != nil {
			return e
		}
		users := store.Array(registry["users"])
		snapshots := map[string]metrics.CounterSample{}
		active := map[string]bool{}
		generation := map[string]string{}
		var incomplete []error
		call := func(exe string, args ...string) (string, error) {
			c, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			v, e := t.Commands.Run(c, Command{exe, args})
			if e != nil || v.Code != 0 || c.Err() != nil || len(v.Stdout) > 16<<20 {
				return "", errors.New("traffic source unavailable")
			}
			return v.Stdout, nil
		}
		type unitReport struct {
			active     bool
			generation string
		}
		units := map[string]unitReport{}
		inspect := func(unit string) (unitReport, bool) {
			if v, ok := units[unit]; ok {
				return v, true
			}
			raw, e := call(Systemctl, "show", "--property=InvocationID", "--property=ActiveState", unit)
			if e != nil {
				incomplete = append(incomplete, e)
				return unitReport{}, false
			}
			var v unitReport
			for _, line := range strings.Split(raw, "\n") {
				k, val, ok := strings.Cut(line, "=")
				if !ok {
					continue
				}
				switch k {
				case "ActiveState":
					v.active = val == "active"
				case "InvocationID":
					if len(val) == 32 {
						v.generation = val
					}
				}
			}
			units[unit] = v
			return v, true
		}
		if v, ok := inspect(primaryService); ok {
			active["primary"] = v.active
		}
		hasXray, hasAWG, hasTUIC := false, false, false
		tuicUsers := []protocols.Object{}
		for _, v := range users {
			u := store.Object(v)
			id := store.String(u["id"])
			p := store.String(u["protocol"])
			if id == "" || id == "primary" {
				continue
			}
			unit := ""
			switch p {
			case "", "web", "mtproto":
				if directRE.MatchString("onyx-user-" + id + ".service") {
					unit = "onyx-user-" + id + ".service"
				}
			case "vless", "hysteria":
				unit = host.XrayUnit
				hasXray = true
			case "awg20", "awg31":
				unit = protocols.AWGServiceFor(u)
				hasAWG = true
			case "tuic":
				hasTUIC = true
				tuicUsers = append(tuicUsers, u)
				continue
			default:
				continue
			}
			if unit == "" || !unitOK(unit) {
				continue
			}
			if r, ok := inspect(unit); ok {
				active[id] = r.active
				generation[id] = r.generation
			}
		}
		merge := func(s map[string]metrics.CounterSample, withGeneration bool, eligible func(string) bool) {
			for id, v := range s {
				if !eligible(id) {
					continue
				}
				if withGeneration {
					v.Generation = generation[id]
				}
				snapshots[id] = v
			}
		}
		protocolsByID := map[string]string{"primary": "web"}
		for _, v := range users {
			u := store.Object(v)
			protocolsByID[store.String(u["id"])] = store.String(u["protocol"])
		}
		if raw, e := call(counterNFTExecutable, "-j", "list", "table", "inet", "onyx_panel"); e != nil {
			incomplete = append(incomplete, e)
		} else if s, e := metrics.ParseNFTCounters([]byte(raw)); e != nil {
			incomplete = append(incomplete, e)
		} else {
			merge(s, false, func(id string) bool { p := protocolsByID[id]; return id == "primary" || p == "web" || p == "mtproto" })
		}
		if hasXray && units[host.XrayUnit].active {
			if raw, e := call(Xray, "api", "statsquery", "--server=127.0.0.1:10085"); e != nil {
				incomplete = append(incomplete, e)
			} else if s, e := metrics.ParseXrayCounters([]byte(raw)); e != nil {
				incomplete = append(incomplete, e)
			} else {
				merge(s, true, func(id string) bool { p := protocolsByID[id]; return p == "vless" || p == "hysteria" })
			}
		}
		if hasAWG {
			if raw, e := call(AWG, "show", "all", "dump"); e != nil {
				incomplete = append(incomplete, e)
			} else if s, e := metrics.ParseAWGCounters([]byte(raw), users); e != nil {
				incomplete = append(incomplete, e)
			} else {
				merge(s, true, func(id string) bool { p := protocolsByID[id]; return p == "awg20" || p == "awg31" })
			}
		}
		d, e := store.ReadOrEmpty(t.Paths.Traffic)
		if e != nil {
			return e
		}
		now := time.Now()
		if t.Clock != nil {
			now = t.Clock()
		}
		if e = metrics.MergeCounters(d, users, snapshots, active, now); e != nil {
			return e
		}
		if hasTUIC {
			if t.TUICStatsAddress == "" {
				incomplete = append(incomplete, errors.New("TUIC counter adapter unavailable"))
			} else if u, ok := inspect(host.TUICUnit); ok {
				current := protocols.Object{}
				var err error
				if u.active {
					query := t.TUICQuery
					if query == nil {
						query = protocols.QueryTUICStats
					}
					current, err = query(ctx, t.TUICStatsAddress, tuicUsers)
				}
				if err == nil {
					var next store.Document
					next, err = protocols.MergeTUICStats(d, current, tuicUsers, u.generation, u.active, now)
					if err == nil {
						d = next
					}
				}
				if err != nil {
					incomplete = append(incomplete, errors.New("TUIC traffic observation failed"))
				}
			}
		}
		if e = store.AtomicJSON(t.Paths.Traffic, d); e != nil {
			return e
		}
		return errors.Join(incomplete...)
	})
}
