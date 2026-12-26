// Package metrics implements the Onyx 3.1.5 JSON dashboard collector,
// monthly quota arithmetic, traffic history and audit journal.
package metrics

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type DiskReader func(path string) (total, used int64, err error)
type ServiceProbe func(context.Context, []string) map[string]store.Document
type Sampler struct {
	Paths             store.Paths
	ProcDir, DiskPath string
	Now               func() time.Time
	ReadProc          func(name string) string
	Disk              DiskReader
	Probe             ServiceProbe
	Cache             store.Cache
}

func NewSampler(paths store.Paths) *Sampler {
	return &Sampler{Paths: paths, ProcDir: "/proc", DiskPath: "/", Now: time.Now, Disk: diskUsage, Probe: SystemdProbe}
}
func (s *Sampler) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}
func (s *Sampler) proc(name string) string {
	if s.ReadProc != nil {
		return strings.TrimSpace(s.ReadProc(name))
	}
	b, e := os.ReadFile(filepath.Join(s.ProcDir, name))
	if e != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}
func diskUsage(path string) (int64, int64, error) {
	var st syscall.Statfs_t
	if e := syscall.Statfs(path, &st); e != nil {
		return 0, 0, e
	}
	mul := uint64(st.Bsize)
	blocks, free := st.Blocks, st.Bfree
	if free > blocks || mul == 0 || blocks > uint64(math.MaxInt64)/mul {
		return 0, 0, fmt.Errorf("invalid disk metrics")
	}
	return int64(blocks * mul), int64((blocks - free) * mul), nil
}
func parseMem(raw string) map[string]int64 {
	m := map[string]int64{}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		v, e := strconv.ParseInt(f[1], 10, 64)
		if e == nil && v >= 0 && v <= math.MaxInt64/1024 {
			m[strings.TrimSuffix(f[0], ":")] = v * 1024
		}
	}
	return m
}
func parseCPU(raw string) (int64, int64) {
	line := strings.SplitN(raw, "\n", 2)[0]
	f := strings.Fields(line)
	if len(f) < 5 || f[0] != "cpu" {
		return 0, 0
	}
	n := min(len(f)-1, 8)
	var total, idle int64
	for i := 0; i < n; i++ {
		x, e := strconv.ParseInt(f[i+1], 10, 64)
		if e != nil || x < 0 {
			return 0, 0
		}
		if x > math.MaxInt64-total {
			return 0, 0
		}
		total += x
		if i == 3 || i == 4 {
			idle += x
		}
	}
	return total, idle
}
func number(v any) (float64, bool) {
	var x float64
	var err error
	switch n := v.(type) {
	case json.Number:
		x, err = n.Float64()
	case float64:
		x = n
	case float32:
		x = float64(n)
	case int:
		x = float64(n)
	case int64:
		x = float64(n)
	case uint64:
		x = float64(n)
	default:
		return 0, false
	}
	return x, err == nil && !math.IsNaN(x) && !math.IsInf(x, 0)
}
func percent(total, idle, prevTotal, prevIdle int64) any {
	delta := total - prevTotal
	if delta <= 0 || idle < prevIdle {
		return nil
	}
	return math.Max(0, math.Min(100, 100*(1-float64(idle-prevIdle)/float64(delta))))
}
func fieldOrNil(m map[string]int64, k string) any {
	if v, ok := m[k]; ok {
		return v
	}
	return nil
}
func previousTicks(v any) (int64, int64) {
	switch a := v.(type) {
	case []any:
		if len(a) >= 2 {
			return store.Integer(a[0]), store.Integer(a[1])
		}
	case []int64:
		if len(a) >= 2 {
			return a[0], a[1]
		}
	}
	return 0, 0
}
func (s *Sampler) MakeSample(ctx context.Context, traffic, previous store.Document, now time.Time) store.Document {
	nowS := now.Unix()
	mem := parseMem(s.proc("meminfo"))
	total, idle := parseCPU(s.proc("stat"))
	beforeTotal, beforeIdle := previousTicks(previous["cpu_ticks"])
	boot := s.proc("sys/kernel/random/boot_id")
	sameBoot := boot != "" && boot == store.String(previous["boot_id"])
	var cpu any
	if sameBoot {
		cpu = percent(total, idle, beforeTotal, beforeIdle)
	}
	var up, down, observed int64
	for _, v := range traffic {
		d := store.Object(v)
		u, b := counters(d)
		up = saturatingAdd(up, u)
		down = saturatingAdd(down, b)
		observed = max(observed, nonnegative(d["updated_at"]))
	}
	dt := nowS - store.Integer(previous["time"])
	fresh := observed > 0 && observed <= nowS && nowS-observed <= 90
	oldObserved := store.Integer(previous["traffic_time"])
	trafficDT := observed - oldObserved
	oldUp, oldDown := nonnegative(previous["up"]), nonnegative(previous["down"])
	var upRate, downRate any
	if sameBoot && fresh && oldObserved > 0 && trafficDT > 0 && trafficDT <= 120 && dt >= 10 && dt <= 120 && up >= oldUp && down >= oldDown && previous["up"] != nil && previous["down"] != nil {
		upRate = float64(up-oldUp) / float64(trafficDT)
		downRate = float64(down-oldDown) / float64(trafficDT)
	}
	var ramUsed any
	if t, ok := mem["MemTotal"]; ok {
		available, ok := mem["MemAvailable"]
		if !ok {
			available = mem["MemFree"]
		}
		ramUsed = max(0, t-available)
	}
	var diskTotal, diskUsed any
	if s.Disk != nil {
		t, u, e := s.Disk(s.DiskPath)
		if e == nil {
			diskTotal = t
			diskUsed = u
		}
	}
	var uptime any
	if fields := strings.Fields(s.proc("uptime")); len(fields) > 0 {
		if x, e := strconv.ParseFloat(fields[0], 64); e == nil && !math.IsNaN(x) && !math.IsInf(x, 0) {
			uptime = x
		}
	}
	load := []float64{}
	for _, f := range strings.Fields(s.proc("loadavg")) {
		if len(load) == 3 {
			break
		}
		x, e := strconv.ParseFloat(f, 64)
		if e != nil || math.IsNaN(x) || math.IsInf(x, 0) {
			load = []float64{}
			break
		}
		load = append(load, x)
	}
	return store.Document{"time": nowS, "boot_id": boot, "cpu_ticks": []int64{total, idle}, "cpu": cpu, "cores": runtime.NumCPU(),
		"ram_total": fieldOrNil(mem, "MemTotal"), "ram_used": ramUsed, "swap_total": fieldOrNil(mem, "SwapTotal"), "swap_used": max(0, mem["SwapTotal"]-mem["SwapFree"]),
		"disk_total": diskTotal, "disk_used": diskUsed, "uptime": uptime, "load": load, "up": up, "down": down,
		"traffic_time": observed, "traffic_fresh": fresh, "up_rate": upRate, "down_rate": downRate, "services": s.serviceSnapshot(ctx), "listener_inventory": s.listenerInventory()}
}

// Sample preserves the original 25-second throttling and metrics.lock.
// A malformed old document is not silently discarded.
func (s *Sampler) Sample(ctx context.Context, traffic store.Document, force bool) error {
	return store.WithLock(filepath.Join(s.Paths.StateDir, "metrics.lock"), func() error {
		data, e := store.ReadOrEmpty(s.Paths.Metrics)
		if e != nil {
			return e
		}
		now := s.now()
		previous := store.Object(data["latest"])
		if dt := now.Unix() - store.Integer(previous["time"]); !force && dt >= 0 && dt < 25 {
			return nil
		}
		point := s.MakeSample(ctx, traffic, previous, now)
		total, idle := previousTicks(point["cpu_ticks"])
		if point["cpu"] == nil && total > 0 {
			timer := time.NewTimer(150 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-timer.C:
			}
			t, i := parseCPU(s.proc("stat"))
			point["cpu"] = percent(t, i, total, idle)
			// Keep CPU ticks tied to the measured instant for the next differential.
			if t > total {
				point["cpu_ticks"] = []int64{t, i}
			}
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		history := []any{}
		for _, v := range store.Array(data["history"]) {
			h := store.Object(v)
			t := store.Integer(h["time"])
			if h != nil && t >= now.Unix()-86400 && t < now.Unix() {
				history = append(history, h)
			}
		}
		history = append(history, store.Document{"time": point["time"], "up_rate": point["up_rate"], "down_rate": point["down_rate"], "cpu": point["cpu"]})
		if len(history) > 8641 {
			history = history[len(history)-8641:]
		}
		rollup := RollHourly(store.Array(data["rollup"]), history, now)
		if previous == nil {
			previous = store.Document{}
		}
		for k, v := range point {
			previous[k] = v
		}
		data["latest"] = previous
		data["history"] = history
		data["rollup"] = rollup
		return store.AtomicJSON(s.Paths.Metrics, data)
	})
}

// CollectOnce mirrors the systemd collector CLI's error-file contract.
func (s *Sampler) CollectOnce(ctx context.Context) error {
	traffic, e := store.ReadOrEmpty(s.Paths.Traffic)
	if e == nil {
		e = s.Sample(ctx, traffic, true)
	}
	if e == nil {
		data, err := store.ReadObject(s.Paths.Metrics)
		e = err
		if e == nil {
			latest := store.Object(data["latest"])
			t, _ := previousTicks(latest["cpu_ticks"])
			if nonnegative(latest["ram_total"]) == 0 || t == 0 {
				e = fmt.Errorf("required Linux /proc metrics unavailable")
			}
		}
	}
	if e != nil {
		// Disk or process errors may contain local paths; don't expose them to the
		// dashboard. Only a fixed generic kind is persisted.
		_ = store.AtomicJSON(s.Paths.MetricsError, store.Document{"time": s.now().Unix(), "kind": "RuntimeError"})
		return e
	}
	if e = os.Remove(s.Paths.MetricsError); e != nil && !os.IsNotExist(e) {
		return e
	}
	return nil
}
func (s *Sampler) DashboardData(hours int, now time.Time) (store.Document, error) {
	data, e := s.Cache.ReadObject(s.Paths.Metrics)
	if os.IsNotExist(e) {
		data = store.Document{}
		e = nil
	}
	if e != nil {
		return nil, e
	}
	collector, e := s.Cache.ReadObject(s.Paths.MetricsError)
	if os.IsNotExist(e) {
		collector = store.Document{}
		e = nil
	}
	if e != nil {
		return nil, e
	}
	latest := store.Object(data["latest"])
	if latest == nil {
		latest = store.Document{}
	}
	rollup := store.Array(data["rollup"])
	if rollup == nil {
		rollup = []any{}
	}
	return store.Document{"latest": latest, "history": RangeSeries(data, hours, now), "rollup": rollup, "collector_error": collector}, nil
}
