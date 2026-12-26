package metrics

import (
	"context"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var profileID = regexp.MustCompile("^[0-9a-f]{16}$")
var allowedUnit = regexp.MustCompile("^(onyx-panel-(xray|openflux(-[0-9a-f]{16})?)|onyx-panel-awg@[0-9a-f]{16}|onyx-panel|caddy|tproxy-server)\\.service$")

func parseServices(raw string) map[string]store.Document {
	out := map[string]store.Document{}
	fields := map[string]string{}
	flush := func() {
		id := fields["Id"]
		if id == "" {
			fields = map[string]string{}
			return
		}
		state := fields["ActiveState"]
		if state == "" {
			state = "unknown"
		}
		numeric := func(key string) any {
			x, e := strconv.ParseInt(fields[key], 10, 64)
			if e != nil || x < 0 {
				return nil
			}
			return x
		}
		out[id] = store.Document{"state": state, "memory": numeric("MemoryCurrent"), "tasks": numeric("TasksCurrent"), "start_us": numeric("ExecMainStartTimestampMonotonic")}
		fields = map[string]string{}
	}
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		if line == "" {
			flush()
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok {
			if k == "Id" && fields["Id"] != "" {
				flush()
			}
			fields[k] = v
		}
	}
	flush()
	return out
}

// SystemdProbe reads a bounded batch of fixed systemd units per process
// instead of one process per profile; it does not start/stop services.
func SystemdProbe(ctx context.Context, units []string) map[string]store.Document {
	out := map[string]store.Document{}
	for i := 0; i < len(units); i += 128 {
		if ctx.Err() != nil {
			break
		}
		args := []string{"show", "--no-pager", "-p", "Id", "-p", "ActiveState", "-p", "MemoryCurrent", "-p", "TasksCurrent", "-p", "ExecMainStartTimestampMonotonic", "--"}
		wanted := map[string]bool{}
		for _, u := range units[i:min(i+128, len(units))] {
			if allowedUnit.MatchString(u) {
				args = append(args, u)
				wanted[u] = true
			}
		}
		if len(wanted) == 0 {
			continue
		}
		limited, cancel := context.WithTimeout(ctx, 3*time.Second)
		cmd := exec.CommandContext(limited, "systemctl", args...)
		cmd.Env = append(os.Environ(), "LC_ALL=C", "SYSTEMD_COLORS=0")
		raw, _ := cmd.Output()
		cancel()
		for id, d := range parseServices(string(raw)) {
			if wanted[id] {
				out[id] = d
			}
		}
	}
	return out
}
func listProfileUnits(dir, prefix, suffix string, wantDir bool) []string {
	entries, e := os.ReadDir(dir)
	if e != nil {
		return nil
	}
	r := []string{}
	for _, entry := range entries {
		name := entry.Name()
		if wantDir {
			if !entry.IsDir() {
				continue
			}
		} else {
			if entry.IsDir() || !strings.HasSuffix(name, ".conf") {
				continue
			}
			name = strings.TrimSuffix(name, ".conf")
		}
		if profileID.MatchString(name) {
			r = append(r, prefix+name+suffix)
		}
	}
	return r
}
func aggregate(ids []string, states map[string]store.Document) store.Document {
	if len(ids) == 0 {
		return store.Document{"state": "inactive", "active_profiles": 0, "profiles": 0}
	}
	all := []store.Document{}
	active := []store.Document{}
	for _, id := range ids {
		if d := states[id]; d != nil {
			all = append(all, d)
			if store.String(d["state"]) == "active" {
				active = append(active, d)
			}
		}
	}
	if len(all) == 0 {
		return store.Document{"state": "unknown"}
	}
	selected := all
	status := "inactive"
	if len(active) > 0 {
		selected = active
		status = "active"
	}
	var memory, tasks, start any
	for _, d := range selected {
		if d["memory"] != nil {
			memory = saturatingAdd(store.Integer(memory), nonnegative(d["memory"]))
		}
		if d["tasks"] != nil {
			tasks = saturatingAdd(store.Integer(tasks), nonnegative(d["tasks"]))
		}
		if d["start_us"] != nil && (start == nil || store.Integer(d["start_us"]) < store.Integer(start)) {
			start = d["start_us"]
		}
	}
	return store.Document{"state": status, "memory": memory, "tasks": tasks, "start_us": start, "active_profiles": len(active), "profiles": len(ids)}
}
func (s *Sampler) serviceSnapshot(ctx context.Context) store.Document {
	names := map[string]string{"xray": "onyx-panel-xray.service", "panel": "onyx-panel.service", "caddy": "caddy.service", "relay": "tproxy-server.service"}
	units := []string{"onyx-panel-xray.service", "onyx-panel.service", "caddy.service", "tproxy-server.service"}
	openflux := append([]string{"onyx-panel-openflux.service"}, listProfileUnits(filepath.Join(s.Paths.ConfigDir, "openflux/profiles"), "onyx-panel-openflux-", ".service", true)...)
	awg := listProfileUnits(filepath.Join(s.Paths.ConfigDir, "awg"), "onyx-panel-awg@", ".service", false)
	units = append(units, openflux...)
	units = append(units, awg...)
	states := map[string]store.Document{}
	if s.Probe != nil {
		states = s.Probe(ctx, units)
	}
	result := store.Document{}
	for k, u := range names {
		if d := states[u]; d != nil {
			result[k] = d
		} else {
			result[k] = store.Document{"state": "unknown"}
		}
	}
	result["openflux"] = aggregate(openflux, states)
	// Retain per-unit evidence from the same existing bounded systemd query.
	// No request-specific service subprocess is necessary for profile rows.
	openfluxProfiles := store.Document{}
	for _, unit := range openflux {
		if state := states[unit]; state != nil {
			id := "main"
			if unit != "onyx-panel-openflux.service" {
				id = strings.TrimSuffix(strings.TrimPrefix(unit, "onyx-panel-openflux-"), ".service")
			}
			openfluxProfiles[id] = store.Document{"state": state["state"]}
		}
	}
	result["openflux_profiles"] = openfluxProfiles
	result["awg"] = aggregate(awg, states)
	return result
}
