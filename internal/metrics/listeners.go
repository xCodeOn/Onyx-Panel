package metrics

import (
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/diagnostics"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// Read actual local kernel listeners in the existing collector, never on a UI
// request. No inferred process attribution; no external command or network.
func (s *Sampler) listenerInventory() any {
	const limit = 8 << 20
	read := func(name string) string {
		if s.ReadProc != nil {
			return strings.TrimSpace(s.ReadProc(name))
		}
		f, e := os.Open(filepath.Join(s.ProcDir, name))
		if e != nil {
			return ""
		}
		defer f.Close()
		b, e := io.ReadAll(io.LimitReader(f, limit+1))
		if e != nil || len(b) > limit {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	type listener struct {
		port  int
		proto string
	}
	seen := map[listener]bool{}
	available := false
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		text := read("net/" + name)
		if text == "" {
			continue
		}
		tcp := strings.HasPrefix(name, "tcp")
		// ss -l reports unconnected UDP sockets; exclude connected UDP rows.
		if !tcp {
			lines := strings.Split(text, "\n")
			filtered := []string{lines[0]}
			for _, line := range lines[1:] {
				fields := strings.Fields(line)
				if len(fields) == 0 {
					continue
				}
				if len(fields) < 4 {
					return nil
				}
				if fields[3] == "07" && strings.HasSuffix(fields[2], ":0000") {
					filtered = append(filtered, line)
				}
			}
			text = strings.Join(filtered, "\n")
		}
		ports, e := diagnostics.ProcListening(text, tcp)
		if e != nil {
			return nil
		}
		available = true
		proto := "udp"
		if tcp {
			proto = "tcp"
		}
		for _, p := range ports {
			if p > 0 {
				seen[listener{p, proto}] = true
			}
		}
	}
	if !available {
		return nil
	}
	keys := make([]listener, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].port == keys[j].port {
			return keys[i].proto < keys[j].proto
		}
		return keys[i].port < keys[j].port
	})
	if len(keys) > 512 {
		keys = keys[:512]
	}
	out := []store.Document{}
	for _, p := range keys {
		out = append(out, store.Document{"port": p.port, "proto": p.proto, "process": "—"})
	}
	return out
}
