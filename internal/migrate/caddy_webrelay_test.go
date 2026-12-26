package migrate

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/landing"
)

// Inspect the parsed route, not merely Caddyfile text. Matchers must be a
// conjunction and only this branch may retain the upstream bridge CSP.
func assertAdaptedBridgeCaddyRoute(t *testing.T, config map[string]any) {
	t.Helper()
	count := 0
	var walk func(any)
	walk = func(node any) {
		switch v := node.(type) {
		case map[string]any:
			if matches, ok := v["match"].([]any); ok {
				for _, m := range matches {
					match, ok := m.(map[string]any)
					if !ok {
						continue
					}
					q, ok := match["query"].(map[string]any)
					if !ok || q["bridge"] == nil {
						continue
					}
					count++
					path, _ := json.Marshal(match["path"])
					method, _ := json.Marshal(match["method"])
					query, _ := json.Marshal(q["bridge"])
					if len(matches) != 1 || string(path) != `["/"]` || string(method) != `["GET"]` || string(query) != `["*"]` {
						t.Fatalf("unsafe adapted bridge matcher: %s %s %s", path, method, query)
					}
					handlers, _ := json.Marshal(v["handle"])
					if !strings.Contains(string(handlers), "127.0.0.1:8080") || strings.Contains(strings.ToLower(string(handlers)), "content-security-policy") {
						t.Fatal("adapted bridge handler altered CSP or relay destination")
					}
				}
			}
			for _, item := range v {
				walk(item)
			}
		case []any:
			for _, item := range v {
				walk(item)
			}
		}
	}
	walk(config)
	if count != 1 {
		t.Fatalf("expected one parsed bridge route, got %d", count)
	}
}

func TestNativeRelayBridgeCSPContract(t *testing.T) {
	config := freshCaddy(bootstrapInput())
	matcher := "@web_bridge {\n\t\tpath /\n\t\tmethod GET\n\t\tquery bridge=*\n\t}"
	if !strings.Contains(config, matcher) {
		t.Fatal("bridge exception must be limited to GET / with bridge query")
	}
	start := strings.Index(config, "\thandle @web_bridge {")
	end := strings.Index(config, "\thandle {\n\t\treverse_proxy 127.0.0.1:8080")
	if start < 0 || end <= start {
		t.Fatal("missing bridge route before ordinary public relay")
	}
	bridge, ordinary := config[start:end], config[end:]
	if !strings.Contains(bridge, "reverse_proxy 127.0.0.1:8080") ||
		strings.Contains(bridge, "header_down Content-Security-Policy") ||
		strings.Contains(bridge, "X-Frame-Options") ||
		!strings.Contains(bridge, "header_down Referrer-Policy \"no-referrer\"") {
		t.Fatal("authenticated bridge upstream header contract was altered")
	}
	if !strings.Contains(ordinary, "header_down Content-Security-Policy \""+landing.PublicCSP+"\"") ||
		!strings.Contains(ordinary, "Content-Security-Policy \""+landing.PublicCSP+"\"") {
		t.Fatal("ordinary public/error routes lost opaque sandbox")
	}
}
