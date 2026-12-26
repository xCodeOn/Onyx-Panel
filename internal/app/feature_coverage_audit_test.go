package app

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/test/contract"
)

type featureAuditRow struct {
	contract.Route
	CoreStatus     string   `json:"core_status"`
	Notes          string   `json:"notes"`
	NativeHTTP     int      `json:"native_http_status"`
	NativeJSONKeys []string `json:"native_json_keys,omitempty"`
	ResponseType   string   `json:"response_content_type,omitempty"`
	FixtureBytes   int      `json:"fixture_response_bytes"`
	Probe          string   `json:"probe"`
}

func featureClass(r contract.Route) (string, string) {
	p := strings.TrimPrefix(r.Path, "{panel}")
	k := r.Method + " " + p
	if strings.HasPrefix(p, "/__") && p != "/__qr" || p == "/favicon.ico" {
		return "native_core", "Embedded original asset or health route; representative concrete file."
	}
	if strings.HasPrefix(p, "/onyx-api/v1/") && r.Method == "POST" {
		return "controller_gated", "Node write has native form/authorization and controller boundary; actual remote service mutation requires runtime."
	}
	if strings.HasPrefix(p, "/onyx-sub/") {
		return "native_core", "Token lookup/rate limit and subscription rendering; real multi-node links require configured live transport."
	}
	if strings.HasPrefix(p, "/onyx-invite/") {
		if r.Method == "POST" {
			return "controller_gated", "Claim workflow requires actual profile provisioner; invalid token probe does not test provisioning."
		}
		return "native_core", "Token lookup/rate limit and invite rendering."
	}
	switch k {
	case "GET /onyx-api/v1/status":
		return "native_core", "Node status advertises only explicitly supported protocol capabilities and wired federation+link controllers; no unconditional preview flag."
	case "GET /onyx-api/v1/profiles", "GET /onyx-api/v1/metrics":
		return "native_core", "Native local persisted profile/traffic read; accuracy depends on actual worker collections."
	case "GET /users", "GET /clients-state":
		return "native_core", "Native local/remote clients, quota/sparks, OpenFlux configured profiles with fresh per-unit activity evidence; actual service operations require controllers."
	case "GET /settings":
		return "partial", "Native original controls with local cloud account/selection (not live provider verified), saved UFW/Unbound/adblock markers and fresh kernel port inventory; process attribution not supplied."
	case "GET /component-status", "GET /update-status", "GET /diagnostics-status", "GET /restart-status", "GET /client-check-status":
		return "controller_gated", "Status endpoint exists; real job/controller receipts needed for meaningful active state."
	case "GET /logs-stream", "GET /openflux-mailru-status", "GET /openflux-qr", "POST /openflux", "POST /openflux-profile", "POST /openflux-document", "POST /openflux-mailru-disconnect":
		return "controller_gated", "Requires runtime/provider; read-only status/QR or state mutation depending on route."
	case "GET /export", "POST /import", "POST /backup-now":
		return "controller_gated", "Requires qualified state root/restore service hooks/backup target; runtime restore is deliberately gated."
	case "GET /gdrive-callback", "POST /gdrive-start", "POST /yandex-connect", "POST /mailru-connect", "POST /backup-cloud-save", "POST /gdrive-disconnect", "POST /yandex-disconnect", "POST /mailru-disconnect":
		return "controller_gated", "Native cloud flow and authorization; credentials/provider or configured cloud path needed."
	case "POST /update-check", "POST /update-start", "POST /component-check", "POST /component-install", "POST /component-verify", "POST /component-status", "POST /diagnostics-run", "POST /client-check", "POST /client-delete-job", "POST /client-delete-status":
		return "controller_gated", "Native job/status protocol; actual updater/probe/deletion needs supplied runtime and fixture tests."
	case "POST /node-action", "POST /create-account", "POST /client-action", "POST /subscription-action", "POST /add-user", "POST /delete-user", "POST /api/v1/clients", "POST /api/v1/clients/{uid}/toggle", "POST /api/v1/clients/{uid}/delete":
		return "controller_gated", "Native parsing/authorization/state handling; protocol provisioning and federation require qualified runtime."
	case "POST /security-save", "POST /security-preset", "POST /service-restart", "POST /panel-path", "POST /firewall-port", "POST /unbound-toggle", "POST /adblock-save", "POST /adblock-update", "POST /routing-save", "POST /routing-torrent", "POST /reality-setup", "POST /routing-warp", "POST /warp-user", "POST /cascade-speed", "POST /failover-toggle", "POST /cascade-add", "POST /cascade-delete", "POST /cascade-ping", "POST /cascade-toggle", "POST /cascade-users":
		return "controller_gated", "Native policy validation/transaction interface; real network/service application requires controller qualification."
	case "POST /site-html", "POST /apply-preset", "POST /draft-preset", "POST /discard-draft", "POST /save-draft":
		return "controller_gated", "Native landing editor/transaction; requires actual editor state paths and verified publish runtime where applicable."
	case "POST /telegram-save", "POST /push-subscribe", "POST /push-unsubscribe", "GET /push-config":
		return "controller_gated", "Native settings/notification integration; actual Telegram/Web Push provider or keys required."
	default:
		return "native_core", "Native handler/read/state/UI implementation observed in source; bare fixture probe is not a full workflow or external integration test."
	}
}
func TestFeatureCoverageHTTPAudit(t *testing.T) {
	out := os.Getenv("ONYX_FEATURE_AUDIT_OUTPUT")
	if out == "" {
		t.Skip("explicit audit opt-in")
	}
	m, e := contract.Load()
	if e != nil {
		t.Fatal(e)
	}
	rows := []featureAuditRow{}
	for _, r := range m.Routes {
		t.Run(r.Method+" "+r.Path, func(t *testing.T) {
			a, _, api, pw := fixture(t)
			if a.nodeKey == "" {
				a.nodeKey = strings.Repeat("x", 43)
			}
			sid, e := a.sessions.Issue("admin", a.now())
			if e != nil {
				t.Fatal(e)
			}
			// No real adapters or externally reachable node/provider configuration are
			// installed in fixture. All effects are confined to its temp directory.
			server := httptest.NewServer(a.Handler())
			defer server.Close()
			path := strings.NewReplacer("{panel}", a.cfg.Prefix, "{uid}", "0123456789abcdef", "{token}", strings.Repeat("a", 43), "{size}", "192", "{filename}", "manrope-latin-wght-normal.woff2", "{country}", "de").Replace(r.Path)
			form := url.Values{"csrf": {a.sessions.CSRF(sid)}}
			probe := "empty form with valid CSRF; no runtime adapters"
			if r.Method == "GET" {
				probe = "authenticated representative GET; token path intentionally unknown"
			}
			if r.Path == "{panel}/login" && r.Method == "POST" {
				form.Set("user", "admin")
				form.Set("password", pw)
				probe = "valid fixture login"
			}
			if r.Path == "{panel}/api/v1/clients/{uid}/renew" {
				probe = "valid synthetic local renewal"
			}
			body := form.Encode()
			ctype := "application/x-www-form-urlencoded"
			if r.Guard == "node_bearer" || r.Guard == "external_bearer" {
				body = "{}"
				ctype = "application/json"
				if strings.HasSuffix(r.Path, "/renew") {
					body = `{"days":3}`
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			if strings.HasSuffix(path, "-stream") {
				cancel()
				ctx, cancel = context.WithTimeout(context.Background(), 250*time.Millisecond)
			}
			defer cancel()
			req, e := http.NewRequestWithContext(ctx, r.Method, server.URL+path, strings.NewReader(body))
			if e != nil {
				t.Fatal(e)
			}
			req.Header.Set("X-Onyx-Async", "1")
			req.Header.Set("Content-Type", ctype)
			req.Header.Set("Accept-Language", "ru")
			req.Header.Set("Cookie", "sid="+sid)
			if r.Guard == "external_bearer" {
				req.Header.Set("Authorization", "Bearer "+api)
			} else if r.Guard == "node_bearer" {
				req.Header.Set("Authorization", "Bearer "+a.nodeKey)
			}
			c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			rr, e := c.Do(req)
			if e != nil {
				t.Fatal(e)
			}
			data, re := io.ReadAll(io.LimitReader(rr.Body, 2<<20))
			rr.Body.Close()
			if re != nil && !strings.HasSuffix(path, "-stream") {
				t.Fatal(re)
			}
			core, note := featureClass(r)
			row := featureAuditRow{Route: r, CoreStatus: core, Notes: note, NativeHTTP: rr.StatusCode, ResponseType: rr.Header.Get("Content-Type"), FixtureBytes: len(data), Probe: probe}
			var doc map[string]json.RawMessage
			if json.Unmarshal(data, &doc) == nil {
				for k := range doc {
					row.NativeJSONKeys = append(row.NativeJSONKeys, k)
				}
				sort.Strings(row.NativeJSONKeys)
			}
			rows = append(rows, row)
		})
	}
	counts := map[string]int{}
	status := map[int]int{}
	for _, r := range rows {
		counts[r.CoreStatus]++
		status[r.NativeHTTP]++
	}
	report := map[string]any{"baseline": m.Baseline, "scope": "Source-level implementation category plus one authenticated loopback HTTP probe per route; not valid workflow coverage or production parity. Runtime adapters intentionally absent. POST empty except login/renew; unknown public tokens intentionally 404.", "categories": counts, "native_http_status_counts": status, "routes": rows}
	raw, e := json.MarshalIndent(report, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(out, append(raw, '\n'), 0600); e != nil {
		t.Fatal(e)
	}
	if len(rows) != len(m.Routes) {
		t.Fatalf("missing probes %d/%d", len(rows), len(m.Routes))
	}
	t.Logf("HTTP=%v coverage=%v", status, counts)
}
