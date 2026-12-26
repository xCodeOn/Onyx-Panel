package app

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/test/contract"
)

// Audit-only inventory of runtime router tables, not a feature claim. Exact
// entries and dynamic patterns are read from the actual fixture App, not a
// hand-maintained list. Reflection is confined to this test; no unsafe access.
func TestRouteInventory(t *testing.T) {
	a, _, _, _ := fixture(t)
	m, e := contract.Load()
	if e != nil {
		t.Fatal(e)
	}
	declared := map[string]bool{}
	value := reflect.ValueOf(a.router).Elem()
	for _, table := range []string{"routes", "globals"} {
		v := value.FieldByName(table)
		for _, key := range v.MapKeys() {
			method, path := key.FieldByName("method").String(), key.FieldByName("path").String()
			if table == "routes" {
				if path == "/" {
					declared[method+" {panel}"] = true
				}
				path = "{panel}" + path
			}
			declared[method+" "+path] = true
		}
	}
	for _, table := range []string{"dynamic", "globalDynamic"} {
		v := value.FieldByName(table)
		for i := 0; i < v.Len(); i++ {
			r := v.Index(i)
			method, prefix, suffix := r.FieldByName("method").String(), r.FieldByName("prefix").String(), r.FieldByName("suffix").String()
			path := ""
			if table == "dynamic" && prefix == "/api/v1/clients/" {
				path = "{panel}" + prefix + "{uid}" + suffix
			} else if table == "globalDynamic" && (prefix == "/onyx-sub/" || prefix == "/onyx-invite/") {
				path = prefix + "{token}" + suffix
			}
			if path != "" {
				declared[method+" "+path] = true
			}
		}
	}
	// Public assets bypass registration tables; validate actual response for a
	// representative allowed concrete name. No requests leave httptest.
	assets := map[string]string{"{panel}/__health": "/panel-test/__health", "{panel}/__favicon": "/panel-test/__favicon", "{panel}/__logo": "/panel-test/__logo", "{panel}/__icon/{size}": "/panel-test/__icon/192", "{panel}/__/manifest.webmanifest": "/panel-test/__/manifest.webmanifest", "{panel}/__/sw.js": "/panel-test/__/sw.js", "/favicon.ico": "/favicon.ico", "{panel}/__font/{filename}": "/panel-test/__font/manrope-latin-wght-normal.woff2", "{panel}/__granny": "/panel-test/__granny", "{panel}/__static/app.css": "/panel-test/__static/app.css", "{panel}/__static/app.js": "/panel-test/__static/app.js", "{panel}/__flag/{country}.svg": "/panel-test/__flag/de.svg"}
	// Font names may differ; choose actual shipped font on the fixture from known
	// baseline path only if that specific resource responds successfully.
	unavailableAssets := []string{}
	for k, p := range assets {
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, httptest.NewRequest("GET", p, nil))
		if w.Code == 200 {
			declared["GET "+k] = true
		} else {
			unavailableAssets = append(unavailableAssets, k)
		}
	}
	missing := contract.Missing(m, declared)
	keys := make([]string, 0, len(declared))
	for k := range declared {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	sort.Strings(unavailableAssets)
	matched := len(m.Routes) - len(missing)
	report := map[string]any{"baseline_routes": len(m.Routes), "registered_or_sample_asset_matched": matched, "missing_or_unverified": missing, "unverified_sample_assets": unavailableAssets, "observed_keys": keys, "scope": "registered route keys and representative public asset responses only; not full functionality or controller availability"}
	t.Logf("route inventory: %d/%d baseline keys registered or representative asset returns 200; %d missing/unverified", matched, len(m.Routes), len(missing))
	t.Log(strings.Join(missing, "; "))
	if path := os.Getenv("ONYX_ROUTE_INVENTORY_OUTPUT"); path != "" {
		raw, e := json.MarshalIndent(report, "", "  ")
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, append(raw, '\n'), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if matched == 0 {
		t.Fatal("empty inventory")
	}
}
