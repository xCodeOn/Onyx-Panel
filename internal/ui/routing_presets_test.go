package ui

import (
	"strings"
	"testing"
)

// Neither the exact historical geosite bundle nor the reviewed current
// domain-list candidate defines these country categories. Keep their visible
// country buttons and valid suffix rules; do not generate invalid geosite
// rules or silently mutate existing saved user rules.
func TestCountryDomainPresetsUseAvailableRuleForms(t *testing.T) {
	r, _ := newFixtureRenderer(t, "/panel-test-1234", "3.1.5")
	got := r.Routing(nil, nil, nil, "local.test", "a123b456")
	for _, cc := range []string{"ir", "vn", "ua", "es", "id"} {
		if strings.Count(got, `data-entries="domain:`+cc+`"`) != 2 || strings.Contains(got, `geosite:`+cc) {
			t.Fatalf("country suffix preset %s not rendered correctly", cc)
		}
	}
	for _, rule := range []string{`data-entries="geosite:private"`, `data-entries="domain:cn,geosite:cn"`, `data-entries="domain:ru,domain:su,domain:рф,domain:xn--p1ai"`} {
		if strings.Count(got, rule) != 2 {
			t.Fatalf("existing valid preset changed: %s", rule)
		}
	}
	// Existing user data is not reinterpreted or discarded.
	saved := r.Routing(map[string]any{"direct_domains": []string{"geosite:ir"}}, nil, nil, "local.test", "a123b456")
	if !strings.Contains(saved, `data-initial="geosite:ir"`) {
		t.Fatal("existing configured domain rule was removed")
	}
}
