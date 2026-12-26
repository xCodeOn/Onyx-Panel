package openflux

import (
	"context"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestURL(t *testing.T) {
	for _, s := range []string{"https://docs.yandex.ru/document/a", "https://disk.yandex.com/i/x", "https://yandex.ru:443/doc"} {
		if _, e := ValidateURL(s, "yandex"); e != nil {
			t.Fatal(s, e)
		}
	}
	for _, s := range []string{"http://docs.yandex.ru/a", "https://docs.yandex.ru.evil.test/a", "https://docs.yandex.ru:444/a", "https://user@docs.yandex.ru/a", "https://docs.yandex.ru/a#frag", "https://127.0.0.1/a", "https://docs.yandex.ru/"} {
		if _, e := ValidateURL(s, "yandex"); e == nil {
			t.Fatal("accepted", s)
		}
	}
	if _, e := ValidateURL("https://cloud.mail.ru/public/id/file", "mailru"); e != nil {
		t.Fatal(e)
	}
	if _, e := ValidateURL("https://cloud.mail.ru/public/id/file/extra", "mailru"); e == nil {
		t.Fatal("bad path")
	}
}
func TestProfile(t *testing.T) {
	now := time.Date(2030, 1, 1, 4, 0, 0, 0, time.UTC)
	main, e := MainConfig(store.Document{"extra": 42}, "https://docs.yandex.ru/main", "yandex", true, now)
	if e != nil {
		t.Fatal(e)
	}
	if !Configured(main) || main["extra"] != 42 || store.String(main["key"]) == "" {
		t.Fatal("invalid main")
	}
	if _, ok := State(main, nil, true, false)["key"]; ok {
		t.Fatal("key leaked")
	}
	if State(main, nil, true, true)["encrypted"] != false {
		t.Fatal("ios mismatch")
	}
	id := "1234567890abcdef"
	p, e := CreateProfile([]store.Document{main}, id, "Name", "https://cloud.mail.ru/public/a/b", "android", "mailru", "2030-01-02", now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = CreateProfile([]store.Document{main, p}, "", "Name2", "https://cloud.mail.ru/public/a/b", "android", "mailru", "", now); e == nil {
		t.Fatal("duplicate URL")
	}
	p, e = SetFallback(p, []store.Document{main, p}, "https://docs.yandex.ru/doc", "yandex", now)
	if e != nil {
		t.Fatal(e)
	}
	swapped, e := SwapFallback(p, now)
	if e != nil || Transport(swapped) != "yandex" || swapped["key"] != p["key"] || Transport(p) != "mailru" {
		t.Fatal("swap", e)
	}
	rotated, e := Rotate(swapped, now)
	if e != nil || rotated["key"] == p["key"] {
		t.Fatal("rotate")
	}
	if len(Expired([]store.Document{p}, now.Add(72*time.Hour))) != 1 {
		t.Fatal("expiry")
	}
	r := t.TempDir()
	paths, e := ProfilePaths(r, id)
	if e != nil {
		t.Fatal(e)
	}
	os.MkdirAll(filepath.Dir(paths.State), 0700)
	if e = store.AtomicJSON(paths.State, p); e != nil {
		t.Fatal(e)
	}
	list, e := ExtraConfigs(r)
	if e != nil || len(list) != 1 || list[0]["id"] != id {
		t.Fatal(list, e)
	}
	if _, e = ProfilePaths(r, "../escape"); e == nil {
		t.Fatal("invalid ID")
	}
}
func TestHealth(t *testing.T) {
	now := time.Date(2030, 1, 1, 4, 0, 0, 0, time.UTC)
	p, e := MainConfig(nil, "https://docs.yandex.ru/main", "yandex", false, now)
	if e != nil {
		t.Fatal(e)
	}
	p["active"] = true
	p, e = SetFallback(p, nil, "https://cloud.mail.ru/public/a/b", "mailru", now)
	if e != nil {
		t.Fatal(e)
	}
	calls := 0
	check, e := CheckDocument(context.Background(), store.String(p["url"]), "yandex", func(_ context.Context, u string, _ time.Duration) (int, error) { calls++; return 404, nil })
	if e != nil || check.Status != "dead" || calls != 1 {
		t.Fatal(check, e)
	}
	plan := Watchdog([]store.Document{p}, nil, map[string]Check{"main": check}, now)
	if len(plan.Events) > 0 {
		t.Fatal(plan)
	}
	plan = Watchdog([]store.Document{p}, plan.Health, map[string]Check{"main": check}, now.Add(time.Minute))
	if len(plan.Operations) != 1 || len(plan.Events) != 1 || plan.Operations[0].Kind != "switch" {
		t.Fatal(plan)
	}
	Reconcile(&plan, plan.Operations[0], true, now.Add(time.Minute))
	if plan.Events[1].Event != "switched" || store.Integer(store.Object(plan.Health["main"])["failures"]) != 0 {
		t.Fatal(plan)
	}
}
func TestOpenFluxHealthIdentityResetsOldDocumentFailures(t *testing.T) {
	now := time.Unix(1700000000, 0)
	p, e := MainConfig(nil, "https://docs.yandex.ru/old", "yandex", false, now)
	if e != nil {
		t.Fatal(e)
	}
	p["active"] = true
	old := Watchdog([]store.Document{p}, nil, map[string]Check{"main": {Status: "dead"}}, now)
	p["url"] = "https://docs.yandex.ru/new"
	plan := Watchdog([]store.Document{p}, old.Health, map[string]Check{"main": {Status: "dead"}}, now.Add(time.Minute))
	h := store.Object(plan.Health["main"])
	if store.Integer(h["failures"]) != 1 || len(plan.Events) != 0 || h["document_identity"] == store.Object(old.Health["main"])["document_identity"] {
		t.Fatal("new document inherited old failure", plan)
	}
}
