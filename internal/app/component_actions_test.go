package app

import (
	"context"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/components"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type fixtureComponents struct{ verified, started, poll []components.Target }

func (*fixtureComponents) Current(context.Context, components.Spec) (string, error) {
	return "1.0", nil
}
func (*fixtureComponents) Tags(context.Context, components.Spec) ([]string, error) {
	return []string{"v1.2.0"}, nil
}
func (*fixtureComponents) Releases(context.Context, string) ([]components.Release, error) {
	return []components.Release{}, nil
}
func (f *fixtureComponents) Verify(_ context.Context, t components.Target) (bool, error) {
	f.verified = append(f.verified, t)
	return true, nil
}
func (f *fixtureComponents) Start(_ context.Context, t components.Target) (components.Job, error) {
	f.started = append(f.started, t)
	return components.Job{Phase: "running", Message: "confirmed fixture"}, nil
}
func (f *fixtureComponents) Status(_ context.Context, t components.Target) (components.Job, error) {
	f.poll = append(f.poll, t)
	return components.Job{Phase: "done", Message: "verified fixture"}, nil
}
func TestComponentsHTTP(t *testing.T) {
	a, p, _, pw := fixture(t)
	cookie := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	form := func(component, target string) url.Values {
		return url.Values{"component": {component}, "target": {target}, "csrf": {csrf}}
	}
	w := req(a, "GET", "/panel-test/component-status", "", cookie, "", "")
	assertCode(t, w, 503)
	for _, path := range []string{"/component-status", "/component-check", "/component-install", "/component-verify"} {
		assertCode(t, req(a, "POST", "/panel-test"+path, form("xray", "v1.2.0").Encode(), cookie, "", "application/x-www-form-urlencoded"), 503)
	}
	b := &fixtureComponents{}
	a.cfg.Components = components.New(filepath.Join(p.StateDir, "component-test-status.json"), b)
	a.cfg.Components.Clock = a.now
	post := func(path, component, target string) {
		w := req(a, "POST", "/panel-test"+path, form(component, target).Encode(), cookie, "", "application/x-www-form-urlencoded")
		assertCode(t, w, 200)
	}
	observer := signin(t, a, "viewer", "test-observer-password")
	assertCode(t, req(a, "GET", "/panel-test/component-status", "", observer, "", ""), 303)
	for _, path := range []string{"/component-status", "/component-check", "/component-install", "/component-verify"} {
		assertCode(t, req(a, "POST", "/panel-test"+path, "csrf=bad", cookie, "", "application/x-www-form-urlencoded"), 403)
		obsToken := a.sessions.CSRF(strings.TrimPrefix(observer, "sid="))
		assertCode(t, req(a, "POST", "/panel-test"+path, url.Values{"csrf": {obsToken}}.Encode(), observer, "", "application/x-www-form-urlencoded"), 403)
	}
	post("/component-check", "", "")
	w = req(a, "POST", "/panel-test/component-install", form("xray", "v999.9").Encode(), cookie, "", "application/x-www-form-urlencoded")
	assertCode(t, w, 400)
	if len(b.started) != 0 {
		t.Fatal("unlisted version started")
	}
	post("/component-verify", "awg", "v1.2.0")
	if len(b.verified) != 1 || b.verified[0].Mode != "source" {
		t.Fatal("AWG target incorrect")
	}
	w = req(a, "POST", "/panel-test/component-install", form("xray", "v1.2.0").Encode(), cookie, "", "application/x-www-form-urlencoded")
	assertCode(t, w, 200)
	if payload(t, w)["phase"] != "running" || len(b.started) != 1 {
		t.Fatal("pickup not surfaced")
	}
	w = req(a, "GET", "/panel-test/component-status", "", cookie, "", "")
	assertCode(t, w, 200)
	d := payload(t, w)
	if d["phase"] != "done" || store.Object(d["installed"])["xray"] != "v1.2.0" || len(b.poll) != 1 {
		t.Fatal("done status mismatch", d)
	}
	post("/component-status", "", "")
}
