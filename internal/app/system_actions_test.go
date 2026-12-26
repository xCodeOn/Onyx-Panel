package app

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/securitypolicy"
)

type systemFixture struct {
	state           SystemState
	fail, noReceipt bool
	calls           int
	last            SystemRequest
}

func (m *systemFixture) ApplySystem(_ context.Context, r SystemRequest, transition func(SystemState) (SystemState, error)) (SystemReceipt, error) {
	m.calls++
	candidate, e := transition(m.state)
	if e != nil {
		return SystemReceipt{}, e
	}
	if m.fail {
		return SystemReceipt{}, errors.New("runtime failed SECRET")
	}
	if m.noReceipt {
		return SystemReceipt{}, nil
	}
	m.last = r
	if r.Kind == "adblock-save" && r.Enabled || r.Kind == "adblock-update" {
		candidate.Adblock.Domains = 42
		candidate.Adblock.UpdatedTS = 123
	}
	if r.Kind == "firewall-port" {
		candidate.ExistingFirewall.Rules = append([]string{}, candidate.ManualPorts...)
		candidate.ExistingFirewall.Rules = append(candidate.ExistingFirewall.Rules, candidate.ManagedFirewall.Rules...)
		candidate.VerifiedManualFirewall.Rules = append([]string{}, candidate.ManualPorts...)
	}
	m.state = candidate
	return SystemReceipt{Applied: true, Scheduled: r.Kind == "panel-path" || r.Kind == "service-restart", Domains: candidate.Adblock.Domains}, nil
}
func TestSystemActionsTransactional(t *testing.T) {
	a, _, _, pw := fixture(t)
	cookie := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	form := func(path string, data url.Values, status int) string {
		if data == nil {
			data = url.Values{}
		}
		data.Set("csrf", csrf)
		w := req(a, "POST", "/panel-test"+path, data.Encode(), cookie, "", "application/x-www-form-urlencoded")
		assertCode(t, w, status)
		if strings.Contains(w.Body.String(), "SECRET") {
			t.Fatal("secret leaked")
		}
		return w.Body.String()
	}
	form("/unbound-toggle", url.Values{"enable": {"1"}}, 503)
	m := &systemFixture{state: SystemState{Prefix: "/panel-test", ManagedFirewall: securitypolicy.FirewallState{Rules: []string{"443/tcp"}}, ExistingFirewall: securitypolicy.FirewallState{Rules: []string{"443/tcp", "22/tcp"}}}}
	a.cfg.System = m
	m.fail = true
	form("/unbound-toggle", url.Values{"enable": {"1"}}, 503)
	if m.state.Unbound {
		t.Fatal("failed runtime committed")
	}
	m.fail = false
	form("/unbound-toggle", url.Values{"enable": {"1"}}, 200)
	if !m.state.Unbound {
		t.Fatal("Unbound not enabled")
	}
	form("/adblock-update", nil, 400)
	body := form("/adblock-save", url.Values{"enabled": {"1"}, "deny": {"Example.org, example.org\ninvalid"}, "allow": {"test.org"}}, 200)
	if !strings.Contains(body, "42") || !m.state.Adblock.Enabled || len(m.state.Adblock.Deny) != 1 {
		t.Fatal(m.state.Adblock)
	}
	form("/unbound-toggle", url.Values{"enable": {"0"}}, 400)
	if !m.state.Unbound {
		t.Fatal("adblock invariant violated")
	}
	form("/adblock-update", nil, 200)
	if !m.last.Refresh {
		t.Fatal("refresh not passed")
	}
	form("/adblock-save", url.Values{"enabled": {"0"}}, 200)
	form("/unbound-toggle", url.Values{"enable": {"0"}}, 200)
	form("/firewall-port", url.Values{"port": {"443"}, "operation": {"open"}}, 400)
	form("/firewall-port", url.Values{"port": {"22"}, "operation": {"open"}}, 400)
	form("/firewall-port", url.Values{"port": {"22"}, "operation": {"close"}}, 400)
	form("/firewall-port", url.Values{"port": {"wrong"}, "operation": {"open"}}, 400)
	form("/firewall-port", url.Values{"port": {"3001"}, "proto": {"udp"}, "operation": {"open"}}, 200)
	if !hasRule(m.state.ManualPorts, "3001/udp") {
		t.Fatal("manual port not stored")
	}
	m.state.VerifiedManualFirewall = securitypolicy.FirewallState{}
	form("/firewall-port", url.Values{"port": {"3001"}, "proto": {"udp"}, "operation": {"close"}}, 400)
	m.state.VerifiedManualFirewall.Rules = []string{"3001/udp"}
	form("/firewall-port", url.Values{"port": {"3001"}, "proto": {"udp"}, "operation": {"close"}}, 200)
	if hasRule(m.state.ManualPorts, "3001/udp") {
		t.Fatal("manual port not removed")
	}
	form("/service-restart", url.Values{"target": {"bad"}}, 400)
	m.noReceipt = true
	form("/service-restart", url.Values{"target": {"panel"}}, 503)
	m.noReceipt = false
	form("/service-restart", url.Values{"target": {"modules"}}, 200)
	form("/panel-path", url.Values{"path": {"/onyx-sub"}}, 400)
	form("/panel-path", url.Values{"path": {"/panel-test"}}, 400)
	form("/panel-path", url.Values{"path": {"/../etc"}}, 400)
	m.fail = true
	form("/panel-path", url.Values{"path": {"/new-panel"}}, 503)
	if m.state.Prefix != "/panel-test" {
		t.Fatal("failed path committed")
	}
	m.fail = false
	body = form("/panel-path", url.Values{"path": {"/New-Panel/"}}, 200)
	if !strings.Contains(body, "https://example.test/new-panel/login") || m.state.Prefix != "/new-panel" {
		t.Fatal(body)
	}
	viewer := signin(t, a, "viewer", "test-observer-password")
	viewerCSRF := a.sessions.CSRF(strings.TrimPrefix(viewer, "sid="))
	calls := m.calls
	assertCode(t, req(a, "POST", "/panel-test/firewall-port", url.Values{"csrf": {viewerCSRF}, "port": {"3000"}}.Encode(), viewer, "", "application/x-www-form-urlencoded"), 403)
	if m.calls != calls {
		t.Fatal("observer mutation accepted")
	}
	assertCode(t, req(a, "POST", "/panel-test/service-restart", "csrf=bad", cookie, "", "application/x-www-form-urlencoded"), 403)
}
func TestRenderPanelPath(t *testing.T) {
	caddy := "example.test {\n    handle /panel-test/* {\n        reverse_proxy 127.0.0.1:8090\n    }\n\n    reverse_proxy 127.0.0.1:8080 {\n        header_up X-Test yes\n    }\n}\n"
	unit := "[Service]\nEnvironment=ONYX_DOMAIN=example.test\nEnvironment=ONYX_PANEL_PATH=/panel-test\nExecStart=/opt/onyx/bin\n"
	c, u, e := RenderPanelPath("/panel-test", "/new-panel", caddy, unit)
	if e != nil {
		t.Fatal(e)
	}
	if c != strings.Replace(caddy, "/panel-test/*", "/new-panel/*", 1) || u != strings.Replace(unit, "PATH=/panel-test", "PATH=/new-panel", 1) {
		t.Fatalf("unrelated config changed:\n%s\n%s", c, u)
	}
	for _, bad := range []string{"no route", caddy + caddy, caddy + "\nhandle /new-panel/* {\nreverse_proxy other\n}\n"} {
		if _, _, e = RenderPanelPath("/panel-test", "/new-panel", bad, unit); e == nil {
			t.Fatal("ambiguous/colliding config accepted")
		}
	}
	if _, _, e = RenderPanelPath("/panel-test", "/new-panel", caddy, unit+unit); e == nil {
		t.Fatal("duplicate unit environment accepted")
	}
}
