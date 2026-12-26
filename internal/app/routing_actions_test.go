package app

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type fakeNetwork struct {
	state           NetworkState
	fail, probeFail bool
	calls, probes   int
}

func (m *fakeNetwork) ApplyNetwork(_ context.Context, change func(NetworkState) (NetworkState, error)) error {
	m.calls++
	candidate, e := change(m.state)
	if e != nil {
		return e
	}
	if m.fail {
		return errors.New("fake runtime rejected SECRET")
	}
	m.state = candidate
	return nil
}
func (m *fakeNetwork) ProbeNetwork(_ context.Context, p NetworkProbe) (store.Document, error) {
	m.probes++
	if m.probeFail {
		return nil, errors.New("fake remote error SECRET")
	}
	return store.Document{"ok": true, "exit_ip": "8.8.8.8", "ms": 31}, nil
}

func TestNetworkActionsTransactional(t *testing.T) {
	a, _, _, pw := fixture(t)
	cookie := signin(t, a, "admin", pw)
	csrf := a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	form := func(path string, data url.Values, status int) {
		if data == nil {
			data = url.Values{}
		}
		data.Set("csrf", csrf)
		w := req(a, "POST", "/panel-test"+path, data.Encode(), cookie, "", "application/x-www-form-urlencoded")
		assertCode(t, w, status)
		if strings.Contains(w.Body.String(), "SECRET") {
			t.Fatal("secret leaked")
		}
	}
	form("/routing-save", nil, 503)
	m := &fakeNetwork{state: NetworkState{Routing: store.Document{"block_torrents": true}, Users: []store.Document{{"id": "0123456789abcdef", "protocol": "vless", "enabled": true, "backend_port": 443}}}}
	a.cfg.Network = m
	form("/routing-save", url.Values{"direct_ips": {"geoip:private, geoip:private"}, "direct_domains": {"example.test"}}, 200)
	if !networkBool(m.state.Routing["block_torrents"]) || len(stringList(m.state.Routing["direct_ips"])) != 1 {
		t.Fatal(m.state.Routing)
	}
	form("/routing-torrent", url.Values{"enabled": {"bad"}}, 400)
	m.fail = true
	form("/routing-torrent", url.Values{"enabled": {"0"}}, 503)
	if !networkBool(m.state.Routing["block_torrents"]) {
		t.Fatal("rollback state changed")
	}
	m.fail = false
	form("/routing-torrent", url.Values{"enabled": {"0"}}, 200)
	form("/security-save", url.Values{"fragment": {"light"}, "fp_pool": {"chrome,firefox"}, "least_ping": {"1"}, "unbound": {"1"}}, 200)
	if !m.state.Unbound || !networkBool(m.state.Bypass["least_ping"]) {
		t.Fatal(m.state)
	}
	form("/security-preset", url.Values{"level": {"not-existing"}}, 400)
	form("/reality-setup", url.Values{"operation": {"enable"}, "port": {"443"}, "dest": {"mask.example.test:443"}}, 400)
	form("/reality-setup", url.Values{"operation": {"enable"}, "port": {"2053"}, "dest": {"mask.example.test:443"}}, 200)
	if !networkBool(m.state.Reality["enabled"]) {
		t.Fatal("Reality not enabled")
	}
	form("/reality-setup", url.Values{"operation": {"test-mask"}, "dest": {"127.0.0.1:443"}}, 400)
	form("/reality-setup", url.Values{"operation": {"test-mask"}, "dest": {"mask.example.test:443"}}, 200)
	priv := strings.Repeat("A", 43) + "="
	config := "[Interface]\nPrivateKey=" + priv + "\nAddress=172.16.0.2/32\n[Peer]\nPublicKey=" + priv + "\nEndpoint=engage.cloudflareclient.com:2408"
	form("/routing-warp", url.Values{"operation": {"config"}, "config": {config}}, 200)
	form("/warp-user", url.Values{"id": {"0123456789abcdef"}, "enabled": {"1"}}, 200)
	if len(stringList(m.state.Warp["users"])) != 1 {
		t.Fatal(m.state.Warp["users"])
	}
	link := "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@upstream.example.test:443?type=xhttp&security=tls&path=%2Ffixture#Test"
	m.probeFail = true
	form("/cascade-add", url.Values{"link": {link}}, 502)
	if len(m.state.Cascades) != 0 {
		t.Fatal("failed probe published cascade")
	}
	m.probeFail = false
	form("/cascade-add", url.Values{"link": {link}}, 200)
	if len(m.state.Cascades) != 1 || !networkBool(m.state.Cascades[0]["enabled"]) {
		t.Fatal("cascade not enabled")
	}
	id := networkStr(m.state.Cascades[0]["id"])
	form("/cascade-users", url.Values{"id": {id}, "mode": {"users"}, "users": {"0123456789abcdef,invalid"}}, 200)
	if len(stringList(m.state.Cascades[0]["users"])) != 1 {
		t.Fatal("bad cascade user selection")
	}
	form("/cascade-delete", url.Values{"id": {id}}, 200)
	if len(m.state.Cascades) != 0 {
		t.Fatal("cascade not deleted")
	}
	form("/failover-toggle", url.Values{"enabled": {"1"}}, 200)
	if !networkBool(m.state.Failover["enabled"]) {
		t.Fatal("failover not enabled")
	}
	viewer := signin(t, a, "viewer", "test-observer-password")
	viewerCSRF := a.sessions.CSRF(strings.TrimPrefix(viewer, "sid="))
	calls := m.calls
	assertCode(t, req(a, "POST", "/panel-test/routing-save", url.Values{"csrf": {viewerCSRF}}.Encode(), viewer, "", "application/x-www-form-urlencoded"), 403)
	if m.calls != calls {
		t.Fatal("observer mutation attempted")
	}
	assertCode(t, req(a, "POST", "/panel-test/routing-save", "csrf=bad", cookie, "", "application/x-www-form-urlencoded"), 403)
}
func TestCascadeRejectsPrivateEndpoint(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "10.0.0.1", "100.65.0.1", "[::1]", "example.test", "localhost"} {
		_, e := parseCascade("vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@"+host+":443?type=tcp", "", "example.test", nil, 0)
		if e == nil {
			t.Fatalf("accepted %s", host)
		}
	}
}
