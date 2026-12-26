package protocols

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"
)

func fixture(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}
func equivalent(t *testing.T, a, b any) {
	t.Helper()
	x, e := json.Marshal(a)
	if e != nil {
		t.Fatal(e)
	}
	y, e := json.Marshal(b)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(x, y) {
		var aa, bb any
		_ = json.Unmarshal(x, &aa)
		_ = json.Unmarshal(y, &bb)
		if !reflect.DeepEqual(aa, bb) {
			t.Fatalf("JSON differs:\ngot %s\nexpected %s", x, y)
		}
	}
}
func TestSubscriptionGolden(t *testing.T) {
	type step struct {
		Mode                string
		Req, Data, Response Object
		Error, Code         string
		Status              int
	}
	var steps []step
	fixture(t, "subscriptions.json", &steps)
	n := 0
	e := SubscriptionEngine{RandomBytes: func(b []byte) error {
		for i := range b {
			b[i] = byte(n + i)
		}
		n += len(b)
		return nil
	}, Now: func() time.Time { return time.Unix(1700000000, 0) }}
	data := Object{"users": []Object{{"id": "legacy", "protocol": "web", "custom": Object{"hello": []any{1, "x"}}}}, "unknown": "preserved"}
	for i, s := range steps {
		before, _ := json.Marshal(data)
		var next, res Object
		var err error
		if s.Mode == "mutate" {
			next, res, err = e.Mutate(data, s.Req)
		} else {
			next, res, err = e.Issue(data, s.Req)
		}
		after, _ := json.Marshal(data)
		if !bytes.Equal(before, after) {
			t.Fatalf("step %d mutated inputs", i)
		}
		if s.Error != "" {
			var se *SubscriptionError
			if !errors.As(err, &se) || se.Status != s.Status || se.Code != s.Code || se.Message != s.Error {
				t.Fatalf("step %d expected error %+v got %v", i, s, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
		equivalent(t, next, s.Data)
		equivalent(t, res, s.Response)
		data = next
	}
}
func TestRoutingGolden(t *testing.T) {
	type step struct {
		Request, Normalized Object
		Outbounds, Rules    []Object
		Error               string
	}
	var steps []step
	fixture(t, "routing.json", &steps)
	for i, s := range steps {
		n, e := NormalizeRouting(s.Request)
		if s.Error != "" {
			if e == nil || e.Error() != s.Error {
				t.Fatalf("%d: got %v expected %s", i, e, s.Error)
			}
			continue
		}
		if e != nil {
			t.Fatal(e)
		}
		equivalent(t, n, s.Normalized)
		out, rules, e := RoutingAdditions(s.Request)
		if e != nil {
			t.Fatal(e)
		}
		equivalent(t, out, s.Outbounds)
		equivalent(t, rules, s.Rules)
	}
}
func TestAWGGolden(t *testing.T) {
	type row struct {
		User                                        Object
		Server, Client, Interface, Network, Service string
		MTU                                         int
	}
	var cases []row
	fixture(t, "awg.json", &cases)
	for _, c := range cases {
		srv, e := AWGServerConfig(c.User)
		if e != nil || srv != c.Server {
			t.Fatalf("server: %v\n%q\n%q", e, srv, c.Server)
		}
		client, e := AWGClientConfig(c.User, "example.test", "Тест", "")
		if e != nil || client != c.Client {
			t.Fatalf("client: %v\n%q\n%q", e, client, c.Client)
		}
		iface, e := AWGInterface(str(c.User["id"]))
		if e != nil || iface != c.Interface {
			t.Fatal(iface, e)
		}
		network, e := AWGAllocateNetwork([]Object{c.User})
		if e != nil || network != c.Network {
			t.Fatal(network, e)
		}
		port, e := AWGAllocatePort([]Object{c.User}, []int{52001})
		if e != nil || port != 52002 {
			t.Fatal(port, e)
		}
		if AWGMTU(c.User) != c.MTU || AWGServiceFor(c.User) != c.Service {
			t.Fatal("MTU/service mismatch")
		}
		if AWGClientDNS(c.User, true) != "10.80.1.1" {
			t.Fatal("gateway DNS mismatch")
		}
		// Control chars in a profile cannot be serialized to a configuration.
		bad, _ := clone(c.User)
		bad["address"] = "10.80.1.2/32\nBad = X"
		if _, e = AWGClientConfig(bad, "example.test", "Test", ""); e == nil {
			t.Fatal("accepted injected config line")
		}
	}
}
func TestRealityGolden(t *testing.T) {
	var c struct {
		State, Validated, Inbound Object
		Users                     []Object
		Link                      string
	}
	fixture(t, "reality.json", &c)
	state, e := RealityValidate(c.State)
	if e != nil {
		t.Fatal(e)
	}
	equivalent(t, state, c.Validated)
	inbound, e := RealityInbound(state, c.Users)
	if e != nil {
		t.Fatal(e)
	}
	equivalent(t, inbound, c.Inbound)
	link, e := RealityLink(state, "test-id", "Тест · Reality", "panel.example.test", "chrome")
	if e != nil || link != c.Link {
		t.Fatalf("link %q vs %q: %v", link, c.Link, e)
	}
	state["enabled"] = false
	inbound, e = RealityInbound(state, c.Users)
	if e != nil || inbound != nil {
		t.Fatalf("disabled inbound %v: %v", inbound, e)
	}
}
func TestGeneratedAWGProfiles(t *testing.T) {
	users := []Object{}
	for i, protocol := range []string{"awg20", "awg31", "awg31", "awg20"} {
		uid := fmt.Sprintf("%016x", i+1)
		fields, e := AWGNewUser(protocol, users, uid, []int{52001})
		if e != nil {
			t.Fatal(e)
		}
		fields["id"] = uid
		fields["protocol"] = protocol
		if e = AWGValidateUser(fields); e != nil {
			t.Fatal(e)
		}
		for _, pair := range [][2]string{{"secret", "public_key"}, {"server_private_key", "server_public_key"}} {
			pub, e := AWGPublicKey(str(fields[pair[0]]))
			if e != nil || pub != fields[pair[1]] {
				t.Fatal("bad key relationship", e)
			}
		}
		for _, prev := range users {
			if prev["backend_port"] == fields["backend_port"] || prev["awg_network"] == fields["awg_network"] {
				t.Fatal("duplicate profile allocation")
			}
		}
		users = append(users, fields)
	}
	old := []Object{users[0], {"id": "000000000000000a", "protocol": "awg31", "custom": "kept", "backend_port": 53000}}
	upgraded, changed, e := AWGUpgradeUsers(old, nil)
	if e != nil || !changed {
		t.Fatal(changed, e)
	}
	if upgraded[1]["custom"] != "kept" || str(old[1]["secret"]) != "" {
		t.Fatal("migration lost field or mutated input")
	}
	for _, p := range upgraded {
		if e = AWGValidateUser(p); e != nil {
			t.Fatal(e)
		}
	}
	if upgraded[0]["secret"] != old[0]["secret"] {
		t.Fatal("healthy key rotated")
	}
	_, changed, e = AWGUpgradeUsers(upgraded, nil)
	if e != nil || changed {
		t.Fatal("non-idempotent migration", e)
	}
}
func TestRealityNativeKeypair(t *testing.T) {
	state, e := RealityNewState(2053, "test.example:443", time.Unix(1, 0))
	if e != nil {
		t.Fatal(e)
	}
	priv, e := base64.RawURLEncoding.DecodeString(str(state["private_key"]))
	if e != nil {
		t.Fatal(e)
	}
	k, e := ecdh.X25519().NewPrivateKey(priv)
	if e != nil {
		t.Fatal(e)
	}
	if base64.RawURLEncoding.EncodeToString(k.PublicKey().Bytes()) != state["public_key"] {
		t.Fatal("bad public key")
	}
}
func TestProxyLinkGolden(t *testing.T) {
	var c struct {
		Users []Object
		Cases []struct {
			User          Object
			Config        LinkConfig
			Output, Error string
		}
	}
	fixture(t, "proxy_links.json", &c)
	for i, row := range c.Cases {
		got, e := ProxyLink(row.Config, row.User, c.Users)
		if row.Error != "" {
			if e == nil || e.Error() != row.Error {
				t.Fatalf("case %d: %v vs %s", i, e, row.Error)
			}
			continue
		}
		if e != nil || got != row.Output {
			t.Fatalf("case %d: %q vs %q: %v", i, got, row.Output, e)
		}
	}
}
func TestBypassGolden(t *testing.T) {
	var c struct {
		State, Normalized, Location Object
		Fingerprint                 string
		Now                         int64
		LocationPrefix              string `json:"location_prefix"`
		FormCases                   []struct {
			Form, Output Object
			Error        string
		} `json:"form_cases"`
	}
	fixture(t, "bypass.json", &c)
	equivalent(t, NormalizeBypass(c.State), c.Normalized)
	if got := FingerprintFor("fixture-vless", c.State, time.Unix(c.Now, 0).UTC()); got != c.Fingerprint {
		t.Fatal(got, c.Fingerprint)
	}
	p, e := LocationPrefix(c.Location)
	if e != nil || p != c.LocationPrefix {
		t.Fatal(p, c.LocationPrefix, e)
	}
	for i, f := range c.FormCases {
		out, e := ApplyBypassForm(c.State, f.Form)
		if f.Error != "" {
			if e == nil || e.Error() != f.Error {
				t.Fatalf("%d: %v vs %s", i, e, f.Error)
			}
			continue
		}
		if e != nil {
			t.Fatal(e)
		}
		equivalent(t, out, f.Output)
	}
}
