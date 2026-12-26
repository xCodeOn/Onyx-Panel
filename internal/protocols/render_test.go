package protocols

import (
	"errors"
	"testing"
)

func TestRenderGolden(t *testing.T) {
	var cases []struct {
		Name                  string
		Users                 []Object
		Config                XrayRenderConfig
		Previous, Relay, Xray Object
		Error                 string
	}
	fixture(t, "render.json", &cases)
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			relay, e := RenderRelayProfiles(c.Previous, c.Users)
			if e != nil {
				t.Fatal(e)
			}
			equivalent(t, relay, c.Relay)
			// Original fixtures remain unchanged, including their unsupported TUIC
			// inbound and wrong leastPing schema. Assert that rejection explicitly,
			// then compare the non-TUIC Xray portion with corrected schema.
			hasTUIC := false
			users := []Object{}
			tuicIDs := map[string]bool{}
			for _, u := range c.Users {
				if str(u["protocol"]) == "tuic" {
					hasTUIC = hasTUIC || truth(value(u, "enabled", true))
					tuicIDs["panel:"+str(u["id"])] = true
				} else {
					users = append(users, u)
				}
			}
			if hasTUIC && c.Config.TLSReady && c.Error == "" {
				_, e := RenderXray(c.Config, c.Users)
				if !errors.Is(e, ErrTUICExternalCore) {
					t.Fatalf("expected explicit TUIC error, got %v", e)
				}
			}
			if c.Error != "" && c.Name != "legacy leastPing bug" {
				_, e := RenderXray(c.Config, c.Users)
				if e == nil || e.Error() != c.Error {
					t.Fatalf("expected %q got %v", c.Error, e)
				}
				return
			}
			got, e := RenderXray(c.Config, users)
			if e != nil {
				t.Fatal(e)
			}
			if c.Name == "legacy leastPing bug" {
				if c.Error != "'balancers'" {
					t.Fatal("original defect evidence changed")
				}
				return
			}
			expected, _ := clone(c.Xray)
			rows, _ := array(expected["inbounds"])
			in := []Object{}
			for _, v := range rows {
				o, _ := object(v)
				if str(o["protocol"]) != "tuic" {
					in = append(in, o)
				}
			}
			expected["inbounds"] = in
			if routing, ok := object(expected["routing"]); ok {
				rules, _ := array(routing["rules"])
				amended := []Object{}
				for _, v := range rules {
					r, _ := object(v)
					if tags, ok := array(r["inboundTag"]); ok {
						newTags := []string{}
						for _, tag := range tags {
							if str(tag) != "tuic5" {
								newTags = append(newTags, str(tag))
							}
						}
						r["inboundTag"] = newTags
					}
					if emails, ok := array(r["user"]); ok {
						newEmails := []string{}
						for _, email := range emails {
							if !tuicIDs[str(email)] {
								newEmails = append(newEmails, str(email))
							}
						}
						if len(newEmails) == 0 {
							continue
						}
						r["user"] = newEmails
					}
					amended = append(amended, r)
				}
				routing["rules"] = amended
				// Remove WARP if only TUIC was selected; this fixture also selects VLESS.
				if c.Name == "fixed leastPing" {
					observatory, _ := object(expected["observatory"])
					subjects, _ := array(observatory["subject"])
					newSubjects := []string{}
					for _, s := range subjects {
						v := str(s)
						newSubjects = append(newSubjects, v[len("outbound:"):])
					}
					delete(observatory, "subject")
					delete(observatory, "enable")
					observatory["subjectSelector"] = newSubjects
					observatory["enableConcurrency"] = true
					bal, _ := array(routing["balancers"])
					for _, v := range bal {
						r, _ := object(v)
						r["selector"] = []string{"cascade-"}
					}
				}
			}
			equivalent(t, got, expected)
		})
	}
}
func TestRenderRelayKeepsUnknownRoot(t *testing.T) {
	previous := Object{"profiles": []Object{}, "future": Object{"nested": true}}
	r, e := RenderRelayProfiles(previous, nil)
	if e != nil {
		t.Fatal(e)
	}
	equivalent(t, r, previous)
}
func TestTUICRequiresSeparateCore(t *testing.T) {
	users := []Object{{"id": "0123456789abcdef", "protocol": "tuic", "secret": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}}
	cfg := XrayRenderConfig{Path: "/vless-0123456789abcdef01234567", TLSReady: true}
	if _, e := RenderXray(cfg, users); !errors.Is(e, ErrTUICExternalCore) {
		t.Fatalf("missing explicit external core error: %v", e)
	}
	tuic, e := RenderTUIC(cfg, users)
	if e != nil || tuic == nil {
		t.Fatalf("TUIC config: %v", e)
	}
	cfg.TUICManagedExternally = true
	cfg.TUICStatsAddress = "127.0.0.1:10086"
	xray, e := RenderXray(cfg, users)
	if e != nil {
		t.Fatal(e)
	}
	in, _ := array(xray["inbounds"])
	if len(in) != 0 {
		t.Fatal("TUIC leaked into Xray document")
	}
	cfg.Routing = Object{"ipv4_domains": []string{"domain:example.net"}}
	if _, e = RenderTUIC(cfg, users); e == nil {
		t.Fatal("unsupported policy silently bypassed")
	}
	if _, e = RenderXray(cfg, users); e == nil {
		t.Fatal("external TUIC policy silently bypassed")
	}
	cfg.Routing = nil
	cfg.Warp = Object{"private_key": "fixture", "users": []string{"0123456789abcdef"}}
	if _, e = RenderTUIC(cfg, users); e == nil {
		t.Fatal("TUIC WARP silently bypassed")
	}
	cfg.Warp = nil
	cfg.Cascades = []Object{{"mode": "all", "enabled": true}}
	if _, e = RenderTUIC(cfg, users); e == nil {
		t.Fatal("TUIC cascade silently bypassed")
	}
}

func TestTUICStatsFeatureAndParse(t *testing.T) {
	if VerifyTUICStatsBuild("sing-box version 1.14.11\nTags: with_quic\n") == nil {
		t.Fatal("missing stats capability accepted")
	}
	if e := VerifyTUICStatsBuild("sing-box version 1.14.11\nTags: with_quic,with_v2ray_api\n"); e != nil {
		t.Fatal(e)
	}
	users := []Object{{"id": "0123456789abcdef", "protocol": "tuic"}, {"id": "1111111111111111", "protocol": "vless"}}
	cfg := XrayRenderConfig{TLSReady: true, TUICStatsAddress: "0.0.0.0:10086"}
	users[0]["secret"] = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	if _, e := RenderTUIC(cfg, users); e == nil {
		t.Fatal("public stats listener accepted")
	}
	response := Object{"stat": []Object{{"name": "user>>>panel:0123456789abcdef>>>traffic>>>uplink", "value": "123456789012"}, {"name": "user>>>panel:0123456789abcdef>>>traffic>>>downlink", "value": 42}, {"name": "user>>>panel:1111111111111111>>>traffic>>>uplink", "value": 100}, {"name": "inbound>>>tuic5>>>traffic>>>uplink", "value": 333}}}
	got, e := ParseTUICStats(users, response)
	if e != nil {
		t.Fatal(e)
	}
	equivalent(t, got, Object{"0123456789abcdef": Object{"up": 123456789012, "down": 42}})
}

func TestTUICAuthenticatedBridgePolicy(t *testing.T) {
	a := "0123456789abcdef"
	b := "1111222233334444"
	users := []Object{{"id": a, "protocol": "tuic", "secret": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}, {"id": b, "protocol": "tuic", "secret": "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"}, {"id": "f000000000000000", "protocol": "mtproto", "backend_port": 10089}}
	cfg := XrayRenderConfig{Path: "/vless-0123456789abcdef01234567", TLSReady: true, TUICManagedExternally: true, TUICStatsAddress: "127.0.0.1:10086", TUICBridgeKey: make([]byte, 32), TUICBridgeOccupied: []int{10087}, Bypass: Object{"hopping_ports": []int{10088}, "least_ping": true}, Routing: Object{"block_torrents": true, "direct_ips": []string{"geoip:private"}, "direct_domains": []string{"domain:direct.example.test"}, "ipv4_domains": []string{"domain:ipv4.example.test"}}, Warp: Object{"private_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "users": []string{a}}, Cascades: []Object{{"id": "aaaaaaaaaaaaaaaa", "enabled": true, "mode": "users", "users": []string{b}, "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeee0001", "address": "cascade-one.example.test", "port": 443, "network": "xhttp", "security": "tls", "stream": Object{"xhttpSettings": Object{"path": "/vless-example"}}}, {"id": "bbbbbbbbbbbbbbbb", "enabled": true, "mode": "all", "uuid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeee0002", "address": "cascade-two.example.test", "port": 443, "network": "tcp", "security": "tls"}}}
	bridge, e := PlanTUICBridge(cfg, users)
	if e != nil {
		t.Fatal(e)
	}
	if bridge.Port != 10090 || len(bridge.Users) != 2 || bridge.Users[0].UUID == bridge.Users[1].UUID || bridge.Users[0].UUID == str(users[0]["secret"]) {
		t.Fatal("bridge plan collision or leaked credential")
	}
	again, e := PlanTUICBridge(cfg, users)
	if e != nil {
		t.Fatal(e)
	}
	equivalent(t, bridge, again)
	conflict := cfg
	conflict.TUICBridgePort = 10089
	if _, e = PlanTUICBridge(conflict, users); e == nil {
		t.Fatal("bridge port colliding with existing direct user accepted")
	}
	conflict = cfg
	conflict.TUICBridgeOccupied = nil
	if _, e = PlanTUICBridge(conflict, users); e == nil {
		t.Fatal("bridge without inspected port inventory accepted")
	}
	conflict = cfg
	conflict.TUICBridgeKey = []byte("too-short")
	if _, e = PlanTUICBridge(conflict, users); e == nil {
		t.Fatal("weak bridge key accepted")
	}
	xray, e := RenderXray(cfg, users)
	if e != nil {
		t.Fatal(e)
	}
	sing, e := RenderTUIC(cfg, users)
	if e != nil {
		t.Fatal(e)
	}
	in, _ := array(xray["inbounds"])
	if len(in) != 1 {
		t.Fatalf("expected one private Xray bridge, got %d", len(in))
	}
	inbound, _ := object(in[0])
	if str(inbound["tag"]) != "tuic-bridge" || str(inbound["listen"]) != "127.0.0.1" {
		t.Fatal("bridge not isolated")
	}
	rout, _ := object(xray["routing"])
	rules, _ := array(rout["rules"])
	if len(rules) != 7 {
		t.Fatalf("routing precedence changed: %d", len(rules))
	}
	want := []string{"blocked", "direct", "direct", "ipv4", "warp", "cascade-bbbbbbbbbbbbbbbb", ""}
	// Per-user cascade must remain before catch-all; exact ID is fixture above.
	want[5] = "cascade-aaaaaaaaaaaaaaaa"
	for i, v := range rules {
		r, _ := object(v)
		if str(r["outboundTag"]) != want[i] {
			t.Fatalf("routing rule %d changed: %+v", i, r)
		}
	}
	last, _ := object(rules[6])
	if str(last["balancerTag"]) != "cascade-pool" {
		t.Fatal("leastPing not retained")
	}
	tags, _ := array(last["inboundTag"])
	if str(tags[len(tags)-1]) != "tuic-bridge" {
		t.Fatal("TUIC catch-all bridge missing")
	}
	policy, _ := object(xray["policy"])
	levels, _ := object(policy["levels"])
	level1, _ := object(levels["1"])
	if truth(level1["statsUserUplink"]) || truth(level1["statsUserDownlink"]) {
		t.Fatal("Xray bridge double counts user traffic")
	}
	setting, _ := object(inbound["settings"])
	clients, _ := array(setting["clients"])
	sbOut, _ := array(sing["outbounds"])
	if len(sbOut) != 2 {
		t.Fatal("unexpected fallback outbound")
	}
	for idx, raw := range sbOut {
		out, _ := object(raw)
		client, _ := object(clients[idx])
		if str(out["type"]) != "vless" || str(out["server"]) != "127.0.0.1" || str(out["packet_encoding"]) != "xudp" || str(out["uuid"]) != str(client["id"]) {
			t.Fatal("bridge endpoint/auth mismatch")
		}
	}
	sbRoute, _ := object(sing["route"])
	sbRules, _ := array(sbRoute["rules"])
	if len(sbRules) != 3 {
		t.Fatal("bridge requires two auth rules and terminal reject")
	}
	deny, _ := object(sbRules[2])
	if str(deny["action"]) != "reject" {
		t.Fatal("bridge missing terminal reject")
	}
	for idx, uid := range []string{a, b} {
		rule, _ := object(sbRules[idx])
		auth, _ := array(rule["auth_user"])
		if len(auth) != 1 || str(auth[0]) != "panel:"+uid {
			t.Fatal("per-user bridge rule mismatch")
		}
	}
}
