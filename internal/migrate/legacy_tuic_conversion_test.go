package migrate

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

func conversionFixture(t *testing.T, active, legacy bool) LegacyTUICConversionInput {
	t.Helper()
	d, key := makePreflightFixture(t, active)
	x := d[0]
	if legacy {
		users, e := preflightRows(d[2]["users"])
		if e != nil {
			t.Fatal(e)
		}
		clients, e := legacyTUICUsers(users)
		if e != nil {
			t.Fatal(e)
		}
		old, e := expectedLegacyTUIC(clients, false)
		if e != nil {
			t.Fatal(e)
		}
		rows, e := preflightRows(x["inbounds"])
		if e != nil {
			t.Fatal(e)
		}
		newRows := []any{}
		for _, r := range rows {
			if r["tag"] == "tuic-bridge" {
				newRows = append(newRows, old)
			} else {
				newRows = append(newRows, r)
			}
		}
		x["inbounds"] = newRows
		delete(x["policy"].(map[string]any)["levels"].(map[string]any), "1")
		x["routing"] = protocols.Object{"rules": []any{protocols.Object{"type": "field", "domain": []string{"example.test"}, "outboundTag": "direct"}, protocols.Object{"type": "field", "inboundTag": []string{"vless-xhttp", "tuic5"}, "outboundTag": "direct"}}}
		x["log"] = protocols.Object{"loglevel": "error"}
	}
	raw := func(m protocols.Object) []byte {
		b, e := nativeJSONBytes(m)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	out := LegacyTUICConversionInput{Xray: raw(x), Registry: raw(d[2]), Panel: raw(d[3]), Relay: raw(d[4]), BridgeKey: key, BridgePort: 10087, OccupiedBridgePorts: []int{}, Path: "/vless-0123456789abcdef01234567", TLSReady: active}
	if active && !legacy {
		out.SeparateTUIC = raw(d[1])
	}
	return out
}
func TestLegacyTUICConversionInactiveAndAlreadyNative(t *testing.T) {
	for _, active := range []bool{false, true} {
		i := conversionFixture(t, active, false)
		p, e := PlanLegacyTUICConversion(i)
		if e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(p.OldXray, i.Xray) || !bytes.Equal(p.NewXray, i.Xray) {
			t.Fatal("no conversion changed existing Xray bytes")
		}
		if active {
			if p.Mode != "already-native" || !bytes.Equal(i.SeparateTUIC, p.NewTUIC) {
				t.Fatal("native core changed")
			}
		} else {
			if p.Mode != "inactive" {
				t.Fatal("incorrect dormant plan")
			}
			m, e := preflightObject(p.NewTUIC)
			if e != nil || !reflect.DeepEqual(m, dormantTUICDocument()) {
				t.Fatal("inactive listener emitted")
			}
		}
	}
}
func TestLegacyTUICConversionPreservesRoutingCredentialsAndRollback(t *testing.T) {
	i := conversionFixture(t, true, true)
	p, e := PlanLegacyTUICConversion(i)
	if e != nil {
		t.Fatal(e)
	}
	if p.Mode != "legacy-active" || p.ActiveUsers != 1 || p.PublicPort != 9443 || p.BridgePort != 10087 || !bytes.Equal(p.OldXray, i.Xray) || len(p.OldTUIC) != 0 {
		t.Fatal("incorrect conversion or rollback material")
	}
	old, _ := preflightObject(i.Xray)
	next, _ := preflightObject(p.NewXray)
	tuic, _ := preflightObject(p.NewTUIC)
	for _, k := range []string{"log", "outbounds", "api", "stats"} {
		if !reflect.DeepEqual(old[k], next[k]) {
			t.Fatalf("unrelated Xray config changed: %s", k)
		}
	}
	r, _ := preflightRows(next["routing"].(map[string]any)["rules"])
	tags := r[1]["inboundTag"].([]any)
	if tags[0] != "vless-xhttp" || tags[1] != "tuic-bridge" {
		t.Fatal("route selector not replaced exactly")
	}
	in, _ := preflightRows(tuic["inbounds"])
	u, _ := preflightRows(in[0]["users"])
	if u[0]["uuid"] != "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" || u[0]["password"] != u[0]["uuid"] {
		t.Fatal("TUIC client credentials changed")
	}
	xs, _ := preflightRows(next["inbounds"])
	for _, v := range xs {
		if v["tag"] == "tuic-bridge" {
			cl, _ := preflightRows(v["settings"].(map[string]any)["clients"])
			if cl[0]["id"] == u[0]["uuid"] || v["listen"] != "127.0.0.1" {
				t.Fatal("public credentials leaked into private bridge")
			}
		}
	}
}
func TestLegacyTUICConversionRejectsUnsafeVariants(t *testing.T) {
	for _, kind := range []string{"wrong-pass", "port", "tls", "collision", "selector", "mixed", "duplicate", "active-separate"} {
		t.Run(kind, func(t *testing.T) {
			i := conversionFixture(t, true, true)
			x, _ := preflightObject(i.Xray)
			rows, _ := preflightRows(x["inbounds"])
			for _, r := range rows {
				if r["tag"] == "tuic5" {
					switch kind {
					case "wrong-pass":
						c, _ := preflightRows(r["settings"].(map[string]any)["clients"])
						c[0]["password"] = "different"
					case "port":
						r["port"] = 9444
					case "duplicate":
						x["inbounds"] = append(x["inbounds"].([]any), r)
					case "mixed":
						x["inbounds"] = append(x["inbounds"].([]any), protocols.Object{"tag": "tuic-bridge"})
					}
				}
			}
			switch kind {
			case "tls":
				i.TLSReady = false
			case "collision":
				i.OccupiedBridgePorts = []int{10087}
			case "selector":
				x["routing"].(map[string]any)["unexpected"] = "tuic5"
			case "active-separate":
				i.SeparateTUIC = conversionFixture(t, true, false).SeparateTUIC
			}
			i.Xray, _ = nativeJSONBytes(x)
			if _, e := PlanLegacyTUICConversion(i); e == nil {
				t.Fatal("unsafe conversion accepted")
			}
		})
	}
}
