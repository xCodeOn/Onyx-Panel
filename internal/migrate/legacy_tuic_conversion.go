package migrate

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

// LegacyTUICConversionInput is a pure, installer-only draft built from exact
// verified registry/configuration bytes. No file writes, DNS, subprocesses or
// host operations occur here. The installer must validate both core candidates,
// capture traffic/service state and durable old artifacts, then activate under
// a separately qualified transaction; this draft is not an activation receipt.
type LegacyTUICConversionInput struct {
	Xray, SeparateTUIC, Registry, Panel, Relay []byte
	BridgeKey                                  []byte
	BridgePort                                 int
	OccupiedBridgePorts                        []int
	Path                                       string
	Unbound, TLSReady                          bool
}
type LegacyTUICConversion struct {
	Mode                               string // inactive, already-native, legacy-active
	OldXray, OldTUIC, NewXray, NewTUIC []byte
	ActiveUsers                        int
	PublicPort                         int
	BridgePort                         int
}

func dormantTUICDocument() protocols.Object { return protocols.Object{"inbounds": []any{}} }
func nativeJSONBytes(o protocols.Object) ([]byte, error) {
	b, e := json.MarshalIndent(o, "", "  ")
	if e != nil {
		return nil, e
	}
	return append(b, '\n'), nil
}
func legacyTUICUsers(users []protocols.Object) ([]protocols.Object, error) {
	out := []protocols.Object{}
	ids, creds := map[string]bool{}, map[string]bool{}
	for _, u := range users {
		if u["protocol"] != "tuic" {
			continue
		}
		enabled := true
		if v, exists := u["enabled"]; exists {
			var ok bool
			enabled, ok = v.(bool)
			if !ok {
				return nil, errors.New("invalid legacy TUIC enabled flag")
			}
		}
		if !enabled {
			continue
		}
		id, iok := u["id"].(string)
		secret, sok := u["secret"].(string)
		if !iok || !sok || id == "" || secret == "" || ids[id] || creds[strings.ToLower(secret)] {
			return nil, errors.New("ambiguous legacy TUIC identity")
		}
		if p, exists := u["backend_port"]; exists && p != json.Number("9443") {
			return nil, errors.New("legacy custom TUIC port is not supported by fixed native runtime")
		}
		ids[id] = true
		creds[strings.ToLower(secret)] = true
		out = append(out, protocols.Object{"id": secret, "password": secret, "email": "panel:" + id, "level": 0})
	}
	return out, nil
}
func expectedLegacyTUIC(clients []protocols.Object, ipv6 bool) (protocols.Object, error) {
	listen := "0.0.0.0"
	if ipv6 {
		listen = "::"
	}
	return normalizedPreflight(protocols.Object{"tag": "tuic5", "listen": listen, "port": 9443, "protocol": "tuic", "settings": protocols.Object{"version": 5, "congestion_control": "bbr", "auth_mode": "uuid", "zero_rtt_handshake": false, "clients": clients}, "streamSettings": protocols.Object{"network": "tcp", "security": "tls", "tlsSettings": protocols.Object{"alpn": []string{"h3"}, "minVersion": "1.3", "certificates": []protocols.Object{{"certificateFile": "/etc/onyx-panel-xray/tls/domain.crt", "keyFile": "/etc/onyx-panel-xray/tls/domain.key"}}}}, "sniffing": protocols.Object{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}})
}

// Only the old inboundTag selector is rewritten. Match order, other policy
// fields, and all per-user identifiers remain unchanged. Reject unrecognized
// references rather than silently dropping a route.
func rewriteLegacyTUICRouting(doc protocols.Object) error {
	if raw, exists := doc["routing"]; exists {
		routing, ok := raw.(map[string]any)
		if !ok {
			return errors.New("invalid legacy routing object")
		}
		if v, exists := routing["rules"]; exists {
			rules, e := preflightRows(v)
			if e != nil {
				return e
			}
			for _, r := range rules {
				if tags, exists := r["inboundTag"]; exists {
					a, ok := tags.([]any)
					if !ok {
						return errors.New("unsupported legacy inbound tag selector")
					}
					for i, v := range a {
						s, ok := v.(string)
						if !ok {
							return errors.New("invalid inbound tag selector")
						}
						if s == "tuic5" {
							a[i] = "tuic-bridge"
						}
					}
				}
			}
		}
	}
	// Look for leftover exact old tag references anywhere else. No generic
	// string replacements, so credential/host/path content is not altered.
	var contains func(any) bool
	contains = func(v any) bool {
		switch x := v.(type) {
		case string:
			return x == "tuic5"
		case []any:
			for _, y := range x {
				if contains(y) {
					return true
				}
			}
		case map[string]any:
			for _, y := range x {
				if contains(y) {
					return true
				}
			}
		}
		return false
	}
	if contains(doc) {
		return errors.New("unsupported legacy TUIC tag reference")
	}
	return nil
}
func PlanLegacyTUICConversion(i LegacyTUICConversionInput) (LegacyTUICConversion, error) {
	var out LegacyTUICConversion
	if !nonZero(i.BridgeKey, 32) || !protocols.TUICBridgeReserved(i.BridgePort) || i.OccupiedBridgePorts == nil {
		return out, errors.New("qualified bridge credentials/port inventory required")
	}
	for _, p := range i.OccupiedBridgePorts {
		if p == i.BridgePort {
			return out, errors.New("chosen bridge port occupied")
		}
	}
	x, e := preflightObject(i.Xray)
	if e != nil {
		return out, e
	}
	reg, e := preflightObject(i.Registry)
	if e != nil {
		return out, e
	}
	panel, e := preflightObject(i.Panel)
	if e != nil {
		return out, e
	}
	relay, e := preflightObject(i.Relay)
	if e != nil {
		return out, e
	}
	users, e := preflightRows(reg["users"])
	if e != nil {
		return out, e
	}
	clients, e := legacyTUICUsers(users)
	if e != nil {
		return out, e
	}
	currentRows, e := preflightRows(x["inbounds"])
	if e != nil {
		return out, e
	}
	oldIndex := -1
	nativeBridge := false
	for n, row := range currentRows {
		if row["protocol"] == "tuic" || row["tag"] == "tuic5" {
			if oldIndex >= 0 {
				return out, errors.New("duplicate legacy TUIC inbound")
			}
			oldIndex = n
		}
		if row["tag"] == "tuic-bridge" {
			if nativeBridge {
				return out, errors.New("duplicate native TUIC bridge")
			}
			nativeBridge = true
		}
	}
	dormant := dormantTUICDocument()
	var oldSeparate protocols.Object
	if len(i.SeparateTUIC) > 0 {
		oldSeparate, e = preflightObject(i.SeparateTUIC)
		if e != nil {
			return out, e
		}
	}
	out = LegacyTUICConversion{OldXray: append([]byte(nil), i.Xray...), OldTUIC: append([]byte(nil), i.SeparateTUIC...), ActiveUsers: len(clients), PublicPort: 9443, BridgePort: i.BridgePort}
	if oldIndex < 0 {
		if len(clients) == 0 {
			if nativeBridge {
				return LegacyTUICConversion{}, errors.New("stale native bridge with no active TUIC")
			}
			if oldSeparate == nil {
				oldSeparate = dormant
			}
			if e = validatePreprovisionedDualCore(x, oldSeparate, reg, panel, relay, i.BridgeKey, i.BridgePort, i.Path, i.Unbound); e != nil {
				return LegacyTUICConversion{}, e
			}
			out.Mode = "inactive"
			out.NewXray = append([]byte(nil), i.Xray...)
			if len(i.SeparateTUIC) > 0 {
				out.NewTUIC = append([]byte(nil), i.SeparateTUIC...)
			} else {
				out.NewTUIC, e = nativeJSONBytes(dormant)
			}
			return out, e
		}
		if !nativeBridge || oldSeparate == nil {
			return LegacyTUICConversion{}, errors.New("active TUIC registry has neither compatible legacy nor native core")
		}
		if !i.TLSReady {
			return LegacyTUICConversion{}, errors.New("active TUIC requires verified TLS certificate pair")
		}
		if e = validatePreprovisionedDualCore(x, oldSeparate, reg, panel, relay, i.BridgeKey, i.BridgePort, i.Path, i.Unbound); e != nil {
			return LegacyTUICConversion{}, e
		}
		out.Mode = "already-native"
		out.NewXray = append([]byte(nil), i.Xray...)
		out.NewTUIC = append([]byte(nil), i.SeparateTUIC...)
		return out, nil
	}
	if len(clients) == 0 || nativeBridge || !i.TLSReady {
		return LegacyTUICConversion{}, errors.New("ambiguous or inactive legacy TUIC configuration")
	}
	if oldSeparate != nil {
		rows, e := preflightRows(oldSeparate["inbounds"])
		if e != nil || len(rows) != 0 {
			return LegacyTUICConversion{}, errors.New("existing separate core already has active inbounds; refuse conversion")
		}
		bootstrap := protocols.Object{"log": protocols.Object{"level": "warn"}, "inbounds": []any{}, "outbounds": []any{protocols.Object{"type": "direct", "tag": "direct"}}}
		if !reflect.DeepEqual(oldSeparate, dormant) && !reflect.DeepEqual(oldSeparate, bootstrap) {
			return LegacyTUICConversion{}, errors.New("existing dormant separate core differs from known native placeholder")
		}
	}
	bypass, _ := panel["bypass"].(map[string]any)
	ipv6, _ := protocols.NormalizeBypass(bypass)["ipv6"].(bool)
	oldWant, e := expectedLegacyTUIC(clients, ipv6)
	if e != nil || !reflect.DeepEqual(currentRows[oldIndex], oldWant) {
		return LegacyTUICConversion{}, errors.New("legacy TUIC inbound differs from registry/pinned baseline")
	}
	cfg := protocols.XrayRenderConfig{Path: i.Path, TLSReady: true, Unbound: i.Unbound, Bypass: bypass, TUICManagedExternally: true, TUICStatsAddress: "127.0.0.1:10086", TUICBridgeKey: i.BridgeKey, TUICBridgePort: i.BridgePort, TUICBridgeOccupied: append([]int{}, i.OccupiedBridgePorts...)}
	expected, e := protocols.RenderXray(cfg, users)
	if e != nil {
		return LegacyTUICConversion{}, e
	}
	wantRows, e := preflightRows(expected["inbounds"])
	if e != nil {
		return LegacyTUICConversion{}, e
	}
	var bridge protocols.Object
	for _, r := range wantRows {
		if r["tag"] == "tuic-bridge" {
			bridge = r
		}
	}
	if bridge == nil {
		return LegacyTUICConversion{}, errors.New("native bridge missing from renderer")
	}
	// Preserve exact existing non-TUIC configuration. Only add level 1 no-user
	// stats and replace old selected inbound, preserving list order.
	policy, ok := x["policy"].(map[string]any)
	if !ok {
		return LegacyTUICConversion{}, errors.New("legacy Xray accounting unavailable")
	}
	levels, ok := policy["levels"].(map[string]any)
	if !ok || levels["1"] != nil {
		return LegacyTUICConversion{}, errors.New("legacy Xray level 1 already reserved")
	}
	levels["1"] = protocols.Object{"statsUserUplink": false, "statsUserDownlink": false}
	currentRows[oldIndex] = bridge
	in := make([]any, len(currentRows))
	for n, r := range currentRows {
		in[n] = r
	}
	x["inbounds"] = in
	if e = rewriteLegacyTUICRouting(x); e != nil {
		return LegacyTUICConversion{}, e
	}
	tuic, e := protocols.RenderTUIC(cfg, users)
	if e != nil || tuic == nil {
		return LegacyTUICConversion{}, errors.New("separate TUIC candidate unavailable")
	}
	if e = validatePreprovisionedDualCore(x, tuic, reg, panel, relay, i.BridgeKey, i.BridgePort, i.Path, i.Unbound); e != nil {
		return LegacyTUICConversion{}, e
	}
	out.Mode = "legacy-active"
	out.NewXray, e = nativeJSONBytes(x)
	if e != nil {
		return LegacyTUICConversion{}, e
	}
	out.NewTUIC, e = nativeJSONBytes(tuic)
	return out, e
}
