package protocols

import (
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// RenderRelayProfiles replaces panel-owned profiles while retaining unmanaged
// profiles in their original order and preserving unknown root fields.
func RenderRelayProfiles(previous Object, list []Object) (Object, error) {
	out, e := clone(previous)
	if e != nil {
		return nil, e
	}
	rows, e := registry(out, "profiles", true)
	if e != nil {
		return nil, e
	}
	keep := []Object{}
	for _, p := range rows {
		if !strings.HasPrefix(str(p["name"]), "panel:") {
			keep = append(keep, p)
		}
	}
	for _, u := range list {
		if !truth(value(u, "enabled", true)) || str(value(u, "protocol", "web")) != "web" {
			continue
		}
		id, secret := str(u["id"]), str(u["secret"])
		if id == "" || secret == "" || !validLine(id) || !validLine(secret) {
			return nil, fmt.Errorf("invalid WEB profile")
		}
		port, e := integer(u["backend_port"])
		if e != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("invalid WEB backend port")
		}
		keep = append(keep, Object{"name": "panel:" + id, "secret": secret, "backend": fmt.Sprintf("127.0.0.1:%d", port), "carrier_mode": "https"})
	}
	out["profiles"] = keep
	return out, nil
}

// XrayRenderConfig captures every external state input. TLSReady and Unbound
// come from the deployment layer; rendering never probes paths or services.
type XrayRenderConfig struct {
	Path, CertFile, KeyFile, APIAddress string
	VLESSPort, HysteriaPort, TUICPort   int
	TLSReady, Unbound                   bool
	Bypass, Reality, Routing, Warp      Object
	Cascades                            []Object

	// TUICManagedExternally is only for a controller which atomically provisions
	// and validates the distinct TUIC core, including policy and accounting.
	TUICManagedExternally bool
	// TUICStatsAddress must be loopback and nonzero when enabling external TUIC.
	TUICStatsAddress string
	// Stable root-owned 32-byte installation secret. Never included in public
	// profile links or logs; both renderers derive matching internal credentials.
	TUICBridgeKey  []byte
	TUICBridgePort int
	// Explicit inspected foreign TCP listener ports (exclude the previously
	// verified managed bridge only). Non-nil inventory required for bridge mode.
	TUICBridgeOccupied []int
}

var ErrTUICExternalCore = errors.New("TUIC requires a separate compatible core; pinned Xray does not support a TUIC inbound")

var renderUID = regexp.MustCompile("^[a-f0-9]{16}$")

func (c XrayRenderConfig) defaults() XrayRenderConfig {
	if c.CertFile == "" {
		c.CertFile = "/etc/onyx-panel-xray/tls/domain.crt"
	}
	if c.KeyFile == "" {
		c.KeyFile = "/etc/onyx-panel-xray/tls/domain.key"
	}
	if c.APIAddress == "" {
		c.APIAddress = "127.0.0.1:10085"
	}
	if c.VLESSPort == 0 {
		c.VLESSPort = 10000
	}
	if c.HysteriaPort == 0 {
		c.HysteriaPort = 8443
	}
	if c.TUICPort == 0 {
		c.TUICPort = 9443
	}
	return c
}
func xraySniffing() Object {
	return Object{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}
}
func xrayTLS(c XrayRenderConfig) Object {
	return Object{"alpn": []string{"h3"}, "minVersion": "1.3", "certificates": []Object{{"certificateFile": c.CertFile, "keyFile": c.KeyFile}}}
}

// RenderXray produces a newly managed Xray document, as the legacy sync code
// did. Protocol daemon validation is essential before deploying this output.
func RenderXray(c XrayRenderConfig, list []Object) (Object, error) {
	bridgeEnabled := false
	c = c.defaults()
	path, e := ValidateXrayPath(c.Path)
	if e != nil {
		return nil, fmt.Errorf("Invalid stored VLESS path")
	}
	for _, p := range []int{c.VLESSPort, c.HysteriaPort, c.TUICPort} {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid Xray listener port")
		}
	}
	bypass := NormalizeBypass(c.Bypass)
	vless, hysteria, tuic := []Object{}, []Object{}, []Object{}
	for _, u := range list {
		if !truth(value(u, "enabled", true)) {
			continue
		}
		p := str(value(u, "protocol", "web"))
		if p != "vless" && p != "hysteria" && p != "tuic" {
			continue
		}
		id, secret := str(u["id"]), str(u["secret"])
		if id == "" || secret == "" || !validLine(id) || !validLine(secret) {
			return nil, fmt.Errorf("invalid Xray profile")
		}
		email := "panel:" + id
		switch p {
		case "vless":
			vless = append(vless, Object{"id": secret, "email": email, "level": 0})
		case "hysteria":
			hysteria = append(hysteria, Object{"auth": secret, "email": email, "level": 0})
		case "tuic":
			tuic = append(tuic, Object{"id": secret, "password": secret, "email": email, "level": 0})
		}
	}
	in := []Object{}
	listen := "0.0.0.0"
	if truth(bypass["ipv6"]) {
		listen = "::"
	}
	reality, e := RealityInbound(c.Reality, list)
	if e != nil {
		return nil, e
	}
	if reality != nil {
		reality["listen"] = listen
		in = append(in, reality)
		for _, hop := range bypass["hopping_ports"].([]int) {
			copy, e := clone(reality)
			if e != nil {
				return nil, e
			}
			copy["tag"] = fmt.Sprintf("vless-reality-%d", hop)
			copy["port"] = hop
			in = append(in, copy)
		}
	}
	if len(vless) > 0 {
		in = append(in, Object{"tag": "vless-xhttp", "listen": "127.0.0.1", "port": c.VLESSPort, "protocol": "vless", "settings": Object{"clients": vless, "decryption": "none"}, "streamSettings": Object{"network": "xhttp", "security": "none", "xhttpSettings": Object{"path": path, "mode": "auto"}}, "sniffing": xraySniffing()})
	}
	if len(hysteria) > 0 {
		if !c.TLSReady {
			return nil, fmt.Errorf("TLS certificate for Hysteria 2 is not ready")
		}
		in = append(in, Object{"tag": "hysteria2", "listen": listen, "port": c.HysteriaPort, "protocol": "hysteria", "settings": Object{"version": 2, "clients": hysteria}, "streamSettings": Object{"network": "hysteria", "security": "tls", "tlsSettings": xrayTLS(c), "hysteriaSettings": Object{"version": 2, "udpIdleTimeout": 60}}, "sniffing": xraySniffing()})
	}
	if len(tuic) > 0 {
		if !c.TLSReady {
			return nil, fmt.Errorf("TLS certificate for TUIC is not ready")
		}
		if !c.TUICManagedExternally {
			return nil, ErrTUICExternalCore
		}
		// Validate the policy before excluding TUIC from this Xray-only
		// document. The actual separate core must then be applied atomically.
		if c.TUICStatsAddress == "" {
			return nil, fmt.Errorf("TUIC requires a verified loopback per-user traffic accounting endpoint")
		}
		if _, e := RenderTUIC(c, list); e != nil {
			return nil, e
		}
		bridge, e := PlanTUICBridge(c, list)
		if e != nil {
			return nil, e
		}
		if len(bridge.Users) > 0 {
			bridgeEnabled = true
			clients := []Object{}
			for _, u := range bridge.Users {
				clients = append(clients, Object{"id": u.UUID, "email": "panel:" + u.ID, "level": 1})
			}
			in = append(in, Object{"tag": "tuic-bridge", "listen": "127.0.0.1", "port": bridge.Port, "protocol": "vless", "settings": Object{"clients": clients, "decryption": "none"}, "streamSettings": Object{"network": "tcp", "security": "none"}, "sniffing": xraySniffing()})
		} else {
			filtered := []Object{}
			for _, u := range list {
				if str(u["protocol"]) != "tuic" {
					filtered = append(filtered, u)
				}
			}
			list = filtered
		}
	}
	cfg := Object{"log": Object{"loglevel": "warning"}, "api": Object{"tag": "api", "listen": c.APIAddress, "services": []string{"StatsService"}}, "stats": Object{}, "policy": Object{"levels": Object{"0": Object{"statsUserUplink": true, "statsUserDownlink": true}}, "system": Object{"statsInboundUplink": true, "statsInboundDownlink": true}}, "inbounds": in}
	if bridgeEnabled {
		levels := cfg["policy"].(Object)["levels"].(Object)
		levels["1"] = Object{"statsUserUplink": false, "statsUserDownlink": false}
	}
	if c.Unbound {
		cfg["dns"] = Object{"servers": []string{"127.0.0.1"}}
	}
	outs, rules, e := RoutingAdditions(c.Routing)
	if e != nil {
		return nil, e
	}
	warpOut, warpRules := renderWarpAdditions(c.Warp, list)
	casOut, casRules, bal, e := renderCascadeAdditions(c.Cascades, list, truth(bypass["least_ping"]), bridgeEnabled)
	if e != nil {
		return nil, e
	}
	cfg["outbounds"] = append(append(append([]Object{{"tag": "direct", "protocol": "freedom"}}, outs...), warpOut...), casOut...)
	rules = append(append(rules, warpRules...), casRules...)
	routing := Object{}
	if len(rules) > 0 {
		routing["rules"] = rules
	}
	if bal != nil {
		cfg["observatory"] = bal["observatory"]
		routing["balancers"] = bal["balancers"]
	}
	if len(routing) > 0 {
		cfg["routing"] = routing
	}
	// Return an independent candidate which cannot mutate caller-owned inputs.
	return clone(cfg)
}

const warpPeerDefault = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

func renderWarpAdditions(state Object, list []Object) ([]Object, []Object) {
	if !truth(state["private_key"]) || !truth(value(state, "peer_public_key", warpPeerDefault)) {
		return nil, nil
	}
	selected, _ := array(state["users"])
	wanted := map[string]bool{}
	for _, id := range selected {
		wanted[str(id)] = true
	}
	seen := map[string]bool{}
	emails := []string{}
	for _, u := range list {
		p := str(value(u, "protocol", "web"))
		id := str(u["id"])
		if truth(value(u, "enabled", true)) && (p == "vless" || p == "hysteria" || p == "tuic") && id != "" && wanted[id] && !seen[id] {
			emails = append(emails, "panel:"+id)
			seen[id] = true
		}
	}
	if len(emails) == 0 {
		return nil, nil
	}
	settings := Object{"secretKey": state["private_key"], "address": []any{value(state, "address", "172.16.0.2")}, "peers": []Object{{"publicKey": value(state, "peer_public_key", warpPeerDefault), "endpoint": value(state, "endpoint", "engage.cloudflareclient.com:2408")}}, "mtu": 1280}
	if truth(state["reserved"]) {
		settings["reserved"] = state["reserved"]
	}
	return []Object{{"tag": "warp", "protocol": "wireguard", "settings": settings}}, []Object{{"type": "field", "user": emails, "outboundTag": "warp"}}
}

func renderCascadeAdditions(records, list []Object, leastPing, bridgeEnabled bool) ([]Object, []Object, Object, error) {
	eligible := map[string]bool{}
	for _, u := range list {
		p, id := str(u["protocol"]), str(u["id"])
		if truth(value(u, "enabled", true)) && (p == "vless" || p == "hysteria" || p == "tuic") && renderUID.MatchString(id) {
			eligible[id] = true
		}
	}
	enabled := []Object{}
	ids := map[string]bool{}
	for _, r := range records {
		if !truth(r["enabled"]) {
			continue
		}
		id := str(r["id"])
		if !renderUID.MatchString(id) || ids[id] {
			return nil, nil, nil, fmt.Errorf("invalid or duplicate cascade ID")
		}
		ids[id] = true
		enabled = append(enabled, r)
	}
	outs, rules := []Object{}, []Object{}
	assigned := map[string]bool{}
	tags := []string{}
	allTag := ""
	for _, r := range enabled {
		id := str(r["id"])
		tag := "cascade-" + id
		tags = append(tags, tag)
		port, e := integer(r["port"])
		if e != nil || port < 1 || port > 65535 {
			return nil, nil, nil, fmt.Errorf("invalid cascade port")
		}
		addr, uuid, network, security := str(r["address"]), str(r["uuid"]), str(r["network"]), str(r["security"])
		if addr == "" || uuid == "" || network == "" || security == "" {
			return nil, nil, nil, fmt.Errorf("incomplete cascade")
		}
		user := Object{"id": uuid, "encryption": "none", "level": 0}
		if truth(r["flow"]) {
			user["flow"] = r["flow"]
		}
		stream := Object{"network": network, "security": security}
		if v, ok := object(r["stream"]); ok {
			for k, val := range v {
				stream[k] = val
			}
		}
		outs = append(outs, Object{"tag": tag, "protocol": "vless", "settings": Object{"vnext": []Object{{"address": addr, "port": port, "users": []Object{user}}}}, "streamSettings": stream})
		if str(r["mode"]) == "users" {
			selected, _ := array(r["users"])
			emails := []string{}
			for _, u := range selected {
				id := str(u)
				if eligible[id] && !assigned[id] {
					emails = append(emails, "panel:"+id)
					assigned[id] = true
				}
			}
			if len(emails) > 0 {
				rules = append(rules, Object{"type": "field", "user": emails, "outboundTag": tag})
			}
		} else if str(r["mode"]) == "all" && allTag == "" {
			allTag = tag
		}
	}
	var bal Object
	if leastPing && len(tags) >= 2 {
		subjects := []string{}
		for _, tag := range tags {
			subjects = append(subjects, tag)
		}
		// Legacy xray_balancer returns singular "balancer" but sync_xray indexes
		// plural "balancers"; construct the intended plural collection directly.
		bal = Object{"observatory": Object{"subjectSelector": subjects, "enableConcurrency": true, "probeURL": "http://www.gstatic.com/generate_204", "probeInterval": "60s"}, "balancers": []Object{{"tag": "cascade-pool", "selector": []string{"cascade-"}, "strategy": Object{"type": "leastPing"}}}}
	}
	if allTag != "" {
		tags := []string{"vless-xhttp", "hysteria2"}
		if bridgeEnabled {
			tags = append(tags, "tuic-bridge")
		}
		rule := Object{"type": "field", "inboundTag": tags}
		if bal != nil {
			rule["balancerTag"] = "cascade-pool"
		} else {
			rule["outboundTag"] = allTag
		}
		rules = append(rules, rule)
	}
	return outs, rules, bal, nil
}

const TUICBridgeFirstPort = 10087
const TUICBridgeLastPort = 10119

type TUICBridgeUser struct{ ID, UUID string }
type TUICBridgePlan struct {
	Port  int
	Users []TUICBridgeUser
}

// PlanTUICBridge deterministically derives a private UUID per active TUIC
// user and selects an unused reserved loopback port. An explicit existing
// owned port remains stable when it still passes collision checks.
func PlanTUICBridge(c XrayRenderConfig, list []Object) (TUICBridgePlan, error) {
	c = c.defaults()
	result := TUICBridgePlan{}
	if len(c.TUICBridgeKey) == 0 {
		return result, nil
	}
	enabled := []Object{}
	publicIDs := map[string]bool{}
	for _, u := range list {
		if s := str(u["secret"]); s != "" {
			publicIDs[strings.ToLower(s)] = true
		}
		if str(u["protocol"]) == "tuic" && truth(value(u, "enabled", true)) {
			enabled = append(enabled, u)
		}
	}
	if len(enabled) == 0 {
		return result, nil
	}
	if len(c.TUICBridgeKey) != 32 {
		return result, fmt.Errorf("TUIC bridge requires a 32-byte installation secret")
	}
	if c.TUICBridgeOccupied == nil {
		return result, fmt.Errorf("TUIC bridge requires an inspected foreign-port inventory")
	}
	occupied := map[int]bool{c.VLESSPort: true, c.HysteriaPort: true, c.TUICPort: true}
	for _, p := range c.TUICBridgeOccupied {
		if p > 0 && p <= 65535 {
			occupied[p] = true
		}
	}
	for _, address := range []string{c.APIAddress, c.TUICStatsAddress} {
		if _, p, e := net.SplitHostPort(address); e == nil {
			if n, e := strconv.Atoi(p); e == nil {
				occupied[n] = true
			}
		}
	}
	if RealityEnabled(c.Reality) {
		if p, e := integer(c.Reality["port"]); e == nil {
			occupied[p] = true
		}
	}
	for _, p := range NormalizeBypass(c.Bypass)["hopping_ports"].([]int) {
		occupied[p] = true
	}
	for _, u := range list {
		for _, k := range []string{"backend_port", "stats_port"} {
			if p, e := integer(u[k]); e == nil && p > 0 {
				occupied[p] = true
			}
		}
	}
	p := c.TUICBridgePort
	if p == 0 {
		for p = TUICBridgeFirstPort; p <= TUICBridgeLastPort && occupied[p]; p++ {
		}
	}
	if p < TUICBridgeFirstPort || p > TUICBridgeLastPort || occupied[p] {
		return result, fmt.Errorf("TUIC bridge reserved port unavailable or occupied")
	}
	result.Port = p
	seen := map[string]bool{}
	for _, u := range enabled {
		id, secret := str(u["id"]), str(u["secret"])
		if !renderUID.MatchString(id) || secret == "" || seen[id] {
			return TUICBridgePlan{}, fmt.Errorf("invalid TUIC bridge profile")
		}
		m := hmac.New(sha256.New, c.TUICBridgeKey)
		m.Write([]byte("onyx-tuic-bridge-v1\x00"))
		m.Write([]byte(id))
		m.Write([]byte{0})
		m.Write([]byte(secret))
		b := m.Sum(nil)[:16]
		b[6] = b[6]&15 | 64
		b[8] = b[8]&63 | 128
		uuid := fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
		if publicIDs[uuid] {
			return TUICBridgePlan{}, fmt.Errorf("TUIC bridge credential collision")
		}
		publicIDs[uuid] = true
		seen[id] = true
		result.Users = append(result.Users, TUICBridgeUser{ID: id, UUID: uuid})
	}
	return result, nil
}

// RenderTUIC renders a separate sing-box-compatible TUIC v5 core document.
// With an authenticated private VLESS/XUDP bridge, Xray enforces the same
// routing policy as its native inbounds. Without that bridge it is direct
// only and rejects unsupported per-client policy rather than bypassing it.
func RenderTUIC(c XrayRenderConfig, list []Object) (Object, error) {
	c = c.defaults()
	clients := []Object{}
	ids := map[string]bool{}
	uuidRE := regexp.MustCompile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
	for _, u := range list {
		if str(u["protocol"]) != "tuic" || !truth(value(u, "enabled", true)) {
			continue
		}
		id, secret := str(u["id"]), str(u["secret"])
		if !renderUID.MatchString(id) || !uuidRE.MatchString(secret) || ids[id] {
			return nil, fmt.Errorf("invalid TUIC profile")
		}
		ids[id] = true
		clients = append(clients, Object{"name": "panel:" + id, "uuid": secret, "password": secret})
	}
	if len(clients) == 0 {
		return nil, nil
	}
	if !c.TLSReady {
		return nil, fmt.Errorf("TLS certificate for TUIC is not ready")
	}
	if c.TUICPort < 1 || c.TUICPort > 65535 {
		return nil, fmt.Errorf("invalid TUIC listener port")
	}
	routing, e := NormalizeRouting(c.Routing)
	if e != nil {
		return nil, e
	}
	bridge, e := PlanTUICBridge(c, list)
	if e != nil {
		return nil, e
	}
	rules := []Object{}
	outs := []Object{}
	final := ""
	statOutbounds := []string{}
	if len(bridge.Users) > 0 {
		for _, u := range bridge.Users {
			tag := "tuic-to-xray-" + u.ID
			outs = append(outs, Object{"type": "vless", "tag": tag, "server": "127.0.0.1", "server_port": bridge.Port, "uuid": u.UUID, "packet_encoding": "xudp"})
			rules = append(rules, Object{"inbound": []string{"tuic5"}, "auth_user": []string{"panel:" + u.ID}, "action": "route", "outbound": tag})
			statOutbounds = append(statOutbounds, tag)
		}
		// All configured TUIC users have a dedicated authenticated outbound.
		// No direct outbound exists in bridge mode; unmatched auth is rejected.
		rules = append(rules, Object{"inbound": []string{"tuic5"}, "action": "reject"})
		final = statOutbounds[0]
	} else {
		if len(routing["ipv4_domains"].([]string)) > 0 {
			return nil, fmt.Errorf("TUIC separate core: IPv4-domain routing is not yet supported; refusing to bypass routing policy")
		}
		if truth(c.Warp["private_key"]) && truth(value(c.Warp, "peer_public_key", warpPeerDefault)) {
			selected, _ := array(c.Warp["users"])
			for _, u := range selected {
				if ids[str(u)] {
					return nil, fmt.Errorf("TUIC separate core: per-client WARP is not yet supported; refusing to bypass routing policy")
				}
			}
		}
		for _, r := range c.Cascades {
			if !truth(r["enabled"]) {
				continue
			}
			if str(r["mode"]) == "all" {
				return nil, fmt.Errorf("TUIC separate core: catch-all cascades are not yet supported; refusing to bypass routing policy")
			}
			if str(r["mode"]) == "users" {
				selected, _ := array(r["users"])
				for _, u := range selected {
					if ids[str(u)] {
						return nil, fmt.Errorf("TUIC separate core: per-client cascades are not yet supported; refusing to bypass routing policy")
					}
				}
			}
		}
		// Direct-domain/IP matching has no effect when every route falls back to
		// direct. Torrent blocking remains explicit and precedes direct fallback.

		if truth(routing["block_torrents"]) {
			rules = append(rules, Object{"action": "sniff"}, Object{"protocol": "bittorrent", "action": "reject"})
		}
		outs = append(outs, Object{"type": "direct", "tag": "direct"})
		statOutbounds = append(statOutbounds, "direct")
		final = "direct"
	}

	listen := "0.0.0.0"
	if truth(NormalizeBypass(c.Bypass)["ipv6"]) {
		listen = "::"
	}
	dns := Object{"type": "local", "tag": "resolver"}
	if c.Unbound {
		dns = Object{"type": "udp", "tag": "resolver", "server": "127.0.0.1", "server_port": 53}
	}
	result := Object{
		"log":       Object{"level": "warn"},
		"dns":       Object{"servers": []Object{dns}, "final": "resolver"},
		"inbounds":  []Object{{"type": "tuic", "tag": "tuic5", "listen": listen, "listen_port": c.TUICPort, "users": clients, "congestion_control": "bbr", "zero_rtt_handshake": false, "tls": Object{"enabled": true, "alpn": []string{"h3"}, "min_version": "1.3", "certificate_path": c.CertFile, "key_path": c.KeyFile}}},
		"outbounds": outs,
		"route":     Object{"rules": rules, "final": final, "default_domain_resolver": "resolver"},
	}
	if c.TUICStatsAddress != "" {
		addr, e := netip.ParseAddrPort(c.TUICStatsAddress)
		if e != nil || !addr.Addr().IsLoopback() || addr.Port() == 0 {
			return nil, fmt.Errorf("TUIC stats API must bind to an explicit loopback address and nonzero port")
		}
		names := []string{}
		for _, u := range clients {
			names = append(names, str(u["name"]))
		}
		result["experimental"] = Object{"v2ray_api": Object{"listen": addr.String(), "stats": Object{"enabled": true, "inbounds": []string{"tuic5"}, "outbounds": statOutbounds, "users": names}}}
	}
	return clone(result)
}

// VerifyTUICStatsBuild checks an explicit adapter-supplied sing-box version
// receipt. The stock official release excludes the optional V2Ray API. A
// successful build feature check is necessary but not sufficient for metering.
func VerifyTUICStatsBuild(version string) error {
	tags := map[string]bool{}
	for _, line := range strings.Split(version, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "Tags:"); ok {
			for _, tag := range strings.Split(v, ",") {
				tags[strings.TrimSpace(tag)] = true
			}
		}
	}
	if !tags["with_quic"] || !tags["with_v2ray_api"] {
		return fmt.Errorf("TUIC core lacks required with_quic/with_v2ray_api build features")
	}
	return nil
}

// TUICStatsService is the service path registered by the upstream optional
// sing-box V2Ray API. Unlike Xray's API it uses the v2ray.core namespace.
const TUICStatsService = "v2ray.core.app.stats.command.StatsService"

// ParseTUICStats decodes a JSON representation of QueryStatsResponse. The
// collector must issue QueryStats with Reset=false, accumulate counters across
// generation changes, and commit its snapshot before restarting sing-box.
func ParseTUICStats(list []Object, response Object) (Object, error) {
	known := map[string]bool{}
	for _, u := range list {
		if str(u["protocol"]) == "tuic" && renderUID.MatchString(str(u["id"])) {
			known[str(u["id"])] = true
		}
	}
	out := Object{}
	rows, ok := array(response["stat"])
	if !ok {
		if len(response) == 0 {
			return out, nil
		}
		return nil, fmt.Errorf("invalid TUIC stats response")
	}
	for _, v := range rows {
		row, ok := object(v)
		if !ok {
			return nil, fmt.Errorf("invalid TUIC stats row")
		}
		parts := strings.Split(str(row["name"]), ">>>")
		if len(parts) != 4 || parts[0] != "user" || parts[2] != "traffic" || !strings.HasPrefix(parts[1], "panel:") {
			continue
		}
		id := strings.TrimPrefix(parts[1], "panel:")
		if !known[id] {
			continue
		}
		key := ""
		switch parts[3] {
		case "uplink":
			key = "up"
		case "downlink":
			key = "down"
		default:
			continue
		}
		n, e := integer(value(row, "value", 0))
		if e != nil || n < 0 {
			return nil, fmt.Errorf("invalid TUIC stats counter")
		}
		entry, ok := object(out[id])
		if !ok {
			entry = Object{}
			out[id] = entry
		}
		if _, exists := entry[key]; exists {
			return nil, fmt.Errorf("ambiguous TUIC stats counter")
		}
		entry[key] = n
	}
	return out, nil
}
