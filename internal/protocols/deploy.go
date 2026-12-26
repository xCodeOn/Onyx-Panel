package protocols

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

type Artifact struct {
	Path, Content string
	Mode          uint32
}
type InterfaceRoute struct{ Input, Output string }
type FirewallPlan struct {
	Script   Artifact
	TCP, UDP []int
	Routes   []InterfaceRoute
}
type DeploymentState struct {
	Restart, Force         bool
	ExistingUnits          []string
	AWGFiles               map[string]string // actual inspected basename->content
	AWGActive              map[string]bool   // actual inspected UID->service active
	ExternalInterface      string
	HysteriaPort, TUICPort int
	Bypass, Reality        Object
}
type DeploymentAction string

const (
	DeployWrite       DeploymentAction = "write-artifact"
	DeployRemove      DeploymentAction = "remove-artifact"
	DeployDisable     DeploymentAction = "disable-now-unit"
	DeployReload      DeploymentAction = "daemon-reload"
	DeployEnable      DeploymentAction = "enable-unit"
	DeployRestart     DeploymentAction = "restart-unit"
	DeployStart       DeploymentAction = "start-unit"
	DeployCheckActive DeploymentAction = "check-active-unit"
	DeployCheckPort   DeploymentAction = "check-tcp-port"
	DeployCheckAWG    DeploymentAction = "check-awg-interface"
	DeployCheckMTU    DeploymentAction = "check-interface-mtu"
	DeployRelay       DeploymentAction = "sync-relay"
	DeployFirewall    DeploymentAction = "sync-firewall"
	DeployXray        DeploymentAction = "sync-xray"
	DeployTUIC        DeploymentAction = "sync-tuic"
	DeployAdblock     DeploymentAction = "reapply-adblock"
)

type DeploymentStep struct {
	Action                DeploymentAction
	Unit, Path, Interface string
	Port, MTU             int
	Artifact              *Artifact
}
type DeploymentPlan struct {
	SyncRelay, SyncFirewall, SyncXray, SyncAWG, SyncTUIC bool
	Firewall                                             FirewallPlan
	Steps                                                []DeploymentStep
}

const directDir = "/etc/systemd/system/"
const awgDir = "/etc/onyx-panel/awg/"

var directUnitRE = regexp.MustCompile("^onyx-user-([a-f0-9]{16})[.]service$")
var awgFileRE = regexp.MustCompile("^([a-f0-9]{16})[.](conf|json)$")
var hexSecretRE = regexp.MustCompile("^[0-9a-f]{32}$")
var ifaceRE = regexp.MustCompile("^[A-Za-z0-9_.:-]{1,15}$")

func normalizeMTSecret(v any) (string, error) {
	s := strings.ToLower(strings.TrimSpace(str(v)))
	// The optional 'dd' marker is only a prefix on a 34-character string.
	// A generated 32-character secret beginning with dd is valid in its own right.
	if len(s) == 34 && strings.HasPrefix(s, "dd") {
		s = s[2:]
	}
	if !hexSecretRE.MatchString(s) {
		return "", fmt.Errorf("Секрет должен содержать 32 шестнадцатеричных символа; префикс dd допускается.")
	}
	return s, nil
}
func MTProtoSecrets(u Object) ([]string, error) {
	a, _ := array(u["device_secrets"])
	if len(a) == 0 {
		a = []any{u["secret"]}
	}
	result := []string{}
	seen := map[string]bool{}
	for _, v := range a {
		s, e := normalizeMTSecret(v)
		if e == nil && !seen[s] {
			result = append(result, s)
			seen[s] = true
		}
	}
	if len(result) == 0 {
		s, e := normalizeMTSecret(u["secret"])
		if e != nil {
			return nil, e
		}
		result = append(result, s)
	}
	return result, nil
}
func deployPort(u Object, key string) (int, error) {
	n, e := integer(u[key])
	if e != nil || n < 1 || n > 65535 {
		return 0, fmt.Errorf("invalid port: %s", key)
	}
	return n, nil
}
func isDirect(u Object) bool {
	p := str(value(u, "protocol", "web"))
	return p == "web" || p == "mtproto"
}
func isEnabled(u Object) bool { return truth(value(u, "enabled", true)) }
func RenderDirectUnit(u Object) (Artifact, error) {
	if !isDirect(u) {
		return Artifact{}, fmt.Errorf("unsupported direct profile")
	}
	uid := str(u["id"])
	if !renderUID.MatchString(uid) {
		return Artifact{}, fmt.Errorf("invalid direct profile ID")
	}
	port, e := deployPort(u, "backend_port")
	if e != nil {
		return Artifact{}, e
	}
	stats, e := deployPort(u, "stats_port")
	if e != nil {
		return Artifact{}, e
	}
	var secrets []string
	if str(u["protocol"]) == "mtproto" {
		secrets, e = MTProtoSecrets(u)
	} else {
		s := str(u["secret"])
		if !hexSecretRE.MatchString(s) {
			return Artifact{}, fmt.Errorf("invalid WEB secret")
		}
		secrets = []string{s}
	}
	if e != nil {
		return Artifact{}, e
	}
	args := "-S " + strings.Join(secrets, " -S ")
	content := fmt.Sprintf(`[Unit]
Description=WEB Proxy User %s
After=network-online.target onyx-panel-firewall.service
Wants=network-online.target
Requires=onyx-panel-firewall.service

[Service]
Type=simple
User=root
Group=root
ExecStart=/opt/MTProxy/objs/bin/mtproto-proxy -u nobody -p %d -H %d %s --aes-pwd /etc/mtproxy/proxy-secret /etc/mtproxy/proxy-multi.conf -M 1
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
`, uid, stats, port, args)
	return Artifact{Path: directDir + "onyx-user-" + uid + ".service", Content: content, Mode: 0644}, nil
}
func portSet(a []int) []int {
	m := map[int]bool{}
	for _, p := range a {
		m[p] = true
	}
	out := []int{}
	for p := range m {
		out = append(out, p)
	}
	sort.Ints(out)
	return out
}
func sortedPortString(a []int) string {
	b := append([]int(nil), a...)
	sort.Ints(b)
	v := []string{}
	for _, p := range b {
		v = append(v, fmt.Sprint(p))
	}
	return strings.Join(v, ",")
}
func RenderFirewall(s DeploymentState, list []Object) (FirewallPlan, error) {
	h, t := s.HysteriaPort, s.TUICPort
	if h == 0 {
		h = 8443
	}
	if t == 0 {
		t = 9443
	}
	if h < 1 || h > 65535 || t < 1 || t > 65535 {
		return FirewallPlan{}, fmt.Errorf("invalid UDP listener ports")
	}
	if s.ExternalInterface != "" && !ifaceRE.MatchString(s.ExternalInterface) {
		return FirewallPlan{}, fmt.Errorf("invalid external interface")
	}
	f := FirewallPlan{TCP: []int{80, 443}, UDP: []int{}, Routes: []InterfaceRoute{}}
	lines := []string{
		"#!/usr/bin/env bash", "set -e",
		"nft list table inet onyx_panel >/dev/null 2>&1 && nft delete table inet onyx_panel || true",
		"nft add table inet onyx_panel",
		"nft 'add chain inet onyx_panel input { type filter hook input priority -20; policy accept; }'",
		"nft 'add chain inet onyx_panel output { type filter hook output priority -20; policy accept; }'",
		"nft 'add set inet onyx_panel ban4 { type ipv4_addr; flags dynamic,timeout; timeout 24h; }'",
		"nft 'add set inet onyx_panel ban6 { type ipv6_addr; flags dynamic,timeout; timeout 24h; }'",
		"nft 'add rule inet onyx_panel input ip saddr @ban4 counter drop'",
		"nft 'add rule inet onyx_panel input ip6 saddr @ban6 counter drop'",
		"nft 'add rule inet onyx_panel output oifname \"lo\" tcp dport 2398 counter comment \"onyx:primary:up\"'",
		"nft 'add rule inet onyx_panel input iifname \"lo\" tcp sport 2398 counter comment \"onyx:primary:down\"'",
	}
	web, stats := []int{}, []int{}
	var awg []Object
	hysteria, tuic := false, false
	for _, u := range list {
		if !isEnabled(u) {
			continue
		}
		p := str(value(u, "protocol", "web"))
		id := str(u["id"])
		switch p {
		case "web", "mtproto":
			if !renderUID.MatchString(id) {
				return FirewallPlan{}, fmt.Errorf("invalid direct profile ID")
			}
			port, e := deployPort(u, "backend_port")
			if e != nil {
				return FirewallPlan{}, e
			}
			if truth(u["stats_port"]) {
				n, e := deployPort(u, "stats_port")
				if e != nil {
					return FirewallPlan{}, e
				}
				stats = append(stats, n)
			}
			if p == "web" {
				web = append(web, port)
				lines = append(lines, fmt.Sprintf("nft 'add rule inet onyx_panel output oifname \"lo\" tcp dport %d counter comment \"onyx:%s:up\"'", port, id), fmt.Sprintf("nft 'add rule inet onyx_panel input iifname \"lo\" tcp sport %d counter comment \"onyx:%s:down\"'", port, id))
			} else {
				f.TCP = append(f.TCP, port)
				lines = append(lines, fmt.Sprintf("nft 'add rule inet onyx_panel input iifname != \"lo\" tcp dport %d counter accept comment \"onyx:%s:up\"'", port, id), fmt.Sprintf("nft 'add rule inet onyx_panel output oifname != \"lo\" tcp sport %d counter accept comment \"onyx:%s:down\"'", port, id))
			}
		case "hysteria":
			hysteria = true
		case "tuic":
			tuic = true
		case "awg20", "awg31":
			if e := AWGValidateUser(u); e != nil {
				return FirewallPlan{}, e
			}
			network, e := netip.ParsePrefix(str(u["awg_network"]))
			if e != nil || !network.Addr().Is4() || network.Bits() != 30 || network != network.Masked() {
				return FirewallPlan{}, fmt.Errorf("invalid AWG network")
			}
			awg = append(awg, u)
		}
	}
	if len(web) > 0 {
		lines = append(lines, fmt.Sprintf("nft 'add rule inet onyx_panel input iifname != \"lo\" tcp dport { %s } counter drop'", sortedPortString(web)))
	}
	if len(stats) > 0 {
		lines = append(lines, fmt.Sprintf("nft 'add rule inet onyx_panel input iifname != \"lo\" tcp dport { %s } counter drop'", sortedPortString(stats)))
	}
	if hysteria {
		f.UDP = append(f.UDP, h)
		lines = append(lines, fmt.Sprintf("nft 'add rule inet onyx_panel input udp dport %d counter accept'", h))
	}
	if tuic {
		f.UDP = append(f.UDP, t)
		lines = append(lines, fmt.Sprintf("nft 'add rule inet onyx_panel input udp dport %d counter accept'", t))
	}
	reality, e := RealityInbound(s.Reality, list)
	if e != nil {
		return FirewallPlan{}, e
	}
	if reality != nil {
		port, e := deployPort(reality, "port")
		if e != nil {
			return FirewallPlan{}, e
		}
		f.TCP = append(f.TCP, port)
		for _, hop := range NormalizeBypass(s.Bypass)["hopping_ports"].([]int) {
			f.TCP = append(f.TCP, hop)
			lines = append(lines, fmt.Sprintf("nft 'add rule inet onyx_panel input tcp dport %d counter accept'", hop))
		}
	}
	for _, u := range awg {
		port, _ := deployPort(u, "backend_port")
		id := str(u["id"])
		f.UDP = append(f.UDP, port)
		lines = append(lines, fmt.Sprintf("nft 'add rule inet onyx_panel input iifname != \"lo\" udp dport %d counter accept comment \"onyx:%s:up\"'", port, id), fmt.Sprintf("nft 'add rule inet onyx_panel output oifname != \"lo\" udp sport %d counter accept comment \"onyx:%s:down\"'", port, id))
	}
	lines = append(lines, "nft list table ip onyx_awg >/dev/null 2>&1 && nft delete table ip onyx_awg || true", "nft add table ip onyx_awg", "nft 'add chain ip onyx_awg forward { type filter hook forward priority -20; policy accept; }'", "nft 'add chain ip onyx_awg postrouting { type nat hook postrouting priority srcnat; policy accept; }'")
	routeSeen := map[InterfaceRoute]bool{}
	for _, u := range awg {
		iface, net := str(u["awg_interface"]), str(u["awg_network"])
		if s.ExternalInterface != "" {
			r := InterfaceRoute{iface, s.ExternalInterface}
			if !routeSeen[r] {
				f.Routes = append(f.Routes, r)
				routeSeen[r] = true
			}
		}
		lines = append(lines, fmt.Sprintf("nft 'add rule ip onyx_awg forward iifname \"%s\" counter accept'", iface), fmt.Sprintf("nft 'add rule ip onyx_awg forward oifname \"%s\" ct state related,established counter accept'", iface), fmt.Sprintf("nft 'add rule ip onyx_awg postrouting ip saddr %s oifname != \"%s\" counter masquerade'", net, iface))
	}
	f.TCP = portSet(f.TCP)
	f.UDP = portSet(f.UDP)
	sort.Slice(f.Routes, func(i, j int) bool {
		return f.Routes[i].Input < f.Routes[j].Input || f.Routes[i].Input == f.Routes[j].Input && f.Routes[i].Output < f.Routes[j].Output
	})
	f.Script = Artifact{"/usr/local/sbin/onyx-panel-user-firewall", strings.Join(lines, "\n") + "\n", 0750}
	return f, nil
}

// RenderAWGArtifacts serializes the server config and metadata with exact
// legacy byte layout, including sorted JSON keys and a trailing newline.
func RenderAWGArtifacts(u Object) ([]Artifact, error) {
	config, e := AWGServerConfig(u)
	if e != nil {
		return nil, e
	}
	addr, e := netip.ParsePrefix(str(u["server_address"]))
	if e != nil || !addr.Addr().Is4() {
		return nil, fmt.Errorf("invalid AWG server address")
	}
	uid := str(u["id"])
	iface := str(u["awg_interface"])
	meta := fmt.Sprintf("{\"address\": \"%s\", \"interface\": \"%s\", \"mtu\": %d}\n", addr.String(), iface, AWGMTU(u))
	return []Artifact{{awgDir + uid + ".conf", config, 0600}, {awgDir + uid + ".json", meta, 0600}}, nil
}

func deploymentArtifacts(list []Object) (map[string]Artifact, map[string][]Artifact, error) {
	direct := map[string]Artifact{}
	awg := map[string][]Artifact{}
	seen := map[string]bool{}
	for _, u := range list {
		id := str(u["id"])
		if id == "" || seen[id] {
			return nil, nil, fmt.Errorf("invalid or duplicate profile ID")
		}
		seen[id] = true
		if !isEnabled(u) {
			continue
		}
		if isDirect(u) {
			a, e := RenderDirectUnit(u)
			if e != nil {
				return nil, nil, e
			}
			direct[id] = a
		}
		if awgProtocol(u["protocol"]) {
			a, e := RenderAWGArtifacts(u)
			if e != nil {
				return nil, nil, e
			}
			awg[id] = a
		}
	}
	return direct, awg, nil
}
func xrayRuntimeProfiles(list []Object) []Object {
	out := []Object{}
	for _, u := range list {
		p := str(u["protocol"])
		if isEnabled(u) && (p == "vless" || p == "hysteria") {
			out = append(out, Object{"id": u["id"], "protocol": p, "secret": u["secret"]})
		}
	}
	return out
}
func tuicRuntimeProfiles(list []Object) []Object {
	out := []Object{}
	for _, u := range list {
		if isEnabled(u) && str(u["protocol"]) == "tuic" {
			out = append(out, Object{"id": u["id"], "secret": u["secret"]})
		}
	}
	return out
}
func relayRuntimeProfiles(list []Object) (Object, error) {
	return RenderRelayProfiles(Object{"profiles": []Object{}}, list)
}
func awgEqual(a, b map[string][]Artifact) bool {
	if len(a) != len(b) {
		return false
	}
	for id, files := range a {
		prev, ok := b[id]
		if !ok || len(prev) != len(files) {
			return false
		}
		for i := range files {
			if files[i] != prev[i] {
				return false
			}
		}
	}
	return true
}
func pushArtifact(p *DeploymentPlan, a Artifact) {
	p.Steps = append(p.Steps, DeploymentStep{Action: DeployWrite, Artifact: &a, Path: a.Path})
}
func pushUnit(p *DeploymentPlan, action DeploymentAction, u string) {
	p.Steps = append(p.Steps, DeploymentStep{Action: action, Unit: u})
}
func pushAction(p *DeploymentPlan, action DeploymentAction) {
	p.Steps = append(p.Steps, DeploymentStep{Action: action})
}
func pushRemove(p *DeploymentPlan, path string) {
	p.Steps = append(p.Steps, DeploymentStep{Action: DeployRemove, Path: path})
}

// PlanDeployment returns ordered, allowlisted intentions only. The caller
// must inspect current artifacts/state, perform real validation, hold the
// manager lock, and roll back all written artifacts and runtime changes.
// Nil inventories fall back to old registry-derived expectations; pass a
// non-nil empty inventory to represent a verified empty host.
func PlanDeployment(s DeploymentState, old, new []Object) (DeploymentPlan, error) {
	oldDirect, oldAWG, e := deploymentArtifacts(old)
	if e != nil {
		return DeploymentPlan{}, e
	}
	nextDirect, nextAWG, e := deploymentArtifacts(new)
	if e != nil {
		return DeploymentPlan{}, e
	}
	fw, e := RenderFirewall(s, new)
	if e != nil {
		return DeploymentPlan{}, e
	}
	prevFW, e := RenderFirewall(s, old)
	if e != nil {
		return DeploymentPlan{}, e
	}
	beforeRelay, e := relayRuntimeProfiles(old)
	if e != nil {
		return DeploymentPlan{}, e
	}
	afterRelay, e := relayRuntimeProfiles(new)
	if e != nil {
		return DeploymentPlan{}, e
	}
	p := DeploymentPlan{SyncRelay: s.Force || !equalManager(beforeRelay, afterRelay), SyncFirewall: s.Force || fw.Script != prevFW.Script, SyncXray: s.Force || !equalManager(Object{"profiles": xrayRuntimeProfiles(old)}, Object{"profiles": xrayRuntimeProfiles(new)}), SyncAWG: s.Force || !awgEqual(oldAWG, nextAWG), SyncTUIC: !equalManager(Object{"profiles": tuicRuntimeProfiles(old)}, Object{"profiles": tuicRuntimeProfiles(new)}) || (s.Force && len(tuicRuntimeProfiles(new)) > 0), Firewall: fw, Steps: []DeploymentStep{}}
	// Firewall includes forwarding decisions that may not change script bytes
	// when the external interface changes; explicit Force covers settings-only requests.
	existing := s.ExistingUnits
	if existing == nil {
		existing = []string{}
		for id := range oldDirect {
			existing = append(existing, "onyx-user-"+id+".service")
		}
		sort.Strings(existing)
	}
	existingSet := map[string]bool{}
	for _, u := range existing {
		existingSet[u] = true
	}
	directChange := false
	restartIDs := map[string]bool{}
	for _, u := range new {
		id := str(u["id"])
		a, ok := nextDirect[id]
		if !ok {
			continue
		}
		oldA, prev := oldDirect[id]
		name := "onyx-user-" + id + ".service"
		if s.Force || !prev || oldA != a || !existingSet[name] {
			pushArtifact(&p, a)
			directChange = true
			restartIDs[id] = true
		}
	}
	for _, name := range existing {
		match := directUnitRE.FindStringSubmatch(name)
		if match == nil {
			continue
		}
		if _, ok := nextDirect[match[1]]; ok {
			continue
		}
		pushUnit(&p, DeployDisable, name)
		pushRemove(&p, directDir+name)
		directChange = true
	}
	if p.SyncRelay {
		pushAction(&p, DeployRelay)
	}
	if p.SyncFirewall {
		pushAction(&p, DeployFirewall)
	}
	if directChange {
		pushAction(&p, DeployReload)
	}
	if p.SyncXray {
		pushAction(&p, DeployXray)
	}
	if p.SyncTUIC {
		pushAction(&p, DeployTUIC)
	}
	// Compare real AWG files, not unrelated metadata from the user registry.
	awgFiles := s.AWGFiles
	if awgFiles == nil {
		awgFiles = map[string]string{}
		for _, files := range oldAWG {
			for _, a := range files {
				awgFiles[strings.TrimPrefix(a.Path, awgDir)] = a.Content
			}
		}
	}
	stale := map[string]bool{}
	for file := range awgFiles {
		m := awgFileRE.FindStringSubmatch(file)
		if m != nil {
			if _, ok := nextAWG[m[1]]; !ok {
				stale[m[1]] = true
				p.SyncAWG = true
			}
		}
	}
	changedAWG := map[string]bool{}
	for id, files := range nextAWG {
		for _, a := range files {
			if content, ok := awgFiles[strings.TrimPrefix(a.Path, awgDir)]; !ok || content != a.Content {
				changedAWG[id] = true
				p.SyncAWG = true
			}
		}
		if s.AWGActive != nil && !s.AWGActive[id] {
			p.SyncAWG = true
		}
	}
	if p.SyncAWG {
		for _, u := range new {
			id := str(u["id"])
			files, ok := nextAWG[id]
			if !ok {
				continue
			}
			for _, a := range files {
				if content, ok := awgFiles[strings.TrimPrefix(a.Path, awgDir)]; !ok || content != a.Content {
					pushArtifact(&p, a)
				}
			}
		}
		gone := []string{}
		for id := range stale {
			gone = append(gone, id)
		}
		sort.Strings(gone)
		for _, id := range gone {
			pushUnit(&p, DeployDisable, "onyx-panel-awg@"+id+".service")
			pushRemove(&p, awgDir+id+".conf")
			pushRemove(&p, awgDir+id+".json")
		}
		pushAction(&p, DeployReload)
		for _, u := range new {
			id := str(u["id"])
			if _, ok := nextAWG[id]; !ok {
				continue
			}
			unit := AWGServiceFor(u)
			active := true
			if s.AWGActive != nil {
				active = s.AWGActive[id]
			} else if _, ok := oldAWG[id]; !ok {
				active = false
			}
			pushUnit(&p, DeployEnable, unit)
			if changedAWG[id] || !active {
				pushUnit(&p, DeployRestart, unit)
			} else {
				pushUnit(&p, DeployStart, unit)
			}
			pushUnit(&p, DeployCheckActive, unit)
			p.Steps = append(p.Steps, DeploymentStep{Action: DeployCheckAWG, Interface: str(u["awg_interface"])}, DeploymentStep{Action: DeployCheckMTU, Interface: str(u["awg_interface"]), MTU: AWGMTU(u)})
		}
		pushAction(&p, DeployAdblock)
	}
	if s.Restart {
		for _, u := range new {
			id := str(u["id"])
			if !restartIDs[id] {
				continue
			}
			unit := "onyx-user-" + id + ".service"
			pushUnit(&p, DeployEnable, unit)
			pushUnit(&p, DeployRestart, unit)
			pushUnit(&p, DeployCheckActive, unit)
			port, _ := deployPort(u, "backend_port")
			p.Steps = append(p.Steps, DeploymentStep{Action: DeployCheckPort, Port: port})
		}
		if p.SyncRelay {
			pushUnit(&p, DeployRestart, "tproxy-server.service")
		}
	}
	return p, nil
}
