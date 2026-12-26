package host

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

const firewallPath = "/usr/local/sbin/onyx-panel-user-firewall"

var directPathRE = regexp.MustCompile(`^/etc/systemd/system/onyx-user-([a-f0-9]{16})\.service$`)
var awgPathRE = regexp.MustCompile(`^/etc/onyx-panel/awg/([a-f0-9]{16})\.(conf|json)$`)
var directUnitRE = regexp.MustCompile(`^onyx-user-([a-f0-9]{16})\.service$`)
var awgUnitRE = regexp.MustCompile(`^onyx-panel-awg@([a-f0-9]{16})\.service$`)
var ifaceRE = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)
var awgIfaceRE = regexp.MustCompile(`^wa[a-f0-9]{11}$`)
var directExecRE = regexp.MustCompile(`(?m)^ExecStart=/opt/MTProxy/objs/bin/mtproto-proxy -u nobody -p ([0-9]{1,5}) -H ([0-9]{1,5}) ((?:-S [a-f0-9]{32} ?)+) --aes-pwd /etc/mtproxy/proxy-secret /etc/mtproxy/proxy-multi.conf -M 1$`)

func isDeployPath(path string) bool {
	_, ok := whitelist[path]
	return ok || path == firewallPath || directPathRE.MatchString(path) || awgPathRE.MatchString(path)
}
func directArtifact(path, content string, mode uint32) bool {
	id := directPathRE.FindStringSubmatch(path)
	exec := directExecRE.FindStringSubmatch(content)
	if len(id) != 2 || len(exec) != 4 || mode != 0644 {
		return false
	}
	stats, _ := strconv.Atoi(exec[1])
	port, _ := strconv.Atoi(exec[2])
	if stats < 1 || stats > 65535 || port < 1 || port > 65535 {
		return false
	}
	vals := strings.Fields(exec[3])
	if len(vals)%2 != 0 || len(vals) == 0 || len(vals) > 40 {
		return false
	}
	secrets := []any{}
	for i := 0; i < len(vals); i += 2 {
		secrets = append(secrets, vals[i+1])
	}
	rendered, err := protocols.RenderDirectUnit(protocols.Object{"id": id[1], "protocol": "mtproto", "secret": secrets[0], "device_secrets": secrets, "backend_port": port, "stats_port": stats})
	return err == nil && rendered.Path == path && rendered.Content == content && rendered.Mode == mode
}
func key32(v string) bool {
	b, e := base64.StdEncoding.DecodeString(v)
	return e == nil && len(b) == 32
}

var awgKeys = map[string]bool{"Jc": true, "Jmin": true, "Jmax": true, "S1": true, "S2": true, "S3": true, "S4": true, "H1": true, "H2": true, "H3": true, "H4": true, "I1": true, "I2": true, "I3": true, "I4": true, "I5": true, "HeaderProtectionKey": true, "ContentPaddingAddition": true, "RekeyAfterTime": true, "RekeyTimeout": true, "RejectAfterTime": true, "KeepaliveTimeout": true, "MaxHandshakeAttempts": true, "RandomTrailers": true, "DisableCookies": true}

func validAWGConf(content string) bool {
	if len(content) > 64<<10 || !strings.HasSuffix(content, "\n") {
		return false
	}
	section := ""
	seen := map[string]bool{}
	for _, line := range strings.Split(content, "\n") {
		if line == "" {
			continue
		}
		if line == "[Interface]" {
			if section != "" {
				return false
			}
			section = line
			continue
		}
		if line == "[Peer]" {
			if section != "[Interface]" {
				return false
			}
			section = line
			continue
		}
		k, v, ok := strings.Cut(line, " = ")
		if !ok || v == "" || seen[k] || strings.IndexFunc(v, func(r rune) bool { return r < 32 || r == 127 }) >= 0 {
			return false
		}
		seen[k] = true
		if section == "[Interface]" {
			switch k {
			case "PrivateKey":
				if !key32(v) {
					return false
				}
			case "ListenPort":
				p, e := strconv.Atoi(v)
				if e != nil || p < protocols.AWGPortFirst || p > protocols.AWGPortLast {
					return false
				}
			default:
				if !awgKeys[k] {
					return false
				}
			}
		} else if section == "[Peer]" {
			switch k {
			case "PublicKey", "PresharedKey":
				if !key32(v) {
					return false
				}
			case "AllowedIPs":
				p, e := netip.ParsePrefix(v)
				if e != nil || !p.Addr().Is4() || p.Bits() != 32 {
					return false
				}
			default:
				return false
			}
		} else {
			return false
		}
	}
	for _, k := range []string{"PrivateKey", "ListenPort", "PublicKey", "PresharedKey", "AllowedIPs", "Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4"} {
		if !seen[k] {
			return false
		}
	}
	return true
}
func awgArtifact(path, content string, mode uint32) bool {
	p := awgPathRE.FindStringSubmatch(path)
	if len(p) != 3 || mode != 0600 {
		return false
	}
	if p[2] == "conf" {
		return validAWGConf(content)
	}
	if !safeJSON([]byte(content)) {
		return false
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal([]byte(content), &raw) != nil || len(raw) != 3 {
		return false
	}
	var address, iface string
	var mtu int
	if json.Unmarshal(raw["address"], &address) != nil || json.Unmarshal(raw["interface"], &iface) != nil || json.Unmarshal(raw["mtu"], &mtu) != nil {
		return false
	}
	addr, e := netip.ParsePrefix(address)
	expected, e2 := protocols.AWGInterface(p[1])
	return e == nil && e2 == nil && addr.Addr().Is4() && addr.Bits() == 30 && iface == expected && (mtu == protocols.AWG20MTU || mtu == protocols.AWG31MTU)
}

var firewallStatic = map[string]bool{
	"#!/usr/bin/env bash": true, "set -e": true,
	"nft list table inet onyx_panel >/dev/null 2>&1 && nft delete table inet onyx_panel || true": true,
	"nft add table inet onyx_panel": true,
	"nft 'add chain inet onyx_panel input { type filter hook input priority -20; policy accept; }'":            true,
	"nft 'add chain inet onyx_panel output { type filter hook output priority -20; policy accept; }'":          true,
	"nft 'add set inet onyx_panel ban4 { type ipv4_addr; flags dynamic,timeout; timeout 24h; }'":               true,
	"nft 'add set inet onyx_panel ban6 { type ipv6_addr; flags dynamic,timeout; timeout 24h; }'":               true,
	"nft 'add rule inet onyx_panel input ip saddr @ban4 counter drop'":                                         true,
	"nft 'add rule inet onyx_panel input ip6 saddr @ban6 counter drop'":                                        true,
	"nft 'add rule inet onyx_panel output oifname \"lo\" tcp dport 2398 counter comment \"onyx:primary:up\"'":  true,
	"nft 'add rule inet onyx_panel input iifname \"lo\" tcp sport 2398 counter comment \"onyx:primary:down\"'": true,
	"nft list table ip onyx_awg >/dev/null 2>&1 && nft delete table ip onyx_awg || true":                       true,
	"nft add table ip onyx_awg": true,
	"nft 'add chain ip onyx_awg forward { type filter hook forward priority -20; policy accept; }'":         true,
	"nft 'add chain ip onyx_awg postrouting { type nat hook postrouting priority srcnat; policy accept; }'": true,
}
var firewallRules = []*regexp.Regexp{
	regexp.MustCompile(`^nft 'add rule inet onyx_panel (?:input|output) (?:iifname|oifname) (?:!= )?"lo" (?:tcp|udp) (?:dport|sport) [0-9]{1,5} counter (?:accept )?comment "onyx:[a-f0-9]{16}:(?:up|down)"'$`),
	regexp.MustCompile(`^nft 'add rule inet onyx_panel input iifname != "lo" tcp dport \{ [0-9]{1,5}(?:,[0-9]{1,5})* \} counter drop'$`),
	regexp.MustCompile(`^nft 'add rule inet onyx_panel input (?:tcp|udp) dport [0-9]{1,5} counter accept'$`),
	regexp.MustCompile(`^nft 'add rule ip onyx_awg forward (?:iifname|oifname) "wa[a-f0-9]{11}" (?:ct state related,established )?counter accept'$`),
	regexp.MustCompile(`^nft 'add rule ip onyx_awg postrouting ip saddr [0-9.]+/30 oifname != "wa[a-f0-9]{11}" counter masquerade'$`),
}

func firewallArtifact(a protocols.Artifact) bool {
	if a.Path != firewallPath || a.Mode != 0750 || len(a.Content) > 1<<20 || !strings.HasPrefix(a.Content, "#!/usr/bin/env bash\nset -e\n") || !strings.HasSuffix(a.Content, "\n") {
		return false
	}
	for _, line := range strings.Split(strings.TrimSuffix(a.Content, "\n"), "\n") {
		if firewallStatic[line] {
			continue
		}
		ok := false
		for _, rule := range firewallRules {
			if rule.MatchString(line) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}
func validDeploymentArtifact(a protocols.Artifact) bool {
	if directPathRE.MatchString(a.Path) {
		return directArtifact(a.Path, a.Content, a.Mode)
	}
	if awgPathRE.MatchString(a.Path) {
		return awgArtifact(a.Path, a.Content, a.Mode)
	}
	if a.Path == firewallPath {
		return firewallArtifact(a)
	}
	return false
}
func (d DeploymentEngine) path(p string) (string, error) {
	if !isDeployPath(p) {
		return "", errors.New("deployment path not allowed")
	}
	dir := d.Root
	for _, part := range strings.Split(strings.TrimPrefix(filepath.Dir(p), "/"), "/") {
		dir = filepath.Join(dir, part)
		if e := safeDeployDir(dir); e != nil {
			return "", e
		}
	}
	return filepath.Join(d.Root, strings.TrimPrefix(p, "/")), nil
}
