package platform

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const NFT = "/usr/sbin/nft"
const UFW = "/usr/sbin/ufw"
const firewallArtifactPath = "/usr/local/sbin/onyx-panel-user-firewall"

type nftRule struct {
	Family, Table, Chain, Expr string
	Handle, Packets, Bytes     uint64
	Tagged                     bool
	Order                      int
}

func (n nftRule) key() string      { return n.Family + " " + n.Table + " " + n.Chain + " " + n.Expr }
func (n nftRule) chainKey() string { return n.Family + " " + n.Table + " " + n.Chain }

var nftCounter = regexp.MustCompile(`\bcounter packets ([0-9]+) bytes ([0-9]+)\b`)
var nftManaged = regexp.MustCompile(` comment "onyx-managed:([a-f0-9]{16})"$`)
var nftHandle = regexp.MustCompile(`\s+# handle ([0-9]+)$`)
var nftSet = regexp.MustCompile(`\{\s*([0-9]+(?:\s*,\s*[0-9]+)*)\s*\}`)
var nftPort = regexp.MustCompile(`\b(?:dport|sport) ([0-9]{1,5})(?:\s|$)`)
var nftPortSet = regexp.MustCompile(`\bdport \{ ([0-9]+(?:,[0-9]+)*) \}`)
var nftNetwork = regexp.MustCompile(`\bip saddr ([0-9.]+/30)\b`)
var generatedPatterns = []*regexp.Regexp{
	regexp.MustCompile(`^(?:ip saddr @ban4|ip6 saddr @ban6) counter drop$`),
	regexp.MustCompile(`^(?:iifname|oifname) (?:!= )?"lo" tcp (?:dport|sport) 2398 counter comment "onyx:primary:(?:up|down)"$`),
	regexp.MustCompile(`^(?:iifname|oifname) (?:!= )?"lo" (?:tcp|udp) (?:dport|sport) [0-9]{1,5} counter (?:accept )?comment "onyx:[a-f0-9]{16}:(?:up|down)"$`),
	regexp.MustCompile(`^iifname != "lo" tcp dport (?:[0-9]{1,5}|\{ [0-9]{1,5}(?:,[0-9]{1,5})* \}) counter drop$`),
	regexp.MustCompile(`^(?:tcp|udp) dport [0-9]{1,5} counter accept$`),
	regexp.MustCompile(`^(?:iifname|oifname) "wa[a-f0-9]{11}" (?:ct state related,established )?counter accept$`),
	regexp.MustCompile(`^ip saddr [0-9.]+/30 oifname != "wa[a-f0-9]{11}" counter masquerade$`),
}

func marker(r nftRule) string { h := sha256.Sum256([]byte(r.key())); return hex.EncodeToString(h[:8]) }
func exprNormalize(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	s = strings.ReplaceAll(s, "ct state established,related", "ct state related,established")
	s = strings.ReplaceAll(s, "ct state established, related", "ct state related,established")
	s = strings.ReplaceAll(s, "ct state related, established", "ct state related,established")
	return nftSet.ReplaceAllStringFunc(s, func(v string) string {
		m := nftSet.FindStringSubmatch(v)
		parts := strings.Split(m[1], ",")
		nums := []int{}
		for _, p := range parts {
			n, _ := strconv.Atoi(strings.TrimSpace(p))
			nums = append(nums, n)
		}
		sort.Ints(nums)
		out := []string{}
		for _, n := range nums {
			out = append(out, strconv.Itoa(n))
		}
		if len(out) == 1 {
			return out[0]
		}
		return "{ " + strings.Join(out, ",") + " }"
	})
}
func validRule(r nftRule) bool {
	if !(r.Family == "inet" && r.Table == "onyx_panel" && (r.Chain == "input" || r.Chain == "output") || r.Family == "ip" && r.Table == "onyx_awg" && (r.Chain == "forward" || r.Chain == "postrouting")) {
		return false
	}
	matched := -1
	for i, p := range generatedPatterns {
		if p.MatchString(r.Expr) {
			matched = i
			break
		}
	}
	if matched < 0 {
		return false
	}
	if matched == 0 && (r.Table != "onyx_panel" || r.Chain != "input") {
		return false
	}
	if matched <= 4 && r.Table != "onyx_panel" {
		return false
	}
	if (matched == 3 || matched == 4) && r.Chain != "input" {
		return false
	}
	if matched == 5 && (r.Table != "onyx_awg" || r.Chain != "forward") {
		return false
	}
	if matched == 6 && (r.Table != "onyx_awg" || r.Chain != "postrouting") {
		return false
	}
	for _, m := range nftPort.FindAllStringSubmatch(r.Expr, -1) {
		n, _ := strconv.Atoi(m[1])
		if n < 1 || n > 65535 {
			return false
		}
	}
	if m := nftPortSet.FindStringSubmatch(r.Expr); len(m) > 0 {
		for _, p := range strings.Split(m[1], ",") {
			n, _ := strconv.Atoi(p)
			if n < 1 || n > 65535 {
				return false
			}
		}
	}
	if m := nftNetwork.FindStringSubmatch(r.Expr); len(m) > 0 {
		p, e := netip.ParsePrefix(m[1])
		if e != nil || !p.Addr().Is4() || p != p.Masked() {
			return false
		}
	}
	return true
}

var staticFirewallLines = map[string]bool{
	"#!/usr/bin/env bash": true, "set -e": true,
	"nft list table inet onyx_panel >/dev/null 2>&1 && nft delete table inet onyx_panel || true": true,
	"nft add table inet onyx_panel": true,
	"nft 'add chain inet onyx_panel input { type filter hook input priority -20; policy accept; }'":   true,
	"nft 'add chain inet onyx_panel output { type filter hook output priority -20; policy accept; }'": true,
	"nft 'add set inet onyx_panel ban4 { type ipv4_addr; flags dynamic,timeout; timeout 24h; }'":      true,
	"nft 'add set inet onyx_panel ban6 { type ipv6_addr; flags dynamic,timeout; timeout 24h; }'":      true,
	"nft list table ip onyx_awg >/dev/null 2>&1 && nft delete table ip onyx_awg || true":              true,
	"nft add table ip onyx_awg": true,
	"nft 'add chain ip onyx_awg forward { type filter hook forward priority -20; policy accept; }'":         true,
	"nft 'add chain ip onyx_awg postrouting { type nat hook postrouting priority srcnat; policy accept; }'": true,
}

func parseFirewallArtifact(raw []byte) ([]nftRule, error) {
	if len(raw) > 1<<20 || !strings.HasPrefix(string(raw), "#!/usr/bin/env bash\nset -e\n") {
		return nil, errors.New("invalid firewall artifact")
	}
	out := []nftRule{}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if staticFirewallLines[line] {
			continue
		}
		if !strings.HasPrefix(line, "nft 'add rule ") || !strings.HasSuffix(line, "'") {
			return nil, errors.New("unsupported firewall artifact rule")
		}
		s := strings.TrimSuffix(strings.TrimPrefix(line, "nft 'add rule "), "'")
		f := strings.SplitN(s, " ", 4)
		if len(f) != 4 {
			return nil, errors.New("invalid firewall rule")
		}
		r := nftRule{Family: f[0], Table: f[1], Chain: f[2], Expr: exprNormalize(f[3]), Order: len(out)}
		if !validRule(r) || seen[r.key()] {
			return nil, errors.New("invalid or duplicate firewall rule")
		}
		seen[r.key()] = true
		out = append(out, r)
	}
	if len(out) > 4096 {
		return nil, errors.New("too many firewall rules")
	}
	for _, expr := range []string{"ip saddr @ban4 counter drop", "ip6 saddr @ban6 counter drop"} {
		if !seen["inet onyx_panel input "+expr] {
			return nil, errors.New("ban rules absent")
		}
	}
	return out, nil
}
func parseLiveNFT(text, family, table string) ([]nftRule, error) {
	if !strings.Contains(text, "table "+family+" "+table+" {") {
		return nil, errors.New("missing managed nft table")
	}
	var out []nftRule
	chain := ""
	schema := map[string]bool{}
	sets := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "chain ") {
			f := strings.Fields(line)
			if len(f) >= 3 {
				chain = f[1]
			}
			continue
		}
		if strings.HasPrefix(line, "set ") {
			f := strings.Fields(line)
			if len(f) >= 3 {
				sets[f[1]] = true
			}
			chain = ""
			continue
		}
		if line == "}" || strings.HasPrefix(line, "} # handle") {
			chain = ""
			continue
		}
		if chain == "" {
			continue
		}
		if strings.HasPrefix(line, "type ") {
			if strings.Contains(line, "hook "+chain+" ") && strings.Contains(line, "policy accept;") {
				schema[chain] = true
			}
			continue
		}
		h := nftHandle.FindStringSubmatch(line)
		if len(h) == 0 {
			continue
		}
		handle, e := strconv.ParseUint(h[1], 10, 64)
		if e != nil || handle == 0 {
			continue
		}
		expr := strings.TrimSpace(nftHandle.ReplaceAllString(line, ""))
		r := nftRule{Family: family, Table: table, Chain: chain, Handle: handle, Order: len(out)}
		if c := nftCounter.FindStringSubmatch(expr); len(c) > 0 {
			r.Packets, _ = strconv.ParseUint(c[1], 10, 64)
			r.Bytes, _ = strconv.ParseUint(c[2], 10, 64)
			expr = nftCounter.ReplaceAllString(expr, "counter")
		}
		if m := nftManaged.FindStringSubmatch(expr); len(m) > 0 {
			r.Expr = exprNormalize(nftManaged.ReplaceAllString(expr, ""))
			if m[1] != marker(r) {
				continue
			}
			r.Tagged = true
		} else {
			r.Expr = exprNormalize(expr)
			r.Tagged = strings.Contains(r.Expr, `comment "onyx:`)
		}
		if validRule(r) {
			out = append(out, r)
		}
	}
	if family == "inet" {
		if !schema["input"] || !schema["output"] || !sets["ban4"] || !sets["ban6"] {
			return nil, errors.New("unsupported managed nft schema")
		}
		for _, expr := range []string{"ip saddr @ban4 counter drop", "ip6 saddr @ban6 counter drop"} {
			n := 0
			for _, r := range out {
				if r.Chain == "input" && r.Expr == expr {
					n++
				}
			}
			if n != 1 {
				return nil, errors.New("ban rule verification failed")
			}
		}
	} else if !schema["forward"] || !schema["postrouting"] {
		return nil, errors.New("unsupported AWG nft schema")
	}
	return out, nil
}
func nftAddArgs(r nftRule, restoreCounters bool) []string {
	expr := r.Expr
	if restoreCounters {
		expr = strings.Replace(expr, "counter", fmt.Sprintf("counter packets %d bytes %d", r.Packets, r.Bytes), 1)
	}
	if !strings.Contains(expr, `comment "`) {
		expr += ` comment "onyx-managed:` + marker(r) + `"`
	}
	return append([]string{"add", "rule", r.Family, r.Table, r.Chain}, strings.Fields(expr)...)
}
func nftDeleteArgs(r nftRule) []string {
	return []string{"delete", "rule", r.Family, r.Table, r.Chain, "handle", strconv.FormatUint(r.Handle, 10)}
}
func allowedNFT(a []string) bool {
	if allowedDefenseNFT(a) {
		return true
	}
	if len(a) == 6 && a[0] == "-a" && a[1] == "-n" && a[2] == "list" && a[3] == "table" {
		return a[4] == "inet" && a[5] == "onyx_panel" || a[4] == "ip" && a[5] == "onyx_awg"
	}
	if len(a) == 7 && a[0] == "delete" && a[1] == "rule" && a[5] == "handle" {
		n, e := strconv.ParseUint(a[6], 10, 64)
		return e == nil && n > 0 && (a[2] == "inet" && a[3] == "onyx_panel" && (a[4] == "input" || a[4] == "output") || a[2] == "ip" && a[3] == "onyx_awg" && (a[4] == "forward" || a[4] == "postrouting"))
	}
	if len(a) > 5 && a[0] == "add" && a[1] == "rule" {
		expr := nftCounter.ReplaceAllString(strings.Join(a[5:], " "), "counter")
		r := nftRule{Family: a[2], Table: a[3], Chain: a[4]}
		if m := nftManaged.FindStringSubmatch(expr); len(m) > 0 {
			r.Expr = exprNormalize(nftManaged.ReplaceAllString(expr, ""))
			if marker(r) != m[1] {
				return false
			}
		} else {
			r.Expr = exprNormalize(expr)
		}
		return validRule(r)
	}
	return false
}
