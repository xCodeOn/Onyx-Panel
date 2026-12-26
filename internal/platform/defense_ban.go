package platform

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/securitypolicy"
)

// OwnedBanController can add a single fixed-duration element to the existing
// Onyx-owned ban sets only. It never creates or deletes a table, chain, rule,
// or existing element. Real commands require explicitly injected executor.
type OwnedBanController struct {
	Root     string
	Commands CommandExecutor
	mu       sync.Mutex
}

func banSet(s string) bool { return s == "ban4" || s == "ban6" }
func validBanArg(set, ip string) bool {
	rule, e := securitypolicy.BanFor(ip)
	return e == nil && rule.Set == set && rule.IP == ip
}
func allowedDefenseNFT(a []string) bool {
	if equal(a, []string{"-a", "-n", "-t", "list", "table", "inet", "onyx_panel"}) {
		return true
	}
	if len(a) == 9 && equal(a[:5], []string{"-n", "get", "element", "inet", "onyx_panel"}) && a[6] == "{" && a[8] == "}" {
		return validBanArg(a[5], a[7])
	}
	if len(a) == 10 && equal(a[:4], []string{"create", "element", "inet", "onyx_panel"}) && a[5] == "{" && a[7] == "timeout" && a[8] == "24h" && a[9] == "}" {
		return validBanArg(a[4], a[6])
	}
	return false
}

var nftTimePart = regexp.MustCompile(`^([0-9]+)(ms|d|h|m|s)`)

func nftDuration(s string) (time.Duration, bool) {
	var total time.Duration
	if s == "" || len(s) > 64 {
		return 0, false
	}
	for s != "" {
		m := nftTimePart.FindStringSubmatch(s)
		if m == nil {
			return 0, false
		}
		n, e := strconv.ParseUint(m[1], 10, 32)
		if e != nil {
			return 0, false
		}
		units := map[string]time.Duration{"d": 24 * time.Hour, "h": time.Hour, "m": time.Minute, "s": time.Second, "ms": time.Millisecond}
		u := units[m[2]]
		if n > uint64((24*time.Hour-total)/u) {
			return 0, false
		}
		total += time.Duration(n) * u
		s = s[len(m[0]):]
	}
	return total, total > 0
}

// The terse live table inspection verifies the expected set types, timeout
// flags/default, actual owned input drop rules and precedence over arbitrary
// admin rules. If the schema differs, fail closed and never alter it here.
func verifyBanTable(text, set string) error {
	if !banSet(set) {
		return errors.New("invalid ban set")
	}
	if _, e := parseLiveNFT(text, "inet", "onyx_panel"); e != nil {
		return e
	}
	wantType := "ipv4_addr"
	if set == "ban6" {
		wantType = "ipv6_addr"
	}
	inside := ""
	typed, flags, timeout := false, false, false
	chain := false
	prefixRules := 0
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "set ") {
			f := strings.Fields(line)
			if len(f) >= 3 {
				inside = f[1]
			}
			chain = false
			continue
		}
		if strings.HasPrefix(line, "chain ") {
			f := strings.Fields(line)
			chain = len(f) >= 3 && f[1] == "input"
			inside = ""
			continue
		}
		if strings.HasPrefix(line, "}") {
			inside = ""
			chain = false
			continue
		}
		if inside == set {
			switch {
			case strings.HasPrefix(line, "type "):
				typed = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "type "), ";")) == wantType
			case strings.HasPrefix(line, "flags "):
				v := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "flags "), ";"))
				parts := strings.Split(v, ",")
				seen := map[string]bool{}
				for _, x := range parts {
					seen[strings.TrimSpace(x)] = true
				}
				flags = seen["timeout"] && seen["dynamic"] && len(seen) == 2
			case strings.HasPrefix(line, "timeout "):
				duration, ok := nftDuration(strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(line, "timeout "), ";")))
				timeout = ok && duration == 24*time.Hour
			}
		}
		if chain && prefixRules < 2 && !strings.HasPrefix(line, "type ") && line != "" {
			expr := strings.TrimSpace(nftHandle.ReplaceAllString(line, ""))
			expr = nftCounter.ReplaceAllString(expr, "counter")
			if m := nftManaged.FindStringSubmatch(expr); len(m) > 0 {
				expr = strings.TrimSpace(nftManaged.ReplaceAllString(expr, ""))
			}
			expected := []string{"ip saddr @ban4 counter drop", "ip6 saddr @ban6 counter drop"}[prefixRules]
			if expr != expected {
				return errors.New("ban rules are not first in managed input chain")
			}
			prefixRules++
		}
	}
	if !typed || !flags || !timeout || prefixRules != 2 {
		return errors.New("owned timeout ban set not verified")
	}
	return nil
}

var banElementsRE = regexp.MustCompile(`(?s)elements\s*=\s*\{\s*([^{}]+?)\s*\}`)

func verifyBanElement(text, set, ip string) bool {
	if !strings.Contains(text, "table inet onyx_panel {") || !strings.Contains(text, "set "+set+" {") {
		return false
	}
	m := banElementsRE.FindAllStringSubmatch(text, -1)
	if len(m) != 1 {
		return false
	}
	fields := strings.Fields(m[0][1])
	if len(fields) < 3 || len(fields)%2 != 1 {
		return false
	}
	a, e := netip.ParseAddr(fields[0])
	expected, ee := netip.ParseAddr(ip)
	if e != nil || ee != nil || a != expected {
		return false
	}
	expires := false
	seen := map[string]bool{}
	for i := 1; i < len(fields); i += 2 {
		key := fields[i]
		if (key != "timeout" && key != "expires") || seen[key] {
			return false
		}
		seen[key] = true
		duration, ok := nftDuration(fields[i+1])
		if !ok || duration > 24*time.Hour {
			return false
		}
		if key == "expires" {
			expires = true
		}
	}
	return expires
}
func (b *OwnedBanController) BanOwned(ctx context.Context, rule securitypolicy.BanRule) error {
	if b == nil || b.Commands == nil || rule.Timeout != 24*time.Hour || !validBanArg(rule.Set, rule.IP) {
		return errors.New("invalid owned ban request")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	r := Runner{Root: b.Root, Commands: b.Commands}
	inspect, e := r.call(ctx, NFT, "-a", "-n", "-t", "list", "table", "inet", "onyx_panel")
	if e != nil || inspect.Code != 0 || verifyBanTable(inspect.Stdout, rule.Set) != nil {
		return errors.New("owned ban schema not confirmed")
	}
	get := func() (Result, error) {
		return r.call(ctx, NFT, "-n", "get", "element", "inet", "onyx_panel", rule.Set, "{", rule.IP, "}")
	}
	before, e := get()
	if e != nil {
		return errors.New("owned ban lookup failed")
	}
	if before.Code == 0 {
		if verifyBanElement(before.Stdout, rule.Set, rule.IP) {
			return nil
		}
		return errors.New("existing ban has unverified timeout")
	}
	// create, rather than add/replace, cannot extend an existing entry even
	// when another owner inserted it between the preliminary lookup and create.
	_, createErr := r.call(ctx, NFT, "create", "element", "inet", "onyx_panel", rule.Set, "{", rule.IP, "timeout", "24h", "}")
	if createErr != nil && ctx.Err() != nil {
		return ctx.Err()
	}
	after, e := get()
	if e != nil || after.Code != 0 || !verifyBanElement(after.Stdout, rule.Set, rule.IP) {
		return errors.New("owned ban not confirmed")
	}
	return nil
}
