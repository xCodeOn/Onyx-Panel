package protocols

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxEntries = 64
const maxEntryLen = 120

var routingLists = []string{"direct_ips", "direct_domains", "ipv4_domains"}

// NormalizeRouting matches the legacy list order, case-insensitive
// deduplication, 64-entry limit and typographic dash normalization.
func NormalizeRouting(data Object) (Object, error) {
	out := Object{}
	for _, k := range routingLists {
		list, _ := array(data[k])
		cleaned := make([]string, 0)
		seen := map[string]struct{}{}
		for _, v := range list {
			entry := strings.TrimSpace(str(v))
			entry = strings.NewReplacer("\u2013", "-", "\u2014", "-", "\u2212", "-").Replace(entry)
			if entry == "" {
				continue
			}
			if utf8.RuneCountInString(entry) > maxEntryLen || strings.ContainsAny(entry, "\"'`<>{};\\") || strings.IndexFunc(entry, unicode.IsSpace) >= 0 {
				return nil, fmt.Errorf("Некорректное значение маршрутизации: %s", runeSlice(entry, 60))
			}
			key := strings.ToLower(entry)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			cleaned = append(cleaned, entry)
			if len(cleaned) >= maxEntries {
				break
			}
		}
		out[k] = cleaned
	}
	out["block_torrents"] = truth(data["block_torrents"])
	return out, nil
}

// RoutingAdditions returns outbound and rule fragments in legacy order; the
// caller controls where they are merged into the generated service config.
func RoutingAdditions(data Object) ([]Object, []Object, error) {
	data, e := NormalizeRouting(data)
	if e != nil {
		return nil, nil, e
	}
	out := []Object{}
	rules := []Object{}
	if truth(data["block_torrents"]) {
		out = append(out, Object{"tag": "blocked", "protocol": "blackhole"})
		rules = append(rules, Object{"type": "field", "protocol": []string{"bittorrent"}, "outboundTag": "blocked"})
	}
	if l := data["direct_ips"].([]string); len(l) > 0 {
		rules = append(rules, Object{"type": "field", "ip": l, "outboundTag": "direct"})
	}
	if l := data["direct_domains"].([]string); len(l) > 0 {
		rules = append(rules, Object{"type": "field", "domain": l, "outboundTag": "direct"})
	}
	if l := data["ipv4_domains"].([]string); len(l) > 0 {
		out = append(out, Object{"tag": "ipv4", "protocol": "freedom", "settings": Object{"domainStrategy": "UseIPv4"}})
		rules = append(rules, Object{"type": "field", "domain": l, "outboundTag": "ipv4"})
	}
	return out, rules, nil
}
