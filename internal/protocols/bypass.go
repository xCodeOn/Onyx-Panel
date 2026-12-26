package protocols

import (
	"fmt"
	"hash/crc32"
	"sort"
	"strings"
	"time"
)

const DefaultFingerprint = "chrome"
const MaxHoppingPorts = 6

var supportedFingerprints = map[string]bool{"chrome": true, "firefox": true, "safari": true, "edge": true, "ios": true, "android": true, "random": true}
var reservedPorts = map[int]bool{80: true, 443: true, 2398: true, 8080: true, 8090: true, 8443: true, 9443: true}

func validFragment(level string) bool { return level == "off" || level == "light" || level == "strong" }
func hoppingPort(value any) (int, error) {
	p, e := integer(value)
	if e != nil {
		return 0, fmt.Errorf("Порт hopping должен быть числом.")
	}
	if p < 1024 || p > 65535 {
		return 0, fmt.Errorf("Порт hopping должен быть в диапазоне 1024-65535.")
	}
	if reservedPorts[p] || (p >= 52000 && p < 53000) {
		return 0, fmt.Errorf("Порт %d занят службами панели.", p)
	}
	return p, nil
}
func NormalizeBypass(state Object) Object {
	level := str(value(state, "fragment", "off"))
	if !validFragment(level) {
		level = "off"
	}
	pool, _ := array(state["fp_pool"])
	cleaned := []string{}
	seen := map[string]bool{}
	for _, v := range pool {
		s := stringValue(v)
		if supportedFingerprints[s] && !seen[s] {
			cleaned = append(cleaned, s)
			seen[s] = true
		}
	}
	if len(cleaned) == 0 {
		cleaned = []string{DefaultFingerprint}
	}
	values, _ := array(state["hopping_ports"])
	ports := []int{}
	used := map[int]bool{}
	for _, v := range values {
		p, e := hoppingPort(v)
		if e == nil && !used[p] {
			ports = append(ports, p)
			used[p] = true
		}
	}
	sort.Ints(ports)
	if len(ports) > MaxHoppingPorts {
		ports = ports[:MaxHoppingPorts]
	}
	return Object{"fragment": level, "fp_rotation": truth(state["fp_rotation"]), "fp_pool": cleaned, "least_ping": truth(state["least_ping"]), "hopping_ports": ports, "honeypot": truth(state["honeypot"]), "ipv6": truth(state["ipv6"])}
}
func splitComma(s string) []string {
	a := []string{}
	for _, v := range strings.Split(s, ",") {
		v = strings.TrimSpace(v)
		if v != "" {
			a = append(a, v)
		}
	}
	return a
}
func ApplyBypassForm(state, form Object) (Object, error) {
	level := strings.TrimSpace(stringValue(value(form, "fragment", value(state, "fragment", "off"))))
	if !validFragment(level) {
		return nil, fmt.Errorf("Неизвестный уровень фрагментации: %s", level)
	}
	var pool []any
	if form["fp_pool"] == nil {
		pool, _ = array(state["fp_pool"])
		if len(pool) == 0 {
			pool = []any{DefaultFingerprint}
		}
	} else {
		p := splitComma(stringValue(form["fp_pool"]))
		unknown := []string{}
		for _, v := range p {
			if !supportedFingerprints[v] {
				unknown = append(unknown, v)
			}
			pool = append(pool, v)
		}
		if len(unknown) > 0 {
			return nil, fmt.Errorf("Неизвестный TLS-отпечаток: %s", strings.Join(unknown, ", "))
		}
		if len(pool) == 0 {
			return nil, fmt.Errorf("Пул отпечатков не может быть пустым.")
		}
	}
	ports := []int{}
	if form["hopping_ports"] == nil {
		values, _ := array(state["hopping_ports"])
		for _, v := range values {
			if p, e := hoppingPort(v); e == nil {
				ports = append(ports, p)
			}
		}
	} else {
		entries := splitComma(stringValue(form["hopping_ports"]))
		existing := map[int]bool{}
		old, _ := array(state["hopping_ports"])
		for _, v := range old {
			if p, e := hoppingPort(v); e == nil {
				existing[p] = true
			}
		}
		for _, v := range entries {
			p, e := hoppingPort(v)
			if e != nil {
				return nil, e
			}
			if TUICBridgeReserved(p) && !existing[p] {
				return nil, fmt.Errorf("Порт %d зарезервирован для внутреннего моста TUIC.", p)
			}
			ports = append(ports, p)
		}
		if len(ports) > MaxHoppingPorts {
			return nil, fmt.Errorf("Можно открыть не более %d портов hopping.", MaxHoppingPorts)
		}
		seen := map[int]bool{}
		for _, p := range ports {
			if seen[p] {
				return nil, fmt.Errorf("Порты hopping не должны повторяться.")
			}
			seen[p] = true
		}
	}
	sort.Ints(ports)
	merged := Object{"fragment": level, "fp_pool": pool, "hopping_ports": ports}
	for _, k := range []string{"fp_rotation", "least_ping", "honeypot", "ipv6"} {
		merged[k] = truth(value(form, k, state[k]))
	}
	return NormalizeBypass(merged), nil
}

// FingerprintFor selects the saved monthly per-client pool member; callers
// supply the deployment clock so behavior remains stable during testing.
func FingerprintFor(uid string, state Object, now time.Time) string {
	state = NormalizeBypass(state)
	if !truth(state["fp_rotation"]) {
		return DefaultFingerprint
	}
	if now.IsZero() {
		now = time.Now()
	}
	pool := state["fp_pool"].([]string)
	index := crc32.ChecksumIEEE([]byte(uid+":"+now.Format("2006-01"))) % uint32(len(pool))
	return pool[index]
}
func FragmentSettings(level string) Object {
	switch level {
	case "light":
		return Object{"packets": "1-3", "length": "50-100", "interval": "10-20"}
	case "strong":
		return Object{"packets": "2-4", "length": "80-120", "interval": "10-30"}
	}
	return nil
}
func BypassPreset(level string) (Object, error) {
	switch level {
	case "off":
		return Object{"fragment": "off", "fp_rotation": false, "least_ping": false}, nil
	case "standard":
		return Object{"fragment": "light", "fp_rotation": true, "least_ping": false}, nil
	case "max":
		return Object{"fragment": "light", "fp_rotation": true, "least_ping": true}, nil
	}
	return nil, fmt.Errorf("Неизвестный пресет: %s", level)
}
