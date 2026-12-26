package protocols

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

const RealityDefaultPort = 2053
const RealityDefaultDest = "www.wildberries.ru:443"

var realityDestRE = regexp.MustCompile(`^[a-zA-Z0-9._\-]+:\d{1,5}$`)
var realityNameRE = regexp.MustCompile(`^[a-zA-Z0-9._\-]+$`)
var realityKeyRE = regexp.MustCompile(`^[A-Za-z0-9\-_]{43}=?$`)
var realityShortIDRE = regexp.MustCompile(`^[0-9a-f]{0,16}$`)

func realityB64(v any) string {
	return strings.NewReplacer("+", "-", "/", "_").Replace(strings.TrimRight(strings.TrimSpace(str(v)), "="))
}

// NormalizeRealityKeys only normalizes legacy key encodings; validation occurs
// before use. Unknown state fields are preserved.
func NormalizeRealityKeys(state Object) (Object, error) {
	r, e := clone(state)
	if e != nil {
		return nil, e
	}
	for _, k := range []string{"private_key", "public_key"} {
		if _, ok := r[k].(string); ok {
			r[k] = realityB64(r[k])
		}
	}
	return r, nil
}
func RealityValidate(state Object) (Object, error) {
	state, e := clone(state)
	if e != nil {
		return nil, e
	}
	port, e := integer(value(state, "port", 0))
	if e != nil || port < 1024 || port > 65535 {
		return nil, fmt.Errorf("Порт Reality должен быть в диапазоне 1024–65535.")
	}
	state["port"] = port
	dest := str(state["dest"])
	if !realityDestRE.MatchString(dest) {
		return nil, fmt.Errorf("Маска должна иметь вид host:443, например %s.", RealityDefaultDest)
	}
	state["dest"] = dest
	v := state["server_names"]
	if !truth(v) {
		v = []string{dest[:strings.LastIndex(dest, ":")]}
	}
	a, ok := array(v)
	if !ok || len(a) == 0 {
		return nil, fmt.Errorf("SNI маски указан некорректно.")
	}
	names := []string{}
	for _, v := range a {
		s := stringValue(v)
		if !realityNameRE.MatchString(s) {
			return nil, fmt.Errorf("SNI маски указан некорректно.")
		}
		names = append(names, strings.ToLower(s))
	}
	state["server_names"] = names
	state["private_key"] = realityB64(state["private_key"])
	state["public_key"] = realityB64(state["public_key"])
	if !realityKeyRE.MatchString(str(state["private_key"])) {
		return nil, fmt.Errorf("Приватный ключ Reality должен быть X25519-ключом в base64.")
	}
	if !realityKeyRE.MatchString(str(state["public_key"])) {
		return nil, fmt.Errorf("Публичный ключ Reality должен быть X25519-ключом в base64.")
	}
	a, ok = array(state["short_ids"])
	if !ok || len(a) == 0 {
		return nil, fmt.Errorf("Short IDs Reality должны быть hex-строками до 16 символов.")
	}
	ids := []string{}
	for _, v := range a {
		s := stringValue(v)
		if !realityShortIDRE.MatchString(s) {
			return nil, fmt.Errorf("Short IDs Reality должны быть hex-строками до 16 символов.")
		}
		ids = append(ids, s)
	}
	state["short_ids"] = ids
	return state, nil
}
func RealityEnabled(state Object) bool { return truth(state["enabled"]) && truth(state["private_key"]) }
func RealityEligibleUsers(users []Object) []Object {
	r := []Object{}
	for _, u := range users {
		if u != nil && truth(value(u, "enabled", true)) && str(value(u, "protocol", "web")) == "vless" && truth(u["secret"]) {
			r = append(r, u)
		}
	}
	return r
}
func RealityInbound(state Object, users []Object) (Object, error) {
	if !RealityEnabled(state) {
		return nil, nil
	}
	clients := []Object{}
	for _, u := range RealityEligibleUsers(users) {
		clients = append(clients, Object{"id": u["secret"], "email": "panel:" + stringValue(u["id"]), "level": 0, "flow": "xtls-rprx-vision"})
	}
	if len(clients) == 0 {
		return nil, nil
	}
	state, e := RealityValidate(state)
	if e != nil {
		return nil, e
	}
	return Object{"tag": "vless-reality", "listen": "0.0.0.0", "port": state["port"], "protocol": "vless", "settings": Object{"clients": clients, "decryption": "none"}, "streamSettings": Object{"network": "tcp", "security": "reality", "realitySettings": Object{"show": false, "dest": state["dest"], "xver": 0, "serverNames": state["server_names"], "privateKey": state["private_key"], "shortIds": state["short_ids"]}}, "sniffing": Object{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}}, nil
}
func escapeUnreserved(s string) string {
	const hx = "0123456789ABCDEF"
	b := strings.Builder{}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-_.~", rune(c)) {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hx[c>>4])
			b.WriteByte(hx[c&15])
		}
	}
	return b.String()
}
func RealityLink(state Object, secret, name, host, fp string) (string, error) {
	if !RealityEnabled(state) {
		return "", nil
	}
	state, e := RealityValidate(state)
	if e != nil {
		return "", e
	}
	if host == "" {
		return "", fmt.Errorf("Не указан адрес для ссылки Reality.")
	}
	if fp == "" {
		fp = "chrome"
	}
	if name == "" {
		name = "Proxy"
	}
	pair := [][2]string{{"encryption", "none"}, {"security", "reality"}, {"flow", "xtls-rprx-vision"}, {"pbk", str(state["public_key"])}, {"fp", fp}, {"sni", state["server_names"].([]string)[0]}, {"sid", state["short_ids"].([]string)[0]}, {"spx", "/"}, {"type", "tcp"}}
	vals := []string{}
	for _, p := range pair {
		vals = append(vals, url.QueryEscape(p[0])+"="+url.QueryEscape(p[1]))
	}
	return fmt.Sprintf("vless://%s@%s:%d?%s#%s", escapeUnreserved(secret), host, state["port"].(int), strings.Join(vals, "&"), escapeUnreserved(name)), nil
}
