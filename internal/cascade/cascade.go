// Package cascade ports VLESS cascade configuration, transport parsing and routing.
// It never starts Xray or modifies a running host configuration.
package cascade

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
)

type Record = map[string]any

const MaxCascades = 16

var uuidRE = regexp.MustCompile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
var uidRE = regexp.MustCompile("^[a-f0-9]{16}$")
var aliases = map[string]string{"tcp": "tcp", "raw": "tcp", "ws": "ws", "websocket": "ws", "httpupgrade": "httpupgrade", "wsupgrade": "httpupgrade", "grpc": "grpc", "xhttp": "xhttp", "splithttp": "xhttp", "http": "http", "h2": "http"}

func str(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}
func truth(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case float64:
		return x != 0
	case int:
		return x != 0
	default:
		return true
	}
}
func integer(v any) (int, bool) {
	switch x := v.(type) {
	case int:
		return x, true
	case int64:
		return int(x), int64(int(x)) == x
	case float64:
		if x >= -9e15 && x <= 9e15 {
			return int(x), true
		}
	case json.Number:
		n, e := x.Int64()
		return int(n), e == nil
	case string:
		n, e := strconv.Atoi(x)
		return n, e == nil
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	}
	return 0, false
}
func list(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		o := []string{}
		for _, a := range x {
			if s, ok := a.(string); ok {
				o = append(o, s)
			}
		}
		return o
	}
	return []string{}
}
func record(v any) Record { m, _ := v.(map[string]any); return m }
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
func randomID() (string, error) {
	b := make([]byte, 8)
	_, e := rand.Read(b)
	return hex.EncodeToString(b), e
}
func decode(s string) string {
	v, e := url.PathUnescape(s)
	if e != nil {
		return s
	}
	return v
}
func first(q url.Values, names ...string) string {
	for _, n := range names {
		if v := q.Get(n); v != "" {
			return v
		}
	}
	return ""
}
func fallback(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
func hosts(s string) []string {
	out := []string{}
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
func UserEmail(uid string) string { return "panel:" + uid }

func ParseLink(link string) (Record, error) {
	raw := strings.Trim(strings.TrimSpace(link), "\"'")
	if raw == "" {
		return nil, errors.New("Вставьте vless:// ключ верхней панели.")
	}
	scheme, rest, found := strings.Cut(raw, "://")
	if !found || !strings.EqualFold(scheme, "vless") || rest == "" {
		return nil, errors.New("Поддерживаются только vless:// ключи, а не этот формат.")
	}
	at := strings.LastIndex(rest, "@")
	if at < 0 {
		return nil, errors.New("В ключе нет разделителя «@» — это не клиентский vless:// ключ.")
	}
	id := decode(rest[:at])
	if !uuidRE.MatchString(id) {
		return nil, errors.New("В ключе нет корректного UUID пользователя.")
	}
	authority, tail, _ := strings.Cut(rest[at+1:], "?")
	query, fragment, _ := strings.Cut(tail, "#")
	if slash := strings.LastIndex(authority, "/"); slash >= 0 {
		authority = authority[:slash]
	}
	u, e := url.Parse("vless://" + authority)
	if e != nil {
		return nil, errors.New("Некорректный адрес или порт в ключе.")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return nil, errors.New("В ключе не указан адрес сервера.")
	}
	port := 443
	if p := u.Port(); p != "" {
		port, e = strconv.Atoi(p)
		if e != nil {
			return nil, errors.New("Некорректный адрес или порт в ключе.")
		}
	}
	if port < 1 || port > 65535 {
		return nil, errors.New("Некорректный порт в ключе.")
	}
	if strings.EqualFold(host, "localhost") || host == "::1" || strings.HasPrefix(host, "127.") {
		return nil, errors.New("Каскад должен указывать на удалённый сервер, а не на саму панель.")
	}
	if ip := net.ParseIP(host); ip != nil && !nodes.PublicIP(ip) {
		return nil, errors.New("Каскад должен указывать на публичный IP-адрес или домен.")
	}
	// parse_qs accepts valid fields from a partly malformed query. Go returns the
	// valid subset as well. Never interpret query text as commands.
	q, _ := url.ParseQuery(query)
	network := aliases[strings.ToLower(fallback(first(q, "type", "network", "obfs"), "tcp"))]
	if network == "" {
		return nil, fmt.Errorf("Тип транспорта «%s» в каскаде не поддерживается.", first(q, "type", "network"))
	}
	security := strings.ToLower(first(q, "security"))
	if security == "" && (q.Get("sni") != "" || q.Get("fp") != "" || q.Get("pbk") != "") {
		security = "tls"
	}
	if security == "" {
		security = "none"
	}
	if security != "none" && security != "tls" && security != "reality" {
		return nil, fmt.Errorf("Тип защиты «%s» в каскаде не поддерживается.", security)
	}
	flow := first(q, "flow")
	if flow != "" && flow != "xtls-rprx-vision" {
		return nil, fmt.Errorf("Flow «%s» в каскаде не поддерживается.", flow)
	}
	if flow != "" && security == "none" {
		return nil, errors.New("Flow требует TLS или Reality — в ключе защита отключена.")
	}
	stream := Record{}
	path := fallback(first(q, "path"), "/")
	hostHeader := first(q, "host")
	switch network {
	case "tcp":
		if strings.EqualFold(first(q, "headerType"), "http") {
			stream["tcpSettings"] = Record{"header": Record{"type": "http", "request": Record{"path": hosts(path), "headers": Record{"Host": hosts(hostHeader)}}}}
		}
	case "ws":
		p, tail, _ := strings.Cut(path, "?")
		ws := Record{"path": fallback(p, "/")}
		if hostHeader != "" {
			ws["headers"] = Record{"Host": hostHeader}
		}
		params, _ := url.ParseQuery(tail)
		if n, e := strconv.ParseUint(params.Get("ed"), 10, 64); e == nil {
			if n > 1024*1024 {
				n = 1024 * 1024
			}
			ws["maxEarlyData"] = int(n)
			ws["earlyDataHeaderName"] = "Sec-WebSocket-Protocol"
		}
		stream["wsSettings"] = ws
	case "httpupgrade":
		v := Record{"path": path}
		if hostHeader != "" {
			v["host"] = hostHeader
		}
		stream["httpupgradeSettings"] = v
	case "grpc":
		stream["grpcSettings"] = Record{"serviceName": first(q, "serviceName", "path"), "multiMode": strings.EqualFold(first(q, "mode"), "multi")}
	case "xhttp":
		v := Record{"path": path, "mode": fallback(first(q, "mode"), "auto")}
		if hostHeader != "" {
			v["host"] = hostHeader
		}
		stream["xhttpSettings"] = v
	case "http":
		v := Record{"path": path}
		if h := hosts(hostHeader); len(h) > 0 {
			v["host"] = h
		}
		stream["httpSettings"] = v
	}
	if security == "tls" {
		tls := Record{"serverName": fallback(first(q, "sni", "peer"), host)}
		if fp := first(q, "fp"); fp != "" {
			tls["fingerprint"] = fp
		}
		if alpn := hosts(first(q, "alpn")); len(alpn) > 0 {
			tls["alpn"] = alpn
		}
		if a := strings.ToLower(first(q, "allowInsecure", "allowinsecure")); a == "true" || a == "1" {
			tls["allowInsecure"] = true
		}
		stream["tlsSettings"] = tls
	}
	if security == "reality" {
		pub := first(q, "pbk", "publicKey")
		if pub == "" {
			return nil, errors.New("В Reality-ключе нет публичного ключа (pbk).")
		}
		r := Record{"serverName": fallback(first(q, "sni"), host), "publicKey": pub, "shortId": first(q, "sid", "shortId"), "fingerprint": fallback(first(q, "fp"), "chrome")}
		if x := first(q, "spx", "spiderX"); x != "" {
			r["spiderX"] = x
		}
		stream["realitySettings"] = r
	}
	return Record{"uuid": strings.ToLower(id), "address": host, "port": port, "network": network, "security": security, "flow": flow, "stream": stream, "label": clip(strings.TrimSpace(decode(fragment)), 120)}, nil
}
func TransportLabel(r Record) string {
	names := map[string]string{"tcp": "TCP", "ws": "WebSocket", "httpupgrade": "HTTPUpgrade", "grpc": "gRPC", "xhttp": "XHTTP", "http": "HTTP/2"}
	name := fallback(names[str(r["network"])], fallback(str(r["network"]), "?"))
	switch r["security"] {
	case "tls":
		return name + " · TLS"
	case "reality":
		return name + " · Reality"
	}
	return name
}
func Normalize(r Record) (Record, error) {
	invalid := errors.New("Внутренняя ошибка: повреждённая запись каскада.")
	if !uuidRE.MatchString(str(r["uuid"])) {
		return nil, invalid
	}
	host, ok := r["address"].(string)
	if !ok || host == "" {
		return nil, invalid
	}
	port, ok := integer(r["port"])
	if !ok || port < 1 || port > 65535 {
		return nil, invalid
	}
	network := str(r["network"])
	if aliases[network] != network || network == "" {
		return nil, invalid
	}
	security := str(r["security"])
	if security != "none" && security != "tls" && security != "reality" {
		return nil, invalid
	}
	stream := record(r["stream"])
	if stream == nil {
		return nil, invalid
	}
	id := str(r["id"])
	if id == "" {
		var e error
		id, e = randomID()
		if e != nil {
			return nil, e
		}
	}
	name := clip(fallback(str(r["name"]), host), 80)
	mode := str(r["mode"])
	if mode != "all" && mode != "users" {
		mode = "all"
	}
	users := []string{}
	for _, uid := range list(r["users"]) {
		if uidRE.MatchString(uid) {
			users = append(users, uid)
		}
	}
	created, _ := integer(r["created_at"])
	var check any
	if c := record(r["last_check"]); c != nil {
		check = c
	}
	// Preserve future private configuration fields while canonicalizing fields
	// we understand. Public UI uses separately derived, allowlisted values.
	out := Record{}
	for k, v := range r {
		out[k] = v
	}
	canonical := Record{"id": id, "name": name, "uuid": strings.ToLower(str(r["uuid"])), "address": host, "port": port, "network": network, "security": security, "flow": str(r["flow"]), "stream": stream, "enabled": truth(r["enabled"]), "mode": mode, "users": users, "created_at": created, "last_check": check, "pending": truth(r["pending"]), "op_error": clip(str(r["op_error"]), 160)}
	for k, v := range canonical {
		out[k] = v
	}
	if speed := record(r["speed"]); speed != nil {
		if valid := normalizeSpeedReceipt(speed); valid != nil {
			out["speed"] = valid
		} else {
			delete(out, "speed")
		}
	} else {
		delete(out, "speed")
	}
	return out, nil
}

// ValidSpeedReceipt accepts only a measured, finite positive speed and elapsed
// duration. Zero or incomplete readings are never shown as successful.
func ValidSpeedReceipt(r Record) bool {
	ok, isBool := r["ok"].(bool)
	if !isBool || !ok {
		return false
	}
	mbps := receiptNumber(r["mbps"])
	seconds := receiptNumber(r["seconds"])
	checked, valid := integer(r["checked_at"])
	return valid && checked > 0 && mbps > 0 && mbps <= 1e9 && seconds > 0 && seconds <= 86400
}
func receiptNumber(v any) float64 {
	var n float64
	switch x := v.(type) {
	case float64:
		n = x
	case int:
		n = float64(x)
	case int64:
		n = float64(x)
	case json.Number:
		n, _ = x.Float64()
	default:
		return 0
	}
	if math.IsNaN(n) || math.IsInf(n, 0) {
		return 0
	}
	return n
}
func normalizeSpeedReceipt(r Record) Record {
	if ValidSpeedReceipt(r) {
		return Record{"ok": true, "mbps": r["mbps"], "seconds": r["seconds"], "checked_at": r["checked_at"]}
	}
	if ok, isBool := r["ok"].(bool); isBool && !ok {
		out := Record{"ok": false, "message": "Замер не завершён."}
		if n, valid := integer(r["checked_at"]); valid && n > 0 {
			out["checked_at"] = n
		}
		return out
	}
	return nil
}

func Load(path string) []Record {
	raw, e := os.ReadFile(path)
	if e != nil {
		return []Record{}
	}
	var input []any
	if json.Unmarshal(raw, &input) != nil {
		return []Record{}
	}
	out := []Record{}
	for _, r := range input {
		if n, e := Normalize(record(r)); e == nil {
			out = append(out, n)
		}
	}
	return out
}
func Save(path string, records []Record) error {
	out := []Record{}
	for _, r := range records {
		n, e := Normalize(r)
		if e != nil {
			return e
		}
		out = append(out, n)
	}
	return nodes.AtomicJSON(path, out)
}
func Prepare(link, name, ownDomain string, cascades []Record) (Record, error) {
	if len(cascades) >= MaxCascades {
		return nil, fmt.Errorf("Достигнут лимит из %d каскадов.", MaxCascades)
	}
	payload, e := ParseLink(link)
	if e != nil {
		return nil, e
	}
	own := strings.ToLower(strings.TrimRight(strings.TrimSpace(ownDomain), "."))
	host := strings.ToLower(strings.TrimRight(str(payload["address"]), "."))
	if own != "" && host == own {
		return nil, errors.New("Ключ ведёт на эту же панель — каскадировать панель саму на себя нельзя.")
	}
	pport, _ := integer(payload["port"])
	for _, item := range cascades {
		port, _ := integer(item["port"])
		if item["uuid"] == payload["uuid"] && strings.EqualFold(str(item["address"]), str(payload["address"])) && port == pport && item["network"] == payload["network"] && str(record(record(item["stream"])["xhttpSettings"])["path"]) == str(record(record(payload["stream"])["xhttpSettings"])["path"]) && str(record(record(item["stream"])["wsSettings"])["path"]) == str(record(record(payload["stream"])["wsSettings"])["path"]) {
			return nil, errors.New("Такой каскад уже добавлен.")
		}
	}
	name = fallback(strings.TrimSpace(name), fallback(str(payload["label"]), str(payload["address"])))
	if len([]rune(name)) > 80 || strings.ContainsFunc(name, func(r rune) bool { return r < 32 }) {
		return nil, errors.New("Название каскада: до 80 видимых символов.")
	}
	id, e := randomID()
	if e != nil {
		return nil, e
	}
	payload["id"] = id
	payload["name"] = name
	payload["enabled"] = true
	payload["mode"] = "all"
	payload["users"] = []string{}
	payload["created_at"] = time.Now().Unix()
	payload["last_check"] = nil
	return payload, nil
}
func BuildOutbound(r Record, tag string) Record {
	user := Record{"id": r["uuid"], "encryption": "none", "level": 0}
	if flow := str(r["flow"]); flow != "" {
		user["flow"] = flow
	}
	port, _ := integer(r["port"])
	ss := Record{"network": r["network"], "security": r["security"]}
	for k, v := range record(r["stream"]) {
		ss[k] = v
	}
	return Record{"tag": tag, "protocol": "vless", "settings": Record{"vnext": []Record{{"address": r["address"], "port": port, "users": []Record{user}}}}, "streamSettings": ss}
}
func RouteAssignment(cascades, users []Record) (map[string][]string, string, map[string]bool) {
	eligible := map[string]bool{}
	for _, u := range users {
		id := str(u["id"])
		enabled, present := u["enabled"]
		if !uidRE.MatchString(id) || (present && !truth(enabled)) {
			continue
		}
		switch u["protocol"] {
		case "vless", "hysteria", "tuic":
			eligible[id] = true
		}
	}
	byTag := map[string][]string{}
	carry := map[string]bool{}
	owner := map[string]bool{}
	allTag := ""
	for _, c := range cascades {
		if !truth(c["enabled"]) {
			continue
		}
		id := str(c["id"])
		carry[id] = false
		if c["mode"] != "users" {
			continue
		}
		for _, uid := range list(c["users"]) {
			if eligible[uid] && !owner[uid] {
				owner[uid] = true
				carry[id] = true
				tag := "cascade-" + id
				byTag[tag] = append(byTag[tag], UserEmail(uid))
			}
		}
	}
	for _, c := range cascades {
		if truth(c["enabled"]) && c["mode"] == "all" {
			id := str(c["id"])
			allTag = "cascade-" + id
			carry[id] = true
			break
		}
	}
	return byTag, allTag, carry
}
func XrayBalancer(cascades []Record, leastPing bool) Record {
	if !leastPing {
		return nil
	}
	subject := []string{}
	for _, c := range cascades {
		if truth(c["enabled"]) {
			subject = append(subject, "outbound:cascade-"+str(c["id"]))
		}
	}
	if len(subject) < 2 {
		return nil
	}
	return Record{"observatory": Record{"subject": subject, "enable": true, "probeURL": "http://www.gstatic.com/generate_204", "probeInterval": "60s"}, "balancer": []Record{{"tag": "cascade-pool", "selector": Record{"tag": []string{"cascade-"}}, "strategy": Record{"type": "leastPing"}}}}
}
func XrayAdditions(cascades, users []Record, leastPing bool) ([]Record, []Record) {
	out, rules := []Record{}, []Record{}
	byTag, allTag, _ := RouteAssignment(cascades, users)
	for _, c := range cascades {
		if !truth(c["enabled"]) {
			continue
		}
		tag := "cascade-" + str(c["id"])
		out = append(out, BuildOutbound(c, tag))
		if emails := byTag[tag]; len(emails) > 0 {
			rules = append(rules, Record{"type": "field", "user": emails, "outboundTag": tag})
		}
	}
	if allTag != "" {
		rule := Record{"type": "field", "inboundTag": []string{"vless-xhttp", "hysteria2", "tuic5"}}
		if XrayBalancer(cascades, leastPing) != nil {
			rule["balancerTag"] = "cascade-pool"
		} else {
			rule["outboundTag"] = allTag
		}
		rules = append(rules, rule)
	}
	return out, rules
}
