package app

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/xCodeOn/Onyx-Panel/next/internal/cascade"
	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// NetworkState is a coherent snapshot of the legacy documents. The controller
// owns the shared lock, actual runtime validation/apply and durable commit.
// A failed callback, apply or commit must not publish the candidate.
type NetworkState struct {
	Routing, Reality, Warp, Bypass, Failover store.Document
	Cascades, Users                          []store.Document
	Unbound                                  bool
}
type NetworkController interface {
	ApplyNetwork(context.Context, func(NetworkState) (NetworkState, error)) error
}

// ProbeNetwork performs only the named real operation. The controller must
// reject local/reserved address resolution and DNS rebinding for remote probes.
// Record is the checked candidate/snapshot, never returned as HTTP payload.
// For warp-register only, result["state"] contains returned credential state.
type NetworkProbe struct {
	Kind, ID, Destination string
	ClientSecret          string // internal Reality selftest credential; never rendered in a response
	Record                store.Document
}
type NetworkProber interface {
	ProbeNetwork(context.Context, NetworkProbe) (store.Document, error)
}
type networkError struct {
	status  int
	message string
}

func (e *networkError) Error() string { return e.message }
func invalidNetwork(msg string) error { return &networkError{400, msg} }
func unavailableNetwork() error {
	return &networkError{503, "Сетевой контроллер в этой сборке не активирован."}
}
func cloneNetwork(s NetworkState) (NetworkState, error) {
	b, e := json.Marshal(s)
	if e != nil {
		return NetworkState{}, e
	}
	var out NetworkState
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.UseNumber()
	e = d.Decode(&out)
	return out, e
}
func (a *App) registerNetworkActions() error {
	for _, path := range []string{"/routing-save", "/routing-torrent", "/reality-setup", "/routing-warp", "/warp-user", "/cascade-add", "/cascade-toggle", "/cascade-delete", "/cascade-users", "/cascade-ping", "/cascade-speed", "/security-save", "/security-preset", "/failover-toggle"} {
		if e := a.router.Add("POST", path, httpcore.AdminOnly, 32768, a.networkAction); e != nil {
			return e
		}
	}
	return nil
}

var networkUID = regexp.MustCompile("^[a-f0-9]{16}$")
var networkUUID = regexp.MustCompile("^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$")
var networkHostRE = regexp.MustCompile("^[a-zA-Z0-9._-]+$")

func networkPublicHost(host, own string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") || h == strings.TrimSuffix(strings.ToLower(own), ".") {
		return false
	}
	if ip, e := netip.ParseAddr(h); e == nil {
		return ip.Zone() == "" && nodes.PublicIP(net.IP(ip.Unmap().AsSlice()))
	}
	return networkHostRE.MatchString(h) && strings.Contains(h, ".") && len(h) <= 253
}
func networkStr(v any) string              { return store.String(v) }
func networkBool(v any) bool               { return store.Boolean(v) }
func enabledProfile(u store.Document) bool { v, ok := u["enabled"]; return !ok || networkBool(v) }
func stringList(v any) []string {
	if a, ok := v.([]string); ok {
		return append([]string{}, a...)
	}
	a := store.Array(v)
	r := []string{}
	for _, v := range a {
		if s, ok := v.(string); ok {
			r = append(r, s)
		}
	}
	return r
}
func splitTrim(v string) []string {
	r := []string{}
	for _, x := range strings.Split(v, ",") {
		x = strings.TrimSpace(x)
		if x != "" {
			r = append(r, x)
		}
	}
	return r
}
func queryFirst(q url.Values, keys ...string) string {
	for _, k := range keys {
		if s := q.Get(k); s != "" {
			return s
		}
	}
	return ""
}
func optional(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
func textWithin(s string, max int) bool {
	return utf8.RuneCountInString(s) <= max && strings.IndexFunc(s, func(r rune) bool { return r < 32 || r == 127 }) < 0
}

func parseCascade(link, name, own string, records []store.Document, now int64) (store.Document, error) {
	if len(records) >= 16 {
		return nil, invalidNetwork("Достигнут лимит из 16 каскадов.")
	}
	raw := strings.Trim(strings.TrimSpace(link), "'\"")
	if raw == "" {
		return nil, invalidNetwork("Вставьте vless:// ключ верхней панели.")
	}
	if len(raw) > 8192 {
		return nil, invalidNetwork("Слишком длинный ключ каскада.")
	}
	parsed, e := url.Parse(raw)
	if e != nil || !strings.EqualFold(parsed.Scheme, "vless") || parsed.User == nil {
		return nil, invalidNetwork("Поддерживаются только vless:// клиентские ключи.")
	}
	id := parsed.User.Username()
	if _, has := parsed.User.Password(); has || !networkUUID.MatchString(id) {
		return nil, invalidNetwork("В ключе нет корректного UUID пользователя.")
	}
	host := strings.ToLower(parsed.Hostname())
	if !networkPublicHost(host, own) {
		return nil, invalidNetwork("Каскад должен указывать на удалённый публичный сервер.")
	}
	port := 443
	if p := parsed.Port(); p != "" {
		port, e = strconv.Atoi(p)
		if e != nil || port < 1 || port > 65535 {
			return nil, invalidNetwork("Некорректный порт в ключе.")
		}
	}
	q, e := url.ParseQuery(parsed.RawQuery)
	if e != nil {
		return nil, invalidNetwork("Некорректные параметры ключа.")
	}
	for _, vv := range q {
		for _, v := range vv {
			if !textWithin(v, 2048) {
				return nil, invalidNetwork("Некорректные параметры ключа.")
			}
		}
	}
	alias := map[string]string{"tcp": "tcp", "raw": "tcp", "ws": "ws", "websocket": "ws", "httpupgrade": "httpupgrade", "wsupgrade": "httpupgrade", "grpc": "grpc", "xhttp": "xhttp", "splithttp": "xhttp", "http": "http", "h2": "http"}
	network := alias[strings.ToLower(optional(queryFirst(q, "type", "network", "obfs"), "tcp"))]
	if network == "" {
		return nil, invalidNetwork("Тип транспорта в каскаде не поддерживается.")
	}
	security := strings.ToLower(q.Get("security"))
	if security == "" && (q.Get("sni") != "" || q.Get("fp") != "" || q.Get("pbk") != "") {
		security = "tls"
	}
	security = optional(security, "none")
	if security != "none" && security != "tls" && security != "reality" {
		return nil, invalidNetwork("Тип защиты в каскаде не поддерживается.")
	}
	flow := q.Get("flow")
	if flow != "" && flow != "xtls-rprx-vision" {
		return nil, invalidNetwork("Flow в каскаде не поддерживается.")
	}
	if flow != "" && security == "none" {
		return nil, invalidNetwork("Flow требует TLS или Reality.")
	}
	stream := store.Document{}
	path := optional(q.Get("path"), "/")
	hostHeader := q.Get("host")
	switch network {
	case "tcp":
		if strings.EqualFold(q.Get("headerType"), "http") {
			stream["tcpSettings"] = store.Document{"header": store.Document{"type": "http", "request": store.Document{"path": splitTrim(path), "headers": store.Document{"Host": splitTrim(hostHeader)}}}}
		}
	case "ws":
		ws := store.Document{}
		p, tail, _ := strings.Cut(path, "?")
		ws["path"] = optional(p, "/")
		if hostHeader != "" {
			ws["headers"] = store.Document{"Host": hostHeader}
		}
		if tail != "" {
			early, _ := url.ParseQuery(tail)
			n, e := strconv.Atoi(early.Get("ed"))
			if e == nil && n >= 0 {
				if n > 1024*1024 {
					n = 1024 * 1024
				}
				ws["maxEarlyData"] = n
				ws["earlyDataHeaderName"] = "Sec-WebSocket-Protocol"
			}
		}
		stream["wsSettings"] = ws
	case "httpupgrade":
		d := store.Document{"path": path}
		if hostHeader != "" {
			d["host"] = hostHeader
		}
		stream["httpupgradeSettings"] = d
	case "grpc":
		stream["grpcSettings"] = store.Document{"serviceName": queryFirst(q, "serviceName", "path"), "multiMode": strings.EqualFold(q.Get("mode"), "multi")}
	case "xhttp":
		d := store.Document{"path": path, "mode": optional(q.Get("mode"), "auto")}
		if hostHeader != "" {
			d["host"] = hostHeader
		}
		stream["xhttpSettings"] = d
	case "http":
		d := store.Document{"path": path}
		if h := splitTrim(hostHeader); len(h) > 0 {
			d["host"] = h
		}
		stream["httpSettings"] = d
	}
	if security == "tls" {
		tls := store.Document{"serverName": optional(queryFirst(q, "sni", "peer"), host)}
		if f := q.Get("fp"); f != "" {
			tls["fingerprint"] = f
		}
		if alpn := splitTrim(q.Get("alpn")); len(alpn) > 0 {
			tls["alpn"] = alpn
		}
		if s := strings.ToLower(queryFirst(q, "allowInsecure", "allowinsecure")); s == "1" || s == "true" {
			tls["allowInsecure"] = true
		}
		stream["tlsSettings"] = tls
	} else if security == "reality" {
		pub := queryFirst(q, "pbk", "publicKey")
		if pub == "" {
			return nil, invalidNetwork("В Reality-ключе нет публичного ключа (pbk).")
		}
		r := store.Document{"serverName": optional(q.Get("sni"), host), "publicKey": pub, "shortId": queryFirst(q, "sid", "shortId"), "fingerprint": optional(q.Get("fp"), "chrome")}
		if sp := queryFirst(q, "spx", "spiderX"); sp != "" {
			r["spiderX"] = sp
		}
		stream["realitySettings"] = r
	}
	id = strings.ToLower(id)
	for _, r := range records {
		rs := store.Object(r["stream"])
		if networkStr(r["uuid"]) == id && strings.EqualFold(networkStr(r["address"]), host) && store.Integer(r["port"]) == int64(port) && networkStr(r["network"]) == network && networkStr(store.Object(rs["wsSettings"])["path"]) == networkStr(store.Object(stream["wsSettings"])["path"]) && networkStr(store.Object(rs["xhttpSettings"])["path"]) == networkStr(store.Object(stream["xhttpSettings"])["path"]) {
			return nil, invalidNetwork("Такой каскад уже добавлен.")
		}
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name = strings.TrimSpace(parsed.Fragment)
		if name == "" {
			name = host
		}
	}
	if !textWithin(name, 80) {
		return nil, invalidNetwork("Название каскада: до 80 видимых символов.")
	}
	key := make([]byte, 8)
	if _, e = rand.Read(key); e != nil {
		return nil, e
	}
	return store.Document{"id": hex.EncodeToString(key), "name": name, "uuid": id, "address": host, "port": port, "network": network, "security": security, "flow": flow, "stream": stream, "enabled": false, "mode": "all", "users": []string{}, "created_at": now, "last_check": nil, "pending": false, "op_error": ""}, nil
}

const networkWarpPeer = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

func warpKey(s string) bool {
	b, e := base64.StdEncoding.Strict().DecodeString(s)
	return e == nil && len(b) == 32
}
func importWarpConfig(text string, existing store.Document, own string) (store.Document, error) {
	section := ""
	values := map[string]map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		s, _, _ := strings.Cut(line, "#")
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
			section = strings.ToLower(strings.TrimSpace(s[1 : len(s)-1]))
			if values[section] == nil {
				values[section] = map[string]string{}
			}
			continue
		}
		k, v, ok := strings.Cut(s, "=")
		if ok && section != "" {
			values[section][strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	i, p := values["interface"], values["peer"]
	priv, pub := i["privatekey"], optional(p["publickey"], networkWarpPeer)
	if !warpKey(priv) || !warpKey(pub) {
		return nil, invalidNetwork("Ключ WARP должен быть WireGuard-ключом в base64 (44 символа).")
	}
	endpoint := optional(p["endpoint"], "engage.cloudflareclient.com:2408")
	host, port, e := net.SplitHostPort(endpoint)
	n, en := strconv.Atoi(port)
	if e != nil || en != nil || n < 1 || n > 65535 || !networkPublicHost(host, own) {
		return nil, invalidNetwork("Endpoint WARP должен иметь вид публичного host:port.")
	}
	addr := strings.TrimSpace(strings.Split(optional(i["address"], "172.16.0.2"), ",")[0])
	addr = strings.Split(addr, "/")[0]
	if _, e := netip.ParseAddr(addr); e != nil {
		return nil, invalidNetwork("Некорректный адрес WARP.")
	}
	return store.Document{"private_key": priv, "peer_public_key": pub, "address": addr, "endpoint": endpoint, "reserved": []int{}, "client_id": "", "registered_at": 0, "exit_ip": "", "checked_at": 0, "users": stringList(existing["users"])}, nil
}

func (a *App) networkProbe(ctx context.Context, p NetworkProbe) (store.Document, error) {
	pr, ok := a.cfg.Network.(NetworkProber)
	if !ok {
		return nil, unavailableNetwork()
	}
	result, e := pr.ProbeNetwork(ctx, p)
	// Never disclose runtime errors/configs that may contain keys or host details.
	if e != nil {
		return nil, &networkError{502, "Проверка соединения не удалась."}
	}
	if !networkBool(result["ok"]) {
		return nil, &networkError{502, "Проверка соединения не удалась."}
	}
	return result, nil
}
func (a *App) networkAction(q *httpcore.Request) {
	if a.cfg.Network == nil {
		a.replyError(q, 503, unavailableNetwork().Error())
		return
	}
	response := store.Document{"ok": true}
	transition := func(input NetworkState) (NetworkState, error) {
		s, e := cloneNetwork(input)
		if e != nil {
			return input, e
		}
		result, e := a.networkTransition(q, &s)
		if e != nil {
			return input, e
		}
		response = result
		return s, nil
	}
	var e error
	if q.Path == "/security-save" {
		if n, ok := a.cfg.Network.(*FixtureNetwork); ok {
			if sys, ok := a.cfg.System.(*FixtureSystem); ok {
				e = sys.ApplySecuritySave(q.HTTP.Context(), n, transition)
			} else {
				e = n.ApplyNetwork(q.HTTP.Context(), transition)
			}
		} else {
			e = a.cfg.Network.ApplyNetwork(q.HTTP.Context(), transition)
		}
	} else {
		e = a.cfg.Network.ApplyNetwork(q.HTTP.Context(), transition)
	}
	if e != nil {
		a.networkReplyError(q, e)
		return
	}
	// response only comes from a successfully applied and committed transition.
	if strings.HasPrefix(q.Path, "/cascade-") && q.Path != "/cascade-speed" && q.HTTP.Header.Get("X-Onyx-Async") != "1" {
		httpcore.Redirect(q.Writer, a.cfg.Prefix+"/cascade")
		return
	}
	a.writeJSON(q, 200, response)
}
func (a *App) networkReplyError(q *httpcore.Request, e error) {
	status, msg := 503, "Операция не выполнена. Проверьте службы панели."
	var n *networkError
	if errors.As(e, &n) {
		status, msg = n.status, n.message
	}
	if strings.HasPrefix(q.Path, "/cascade-") && q.Path != "/cascade-speed" && q.HTTP.Header.Get("X-Onyx-Async") != "1" {
		a.html(q, status, html.EscapeString(msg))
		return
	}
	a.replyError(q, status, msg)
}
func (a *App) networkTransition(q *httpcore.Request, s *NetworkState) (store.Document, error) {
	f := q.Form
	ctx := q.HTTP.Context()
	ok := func(message string) store.Document { return store.Document{"ok": true, "message": message} }
	op := f.Get("operation")
	switch q.Path {
	case "/routing-save":
		torrent := networkBool(s.Routing["block_torrents"])
		if f.Has("block_torrents") {
			torrent = f.Get("block_torrents") == "1"
		}
		d, e := protocols.NormalizeRouting(store.Document{"direct_ips": strings.Split(f.Get("direct_ips"), ","), "direct_domains": strings.Split(f.Get("direct_domains"), ","), "ipv4_domains": strings.Split(f.Get("ipv4_domains"), ","), "block_torrents": torrent})
		if e != nil {
			return nil, invalidNetwork(e.Error())
		}
		s.Routing = d
		return ok("Правила маршрутизации применены."), nil
	case "/routing-torrent":
		enabled := f.Get("enabled")
		if enabled != "0" && enabled != "1" {
			return nil, invalidNetwork("Некорректное значение.")
		}
		if s.Routing == nil {
			s.Routing = store.Document{}
		}
		s.Routing["block_torrents"] = enabled == "1"
		d, e := protocols.NormalizeRouting(s.Routing)
		if e != nil {
			return nil, invalidNetwork(e.Error())
		}
		s.Routing = d
		if enabled == "1" {
			return ok("Торренты заблокированы."), nil
		}
		return ok("Блокировка торрентов выключена."), nil
	case "/security-save":
		form := store.Document{}
		for k, v := range f {
			if len(v) > 0 && k != "csrf" {
				form[k] = v[len(v)-1]
			}
		}
		for _, k := range []string{"fp_rotation", "least_ping", "honeypot", "ipv6"} {
			form[k] = f.Get(k) == "1"
		}
		d, e := protocols.ApplyBypassForm(s.Bypass, form)
		if e != nil {
			return nil, invalidNetwork(e.Error())
		}
		honeypotChanged := networkBool(s.Bypass["honeypot"]) != networkBool(d["honeypot"])
		s.Bypass = d
		s.Unbound = f.Get("unbound") == "1"
		if honeypotChanged {
			r := ok("Настройки обхода и защиты сохранены. Состояние слушателя подтвердит фоновая проверка.")
			r["defense_status"] = "pending"
			return r, nil
		}
		return ok("Настройки обхода и защиты сохранены."), nil
	case "/security-preset":
		preset, e := protocols.BypassPreset(optional(f.Get("level"), "off"))
		if e != nil {
			return nil, invalidNetwork(e.Error())
		}
		if s.Bypass == nil {
			s.Bypass = store.Document{}
		}
		for k, v := range preset {
			s.Bypass[k] = v
		}
		s.Bypass = protocols.NormalizeBypass(s.Bypass)
		return ok(fmt.Sprintf("Пресет «%s» применён.", optional(f.Get("level"), "off"))), nil
	case "/failover-toggle":
		if s.Failover == nil {
			s.Failover = store.Document{}
		}
		s.Failover["enabled"] = f.Get("enabled") == "1"
		if networkBool(s.Failover["enabled"]) {
			return ok("Автопереключение включено."), nil
		}
		return ok("Автопереключение выключено."), nil
	case "/reality-setup":
		switch op {
		case "enable":
			port, e := strconv.Atoi(optional(f.Get("port"), "2053"))
			if e != nil || port < 1024 || port > 65535 {
				return nil, invalidNetwork("Порт Reality должен быть в диапазоне 1024–65535.")
			}
			busy := map[int]bool{80: true, 443: true, 8443: true, 9443: true, 10000: true, 10085: true, 2398: true}
			for _, u := range s.Users {
				busy[int(store.Integer(u["backend_port"]))] = true
				busy[int(store.Integer(u["stats_port"]))] = true
			}
			if busy[port] || (protocols.TUICBridgeReserved(port) && int(store.Integer(s.Reality["port"])) != port) {
				return nil, invalidNetwork(fmt.Sprintf("Порт %d уже занят панелью или её службами — выберите другой.", port))
			}
			dest := strings.TrimSpace(f.Get("dest"))
			host, p, e := net.SplitHostPort(dest)
			n, en := strconv.Atoi(p)
			if e != nil || en != nil || n < 1 || n > 65535 || !networkPublicHost(host, a.cfg.Domain) {
				return nil, invalidNetwork("Маска должна иметь вид публичного host:443.")
			}
			d, e := protocols.RealityNewState(port, dest, a.now())
			if e != nil {
				return nil, invalidNetwork(e.Error())
			}
			s.Reality = d
			return ok("Reality включён — ссылки появятся в подписках и профилях vless-клиентов."), nil
		case "disable":
			s.Reality = store.Document{}
			return ok("Reality отключён — Reality-ссылки убраны из подписок."), nil
		case "test-mask":
			dest := strings.TrimSpace(f.Get("dest"))
			host, p, e := net.SplitHostPort(dest)
			n, en := strconv.Atoi(p)
			if e != nil || en != nil || n < 1 || n > 65535 || !networkPublicHost(host, a.cfg.Domain) {
				return nil, invalidNetwork("Некорректная публичная маска Reality.")
			}
			_, e = a.networkProbe(ctx, NetworkProbe{Kind: "reality-mask", Destination: dest})
			if e != nil {
				return nil, e
			}
			return ok("Маска Reality проверена."), nil
		case "selftest":
			users := protocols.RealityEligibleUsers(s.Users)
			if len(users) == 0 {
				return nil, invalidNetwork("Нет включённых vless-клиентов для проверки.")
			}
			result, e := a.networkProbe(ctx, NetworkProbe{Kind: "reality-selftest", ID: networkStr(users[0]["id"]), ClientSecret: networkStr(users[0]["secret"]), Record: s.Reality})
			if e != nil {
				return nil, e
			}
			return ok("Подключение через Reality работает: IP " + safeExitIP(result["exit_ip"])), nil
		}
	case "/routing-warp":
		switch op {
		case "config":
			d, e := importWarpConfig(f.Get("config"), s.Warp, a.cfg.Domain)
			if e != nil {
				return nil, e
			}
			s.Warp = d
			return ok("Конфиг WARP применён."), nil
		case "register":
			result, e := a.networkProbe(ctx, NetworkProbe{Kind: "warp-register"})
			if e != nil {
				return nil, e
			}
			d := store.Object(result["state"])
			if !warpKey(networkStr(d["private_key"])) || !warpKey(networkStr(d["peer_public_key"])) {
				return nil, &networkError{502, "WARP не вернул корректную конфигурацию."}
			}
			host, port, he := net.SplitHostPort(networkStr(d["endpoint"]))
			n, pe := strconv.Atoi(port)
			if he != nil || pe != nil || n < 1 || n > 65535 || !networkPublicHost(host, a.cfg.Domain) {
				return nil, &networkError{502, "WARP не вернул корректную конфигурацию."}
			}
			if _, e := netip.ParseAddr(networkStr(d["address"])); e != nil {
				return nil, &networkError{502, "WARP не вернул корректную конфигурацию."}
			}
			d["users"] = stringList(s.Warp["users"])
			s.Warp = d
			return ok("WARP зарегистрирован."), nil
		case "disable":
			s.Warp = store.Document{}
			return ok("WARP отключён — конфигурация удалена из Xray."), nil
		case "test":
			if !configuredWarp(s.Warp) {
				return nil, invalidNetwork("Сначала настройте WARP на вкладке «Маршрутизация».")
			}
			result, e := a.networkProbe(ctx, NetworkProbe{Kind: "warp-test", Record: s.Warp})
			if e != nil {
				return nil, e
			}
			ip := safeExitIP(result["exit_ip"])
			if ip == "?" {
				return nil, &networkError{502, "Проверка не вернула корректный IP."}
			}
			s.Warp["exit_ip"] = ip
			s.Warp["checked_at"] = a.now().Unix()
			r := ok("Выход через WARP работает: IP " + ip)
			r["exit_ip"] = ip
			return r, nil
		}
	case "/warp-user":
		uid := f.Get("id")
		if !networkUID.MatchString(uid) {
			return nil, invalidNetwork("Некорректный идентификатор клиента.")
		}
		if !configuredWarp(s.Warp) {
			return nil, invalidNetwork("Сначала настройте WARP на вкладке «Маршрутизация».")
		}
		ids := []string{}
		for _, u := range s.Users {
			p := networkStr(u["protocol"])
			if networkStr(u["subscription_id"]) == uid && enabledProfile(u) && (p == "vless" || p == "hysteria") {
				ids = append(ids, networkStr(u["id"]))
			}
		}
		if len(ids) == 0 {
			for _, u := range s.Users {
				p := networkStr(u["protocol"])
				if networkStr(u["id"]) == uid && (p == "vless" || p == "hysteria") {
					ids = append(ids, uid)
					break
				}
			}
		}
		if len(ids) == 0 {
			return nil, invalidNetwork("Выход через WARP доступен только клиентам VLESS и Hysteria2.")
		}
		enabled := f.Get("enabled") == "1"
		if enabled && networkStr(s.Warp["exit_ip"]) == "" {
			result, e := a.networkProbe(ctx, NetworkProbe{Kind: "warp-test", Record: s.Warp})
			if e != nil {
				return nil, e
			}
			ip := safeExitIP(result["exit_ip"])
			if ip == "?" {
				return nil, &networkError{502, "Проверка не вернула корректный IP."}
			}
			s.Warp["exit_ip"] = ip
			s.Warp["checked_at"] = a.now().Unix()
		}
		selected := stringList(s.Warp["users"])
		for _, id := range ids {
			if !networkUID.MatchString(id) {
				return nil, invalidNetwork("Некорректный идентификатор клиента.")
			}
			next := []string{}
			found := false
			for _, v := range selected {
				if v == id {
					found = true
					if !enabled {
						continue
					}
				}
				next = append(next, v)
			}
			if enabled && !found {
				next = append(next, id)
			}
			selected = next
		}
		s.Warp["users"] = selected
		msg := "Выход через WARP выключен."
		if enabled {
			msg = "Выход через WARP включён."
		}
		r := ok(msg)
		r["warp"] = enabled
		return r, nil
	case "/cascade-add":
		record, e := parseCascade(f.Get("link"), f.Get("name"), a.cfg.Domain, s.Cascades, a.now().Unix())
		if e != nil {
			return nil, e
		}
		probe, e := a.networkProbe(ctx, NetworkProbe{Kind: "cascade-ping", ID: networkStr(record["id"]), Record: record})
		if e != nil {
			return nil, e
		}
		record["enabled"] = true
		record["last_check"] = networkProbeReceipt(probe, a.now().Unix())
		s.Cascades = append(s.Cascades, record)
		return ok("Каскад добавлен и проверен."), nil
	case "/cascade-toggle", "/cascade-delete", "/cascade-users", "/cascade-ping", "/cascade-speed":
		uid := f.Get("id")
		if !networkUID.MatchString(uid) {
			return nil, invalidNetwork("Некорректный идентификатор каскада.")
		}
		index := -1
		for i, r := range s.Cascades {
			if networkStr(r["id"]) == uid {
				index = i
				break
			}
		}
		if index < 0 {
			return nil, invalidNetwork("Каскад не найден.")
		}
		record := s.Cascades[index]
		switch q.Path {
		case "/cascade-toggle":
			if op != "enable" && op != "disable" {
				return nil, invalidNetwork("Неизвестное действие.")
			}
			record["enabled"] = op == "enable"
			record["pending"] = false
			record["op_error"] = ""
		case "/cascade-delete":
			s.Cascades = append(s.Cascades[:index], s.Cascades[index+1:]...)
		case "/cascade-users":
			mode := f.Get("mode")
			if mode != "all" && mode != "users" {
				return nil, invalidNetwork("Неизвестный режим каскада.")
			}
			selected := []string{}
			for _, id := range strings.Split(f.Get("users"), ",") {
				if networkUID.MatchString(id) {
					selected = append(selected, id)
				}
			}
			record["mode"] = mode
			record["users"] = selected
			record["pending"] = false
			record["op_error"] = ""
		case "/cascade-ping", "/cascade-speed":
			kind := strings.TrimPrefix(q.Path, "/")
			result, e := a.networkProbe(ctx, NetworkProbe{Kind: kind, ID: uid, Record: record})
			if e != nil {
				return nil, e
			}
			receipt := networkProbeReceipt(result, a.now().Unix())
			if q.Path == "/cascade-speed" {
				if !cascade.ValidSpeedReceipt(receipt) {
					return nil, &networkError{502, "Замер скорости не завершён."}
				}
				record["speed"] = receipt
			} else {
				record["last_check"] = receipt
			}
			record["pending"] = false
			record["op_error"] = ""
		}
		return store.Document{"ok": true}, nil
	}
	return nil, invalidNetwork("Неизвестная операция.")
}
func configuredWarp(s store.Document) bool {
	return warpKey(networkStr(s["private_key"])) && warpKey(optional(networkStr(s["peer_public_key"]), networkWarpPeer))
}
func safeExitIP(v any) string {
	s := networkStr(v)
	if ip, e := netip.ParseAddr(s); e == nil {
		return ip.String()
	}
	return "?"
}
func networkProbeReceipt(result store.Document, now int64) store.Document {
	out := store.Document{"ok": true, "checked_at": now}
	for _, k := range []string{"ms", "latency_ms", "tcp_ms", "tls_ms", "mbps", "seconds"} {
		switch v := result[k].(type) {
		case int, int64, float64, json.Number:
			out[k] = v
		}
	}
	if ip := safeExitIP(result["exit_ip"]); ip != "?" {
		out["exit_ip"] = ip
	}
	return out
}
