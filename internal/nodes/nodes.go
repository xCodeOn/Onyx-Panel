// Package nodes ports the 3.1.5 node registry and federation data contract.
package nodes

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type Record = map[string]any

const APIPrefix = "/onyx-api/v1"
const ConnectionTokenPrefix = "onyxnode1_"
const MaxNodes = 16
const MaxResponse = 1024 * 1024

// ErrEndpointNotFound distinguishes old peers lacking a statistics endpoint.
var ErrEndpointNotFound = errors.New("node endpoint not found")

var keyRE = regexp.MustCompile("^[A-Za-z0-9_-]{43}$")
var tokenRE = regexp.MustCompile("^[A-Za-z0-9_-]{32,512}$")
var labelRE = regexp.MustCompile("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
var countryRE = regexp.MustCompile("^[A-Z]{2}$")
var extIDRE = regexp.MustCompile("^[a-f0-9]{32,64}$")
var registryMu sync.Mutex
var countries = map[string]string{"FI": "Финляндия", "DE": "Германия", "NL": "Нидерланды", "FR": "Франция", "GB": "Великобритания", "US": "США", "CA": "Канада", "SE": "Швеция", "NO": "Норвегия", "DK": "Дания", "PL": "Польша", "CZ": "Чехия", "AT": "Австрия", "CH": "Швейцария", "ES": "Испания", "IT": "Италия", "RO": "Румыния", "BG": "Болгария", "TR": "Турция", "KZ": "Казахстан", "RU": "Россия", "UA": "Украина", "JP": "Япония", "SG": "Сингапур", "HK": "Гонконг", "AE": "ОАЭ", "LT": "Литва", "LV": "Латвия", "EE": "Эстония", "IS": "Исландия", "IE": "Ирландия", "BE": "Бельгия"}
var cities = map[string]string{"Helsinki": "Хельсинки", "Frankfurt am Main": "Франкфурт", "Frankfurt": "Франкфурт", "Amsterdam": "Амстердам", "Stockholm": "Стокгольм", "Warsaw": "Варшава", "Paris": "Париж", "London": "Лондон", "Vienna": "Вена", "Prague": "Прага", "Bucharest": "Бухарест", "Tallinn": "Таллин", "Riga": "Рига", "Vilnius": "Вильнюс", "New York": "Нью-Йорк", "Los Angeles": "Лос-Анджелес"}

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
func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
func atomicFile(path string, raw []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".onyx-nodes-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err = f.Chmod(0600); err != nil {
		return err
	}
	if _, err = f.Write(raw); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	d, e := os.Open(dir)
	if e == nil {
		defer d.Close()
		return d.Sync()
	}
	return e
}
func AtomicJSON(path string, v any) error {
	raw, e := json.MarshalIndent(v, "", "  ")
	if e != nil {
		return e
	}
	return atomicFile(path, raw)
}
func EnsureAPIKey(path string) (string, error) {
	registryMu.Lock()
	defer registryMu.Unlock()
	raw, e := os.ReadFile(path)
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return "", e
	}
	k := strings.TrimSpace(string(raw))
	if keyRE.MatchString(k) {
		return k, nil
	}
	b := make([]byte, 32)
	if _, e = rand.Read(b); e != nil {
		return "", e
	}
	k = base64.RawURLEncoding.EncodeToString(b)
	return k, atomicFile(path, []byte(k+"\n"))
}

func NormalizeURL(value string) (string, error) {
	p, e := url.Parse(strings.TrimSpace(value))
	if e != nil {
		return "", errors.New("Некорректный URL ноды.")
	}
	if p.Scheme != "https" || p.Hostname() == "" || p.User != nil || p.ForceQuery || p.RawQuery != "" || p.Fragment != "" || (p.Path != "" && p.Path != "/") {
		return "", errors.New("URL ноды должен иметь вид https://node.example.com без пути, логина и параметров.")
	}
	host := strings.ToLower(p.Hostname())
	if len(host) > 253 || strings.HasSuffix(host, ".") {
		return "", errors.New("Укажите корректное публичное доменное имя ноды.")
	}
	for _, label := range strings.Split(host, ".") {
		if !labelRE.MatchString(label) {
			return "", errors.New("Укажите корректное публичное доменное имя ноды.")
		}
	}
	if net.ParseIP(host) != nil {
		return "", errors.New("Для ноды используйте доменное имя с действующим HTTPS-сертификатом.")
	}
	if !strings.Contains(host, ".") || host == "localhost" {
		return "", errors.New("Укажите публичное доменное имя ноды.")
	}
	if port := p.Port(); port != "" && port != "443" {
		return "", errors.New("API ноды доступен только через стандартный HTTPS-порт 443.")
	}
	return "https://" + host, nil
}
func MakeConnectionToken(domain, key string) (string, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if !strings.Contains(domain, "://") {
		domain = "https://" + domain
	}
	u, e := NormalizeURL(domain)
	if e != nil {
		return "", e
	}
	if !keyRE.MatchString(key) {
		return "", errors.New("Некорректный ключ API ноды.")
	}
	raw, e := json.Marshal(struct {
		URL string `json:"url"`
		Key string `json:"key"`
	}{u, key})
	if e != nil {
		return "", e
	}
	return ConnectionTokenPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}
func ParseConnectionToken(value string) (Record, error) {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, ConnectionTokenPrefix) {
		return nil, errors.New("Вставьте полный Node API token из устанавливаемой ноды.")
	}
	encoded := strings.TrimPrefix(value, ConnectionTokenPrefix)
	invalid := errors.New("Некорректный Node API token.")
	if !tokenRE.MatchString(encoded) {
		return nil, invalid
	}
	raw, e := base64.RawURLEncoding.DecodeString(encoded)
	if e != nil {
		return nil, invalid
	}
	var data Record
	if json.Unmarshal(raw, &data) != nil || !keyRE.MatchString(str(data["key"])) {
		return nil, invalid
	}
	u, e := NormalizeURL(str(data["url"]))
	if e != nil {
		return nil, e
	}
	return Record{"url": u, "token": str(data["key"])}, nil
}
func BearerValid(header, key string) bool {
	if !strings.HasPrefix(header, "Bearer ") || key == "" {
		return false
	}
	candidate := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
	if strings.HasPrefix(candidate, ConnectionTokenPrefix) {
		p, e := ParseConnectionToken(candidate)
		if e != nil {
			return false
		}
		candidate = str(p["token"])
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(key)) == 1
}
func CleanText(value, label string, max int) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" || utf8.RuneCountInString(value) > max || strings.ContainsFunc(value, func(r rune) bool { return r < 32 }) {
		return "", fmt.Errorf("%s: от 1 до %d символов.", label, max)
	}
	return value, nil
}
func Flag(code string) (string, error) {
	code = strings.ToUpper(strings.TrimSpace(code))
	if !countryRE.MatchString(code) {
		return "", errors.New("Код страны должен состоять из двух латинских букв, например DE.")
	}
	return string(rune(127397+int(code[0]))) + string(rune(127397+int(code[1]))), nil
}
func Location(value Record) (Record, error) {
	code := strings.ToUpper(str(value["country_code"]))
	if _, ok := value["country_code"]; !ok {
		code = "UN"
	}
	if code == "UN" {
		name := str(value["name"])
		if _, ok := value["name"]; !ok {
			name = "Основная локация"
		}
		n, e := CleanText(name, "Локация", 80)
		if e != nil {
			return nil, e
		}
		return Record{"country_code": "UN", "country_name": "Сервер", "name": n}, nil
	}
	if _, e := Flag(code); e != nil {
		return nil, e
	}
	country, e := CleanText(str(value["country_name"]), "Страна", 80)
	if e != nil {
		return nil, e
	}
	name, e := CleanText(str(value["name"]), "Локация", 80)
	if e != nil {
		return nil, e
	}
	return Record{"country_code": code, "country_name": country, "name": name}, nil
}
func LocationPrefix(value Record) (string, error) {
	loc, e := Location(value)
	if e != nil {
		return "", e
	}
	icon := "🌐"
	if str(loc["country_code"]) != "UN" {
		icon, _ = Flag(str(loc["country_code"]))
	}
	name, country := str(loc["name"]), str(loc["country_name"])
	result := icon + " " + country
	if !strings.EqualFold(name, country) {
		result += " · " + name
	}
	return result, nil
}
func LoadLocation(path string) Record {
	raw, e := os.ReadFile(path)
	if e == nil {
		var d Record
		if json.Unmarshal(raw, &d) == nil {
			if l, e := Location(d); e == nil {
				return l
			}
		}
	}
	l, _ := Location(nil)
	return l
}
func SaveLocation(path string, value Record) (Record, error) {
	l, e := Location(value)
	if e != nil {
		return nil, e
	}
	return l, AtomicJSON(path, l)
}

// DetectLocation only contacts the fixed location service through the injected HTTP transport.
func DetectLocation(ctx context.Context, current Record, transport http.RoundTripper) Record {
	fallback, e := Location(current)
	if e != nil {
		fallback, _ = Location(nil)
	}
	if transport == nil {
		return fallback
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, "GET", "https://ipapi.co/json/", nil)
	if e != nil {
		return fallback
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "WEB-PANEL-PROXY/2.4")
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Do(req)
	if e != nil {
		return fallback
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 {
		return fallback
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, 65537))
	if e != nil || len(raw) > 65536 {
		return fallback
	}
	var d Record
	if json.Unmarshal(raw, &d) != nil {
		return fallback
	}
	code := str(d["country_code"])
	if code == "" {
		code = str(d["country"])
	}
	code = strings.ToUpper(code)
	if !countryRE.MatchString(code) {
		return fallback
	}
	city, e := CleanText(str(d["city"]), "Город", 80)
	if e != nil {
		return fallback
	}
	country := countries[code]
	if country == "" {
		country = str(d["country_name"])
	}
	if localized := cities[city]; localized != "" {
		city = localized
	}
	l, e := Location(Record{"country_code": code, "country_name": country, "name": city})
	if e != nil {
		return fallback
	}
	return l
}
func LoadNodes(path string) ([]Record, error) {
	raw, e := os.ReadFile(path)
	if errors.Is(e, os.ErrNotExist) {
		return []Record{}, nil
	}
	if e != nil {
		return nil, e
	}
	var d []Record
	if e = json.Unmarshal(raw, &d); e != nil || d == nil {
		return nil, errors.New("Реестр нод повреждён.")
	}
	return d, nil
}
func SaveNodes(path string, nodes []Record) error {
	if nodes == nil {
		nodes = []Record{}
	}
	return AtomicJSON(path, nodes)
}
func PublicNode(node Record) Record {
	out := Record{}
	for k, v := range node {
		if k != "token" {
			out[k] = v
		}
	}
	return out
}

type Resolver func(context.Context, string) ([]net.IP, error)
type Client struct {
	Transport http.RoundTripper
	Resolve   Resolver
}

// NewClient(nil,nil) verifies all DNS answers and pins connection IPs, not just
// the preflight hostname. It does not honor process proxy variables or redirects.
func NewClient(transport http.RoundTripper, resolve Resolver) *Client {
	return &Client{Transport: transport, Resolve: resolve}
}

var restrictedCIDRs = func() []*net.IPNet {
	out := []*net.IPNet{}
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001:db8::/32", "2001:10::/28", "2001:20::/28", "2001:2::/48", "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "::/96", "100::/64", "2001::/23", "3fff::/20", "fec0::/10"} {
		_, n, _ := net.ParseCIDR(s)
		out = append(out, n)
	}
	return out
}()

func PublicIP(ip net.IP) bool {
	if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return false
	}
	for _, n := range restrictedCIDRs {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}
func (c *Client) ResolvePublic(ctx context.Context, hostname string) ([]net.IP, error) {
	resolve := c.Resolve
	if resolve == nil {
		resolve = func(ctx context.Context, host string) ([]net.IP, error) {
			return net.DefaultResolver.LookupIP(ctx, "ip", host)
		}
	}
	ip, e := resolve(ctx, hostname)
	if e != nil {
		return nil, errors.New("Не удалось определить IP-адрес ноды.")
	}
	if len(ip) == 0 || len(ip) > 32 {
		return nil, errors.New("Домен ноды должен указывать только на публичные IP-адреса.")
	}
	for _, a := range ip {
		if !PublicIP(a) {
			return nil, errors.New("Домен ноды должен указывать только на публичные IP-адреса.")
		}
	}
	return ip, nil
}
func (c *Client) Request(ctx context.Context, node Record, method, path string, payload Record, timeout time.Duration) (Record, error) {
	if c == nil {
		return nil, errors.New("HTTP-клиент ноды не настроен.")
	}
	if !strings.HasPrefix(path, APIPrefix+"/") || strings.ContainsAny(path, "?#") || strings.Contains(path, "..") {
		return nil, errors.New("Некорректный путь API ноды.")
	}
	base, e := NormalizeURL(str(node["url"]))
	if e != nil {
		return nil, e
	}
	u, _ := url.Parse(base)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	addresses, e := c.ResolvePublic(ctx, u.Hostname())
	if e != nil {
		return nil, e
	}
	transport := c.Transport
	if transport == nil {
		d := net.Dialer{Timeout: timeout}
		tr := &http.Transport{Proxy: nil, ForceAttemptHTTP2: true, DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			h, p, e := net.SplitHostPort(address)
			if e != nil || !strings.EqualFold(h, u.Hostname()) || p != "443" {
				return nil, errors.New("Непредусмотренный адрес API ноды.")
			}
			var last error
			for _, ip := range addresses {
				conn, e := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), "443"))
				if e == nil {
					return conn, nil
				}
				last = e
			}
			return nil, last
		}}
		defer tr.CloseIdleConnections()
		transport = tr
	}
	var body io.Reader
	if payload != nil {
		raw, e := json.Marshal(payload)
		if e != nil {
			return nil, e
		}
		body = strings.NewReader(string(raw))
	}
	req, e := http.NewRequestWithContext(ctx, method, base+path, body)
	if e != nil {
		return nil, e
	}
	req.Header.Set("Authorization", "Bearer "+str(node["token"]))
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Onyx-Controller/2.2")
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	denied := errors.New("Нода не отвечает или отклонила API-токен.")
	res, e := client.Do(req)
	if e != nil {
		return nil, denied
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return nil, ErrEndpointNotFound
	}
	if res.StatusCode >= 300 {
		return nil, denied
	}
	raw, e := io.ReadAll(io.LimitReader(res.Body, MaxResponse+1))
	if e != nil {
		return nil, denied
	}
	if len(raw) > MaxResponse {
		return nil, errors.New("Ответ ноды слишком большой.")
	}
	var value Record
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	if path == APIPrefix+"/metrics" {
		dec.UseNumber()
	}
	if dec.Decode(&value) != nil || dec.Decode(new(any)) != io.EOF {
		return nil, denied
	}
	if !truth(value["ok"]) {
		m := str(value["message"])
		if m == "" {
			m = "Некорректный ответ ноды."
		}
		return nil, errors.New(m)
	}
	return value, nil
}
func (c *Client) Status(ctx context.Context, node Record) (Record, error) {
	return c.Request(ctx, node, "GET", APIPrefix+"/status", nil, 6*time.Second)
}
func (c *Client) Metrics(ctx context.Context, node Record) (Record, error) {
	return c.Request(ctx, node, "GET", APIPrefix+"/metrics", nil, 10*time.Second)
}
func (c *Client) SyncProfile(ctx context.Context, node Record, id, name string, protocols []string) (Record, error) {
	if !extIDRE.MatchString(id) {
		return nil, errors.New("Некорректный идентификатор федеративного профиля.")
	}
	name, e := CleanText(name, "Имя профиля", 80)
	if e != nil {
		return nil, e
	}
	if protocols == nil {
		protocols = []string{}
	}
	return c.Request(ctx, node, "POST", APIPrefix+"/federation/sync", Record{"external_id": id, "name": name, "protocols": protocols}, 20*time.Second)
}
func (c *Client) DeleteProfile(ctx context.Context, node Record, id string) (Record, error) {
	if !extIDRE.MatchString(id) {
		return nil, errors.New("Некорректный идентификатор федеративного профиля.")
	}
	return c.Request(ctx, node, "POST", APIPrefix+"/federation/delete", Record{"external_id": id}, 20*time.Second)
}
func (c *Client) PurgeProfiles(ctx context.Context, node Record) (Record, error) {
	return c.Request(ctx, node, "POST", APIPrefix+"/federation/purge", Record{}, 30*time.Second)
}

type Registry struct {
	Path   string
	Client *Client
}

func NewRegistry(path string, c *Client) *Registry { return &Registry{Path: path, Client: c} }
func (r *Registry) Load() ([]Record, error)        { return LoadNodes(r.Path) }
func (r *Registry) Save(records []Record) error {
	registryMu.Lock()
	defer registryMu.Unlock()
	return SaveNodes(r.Path, records)
}
func (r *Registry) Public() ([]Record, error) {
	records, e := r.Load()
	if e != nil {
		return nil, e
	}
	out := make([]Record, 0, len(records))
	for _, node := range records {
		out = append(out, PublicNode(node))
	}
	return out, nil
}
func checkAdd(records []Record, base string) error {
	if len(records) >= MaxNodes {
		return fmt.Errorf("Достигнут лимит из %d нод.", MaxNodes)
	}
	for _, n := range records {
		if n["url"] == base {
			return errors.New("Эта нода уже добавлена.")
		}
	}
	return nil
}
func (r *Registry) Add(ctx context.Context, req Record) (Record, error) {
	records, e := r.Load()
	if e != nil {
		return nil, e
	}
	if len(records) >= MaxNodes {
		return nil, fmt.Errorf("Достигнут лимит из %d нод.", MaxNodes)
	}
	base, token := "", ""
	if bundled := strings.TrimSpace(str(req["connection_token"])); bundled != "" {
		p, e := ParseConnectionToken(bundled)
		if e != nil {
			return nil, e
		}
		base, token = str(p["url"]), str(p["token"])
	} else {
		base, e = NormalizeURL(str(req["url"]))
		if e != nil {
			return nil, e
		}
		token = strings.TrimSpace(str(req["token"]))
	}
	if !keyRE.MatchString(token) {
		return nil, errors.New("Некорректный API-токен ноды.")
	}
	if e = checkAdd(records, base); e != nil {
		return nil, e
	}
	status, e := r.Client.Request(ctx, Record{"url": base, "token": token}, "GET", APIPrefix+"/status", nil, 8*time.Second)
	if e != nil {
		return nil, e
	}
	reported, e := NormalizeURL("https://" + strings.ToLower(strings.TrimSpace(str(status["domain"]))))
	if e != nil {
		return nil, e
	}
	if reported != base {
		return nil, errors.New("Домен в токене не совпадает с доменом, который сообщила нода.")
	}
	loc, _ := status["location"].(map[string]any)
	node, e := Location(loc)
	if e != nil {
		return nil, e
	}
	id := make([]byte, 8)
	if _, e = rand.Read(id); e != nil {
		return nil, e
	}
	node["id"] = hex.EncodeToString(id)
	node["url"] = base
	node["token"] = token
	node["enabled"] = true
	node["version"] = clip(str(status["version"]), 32)
	registryMu.Lock()
	defer registryMu.Unlock()
	records, e = r.Load()
	if e != nil {
		return nil, e
	}
	if e = checkAdd(records, base); e != nil {
		return nil, e
	}
	if e = SaveNodes(r.Path, append(records, node)); e != nil {
		return nil, e
	}
	return PublicNode(node), nil
}
func (r *Registry) Delete(id string) (bool, error) {
	registryMu.Lock()
	defer registryMu.Unlock()
	records, e := r.Load()
	if e != nil {
		return false, e
	}
	next := make([]Record, 0, len(records))
	for _, n := range records {
		if str(n["id"]) != id {
			next = append(next, n)
		}
	}
	if len(next) == len(records) {
		return false, nil
	}
	return true, SaveNodes(r.Path, next)
}
func (r *Registry) Sync(nodes, snapshots []Record) (bool, error) {
	type update struct {
		version string
		heal    bool
	}
	updates := map[string]update{}
	for i, node := range nodes {
		if i >= len(snapshots) {
			break
		}
		snapshot := snapshots[i]
		if snapshot == nil || node == nil {
			continue
		}
		version := clip(str(snapshot["version"]), 32)
		state, present := node["enabled"]
		heal := truth(snapshot["enabled"]) && present && !truth(state)
		if version != "" || heal {
			updates[str(node["id"])] = update{version, heal}
		}
	}
	if len(updates) == 0 {
		return false, nil
	}
	registryMu.Lock()
	defer registryMu.Unlock()
	fresh, e := r.Load()
	if e != nil {
		return false, e
	}
	changed := false
	for _, n := range fresh {
		if u, ok := updates[str(n["id"])]; ok && n != nil {
			if u.version != "" && u.version != str(n["version"]) {
				n["version"] = u.version
				changed = true
			}
			if u.heal {
				n["enabled"] = true
				changed = true
			}
		}
	}
	if changed {
		e = SaveNodes(r.Path, fresh)
	}
	return changed, e
}
