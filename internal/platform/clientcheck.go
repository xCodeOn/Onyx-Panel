package platform

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
)

type VLESSCheckResult struct {
	IP           string
	Delay, Speed int64
}
type VLESSCheckProcess interface {
	// Ready must establish that the spawned child owns the selected listener,
	// not just that some process happens to accept a connection.
	Ready(context.Context, int) error
	Stop() error
}
type VLESSCheckDependencies struct {
	Reserve func() (port int, release func() error, err error)
	Launch  func(context.Context, string) (VLESSCheckProcess, error)
	Probe   func(context.Context, VLESSCheckProcess, int, string, string) (VLESSCheckResult, error)
}
type VLESSChecker struct {
	domain, temp string
	deps         VLESSCheckDependencies
}

var checkUUID = regexp.MustCompile(`^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$`)
var checkHostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var checkShortID = regexp.MustCompile(`^([a-fA-F0-9]{2}){0,8}$`)

func validCheckDomain(s string) bool {
	if len(s) < 3 || len(s) > 253 || !strings.Contains(s, ".") || net.ParseIP(s) != nil {
		return false
	}
	for _, p := range strings.Split(strings.ToLower(s), ".") {
		if !checkHostLabel.MatchString(p) {
			return false
		}
	}
	return true
}
func cleanParam(s string, max int) bool {
	return len(s) <= max && !strings.ContainsFunc(s, func(r rune) bool { return r < 32 || r == 127 })
}
func validFingerprint(v string) bool {
	switch v {
	case "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq", "random", "randomized":
		return true
	}
	return false
}

type checkObject = map[string]any

// BuildVLESSCheckConfig is pure. Accept only server-generated VLESS links
// addressed to the configured panel domain; never a request-supplied target.
func BuildVLESSCheckConfig(link, domain string, socksPort int, user, password string) (checkObject, error) {
	invalid := errors.New("Некорректная ссылка VLESS для проверки.")
	if !validCheckDomain(domain) || len(link) > 16384 || socksPort < 1024 || socksPort > 65535 || len(user) < 16 || len(user) > 64 || len(password) < 16 || len(password) > 64 || !cleanParam(user, 64) || !cleanParam(password, 64) {
		return nil, invalid
	}
	u, e := url.Parse(link)
	if e != nil || u.Scheme != "vless" || u.User == nil || !strings.EqualFold(u.Hostname(), domain) || (u.Path != "" && u.Path != "/") || !checkUUID.MatchString(u.User.Username()) {
		return nil, invalid
	}
	if _, has := u.User.Password(); has {
		return nil, invalid
	}
	port := 443
	if p := u.Port(); p != "" {
		port, e = strconv.Atoi(p)
		if e != nil || port < 1 || port > 65535 {
			return nil, invalid
		}
	}
	q, e := url.ParseQuery(u.RawQuery)
	if e != nil {
		return nil, invalid
	}
	for _, vals := range q {
		if len(vals) != 1 || !cleanParam(vals[0], 2048) {
			return nil, invalid
		}
	}
	if enc := q.Get("encryption"); enc != "" && enc != "none" {
		return nil, invalid
	}
	network := strings.ToLower(q.Get("type"))
	if network == "" {
		network = "xhttp"
	}
	if network == "raw" {
		network = "tcp"
	}
	security := strings.ToLower(q.Get("security"))
	if security == "" {
		security = "tls"
	}
	if security != "tls" && security != "reality" {
		return nil, invalid
	}
	fp := q.Get("fp")
	if fp == "" {
		fp = "chrome"
	}
	if !validFingerprint(fp) {
		return nil, invalid
	}
	sni := q.Get("sni")
	if sni == "" {
		sni = domain
	}
	if !validCheckDomain(sni) {
		return nil, invalid
	}
	host := q.Get("host")
	if host == "" {
		host = domain
	}
	if !strings.EqualFold(host, domain) {
		return nil, invalid
	}
	path := q.Get("path")
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || !cleanParam(path, 512) {
		return nil, invalid
	}
	stream := checkObject{"network": network, "security": security}
	if security == "tls" {
		// Reject arbitrary TLS targets even if URL host matches: certificate name and
		// HTTP Host must remain this panel, and TLS verification cannot be disabled.
		if !strings.EqualFold(sni, domain) || q.Get("allowInsecure") != "" && q.Get("allowInsecure") != "0" && q.Get("allowInsecure") != "false" || q.Get("allowinsecure") != "" && q.Get("allowinsecure") != "0" && q.Get("allowinsecure") != "false" {
			return nil, invalid
		}
		stream["tlsSettings"] = checkObject{"serverName": sni, "fingerprint": fp, "alpn": []string{"h2"}, "allowInsecure": false}
	} else {
		public := q.Get("pbk")
		key, e := base64.RawURLEncoding.DecodeString(public)
		if e != nil || len(key) != 32 || !checkShortID.MatchString(q.Get("sid")) {
			return nil, invalid
		}
		spider := q.Get("spx")
		if spider == "" {
			spider = q.Get("spath")
		}
		if spider == "" {
			spider = "/"
		}
		if !strings.HasPrefix(spider, "/") || !cleanParam(spider, 512) {
			return nil, invalid
		}
		stream["realitySettings"] = checkObject{"serverName": sni, "fingerprint": fp, "publicKey": public, "shortId": q.Get("sid"), "spiderX": spider}
	}
	switch network {
	case "xhttp":
		mode := q.Get("mode")
		if mode == "" {
			mode = "auto"
		}
		switch mode {
		case "auto", "packet-up", "stream-up", "stream-one":
		default:
			return nil, invalid
		}
		stream["xhttpSettings"] = checkObject{"host": host, "path": path, "mode": mode}
	case "httpupgrade":
		stream["httpupgradeSettings"] = checkObject{"host": host, "path": path}
	case "ws":
		stream["wsSettings"] = checkObject{"path": path, "headers": checkObject{"Host": host}}
	case "grpc":
		service := strings.TrimPrefix(q.Get("serviceName"), "/")
		if service == "" {
			service = strings.TrimPrefix(path, "/")
		}
		if !cleanParam(service, 256) {
			return nil, invalid
		}
		stream["grpcSettings"] = checkObject{"serviceName": service}
	case "tcp": // No TCP header injection for panel-generated raw VLESS/Reality.
	default:
		return nil, invalid
	}
	vuser := checkObject{"id": u.User.Username(), "encryption": "none", "level": 0}
	if flow := q.Get("flow"); flow != "" {
		if flow != "xtls-rprx-vision" || network != "tcp" {
			return nil, invalid
		}
		vuser["flow"] = flow
	}
	return checkObject{"log": checkObject{"loglevel": "none"}, "inbounds": []checkObject{{"listen": "127.0.0.1", "port": socksPort, "protocol": "socks", "settings": checkObject{"auth": "password", "accounts": []checkObject{{"user": user, "pass": password}}, "udp": false}}}, "outbounds": []checkObject{{"protocol": "vless", "settings": checkObject{"vnext": []checkObject{{"address": strings.ToLower(domain), "port": port, "users": []checkObject{vuser}}}}, "streamSettings": stream}}}, nil
}

// NewVLESSChecker accepts fully injected effects for fixture use (or a trusted
// system-specific launcher). It never creates a process during construction.
func NewVLESSChecker(domain, tempDir string, deps VLESSCheckDependencies) (*VLESSChecker, error) {
	if !validCheckDomain(domain) || tempDir == "" || !filepath.IsAbs(tempDir) || deps.Reserve == nil || deps.Launch == nil || deps.Probe == nil {
		return nil, errors.New("VLESS check adapter not configured")
	}
	return &VLESSChecker{strings.ToLower(domain), filepath.Clean(tempDir), deps}, nil
}
func randomCheckSecret() (string, error) {
	b := make([]byte, 24)
	_, e := rand.Read(b)
	return hex.EncodeToString(b), e
}
func (c *VLESSChecker) Check(parent context.Context, link string) (result VLESSCheckResult, err error) {
	if c == nil {
		return result, errors.New("VLESS check unavailable")
	}
	ctx, cancel := context.WithTimeout(parent, 62*time.Second)
	defer cancel()
	if e := ctx.Err(); e != nil {
		return result, e
	}
	user, e := randomCheckSecret()
	if e != nil {
		return result, errors.New("Не удалось создать временную проверку.")
	}
	password, e := randomCheckSecret()
	if e != nil {
		return result, errors.New("Не удалось создать временную проверку.")
	}
	// Validate before reserving any port or launching anything.
	if _, e = BuildVLESSCheckConfig(link, c.domain, 49152, user, password); e != nil {
		return result, e
	}
	port, release, e := c.deps.Reserve()
	if e != nil || release == nil {
		return result, errors.New("Нет свободного локального порта для проверки.")
	}
	released := false
	defer func() {
		if !released {
			_ = release()
		}
	}()
	config, e := BuildVLESSCheckConfig(link, c.domain, port, user, password)
	if e != nil {
		return result, e
	}
	dir, e := os.MkdirTemp(c.temp, "onyx-check-")
	if e != nil {
		return result, errors.New("Не удалось создать временную проверку.")
	}
	defer os.RemoveAll(dir)
	if e = os.Chmod(dir, 0700); e != nil {
		return result, errors.New("Не удалось защитить временную проверку.")
	}
	raw, e := json.Marshal(config)
	if e != nil {
		return result, e
	}
	path := filepath.Join(dir, "client.json")
	f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return result, errors.New("Не удалось создать временный конфиг.")
	}
	_, e = f.Write(raw)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return result, errors.New("Не удалось сохранить временный конфиг.")
	}
	// Xray has no inherited-listener API: release immediately before spawn.
	// Real readiness verifies listener ownership; do not trust incidental accept.
	if e = release(); e != nil {
		return result, errors.New("Не удалось освободить локальный порт.")
	}
	released = true
	process, e := c.deps.Launch(ctx, path)
	if process != nil {
		defer func() {
			if stopErr := process.Stop(); stopErr != nil && err == nil {
				result = VLESSCheckResult{}
				err = errors.New("Не удалось завершить временный Xray-клиент.")
			}
		}()
	}
	if e != nil || process == nil {
		return result, errors.New("Не удалось запустить временный Xray-клиент.")
	}
	readyCtx, readyCancel := context.WithTimeout(ctx, 8*time.Second)
	e = process.Ready(readyCtx, port)
	readyCancel()
	if e != nil {
		return result, errors.New("Временный Xray-клиент не открыл локальный порт.")
	}
	result, e = c.deps.Probe(ctx, process, port, user, password)
	if e != nil || ctx.Err() != nil || !nodes.PublicIP(net.ParseIP(result.IP)) || result.Delay < 0 || result.Speed < 0 {
		return VLESSCheckResult{}, errors.New("Выход через профиль не отвечает.")
	}
	return result, nil
}
