package protocols

import (
	"crypto/subtle"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

// LinkConfig is explicitly injected, so rendering a client link cannot read
// live server files, execute commands, or contact the network.
type LinkConfig struct {
	Domain, MTProtoHost, XrayPath, LocationPrefix, Fingerprint string
	HysteriaPort, TUICPort                                     int
	AdblockEnabled                                             bool
}

var vlessPathRE = regexp.MustCompile(`^/vless-[a-f0-9]{24}$`)

func ValidateXrayPath(value string) (string, error) {
	value = strings.TrimSpace(value)
	if !vlessPathRE.MatchString(value) {
		return "", fmt.Errorf("Некорректный путь VLESS")
	}
	return value, nil
}
func encodeQuery(pairs [][2]string) string {
	vals := make([]string, 0, len(pairs))
	for _, p := range pairs {
		vals = append(vals, url.QueryEscape(p[0])+"="+url.QueryEscape(p[1]))
	}
	return strings.Join(vals, "&")
}

// ProxyLink reproduces the legacy protocol link, including the precise query
// field order and UTF-8 percent encoding. An AWG profile is serialized from
// the supplied registered users; the secret comparison is constant-time.
func ProxyLink(config LinkConfig, user Object, users []Object) (string, error) {
	protocol := str(value(user, "protocol", "web"))
	secret := str(user["secret"])
	name := str(value(user, "name", "Proxy"))
	if !validLine(config.Domain) || !validLine(config.MTProtoHost) || !validLine(secret) || !validLine(config.Fingerprint) || !validLine(config.LocationPrefix) || !validLine(name) {
		return "", fmt.Errorf("invalid proxy link value")
	}
	if config.MTProtoHost == "" {
		config.MTProtoHost = config.Domain
	}
	if config.HysteriaPort == 0 {
		config.HysteriaPort = 8443
	}
	if config.TUICPort == 0 {
		config.TUICPort = 9443
	}
	if protocol == "web" {
		return "https://t.me/webproxy?server=" + config.Domain + "&secret=" + secret, nil
	}
	if protocol == "mtproto" {
		port, e := integer(value(user, "backend_port", 443))
		if e != nil {
			return "", e
		}
		if !strings.HasPrefix(secret, "dd") {
			secret = "dd" + secret
		}
		return fmt.Sprintf("https://t.me/proxy?server=%s&port=%d&secret=%s", config.MTProtoHost, port, secret), nil
	}
	labels := map[string]string{"vless": "VLESS", "hysteria": "Hysteria2", "tuic": "TUIC 5", "awg20": "AWG 2.0", "awg31": "AWG 3.1"}
	label := protocol
	if v, ok := labels[protocol]; ok {
		label = v
	}
	first, _ := utf8.DecodeRuneInString(name)
	if !strings.HasPrefix(name, "🌐") && !(first >= 0x1f1e6 && first <= 0x1f1ff) {
		prefix := config.LocationPrefix
		if prefix == "" {
			prefix = "🌐 Сервер · Основная локация"
		}
		name = prefix + " · " + label
	}
	encodedLabel := escapeUnreserved(name)
	if config.Fingerprint == "" {
		config.Fingerprint = "chrome"
	}
	encodedSecret := escapeUnreserved(secret)
	switch protocol {
	case "vless":
		path, e := ValidateXrayPath(config.XrayPath)
		if e != nil {
			return "", e
		}
		query := encodeQuery([][2]string{{"encryption", "none"}, {"security", "tls"}, {"sni", config.Domain}, {"fp", config.Fingerprint}, {"type", "xhttp"}, {"host", config.Domain}, {"path", path}, {"mode", "auto"}, {"alpn", "h2"}})
		return fmt.Sprintf("vless://%s@%s:443?%s#%s", encodedSecret, config.Domain, query, encodedLabel), nil
	case "hysteria":
		query := encodeQuery([][2]string{{"sni", config.Domain}, {"alpn", "h3"}})
		return fmt.Sprintf("hysteria2://%s@%s:%d/?%s#%s", encodedSecret, config.Domain, config.HysteriaPort, query, encodedLabel), nil
	case "tuic":
		query := encodeQuery([][2]string{{"sni", config.Domain}, {"alpn", "h3"}, {"congestion_control", "bbr"}, {"udp_relay_mode", "native"}})
		return fmt.Sprintf("tuic://%s:%s@%s:%d?%s#%s", encodedSecret, encodedSecret, config.Domain, config.TUICPort, query, encodedLabel), nil
	case "awg20", "awg31":
		for _, u := range users {
			if str(u["protocol"]) == protocol && subtle.ConstantTimeCompare([]byte(str(u["secret"])), []byte(secret)) == 1 {
				return AWGClientConfig(u, config.Domain, name, AWGClientDNS(u, config.AdblockEnabled))
			}
		}
		return "", fmt.Errorf("Профиль AWG не найден")
	default:
		return "", fmt.Errorf("Неизвестный протокол")
	}
}

// LocationPrefix and NormalizeLocation preserve the old flag/name label format.
func locationText(value any, label string) (string, error) {
	s := strings.TrimSpace(str(value))
	if s == "" || utf8.RuneCountInString(s) > 80 || strings.IndexFunc(s, func(r rune) bool { return r < 32 }) >= 0 {
		return "", fmt.Errorf("%s: от 1 до 80 символов.", label)
	}
	return s, nil
}
func CountryFlag(code string) (string, error) {
	code = strings.ToUpper(strings.TrimSpace(code))
	if len(code) != 2 || code[0] < 'A' || code[0] > 'Z' || code[1] < 'A' || code[1] > 'Z' {
		return "", fmt.Errorf("Код страны должен состоять из двух латинских букв, например DE.")
	}
	return string([]rune{127397 + rune(code[0]), 127397 + rune(code[1])}), nil
}
func NormalizeLocation(v Object) (Object, error) {
	code := strings.ToUpper(stringValue(value(v, "country_code", "UN")))
	if code == "UN" {
		name, e := locationText(value(v, "name", "Основная локация"), "Локация")
		if e != nil {
			return nil, e
		}
		return Object{"country_code": "UN", "country_name": "Сервер", "name": name}, nil
	}
	if _, e := CountryFlag(code); e != nil {
		return nil, e
	}
	country, e := locationText(v["country_name"], "Страна")
	if e != nil {
		return nil, e
	}
	name, e := locationText(v["name"], "Локация")
	if e != nil {
		return nil, e
	}
	return Object{"country_code": code, "country_name": country, "name": name}, nil
}
func LocationPrefix(v Object) (string, error) {
	v, e := NormalizeLocation(v)
	if e != nil {
		return "", e
	}
	icon := "🌐"
	if v["country_code"] != "UN" {
		icon, e = CountryFlag(str(v["country_code"]))
		if e != nil {
			return "", e
		}
	}
	country, name := str(v["country_name"]), str(v["name"])
	out := icon + " " + country
	if name != "" && !strings.EqualFold(name, country) {
		out += " · " + name
	}
	return out, nil
}
