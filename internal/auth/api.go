package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	MaxKeys         = 20
	NodeTokenPrefix = "onyxnode1_"
)

var (
	nodeKeyPattern     = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	packedNodePattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{32,512}$`)
	domainLabelPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

func randomHex(bytes int) (string, error) {
	b := make([]byte, bytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
func CreateToken() (string, error) {
	v, err := randomHex(20)
	if err != nil {
		return "", err
	}
	return "onx_" + v, nil
}
func KeyHash(token string) string {
	d := sha256.Sum256([]byte(token))
	return hex.EncodeToString(d[:])
}

// NewKey returns the legacy JSON record and one-time plaintext token. The
// record never holds the plaintext token.
func NewKey(name, providedToken string, now time.Time) (map[string]any, string, error) {
	token := providedToken
	if token == "" {
		var err error
		token, err = CreateToken()
		if err != nil {
			return nil, "", err
		}
	}
	id, err := randomHex(8)
	if err != nil {
		return nil, "", err
	}
	return map[string]any{"id": id, "name": trimRunes(strings.TrimSpace(name), 60), "hash": KeyHash(token), "created": now.Unix(), "last_used": int64(0)}, token, nil
}

// FindKey uses a constant-time hash comparison for every record; no secret
// appears in the returned public metadata.
func FindKey(keys any, token string) map[string]any {
	if token == "" {
		return nil
	}
	digest := KeyHash(token)
	var result map[string]any
	for _, v := range listOf(keys) {
		rec, ok := v.(map[string]any)
		if ok && hmac.Equal([]byte(digest), []byte(stringOf(rec["hash"]))) && result == nil {
			result = rec
		}
	}
	return result
}
func PublicKeys(keys any) []map[string]any {
	out := make([]map[string]any, 0)
	for _, v := range listOf(keys) {
		rec, ok := v.(map[string]any)
		if !ok {
			continue
		}
		c, ok := int64Of(rec["created"])
		if !ok {
			c = 0
		}
		l, ok := int64Of(rec["last_used"])
		if !ok {
			l = 0
		}
		out = append(out, map[string]any{"id": stringOf(rec["id"]), "name": stringOf(rec["name"]), "created": c, "last_used": l})
	}
	return out
}
func AddAPIKey(state map[string]any, name string, now time.Time) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "Ключ"
	}
	if utf8.RuneCountInString(name) > 60 {
		return "", errors.New("Название ключа: до 60 символов.")
	}
	keys := listOf(state["api_keys"])
	if len(keys) >= MaxKeys {
		return "", fmt.Errorf("Достигнут лимит ключей (%d). Отзовите ненужные.", MaxKeys)
	}
	k, token, err := NewKey(name, "", now)
	if err != nil {
		return "", err
	}
	state["api_keys"] = append(keys, k)
	RecordAudit(state, "api-key-create", name, "", RoleAdmin, now)
	return token, nil
}
func DeleteAPIKey(state map[string]any, id string, now time.Time) {
	keys := listOf(state["api_keys"])
	filtered := make([]any, 0, len(keys))
	for _, key := range keys {
		rec, ok := key.(map[string]any)
		if ok && stringOf(rec["id"]) == id {
			continue
		}
		filtered = append(filtered, key)
	}
	state["api_keys"] = filtered
	RecordAudit(state, "api-key-delete", id, "", RoleAdmin, now)
}

// AuthenticateAPIKey is intentionally separate from NodeBearer's key format.
// It touches last_used inside caller's atomic state transaction.
func AuthenticateAPIKey(state map[string]any, header string, now time.Time) bool {
	token, ok := strings.CutPrefix(header, "Bearer ")
	if !ok || token == "" {
		return false
	}
	key := FindKey(state["api_keys"], token)
	if key == nil {
		return false
	}
	key["last_used"] = now.Unix()
	return true
}
func CheckCreate(payload map[string]any) (name, protocol string, devices int, err error) {
	name = strings.TrimSpace(stringOf(payload["name"]))
	protocol = strings.ToLower(strings.TrimSpace(stringOf(payload["protocol"])))
	if n := utf8.RuneCountInString(name); n < 1 || n > 80 {
		return "", "", 0, errors.New("Имя клиента обязательно: от 1 до 80 символов.")
	}
	switch protocol {
	case "web", "vless", "hysteria", "tuic", "mtproto", "awg20", "awg31":
	default:
		return "", "", 0, errors.New("Протокол не поддерживается: web, vless, hysteria, tuic, mtproto, awg20, awg31")
	}
	value, ok := pythonInt(payload["devices"])
	if !ok {
		value = 1
	}
	if value < 1 || value > 8 {
		return "", "", 0, errors.New("Устройств: от 1 до 8.")
	}
	return name, protocol, int(value), nil
}
func CheckRenew(payload map[string]any) (int, error) {
	value, ok := pythonInt(payload["days"])
	if !ok {
		return 0, errors.New("Передайте количество дней: от 1 до 3650.")
	}
	if value < 1 || value > 3650 {
		return 0, errors.New("Дней: от 1 до 3650.")
	}
	return int(value), nil
}
func pythonInt(v any) (int64, bool) {
	switch x := v.(type) {
	case float64:
		if x >= -1<<63 && x < 1<<63 {
			return int64(x), true
		}
		return 0, false
	case bool:
		if x {
			return 1, true
		}
		return 0, true
	}
	return int64Of(v)
}
func NormalizeUID(uid string) (string, error) {
	uid = strings.TrimSpace(uid)
	if uid == "" || utf8.RuneCountInString(uid) > 64 {
		return "", errors.New("Некорректный идентификатор клиента.")
	}
	for _, r := range uid {
		if r != '-' && !unicode.IsLetter(r) && !unicode.IsNumber(r) {
			return "", errors.New("Некорректный идентификатор клиента.")
		}
	}
	return uid, nil
}

// NormalizeNodeURL performs structural validation only; callers initiating
// a remote connection must also enforce the original public-IP DNS/SSRF policy.
func NormalizeNodeURL(raw string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || parsed == nil {
		return "", errors.New("Некорректный URL ноды.")
	}
	if parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return "", errors.New("URL ноды должен иметь вид https://node.example.com без пути, логина и параметров.")
	}
	hostname := strings.ToLower(parsed.Hostname())
	if len(hostname) > 253 || strings.HasSuffix(hostname, ".") {
		return "", errors.New("Укажите корректное публичное доменное имя ноды.")
	}
	for _, label := range strings.Split(hostname, ".") {
		if !domainLabelPattern.MatchString(label) {
			return "", errors.New("Укажите корректное публичное доменное имя ноды.")
		}
	}
	if net.ParseIP(hostname) != nil {
		return "", errors.New("Для ноды используйте доменное имя с действующим HTTPS-сертификатом.")
	}
	if !strings.Contains(hostname, ".") {
		return "", errors.New("Укажите публичное доменное имя ноды.")
	}
	if p := parsed.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil {
			return "", errors.New("Некорректный HTTPS-порт ноды.")
		}
		if port != 443 {
			return "", errors.New("API ноды доступен только через стандартный HTTPS-порт 443.")
		}
	}
	return "https://" + hostname, nil
}
func MakeConnectionToken(domain, key string) (string, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if !strings.Contains(domain, "://") {
		domain = "https://" + domain
	}
	u, err := NormalizeNodeURL(domain)
	if err != nil {
		return "", err
	}
	if !nodeKeyPattern.MatchString(key) {
		return "", errors.New("Некорректный ключ API ноды.")
	}
	// Ordered struct reproduces the Python JSON field order.
	b, err := json.Marshal(struct {
		URL string `json:"url"`
		Key string `json:"key"`
	}{u, key})
	if err != nil {
		return "", err
	}
	return NodeTokenPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

type NodeConnection struct {
	URL   string
	Token string
}

func ParseConnectionToken(value string) (NodeConnection, error) {
	v, ok := strings.CutPrefix(strings.TrimSpace(value), NodeTokenPrefix)
	if !ok {
		return NodeConnection{}, errors.New("Вставьте полный Node API token из устанавливаемой ноды.")
	}
	if !packedNodePattern.MatchString(v) {
		return NodeConnection{}, errors.New("Некорректный Node API token.")
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(v)
	var data struct {
		URL string `json:"url"`
		Key string `json:"key"`
	}
	if err != nil || json.Unmarshal(b, &data) != nil || !nodeKeyPattern.MatchString(data.Key) {
		return NodeConnection{}, errors.New("Некорректный Node API token.")
	}
	u, err := NormalizeNodeURL(data.URL)
	if err != nil {
		return NodeConnection{}, err
	}
	return NodeConnection{URL: u, Token: data.Key}, nil
}
func NodeBearerValid(header, key string) bool {
	if !nodeKeyPattern.MatchString(key) {
		return false
	}
	token, ok := strings.CutPrefix(header, "Bearer ")
	if !ok {
		return false
	}
	token = strings.TrimSpace(token)
	if strings.HasPrefix(token, NodeTokenPrefix) {
		p, err := ParseConnectionToken(token)
		if err != nil {
			return false
		}
		token = p.Token
	}
	return hmac.Equal([]byte(token), []byte(key))
}
func EnsureNodeAPIKey(path string) (string, error) {
	b, err := readPrivate(path, 128)
	if err == nil {
		key := strings.TrimSpace(string(b))
		if nodeKeyPattern.MatchString(key) {
			return key, nil
		}
		// fail closed: do not invalidate clients by silently overwriting
		// a malformed existing key file.
		return "", errors.New("invalid existing node API key")
	}
	if !os.IsNotExist(err) {
		return "", err
	}
	random := make([]byte, 32)
	if _, err = rand.Read(random); err != nil {
		return "", err
	}
	key := base64.RawURLEncoding.EncodeToString(random)
	created, err := createPrivate(path, []byte(key+"\n"))
	if err != nil {
		return "", err
	}
	if !created {
		return EnsureNodeAPIKey(path)
	}
	return key, nil
}
