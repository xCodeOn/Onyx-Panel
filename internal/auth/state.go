package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	MaxLogins  = 100
	MaxDevices = 50
	MaxAudit   = 500
)

func mapOf(v any) map[string]any {
	if m, ok := v.(map[string]any); ok && m != nil {
		return m
	}
	return map[string]any{}
}
func listOf(v any) []any {
	switch x := v.(type) {
	case []any:
		return x
	case []string:
		out := make([]any, len(x))
		for i, s := range x {
			out[i] = s
		}
		return out
	case []map[string]any:
		out := make([]any, len(x))
		for i, m := range x {
			out[i] = m
		}
		return out
	default:
		return nil
	}
}
func stringOf(v any) string {
	if v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return x
	case bool:
		if x {
			return "True"
		}
		return "False"
	default:
		return fmt.Sprint(v)
	}
}
func boolOf(v any) bool { b, _ := v.(bool); return b }
func int64Of(v any) (int64, bool) {
	switch x := v.(type) {
	case int:
		return int64(x), true
	case int64:
		return x, true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	case float64:
		n := int64(x)
		return n, float64(n) == x
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
		return n, err == nil
	}
	return 0, false
}
func trimRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max])
}
func boundedAppend(items []any, item any, max int) []any {
	items = append(items, item)
	if len(items) > max {
		return append([]any(nil), items[len(items)-max:]...)
	}
	return items
}
func DeviceHash(agent string) string {
	d := sha256.Sum256([]byte(agent))
	return hex.EncodeToString(d[:8])
}

func RecordLogin(state map[string]any, user, role, ip, agent string, ok bool, now time.Time) bool {
	fresh := false
	if ok {
		devices := listOf(state["seen_devices"])
		digest := DeviceHash(agent)
		fresh = true
		for _, value := range devices {
			if stringOf(value) == digest {
				fresh = false
				break
			}
		}
		if fresh {
			state["seen_devices"] = boundedAppend(devices, digest, MaxDevices)
		}
	}
	if role != RoleAdmin && role != RoleObserver {
		role = RoleAdmin
	}
	row := map[string]any{"ts": now.Unix(), "user": trimRunes(user, 64), "role": role, "ip": trimRunes(ip, 64), "device": trimRunes(agent, 120), "ok": ok, "new_device": fresh}
	state["logins"] = boundedAppend(listOf(state["logins"]), row, MaxLogins)
	return fresh
}
func LastLogins(state map[string]any, count int, onlyOK *bool) []map[string]any {
	out := make([]map[string]any, 0)
	if count <= 0 {
		return out
	}
	items := listOf(state["logins"])
	for i := len(items) - 1; i >= 0 && len(out) < count; i-- {
		v, ok := items[i].(map[string]any)
		if !ok {
			continue
		}
		good := true
		if b, has := v["ok"]; has {
			good = boolOf(b)
		}
		if onlyOK != nil && good != *onlyOK {
			continue
		}
		row := make(map[string]any, len(v))
		for k, val := range v {
			row[k] = val
		}
		out = append(out, row)
	}
	return out
}
func RecordAudit(state map[string]any, action, target, details, actor string, now time.Time) {
	if state == nil {
		return
	}
	if actor == "" {
		actor = RoleAdmin
	}
	state["audit"] = boundedAppend(listOf(state["audit"]), map[string]any{"ts": now.Unix(), "actor": trimRunes(actor, 64), "action": trimRunes(action, 64), "target": trimRunes(target, 120), "details": trimRunes(details, 300)}, MaxAudit)
}
func AuditEntries(state map[string]any, count int, action string) []map[string]any {
	out := make([]map[string]any, 0)
	if count <= 0 {
		return out
	}
	items := listOf(state["audit"])
	for i := len(items) - 1; i >= 0 && len(out) < count; i-- {
		v, ok := items[i].(map[string]any)
		if !ok || action != "" && stringOf(v["action"]) != action {
			continue
		}
		row := make(map[string]any, len(v))
		for k, val := range v {
			row[k] = val
		}
		out = append(out, row)
	}
	return out
}
func ObserverCanGet(suffix string) bool {
	switch suffix {
	case "/", "/dashboard", "/dashboard-data", "/clients-state", "/users", "/nodes", "/nodes-state",
		"/cascade", "/cascade-state", "/routing", "/updates", "/restart-status", "/logout":
		return true
	}
	return false
}
func ObserverCanPost(suffix string) bool { return suffix == "/logout" }

// LoginResult contains the existing login JSON response semantics alongside
// the authenticated role and whether this was a new device.
type LoginResult struct {
	OK        bool   `json:"ok"`
	Role      string `json:"-"`
	NewDevice bool   `json:"-"`
	Status    int    `json:"-"`
	Message   string `json:"message,omitempty"`
	Field     string `json:"field,omitempty"`
}

// Login must run inside the caller's atomic durable state transaction. The
// operation verifies the legacy scrypt hash, consumes the TOTP counter and
// records the journal in that same transaction. The caller must not issue a
// sid before the transaction commits successfully.
func Login(state map[string]any, username, password, code, ip, agent string, now time.Time) (LoginResult, error) {
	if state == nil {
		return LoginResult{}, errors.New("missing authentication state")
	}
	admin := mapOf(state["admin"])
	observer := mapOf(state["observer"])
	adminUser := stringOf(admin["user"])
	if adminUser == "" {
		adminUser = "admin"
	}
	adminHash := stringOf(admin["hash"])
	observerUser := stringOf(observer["user"])
	observerHash := stringOf(observer["hash"])
	role := ""
	attempted := false
	if username == adminUser {
		if _, err := decodeHash(adminHash); err == nil {
			attempted = true
			if CheckPassword(password, adminHash) {
				role = RoleAdmin
			}
		}
	}
	if role == "" && observerUser != "" && username == observerUser {
		if _, err := decodeHash(observerHash); err == nil {
			attempted = true
			if CheckPassword(password, observerHash) {
				role = RoleObserver
			}
		}
	}
	if !attempted {
		dummyCheck(password)
	}
	if role == "" {
		RecordLogin(state, username, RoleAdmin, ip, agent, false, now)
		RecordAudit(state, "login-failed", ip, "логин: "+trimRunes(username, 64), RoleAdmin, now)
		return LoginResult{Status: 401, Message: "Неверный логин или пароль", Field: "password"}, nil
	}
	t := mapOf(state["totp"])
	if boolOf(t["enabled"]) {
		// Enabled but damaged/missing secret or replay state is fail-closed.
		secret := stringOf(t["secret"])
		counter, ok := VerifyTOTPCounter(secret, code, now, 1)
		last := int64(-1)
		if raw, exists := t["last_counter"]; exists {
			var valid bool
			last, valid = int64Of(raw)
			if !valid {
				ok = false
			}
		}
		if !ok || counter <= last {
			return LoginResult{Status: 401, Message: "Неверный код 2FA", Field: "code"}, nil
		}
		t["last_counter"] = counter
		state["totp"] = t
	}
	fresh := RecordLogin(state, username, role, ip, agent, true, now)
	RecordAudit(state, "login", ip, "вход "+role, RoleAdmin, now)
	return LoginResult{OK: true, Role: role, NewDevice: fresh, Status: 200}, nil
}

// SetupTOTP starts enrollment, requiring a fresh old code when replacing an
// already enabled factor. Caller must hold a durable transaction AND require
// an authenticated administrator with a valid CSRF token before calling.
func SetupTOTP(state map[string]any, code string, now time.Time) (secret, uri string, err error) {
	if state == nil {
		return "", "", errors.New("missing authentication state")
	}
	t := mapOf(state["totp"])
	if boolOf(t["enabled"]) {
		counter, ok := VerifyTOTPCounter(stringOf(t["secret"]), code, now, 1)
		last := int64(-1)
		if raw, exists := t["last_counter"]; exists {
			var valid bool
			last, valid = int64Of(raw)
			if !valid {
				ok = false
			}
		}
		if !ok || counter <= last {
			return "", "", errors.New("2FA уже включена. Введите текущий код, чтобы пересоздать секрет.")
		}
	}
	secret, err = GenerateTOTPSecret()
	if err != nil {
		return "", "", err
	}
	state["totp"] = map[string]any{"secret": secret, "enabled": false}
	account := stringOf(mapOf(state["admin"])["user"])
	if account == "" {
		account = "admin"
	}
	return secret, ProvisioningURI(secret, account, "Onyx Panel"), nil
}
func EnableTOTP(state map[string]any, code string, now time.Time) error {
	t := mapOf(state["totp"])
	secret := stringOf(t["secret"])
	if secret == "" {
		return errors.New("Сначала создайте секрет двухфакторной аутентификации.")
	}
	if !VerifyTOTP(secret, code, now, 1) {
		return errors.New("Код не подошёл. Проверьте время на устройстве и попробуйте снова.")
	}
	// Preserve last_counter if already enabled; do not make a used code
	// reusable through this endpoint.
	if !boolOf(t["enabled"]) {
		state["totp"] = map[string]any{"secret": secret, "enabled": true}
	}
	RecordAudit(state, "totp-enable", "", "2FA включена", RoleAdmin, now)
	return nil
}
func DisableTOTP(state map[string]any, code string, now time.Time) error {
	t := mapOf(state["totp"])
	if !boolOf(t["enabled"]) {
		return errors.New("Двухфакторная аутентификация не включена.")
	}
	if !VerifyTOTP(stringOf(t["secret"]), code, now, 1) {
		return errors.New("Код не подошёл.")
	}
	state["totp"] = map[string]any{}
	RecordAudit(state, "totp-disable", "", "2FA выключена", RoleAdmin, now)
	return nil
}

func SaveObserver(state map[string]any, user, password string, now time.Time) error {
	user = strings.TrimSpace(user)
	if utf8.RuneCountInString(user) > 64 {
		return errors.New("Логин наблюдателя: до 64 символов.")
	}
	if user == "" && password == "" {
		delete(state, "observer")
		RecordAudit(state, "observer-save", "", "доступ наблюдателя удалён", RoleAdmin, now)
		return nil
	}
	if user == "" {
		return errors.New("Укажите логин наблюдателя.")
	}
	if password != "" && utf8.RuneCountInString(password) < 3 {
		return errors.New("Пароль наблюдателя: минимум 3 символа.")
	}
	obs := mapOf(state["observer"])
	oldUser, oldHash := stringOf(obs["user"]), stringOf(obs["hash"])
	if password != "" {
		h, err := HashPassword(password)
		if err != nil {
			return err
		}
		obs["hash"] = h
	}
	if _, err := decodeHash(stringOf(obs["hash"])); err != nil {
		return errors.New("Задайте пароль наблюдателя.")
	}
	if oldUser != user || oldHash != stringOf(obs["hash"]) || stringOf(obs["session_revision"]) == "" {
		rev := make([]byte, 16)
		if _, err := rand.Read(rev); err != nil {
			return err
		}
		obs["session_revision"] = hex.EncodeToString(rev)
	}
	obs["user"] = user
	state["observer"] = obs
	RecordAudit(state, "observer-save", user, "наблюдатель сохранён", RoleAdmin, now)
	return nil
}

// ObserverBinding returns a bounded digest of current observer credentials and
// their random revision, not a password hash or credential. A deleted/invalid
// observer has no binding. Legacy persisted observers can log in, but legacy
// cookies lack the signed binding and must be replaced.
func ObserverBinding(state map[string]any) string {
	obs := mapOf(state["observer"])
	user, hash, rev := stringOf(obs["user"]), stringOf(obs["hash"]), stringOf(obs["session_revision"])
	if user == "" || len(user) > 256 {
		return ""
	}
	if _, err := decodeHash(hash); err != nil {
		return ""
	}
	if rev != "" {
		if len(rev) != 32 {
			return ""
		}
		if _, err := hex.DecodeString(rev); err != nil {
			return ""
		}
	}
	raw, _ := json.Marshal([]string{"onyx-observer-v1", user, hash, rev})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16])
}

func ChangeAdminLogin(state map[string]any, user string, now time.Time) error {
	user = strings.TrimSpace(user)
	if n := utf8.RuneCountInString(user); n < 1 || n > 64 {
		return errors.New("Логин должен содержать от 1 до 64 символов.")
	}
	admin := mapOf(state["admin"])
	admin["user"] = user
	state["admin"] = admin
	RecordAudit(state, "panel-login", user, "логин администратора изменён", RoleAdmin, now)
	return nil
}

// ChangeAdminPassword updates the hash only. Caller must then rotate the
// session key on disk and verify success before returning a successful response.
func ChangeAdminPassword(state map[string]any, password string, now time.Time) error {
	if utf8.RuneCountInString(password) < 3 {
		return errors.New("Пароль должен содержать минимум 3 символа.")
	}
	h, err := HashPassword(password)
	if err != nil {
		return err
	}
	admin := mapOf(state["admin"])
	admin["hash"] = h
	state["admin"] = admin
	RecordAudit(state, "panel-password", "", "пароль администратора изменён, сессии завершены", RoleAdmin, now)
	return nil
}
