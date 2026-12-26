package protocols

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const SubscriptionPrefix = "/onyx-sub/"
const MaxAccounts = 64
const MaxProfiles = 256

type SubscriptionError struct {
	Message string
	Status  int
	Code    string
}

func (e *SubscriptionError) Error() string   { return e.Message }
func subError(msg string) *SubscriptionError { return &SubscriptionError{msg, 400, "invalid"} }
func storageError() *SubscriptionError {
	return &SubscriptionError{"Повреждён реестр подписок.", 503, "storage"}
}
func capacityError() *SubscriptionError {
	return &SubscriptionError{"Достигнут общий лимит профилей подписок.", 503, "capacity"}
}

// SubscriptionEngine injects randomness and time only for tests. The default
// methods always use a cryptographic source and real Unix timestamps.
type SubscriptionEngine struct {
	RandomBytes func([]byte) error
	Now         func() time.Time
}

func (e SubscriptionEngine) random(b []byte) error {
	if e.RandomBytes != nil {
		return e.RandomBytes(b)
	}
	_, err := rand.Read(b)
	return err
}
func (e SubscriptionEngine) now() int64 {
	if e.Now != nil {
		return e.Now().Unix()
	}
	return time.Now().Unix()
}
func (e SubscriptionEngine) token(n int) (string, error) {
	b := make([]byte, n)
	if err := e.random(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
func (e SubscriptionEngine) uuid() (string, error) {
	var b [16]byte
	if err := e.random(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}
func registry(data Object, k string, initialize bool) ([]Object, error) {
	v, exists := data[k]
	if !exists && initialize {
		data[k] = []Object{}
		return []Object{}, nil
	}
	a, ok := array(v)
	if !ok {
		return nil, storageError()
	}
	r := make([]Object, 0, len(a))
	for _, v := range a {
		o, ok := object(v)
		if !ok {
			return nil, storageError()
		}
		r = append(r, o)
	}
	return r, nil
}
func accounts(data Object) ([]Object, error) { return registry(data, "subscriptions", true) }
func devices(sub Object) ([]Object, error)   { return registry(sub, "devices", false) }
func users(data Object) ([]Object, error)    { return registry(data, "users", false) }
func findAccount(data Object, sid any) (Object, error) {
	a, e := accounts(data)
	if e != nil {
		return nil, e
	}
	for _, sub := range a {
		if id, ok := sub["id"].(string); ok && id == stringValue(sid) {
			return sub, nil
		}
	}
	return nil, &SubscriptionError{"Подписка не найдена.", 404, "not_found"}
}
func cleanName(v any) (string, error) {
	name := strings.TrimSpace(stringValue(v))
	if name == "" || utf8.RuneCountInString(name) > 80 || strings.IndexFunc(name, func(r rune) bool { return r < 32 }) >= 0 {
		return "", subError("Укажите имя длиной от 1 до 80 символов.")
	}
	return name, nil
}
func deviceLimit(v any) (int, error) {
	n, e := integer(v)
	if e != nil {
		return 0, subError("Лимит должен быть целым числом от 0 до 20.")
	}
	if n < 0 || n > 20 {
		return 0, subError("Лимит должен быть от 0 до 20; 0 — без HWID-привязки.")
	}
	return n, nil
}
func subProtocols(v any) ([]string, error) {
	a, ok := array(v)
	if !ok || len(a) == 0 {
		return nil, subError("Выберите хотя бы один поддерживаемый протокол.")
	}
	seen := map[string]bool{}
	r := []string{}
	for _, p := range a {
		s, ok := p.(string)
		if !ok || (s != "vless" && s != "hysteria" && s != "tuic") {
			return nil, subError("Выберите хотя бы один поддерживаемый протокол.")
		}
		if !seen[s] {
			r = append(r, s)
			seen[s] = true
		}
	}
	return r, nil
}
func same(o Object, k string, v any) bool {
	a, ok := o[k].(string)
	b, bok := v.(string)
	return ok && bok && a == b
}
func dropProfiles(data Object, sid string, did string) error {
	us, e := users(data)
	if e != nil {
		return e
	}
	r := make([]Object, 0, len(us))
	for _, u := range us {
		if same(u, "subscription_id", sid) && (did == "" || same(u, "device_id", did)) {
			continue
		}
		r = append(r, u)
	}
	data["users"] = r
	return nil
}
func (e SubscriptionEngine) provision(data, sub, device Object) error {
	ps, err := subProtocols(sub["protocols"])
	if err != nil {
		return err
	}
	us, err := users(data)
	if err != nil {
		return err
	}
	ids := []any{}
	if val, ok := sub["profile_ids"]; ok {
		var ok bool
		ids, ok = array(val)
		if !ok {
			return storageError()
		}
	}
	for _, protocol := range ps {
		exists := false
		count := 0
		for _, u := range us {
			if truth(u["subscription_id"]) {
				count++
			}
			if same(u, "subscription_id", sub["id"]) && same(u, "device_id", device["id"]) && same(u, "protocol", protocol) {
				exists = true
			}
		}
		if exists {
			continue
		}
		if count >= MaxProfiles {
			return capacityError()
		}
		uid, err := e.token(8)
		if err != nil {
			return err
		}
		secret, err := e.uuid()
		if err != nil {
			return err
		}
		ids = append(ids, uid)
		sub["profile_ids"] = ids
		ports := map[string]int{"vless": 443, "hysteria": 8443, "tuic": 9443}
		us = append(us, Object{"id": uid, "name": str(sub["name"]) + " / " + str(device["name"]), "protocol": protocol, "enabled": sub["enabled"], "secret": secret, "backend_port": ports[protocol], "subscription_id": sub["id"], "device_id": device["id"], "created_at": e.now()})
		data["users"] = us
	}
	return nil
}

// MutateSubscription applies a copy-on-write transition; no inputs are modified.
func MutateSubscription(data, request Object) (Object, Object, error) {
	return (SubscriptionEngine{}).Mutate(data, request)
}
func (e SubscriptionEngine) Mutate(data, request Object) (Object, Object, error) {
	data, err := clone(data)
	if err != nil {
		return nil, nil, err
	}
	res, err := e.mutate(data, request)
	if err != nil {
		return nil, nil, err
	}
	return data, res, nil
}
func (e SubscriptionEngine) mutate(data, request Object) (Object, error) {
	op := str(request["operation"])
	var sub Object
	if op == "create" {
		a, err := accounts(data)
		if err != nil {
			return nil, err
		}
		if len(a) >= MaxAccounts {
			return nil, subError("Достигнут лимит подписок.")
		}
		name, err := cleanName(value(request, "name", ""))
		if err != nil {
			return nil, err
		}
		limit, err := deviceLimit(value(request, "max_devices", 1))
		if err != nil {
			return nil, err
		}
		ps, err := subProtocols(request["protocols"])
		if err != nil {
			return nil, err
		}
		sid, err := e.token(8)
		if err != nil {
			return nil, err
		}
		tok, err := e.token(32)
		if err != nil {
			return nil, err
		}
		sub = Object{"id": sid, "token": tok, "name": name, "enabled": true, "max_devices": limit, "protocols": ps, "devices": []Object{}, "created_at": e.now()}
		data["subscriptions"] = append(a, sub)
	} else {
		var err error
		sub, err = findAccount(data, request["id"])
		if err != nil {
			return nil, err
		}
		sid := str(sub["id"])
		switch op {
		case "delete":
			if err = dropProfiles(data, sid, ""); err != nil {
				return nil, err
			}
			a, _ := accounts(data)
			r := make([]Object, 0, len(a))
			for _, s := range a {
				if !same(s, "id", sid) {
					r = append(r, s)
				}
			}
			data["subscriptions"] = r
			return Object{"ok": true}, nil
		case "update":
			limit, err := deviceLimit(value(request, "max_devices", sub["max_devices"]))
			if err != nil {
				return nil, err
			}
			ds, err := devices(sub)
			if err != nil {
				return nil, err
			}
			active := 0
			for _, d := range ds {
				if !truth(d["revoked"]) {
					active++
				}
			}
			if (limit != 0) != truth(sub["max_devices"]) {
				if err = dropProfiles(data, sid, ""); err != nil {
					return nil, err
				}
				ds = []Object{}
				sub["devices"] = ds
			} else if limit != 0 && active > limit {
				return nil, subError("Сначала отзовите лишние устройства, затем уменьшите лимит.")
			}
			name, err := cleanName(value(request, "name", sub["name"]))
			if err != nil {
				return nil, err
			}
			ps, err := subProtocols(value(request, "protocols", sub["protocols"]))
			if err != nil {
				return nil, err
			}
			sub["name"] = name
			sub["max_devices"] = limit
			sub["protocols"] = ps
			us, err := users(data)
			if err != nil {
				return nil, err
			}
			supported := map[string]bool{}
			for _, p := range ps {
				supported[p] = true
			}
			filtered := make([]Object, 0, len(us))
			for _, u := range us {
				if !same(u, "subscription_id", sid) || supported[str(u["protocol"])] {
					filtered = append(filtered, u)
				}
			}
			data["users"] = filtered
			for _, d := range ds {
				if !truth(d["revoked"]) {
					if err = e.provision(data, sub, d); err != nil {
						return nil, err
					}
				}
			}
			us, err = users(data)
			if err != nil {
				return nil, err
			}
			for _, u := range us {
				if same(u, "subscription_id", sid) {
					var d Object
					for _, x := range ds {
						if same(x, "id", u["device_id"]) {
							d = x
							break
						}
					}
					if d == nil {
						return nil, storageError()
					}
					u["name"] = name + " / " + str(d["name"])
				}
			}
		case "toggle", "set-enabled":
			if op == "toggle" {
				sub["enabled"] = !truth(sub["enabled"])
			} else {
				v, ok := request["enabled"].(bool)
				if !ok {
					return nil, subError("Некорректное состояние доступа.")
				}
				sub["enabled"] = v
			}
			us, err := users(data)
			if err != nil {
				return nil, err
			}
			for _, u := range us {
				if same(u, "subscription_id", sid) {
					u["enabled"] = sub["enabled"]
				}
			}
		case "rotate":
			tok, err := e.token(32)
			if err != nil {
				return nil, err
			}
			sub["token"] = tok
			sub["devices"] = []Object{}
			if err = dropProfiles(data, sid, ""); err != nil {
				return nil, err
			}
		case "revoke", "allow":
			ds, err := devices(sub)
			if err != nil {
				return nil, err
			}
			i := -1
			for n, d := range ds {
				if same(d, "id", request["device_id"]) {
					i = n
					break
				}
			}
			if i < 0 {
				return nil, &SubscriptionError{"Устройство не найдено.", 404, "not_found"}
			}
			d := ds[i]
			if err = dropProfiles(data, sid, str(d["id"])); err != nil {
				return nil, err
			}
			if op == "revoke" {
				d["revoked"] = true
			} else if !truth(d["revoked"]) {
				return nil, subError("Устройство уже разрешено.")
			} else {
				r := make([]Object, 0, len(ds)-1)
				r = append(r, ds[:i]...)
				r = append(r, ds[i+1:]...)
				sub["devices"] = r
			}
		default:
			return nil, subError("Неизвестная операция.")
		}
	}
	return Object{"ok": true, "id": sub["id"]}, nil
}

// IssueSubscription retrieves stable per-device keys or provisions new ones.
func IssueSubscription(data, request Object) (Object, Object, error) {
	return (SubscriptionEngine{}).Issue(data, request)
}
func (e SubscriptionEngine) Issue(data, request Object) (Object, Object, error) {
	data, err := clone(data)
	if err != nil {
		return nil, nil, err
	}
	res, err := e.issue(data, request)
	if err != nil {
		return nil, nil, err
	}
	return data, res, nil
}
func (e SubscriptionEngine) issue(data, request Object) (Object, error) {
	token := str(request["token"])
	if len(token) != 64 || strings.IndexFunc(token, func(r rune) bool { return !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') }) >= 0 {
		return nil, &SubscriptionError{"Подписка не найдена.", 404, "not_found"}
	}
	a, err := accounts(data)
	if err != nil {
		return nil, err
	}
	var sub Object
	for _, s := range a {
		if subtle.ConstantTimeCompare([]byte(str(s["token"])), []byte(token)) == 1 {
			sub = s
			break
		}
	}
	if sub == nil || !truth(sub["enabled"]) {
		return nil, &SubscriptionError{"Подписка не найдена или отключена.", 404, "not_found"}
	}
	limit, err := deviceLimit(sub["max_devices"])
	if err != nil {
		return nil, storageError()
	}
	digest := "shared"
	if limit != 0 {
		hwid := strings.TrimSpace(str(request["hwid"]))
		if len(hwid) < 8 || len(hwid) > 256 || strings.IndexFunc(hwid, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
			return nil, &SubscriptionError{"Нужен клиент, передающий X-HWID (например, Happ).", 403, "hwid_required"}
		}
		h := sha256.Sum256([]byte(str(sub["id"]) + ":" + hwid))
		digest = hex.EncodeToString(h[:])
	}
	ds, err := devices(sub)
	if err != nil {
		return nil, err
	}
	var device Object
	for _, d := range ds {
		if same(d, "hwid_hash", digest) {
			device = d
			break
		}
	}
	if device != nil && truth(device["revoked"]) {
		return nil, &SubscriptionError{"Доступ этого устройства отозван.", 403, "revoked"}
	}
	if device == nil {
		active := 0
		for _, d := range ds {
			if !truth(d["revoked"]) {
				active++
			}
		}
		if limit != 0 && active >= limit {
			return nil, &SubscriptionError{"Лимит устройств исчерпан. Обратитесь к администратору.", 403, "device_limit"}
		}
		if len(ds) >= 100 {
			return nil, &SubscriptionError{"Нужна ротация подписки: слишком много отозванных устройств.", 403, "device_limit"}
		}
		did, err := e.token(8)
		if err != nil {
			return nil, err
		}
		name := "Общий профиль"
		if digest != "shared" {
			name = "Устройство " + did[:6]
		}
		device = Object{"id": did, "hwid_hash": digest, "name": name, "created_at": e.now(), "last_seen": 0, "revoked": false}
		ds = append(ds, device)
		sub["devices"] = ds
		if err = e.provision(data, sub, device); err != nil {
			return nil, err
		}
	}
	device["last_seen"] = e.now()
	us, err := users(data)
	if err != nil {
		return nil, err
	}
	profiles := make([]Object, 0)
	for _, u := range us {
		if same(u, "subscription_id", sub["id"]) && same(u, "device_id", device["id"]) && truth(value(u, "enabled", true)) {
			profiles = append(profiles, u)
		}
	}
	ps, err := subProtocols(sub["protocols"])
	if err != nil {
		return nil, err
	}
	if len(profiles) != len(ps) {
		return nil, &SubscriptionError{"Профили устройства повреждены. Обратитесь к администратору.", 503, "storage"}
	}
	return Object{"ok": true, "name": sub["name"], "limited": limit != 0, "users": profiles}, nil
}
