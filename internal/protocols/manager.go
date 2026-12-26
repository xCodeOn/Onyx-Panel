package protocols

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const ManagerMaxUsers = 32

// ClientManager serializes native registry operations. Load, Save (atomic),
// Apply (runtime transaction), and optional Lock (cross-process exclusive lock)
// are supplied by the deployment layer. No host operations happen implicitly.
type ClientManager struct {
	Load                     func() (Object, error)
	Save                     func(Object) error
	Apply                    func(next, previous Object) error
	Lock                     func() (release func(), err error)
	OccupiedTCP, OccupiedUDP []int
	RandomBytes              func([]byte) error
	Now                      func() time.Time
	mu                       sync.Mutex
}

// ManagerDraft is a pure candidate, original snapshot and operation response.
type ManagerDraft struct {
	Before, After, Result Object
	RuntimeChanged        bool
}

func NormalizeManagerState(input Object) (Object, error) {
	d, e := clone(input)
	if e != nil {
		return nil, e
	}
	list, e := registry(d, "users", true)
	if e != nil {
		return nil, e
	}
	subs, e := accounts(d)
	if e != nil {
		return nil, e
	}
	if _, ok := d["traffic"]; !ok {
		d["traffic"] = Object{}
	}
	if _, ok := object(d["traffic"]); !ok {
		return nil, fmt.Errorf("invalid traffic registry")
	}
	out := []Object{}
	for _, u := range list {
		p := str(value(u, "protocol", "web"))
		if p == "mieru" || p == "naive" || p == "web" && truth(u["subscription_id"]) {
			continue
		}
		if _, ok := u["protocol"]; !ok {
			u["protocol"] = "web"
		}
		switch p {
		case "vless":
			u["backend_port"] = 443
			for _, k := range []string{"transport", "path", "xray_port", "xhttp_mode", "fingerprint", "legacy_shared"} {
				delete(u, k)
			}
		case "hysteria", "tuic":
			pnum := 8443
			if p == "tuic" {
				pnum = 9443
			}
			u["backend_port"] = pnum
			delete(u, "udp_idle_timeout")
			delete(u, "masquerade")
		}
		out = append(out, u)
	}
	for _, s := range subs {
		arr, ok := array(value(s, "protocols", []any{}))
		if !ok {
			return nil, fmt.Errorf("invalid subscription protocols")
		}
		supported := []string{}
		for _, p := range arr {
			v := str(p)
			if v == "vless" || v == "hysteria" || v == "tuic" {
				supported = append(supported, v)
			}
		}
		if len(supported) == 0 {
			supported = []string{"vless", "hysteria"}
		}
		s["protocols"] = supported
	}
	d["users"] = out
	d["subscriptions"] = subs
	return d, nil
}

// TUICBridgeReserved identifies new control-plane loopback port allocations.
// Existing migrated user ports remain untouched; bridge selection must inspect them.
func TUICBridgeReserved(p int) bool { return p >= 10087 && p <= 10119 }

func ManagerAllocatePorts(list []Object, requested any, occupied []int) (int, int, error) {
	used := map[int]bool{}
	for _, n := range occupied {
		used[n] = true
	}
	for _, u := range list {
		for _, k := range []string{"backend_port", "stats_port"} {
			if truth(u[k]) {
				n, e := integer(u[k])
				if e != nil {
					return 0, 0, e
				}
				used[n] = true
			}
		}
	}
	p := 2399
	if requested != nil && requested != "" {
		n, e := integer(requested)
		if e != nil {
			return 0, 0, fmt.Errorf("Порт MTProto должен быть числом от 1024 до 65535.")
		}
		p = n
		if p < 1024 || p > 65535 {
			return 0, 0, fmt.Errorf("Порт MTProto должен быть в диапазоне 1024–65535.")
		}
		if used[p] || TUICBridgeReserved(p) || p == 2398 || p == 443 || p == 8080 || p == 8081 || p == 8090 {
			return 0, 0, fmt.Errorf("Этот порт уже занят. Выберите другой порт MTProto.")
		}
	} else {
		for used[p] && p < 2431 {
			p++
		}
		if p >= 2431 {
			return 0, 0, fmt.Errorf("Maximum panel users reached")
		}
	}
	s := 8889
	for s <= 65535 && (s == p || used[s] || TUICBridgeReserved(s)) {
		s++
	}
	if s > 65535 {
		return 0, 0, fmt.Errorf("Не удалось подобрать служебный порт MTProto.")
	}
	return p, s, nil
}
func managerName(name string) bool {
	if utf8.RuneCountInString(strings.TrimSpace(name)) < 1 || utf8.RuneCountInString(strings.TrimSpace(name)) > 80 {
		return false
	}
	for _, r := range name {
		if r < 32 {
			return false
		}
	}
	return true
}

func (m *ClientManager) DraftAdd(input, request Object) (ManagerDraft, error) {
	if request == nil {
		return ManagerDraft{}, fmt.Errorf("Некорректный запрос.")
	}
	before, e := NormalizeManagerState(input)
	if e != nil {
		return ManagerDraft{}, e
	}
	after, e := clone(before)
	if e != nil {
		return ManagerDraft{}, e
	}
	list, e := users(after)
	if e != nil {
		return ManagerDraft{}, e
	}
	p := stringValue(value(request, "protocol", ""))
	name := strings.TrimSpace(stringValue(value(request, "name", "")))
	if !managerName(name) {
		return ManagerDraft{}, fmt.Errorf("Укажите имя длиной от 1 до 80 символов.")
	}
	switch p {
	case "web", "mtproto", "vless", "hysteria", "tuic", "awg20", "awg31":
	default:
		return ManagerDraft{}, fmt.Errorf("Unknown proxy protocol")
	}
	count := 0
	for _, u := range list {
		if !truth(u["subscription_id"]) {
			count++
		}
	}
	if count >= ManagerMaxUsers {
		return ManagerDraft{}, fmt.Errorf("Maximum panel users reached")
	}
	gen := SubscriptionEngine{RandomBytes: m.RandomBytes, Now: m.Now}
	id, e := gen.token(8)
	if e != nil {
		return ManagerDraft{}, e
	}
	for _, u := range list {
		if str(u["id"]) == id {
			return ManagerDraft{}, fmt.Errorf("generated profile ID collision")
		}
	}
	u := Object{"id": id, "name": name, "protocol": p, "enabled": true, "created_at": gen.now()}
	switch p {
	case "web", "mtproto":
		nr := 1
		var requested any
		if p == "mtproto" {
			nr, e = integer(value(request, "devices", 1))
			if e != nil {
				return ManagerDraft{}, fmt.Errorf("Количество устройств MTProto должно быть числом.")
			}
			if nr < 1 || nr > 20 {
				return ManagerDraft{}, fmt.Errorf("Для MTProto можно создать от 1 до 20 отдельных ключей устройств.")
			}
			requested = request["port"]
		}
		port, stats, e := ManagerAllocatePorts(list, requested, m.OccupiedTCP)
		if e != nil {
			return ManagerDraft{}, e
		}
		secrets := make([]string, nr)
		for i := range secrets {
			secrets[i], e = gen.token(16)
			if e != nil {
				return ManagerDraft{}, e
			}
		}
		u["secret"] = secrets[0]
		u["backend_port"] = port
		u["stats_port"] = stats
		if p == "mtproto" {
			u["max_devices"] = nr
			u["device_secrets"] = secrets
		}
	case "vless", "hysteria", "tuic":
		secret, e := gen.uuid()
		if e != nil {
			return ManagerDraft{}, e
		}
		port := 443
		if p == "hysteria" {
			port = 8443
		} else if p == "tuic" {
			port = 9443
		}
		u["secret"] = secret
		u["backend_port"] = port
	default:
		details, e := AWGNewUser(p, list, id, m.OccupiedUDP)
		if e != nil {
			return ManagerDraft{}, e
		}
		for k, v := range details {
			u[k] = v
		}
	}
	after["users"] = append(list, u)
	return ManagerDraft{before, after, u, true}, nil
}

func DraftSetUser(input Object, uid string, enabled *bool, name *string) (ManagerDraft, error) {
	before, e := NormalizeManagerState(input)
	if e != nil {
		return ManagerDraft{}, e
	}
	after, e := clone(before)
	if e != nil {
		return ManagerDraft{}, e
	}
	list, e := users(after)
	if e != nil {
		return ManagerDraft{}, e
	}
	var target Object
	for _, u := range list {
		if str(u["id"]) == uid {
			target = u
			break
		}
	}
	if uid == "primary" || target == nil || truth(target["subscription_id"]) {
		return ManagerDraft{}, fmt.Errorf("Отдельный пользователь не найден или недоступен для изменения.")
	}
	if name != nil && !managerName(*name) {
		return ManagerDraft{}, fmt.Errorf("Имя должно содержать от 1 до 80 символов.")
	}
	prev := truth(value(target, "enabled", true))
	if enabled != nil {
		target["enabled"] = *enabled
	}
	if name != nil {
		target["name"] = strings.TrimSpace(*name)
	}
	return ManagerDraft{before, after, Object{"ok": true}, prev != truth(value(target, "enabled", true))}, nil
}

func DraftDelete(input Object, uid string) (ManagerDraft, error) {
	before, e := NormalizeManagerState(input)
	if e != nil {
		return ManagerDraft{}, e
	}
	after, e := clone(before)
	if e != nil {
		return ManagerDraft{}, e
	}
	list, e := users(after)
	if e != nil {
		return ManagerDraft{}, e
	}
	result := false
	out := []Object{}
	for _, u := range list {
		if str(u["id"]) == uid {
			if truth(u["subscription_id"]) {
				return ManagerDraft{}, fmt.Errorf("Управляйте этим профилем через вкладку Подписки.")
			}
			result = true
			continue
		}
		out = append(out, u)
	}
	after["users"] = out
	return ManagerDraft{before, after, Object{"deleted": result}, result}, nil
}

func equalManager(a, b Object) bool {
	// Normalize comparable JSON types, including numbers and slice element types.
	aa, err := json.Marshal(a)
	if err != nil {
		return false
	}
	bb, err := json.Marshal(b)
	return err == nil && reflect.DeepEqual(aa, bb)
}
func (m *ClientManager) transaction(build func(Object) (ManagerDraft, error)) (Object, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Lock != nil {
		release, e := m.Lock()
		if e != nil {
			return nil, e
		}
		if release != nil {
			defer release()
		}
	}
	if m.Load == nil {
		return nil, fmt.Errorf("manager state reader unconfigured")
	}
	input, e := m.Load()
	if e != nil {
		return nil, e
	}
	draft, e := build(input)
	if e != nil {
		return nil, e
	}
	if equalManager(draft.Before, draft.After) {
		return draft.Result, nil
	}
	if m.Save == nil {
		return nil, fmt.Errorf("manager state writer unconfigured")
	}
	if draft.RuntimeChanged && m.Apply == nil {
		return nil, fmt.Errorf("manager runtime apply unconfigured")
	}
	// Apply first. A failed runtime transition never publishes candidate registry.
	// Even a partially unsuccessful callback receives compensating rollback.
	if draft.RuntimeChanged {
		if e = m.Apply(draft.After, draft.Before); e != nil {
			if rollback := m.Apply(draft.Before, draft.After); rollback != nil {
				return nil, errors.Join(e, fmt.Errorf("runtime rollback failed: %w", rollback))
			}
			return nil, e
		}
	}
	if e = m.Save(draft.After); e != nil {
		if draft.RuntimeChanged {
			if rollback := m.Apply(draft.Before, draft.After); rollback != nil {
				e = errors.Join(e, fmt.Errorf("runtime rollback failed: %w", rollback))
			}
		}
		return nil, e
	}
	return draft.Result, nil
}
func (m *ClientManager) Add(request Object) (Object, error) {
	return m.transaction(func(input Object) (ManagerDraft, error) { return m.DraftAdd(input, request) })
}
func (m *ClientManager) SetUser(uid string, enabled *bool, name *string) (Object, error) {
	return m.transaction(func(input Object) (ManagerDraft, error) { return DraftSetUser(input, uid, enabled, name) })
}
func (m *ClientManager) Delete(uid string) (Object, error) {
	return m.transaction(func(input Object) (ManagerDraft, error) { return DraftDelete(input, uid) })
}
func (m *ClientManager) Status() (Object, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.Load == nil {
		return nil, fmt.Errorf("manager state reader unconfigured")
	}
	d, e := m.Load()
	if e != nil {
		return nil, e
	}
	return NormalizeManagerState(d)
}

// MutateSubscription applies subscription transitions with the same manager
// transaction and rollback semantics as direct profiles.
func (m *ClientManager) MutateSubscription(request Object) (Object, error) {
	return m.subscriptionTransaction(request, false)
}
func (m *ClientManager) IssueSubscription(request Object) (Object, error) {
	return m.subscriptionTransaction(request, true)
}
func (m *ClientManager) subscriptionTransaction(request Object, issue bool) (Object, error) {
	return m.transaction(func(input Object) (ManagerDraft, error) {
		before, e := NormalizeManagerState(input)
		if e != nil {
			return ManagerDraft{}, e
		}
		engine := SubscriptionEngine{RandomBytes: m.RandomBytes, Now: m.Now}
		var after, result Object
		if issue {
			after, result, e = engine.Issue(before, request)
		} else {
			after, result, e = engine.Mutate(before, request)
		}
		if e != nil {
			return ManagerDraft{}, e
		}
		// Use only profile collection equivalence: metadata changes (account
		// name, timestamps, options) do not require a service deployment.
		changed := !equalManager(Object{"users": before["users"]}, Object{"users": after["users"]})
		return ManagerDraft{before, after, result, changed}, nil
	})
}
