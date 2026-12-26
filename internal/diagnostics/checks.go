package diagnostics

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type Check struct {
	Key    string `json:"key"`
	Label  string `json:"label"`
	Status string `json:"status"`
	OK     *bool  `json:"ok,omitempty"`
	Detail string `json:"detail,omitempty"`
}
type State struct {
	Started int64   `json:"started,omitempty"`
	Phase   string  `json:"phase"`
	Checks  []Check `json:"checks,omitempty"`
}
type NetworkChecks interface {
	Resolve(context.Context) ([]netip.Addr, error)
	CertExpiry(context.Context) (time.Time, error)
	Health(context.Context) (status int, body string, err error)
}
type Snapshot struct {
	TCP, UDP            []int
	HysteriaPort        int
	LatestMetrics       time.Time
	LatestTraffic       time.Time
	DiskTotal, DiskFree uint64
	BackupAt            time.Time
	BackupMessage       string
}

var counters = regexp.MustCompile(`onyx:[A-Za-z0-9_-]+:(up|down)`)

type CheckService struct {
	Runner   Runner
	Network  NetworkChecks
	Now      func() time.Time
	Snapshot func(context.Context) (Snapshot, error)
}
type checkFn struct {
	key, label string
	fn         func(context.Context, Snapshot) (bool, string)
}

func (s CheckService) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}
func fresh(now, ts time.Time, max time.Duration) bool {
	return !ts.IsZero() && !ts.After(now) && now.Sub(ts) < max
}
func humanBytes(n uint64) string {
	for _, u := range []struct {
		n uint64
		s string
	}{{1 << 40, "ТБ"}, {1 << 30, "ГБ"}, {1 << 20, "МБ"}, {1 << 10, "КБ"}} {
		if n >= u.n {
			return fmt.Sprintf("%.1f %s", float64(n)/float64(u.n), u.s)
		}
	}
	return fmt.Sprintf("%d Б", n)
}
func hasPort(a []int, p int) bool {
	for _, v := range a {
		if p == v {
			return true
		}
	}
	return false
}
func (s CheckService) checks() []checkFn {
	return []checkFn{
		{"_diag_dns", "DNS домена", func(ctx context.Context, _ Snapshot) (bool, string) {
			if s.Network == nil {
				return false, "DNS-проверка не настроена."
			}
			a, e := s.Network.Resolve(ctx)
			if e != nil {
				return false, "Не резолвится."
			}
			v := []string{}
			for _, p := range a {
				if p.IsValid() {
					v = append(v, p.String())
				}
			}
			sort.Strings(v)
			if len(v) > 3 {
				v = v[:3]
			}
			return len(v) > 0, "Домен → " + strings.Join(v, ", ")
		}},
		{"_diag_cert", "TLS-сертификат", func(ctx context.Context, _ Snapshot) (bool, string) {
			if s.Network == nil {
				return false, "TLS-проверка не настроена."
			}
			expiry, e := s.Network.CertExpiry(ctx)
			if e != nil {
				return false, "Не удалось прочитать сертификат."
			}
			d := int(expiry.Sub(s.now()) / (24 * time.Hour))
			if expiry.Before(s.now()) {
				return false, "Сертификат истёк."
			}
			return d >= 14, fmt.Sprintf("Сертификат действует ещё %d дн.", d)
		}},
		{"_diag_public", "Панель снаружи", func(ctx context.Context, _ Snapshot) (bool, string) {
			if s.Network == nil {
				return false, "Внешняя проверка не настроена."
			}
			status, b, e := s.Network.Health(ctx)
			if e != nil {
				return false, "Панель недоступна снаружи."
			}
			ok := status == 200 && strings.TrimSpace(b) == "OK"
			result := "не OK"
			if ok {
				result = "OK"
			}
			return ok, fmt.Sprintf("HTTPS-ответ %d, health %s", status, result)
		}},
		{"_diag_services", "Службы", func(ctx context.Context, _ Snapshot) (bool, string) {
			if s.Runner == nil {
				return false, "Проверка служб не настроена."
			}
			bad := []string{}
			for _, u := range []Unit{Xray, Panel, Caddy, Relay, MTProxy} {
				r, e := s.Runner.Run(ctx, Command{Kind: ServiceActive, Unit: u})
				if e != nil || r.ExitCode != 0 {
					bad = append(bad, string(u))
				}
			}
			if len(bad) > 0 {
				return false, "Не активны: " + strings.Join(bad, ", ")
			}
			return true, "Панель, Xray, Caddy, релей и MTProxy работают"
		}},
		{"_diag_xray", "Конфиг Xray", func(ctx context.Context, _ Snapshot) (bool, string) {
			if s.Runner == nil {
				return false, "Проверка Xray не настроена."
			}
			r, e := s.Runner.Run(ctx, Command{Kind: XrayValidate})
			if e != nil || r.ExitCode != 0 {
				return false, "Конфиг не прошёл проверку."
			}
			return true, "Конфигурация Xray валидна"
		}},
		{"_diag_nft", "Firewall-таблица", func(ctx context.Context, _ Snapshot) (bool, string) {
			if s.Runner == nil {
				return false, "Проверка firewall не настроена."
			}
			r, e := s.Runner.Run(ctx, Command{Kind: FirewallTable})
			if e != nil || r.ExitCode != 0 {
				return false, "Таблица inet onyx_panel отсутствует или недоступна."
			}
			return true, fmt.Sprintf("Таблица на месте, счётчиков трафика: %d", len(counters.FindAllStringIndex(r.Stdout, -1)))
		}},
		{"_diag_ports", "Порты слушаются", func(_ context.Context, v Snapshot) (bool, string) {
			p := v.HysteriaPort
			if p == 0 {
				p = 8443
			}
			missing := []string{}
			if !hasPort(v.TCP, 443) {
				missing = append(missing, "443/tcp")
			}
			if !hasPort(v.TCP, 8090) {
				missing = append(missing, "8090/tcp (панель)")
			}
			if !hasPort(v.UDP, p) {
				missing = append(missing, fmt.Sprintf("%d/udp (Hysteria2)", p))
			}
			if len(missing) > 0 {
				return false, "Не слушаются: " + strings.Join(missing, ", ")
			}
			return true, fmt.Sprintf("443/tcp, %d/udp и локальный порт панели слушаются", p)
		}},
		{"_diag_collectors", "Сборщики метрик", func(_ context.Context, v Snapshot) (bool, string) {
			now := s.now()
			m, t := fresh(now, v.LatestMetrics, 90*time.Second), fresh(now, v.LatestTraffic, 180*time.Second)
			if !m && !t {
				return false, "Метрики и счётчики трафика не обновляются (таймеры onyx-panel-metrics/traffic)."
			}
			if !m {
				return false, "Метрики VPS не обновляются (onyx-panel-metrics.timer)."
			}
			if !t {
				return false, "Счётчики трафика не обновляются (onyx-panel-traffic.timer)."
			}
			return true, "Метрики и счётчики трафика свежие"
		}},
		{"_diag_disk", "Место на диске", func(_ context.Context, v Snapshot) (bool, string) {
			if v.DiskTotal == 0 || v.DiskFree > v.DiskTotal {
				return false, "Данные диска недоступны."
			}
			p := 100 * float64(v.DiskTotal-v.DiskFree) / float64(v.DiskTotal)
			return p < 90 && v.DiskFree >= 2<<30, fmt.Sprintf("Занято %.0f%%, свободно %s", p, humanBytes(v.DiskFree))
		}},
		{"_diag_backup", "Резервная копия", func(_ context.Context, v Snapshot) (bool, string) {
			if v.BackupAt.IsZero() {
				return false, "Автобэкап ещё ни разу не выполнялся."
			}
			age := s.now().Sub(v.BackupAt)
			if age < 0 {
				return false, "Некорректная дата резервной копии."
			}
			if age > 48*time.Hour {
				return false, "Последняя копия старше двух суток."
			}
			return true, "Последняя копия " + age.Round(time.Second).String() + " назад"
		}},
	}
}
func (s CheckService) Run(ctx context.Context, publish func(State)) State {
	checks := s.checks()
	state := State{Started: s.now().Unix(), Phase: "running", Checks: make([]Check, len(checks))}
	for i, c := range checks {
		state.Checks[i] = Check{Key: c.key, Label: c.label, Status: "pending"}
	}
	send := func() {
		if publish != nil {
			publish(cloneState(state))
		}
	}
	send()
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	var snapshot Snapshot
	var snOK bool
	if s.Snapshot != nil {
		sc, stop := context.WithTimeout(ctx, 10*time.Second)
		v, e := s.Snapshot(sc)
		stop()
		if e == nil {
			snapshot = v
			snOK = true
		}
	}
	for i, c := range checks {
		if ctx.Err() != nil {
			state.Phase = "cancelled"
			send()
			return state
		}
		cc, stop := context.WithTimeout(ctx, 55*time.Second)
		ok, detail := false, "Снимок состояния недоступен."
		if i < 6 || snOK {
			ok, detail = c.fn(cc, snapshot)
		}
		stop()
		state.Checks[i].Status = "done"
		state.Checks[i].OK = &ok
		state.Checks[i].Detail = RedactLog(detail)
		send()
	}
	state.Phase = "done"
	send()
	return state
}
func cloneState(s State) State {
	s.Checks = append([]Check(nil), s.Checks...)
	for i := range s.Checks {
		if s.Checks[i].OK != nil {
			value := *s.Checks[i].OK
			s.Checks[i].OK = &value
		}
	}
	return s
}

type Manager struct {
	mu      sync.Mutex
	service CheckService
	state   State
	running bool
}

func NewManager(s CheckService) *Manager { return &Manager{service: s, state: State{Phase: "idle"}} }
func (m *Manager) Start(ctx context.Context) bool {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return false
	}
	m.running = true
	m.state = State{Started: m.service.now().Unix(), Phase: "running"}
	m.mu.Unlock()
	go func() {
		m.service.Run(ctx, func(s State) { m.mu.Lock(); m.state = s; m.mu.Unlock() })
		m.mu.Lock()
		m.running = false
		m.mu.Unlock()
	}()
	return true
}
func (m *Manager) Status() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.state.Started == 0 || m.service.now().Unix()-m.state.Started > 1800 {
		return State{Phase: "idle"}
	}
	return cloneState(m.state)
}
