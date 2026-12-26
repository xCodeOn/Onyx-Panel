package securitypolicy

import (
	"bytes"
	"errors"
	"net/netip"
	"sync"
	"time"
)

const DefaultDefensePort = 8081
const JournalLimit = 200
const BanSeconds = 24 * 3600
const BanThreshold = 3
const WindowSeconds = 300
const MaxTracked = 50000

type DefenseHit struct {
	IP   string `json:"ip"`
	TS   int64  `json:"ts"`
	Port int    `json:"port"`
	Kind string `json:"kind"`
}
type DefenseState struct {
	Enabled bool         `json:"enabled"`
	Port    int          `json:"port"`
	Journal []DefenseHit `json:"journal"`
}

func Signature(b []byte) string {
	for _, p := range []struct{ prefix, kind string }{{"SSH-", "SSH"}, {"GET ", "HTTP"}, {"POST ", "HTTP"}, {"HEAD ", "HTTP"}, {"EHLO", "SMTP"}, {"\x16\x03", "TLS"}, {"CAPABILITY", "IMAP"}, {"USER ", "POP3/FTP"}} {
		if bytes.HasPrefix(b, []byte(p.prefix)) {
			return p.kind
		}
	}
	return "Прочее"
}
func canonicalIP(raw string) (netip.Addr, error) {
	a, e := netip.ParseAddr(raw)
	if e != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
		return netip.Addr{}, errors.New("invalid source IP")
	}
	return a.Unmap(), nil
}

type BanRule struct {
	Set, IP string
	Timeout time.Duration
}

func BanFor(source string) (BanRule, error) {
	a, e := canonicalIP(source)
	if e != nil {
		return BanRule{}, e
	}
	if a.IsLoopback() {
		return BanRule{}, errors.New("loopback cannot be banned")
	}
	set := "ban4"
	if a.Is6() {
		set = "ban6"
	}
	return BanRule{set, a.String(), BanSeconds * time.Second}, nil
}
func NormalizeDefense(s DefenseState) DefenseState {
	if s.Port < 1024 || s.Port > 65535 {
		s.Port = DefaultDefensePort
	}
	j := make([]DefenseHit, 0, JournalLimit)
	for _, v := range s.Journal {
		if v.TS <= 0 || v.Port < 0 || v.Port > 65535 {
			continue
		}
		ip, e := canonicalIP(v.IP)
		if e != nil {
			continue
		}
		v.IP = ip.String()
		v.Kind = trimRunes(v.Kind, 40)
		if v.Kind == "" {
			v.Kind = "Прочее"
		}
		j = append(j, v)
	}
	if len(j) > JournalLimit {
		j = j[len(j)-JournalLimit:]
	}
	s.Journal = j
	return s
}
func NoteHit(s DefenseState, source string, port int, kind string, now time.Time) (DefenseState, DefenseHit, error) {
	ip, e := canonicalIP(source)
	if e != nil || port < 0 || port > 65535 || now.Unix() <= 0 {
		return s, DefenseHit{}, errors.New("invalid defense hit")
	}
	if kind == "" {
		kind = "Прочее"
	}
	v := DefenseHit{ip.String(), now.Unix(), port, trimRunes(kind, 40)}
	s = NormalizeDefense(s)
	j := make([]DefenseHit, 0, JournalLimit+1)
	for _, old := range s.Journal {
		if old.TS >= now.Unix()-3600 && old.TS <= now.Unix() {
			j = append(j, old)
		}
	}
	j = append(j, v)
	if len(j) > JournalLimit {
		j = j[len(j)-JournalLimit:]
	}
	s.Journal = j
	return s, v, nil
}

// DefenseTracker counts only recent hits and bounds both active and banned maps.
// BanFor is advisory: call ConfirmBan only after the external policy operation succeeds.
type DefenseTracker struct {
	mu   sync.Mutex
	hits map[string][]int64
	bans map[string]int64
}

func (d *DefenseTracker) Observe(source string, now time.Time) (BanRule, bool, error) {
	rule, e := BanFor(source)
	if e != nil {
		return rule, false, e
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.hits == nil {
		d.hits = map[string][]int64{}
		d.bans = map[string]int64{}
	}
	ts := now.Unix()
	if ts <= 0 {
		return rule, false, errors.New("invalid timestamp")
	}
	if last := d.bans[rule.IP]; last > 0 && ts < last+BanSeconds {
		return rule, false, nil
	}
	if len(d.hits) >= MaxTracked {
		for ip, h := range d.hits {
			if len(h) == 0 || h[len(h)-1] < ts-WindowSeconds {
				delete(d.hits, ip)
			}
		}
		if len(d.hits) >= MaxTracked {
			if _, ok := d.hits[rule.IP]; !ok {
				return rule, false, nil
			}
		}
	}
	h := d.hits[rule.IP]
	filtered := h[:0]
	for _, t := range h {
		if t >= ts-WindowSeconds && t <= ts {
			filtered = append(filtered, t)
		}
	}
	filtered = append(filtered, ts)
	if len(filtered) > BanThreshold {
		filtered = filtered[len(filtered)-BanThreshold:]
	}
	d.hits[rule.IP] = filtered
	return rule, len(filtered) >= BanThreshold, nil
}
func (d *DefenseTracker) ConfirmBan(rule BanRule, now time.Time) error {
	check, e := BanFor(rule.IP)
	if e != nil || check != rule {
		return errors.New("invalid ban rule")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.bans == nil {
		d.bans = map[string]int64{}
		d.hits = map[string][]int64{}
	}
	ts := now.Unix()
	for ip, t := range d.bans {
		if ts >= t+BanSeconds {
			delete(d.bans, ip)
		}
	}
	if len(d.bans) >= MaxTracked {
		return errors.New("ban tracking capacity reached")
	}
	d.bans[rule.IP] = ts
	delete(d.hits, rule.IP)
	return nil
}
