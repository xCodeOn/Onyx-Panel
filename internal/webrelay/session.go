// SPDX-License-Identifier: MIT
package webrelay

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

var (
	ErrRetry    = errors.New("relay temporarily busy")
	ErrInvalid  = errors.New("invalid relay request")
	ErrNotFound = errors.New("relay session not found")
	ErrConflict = errors.New("relay request conflicts with session state")
	ErrLimit    = errors.New("relay resource limit")
	ErrClosed   = errors.New("relay session closed")
)

const (
	relayOpen       byte = 1
	relayData       byte = 2
	relayClose      byte = 3
	relayWindow     byte = 4
	relayPong       byte = 6
	relayHeader          = 8
	relayCredit          = 4 << 20
	relayChunk           = 64 << 10
	relayPayloadMax      = 1 << 20
	relayItemCost        = 256
	relayMaxFrames       = 4096
	relayMaxID           = 1<<24 - 1
)

// SessionLimits provides process and per-session admission limits. The zero
// value selects conservative defaults. Every validated configuration has
// bounded memory, outstanding sockets, requests and lifetime stream IDs.
type SessionLimits struct {
	MaxSessions, MaxSessionsPerProfile                                           int
	MaxStreams, MaxStreamsPerProfile, MaxStreamsPerSession                       int
	MaxDials, MaxOpenedPerSession, MaxTombstones                                 int
	MaxPendingBytes, MaxPendingItems, MaxBatchBytes, MaxFramePayload             int
	MaxPendingGlobalBytes, MaxPendingGlobalItems                                 int
	NewSessionsPerMinute, NewSessionsBurst, NewStreamsPerMinute, NewStreamsBurst int
	IdleTimeout, DialTimeout, WriteTimeout, PollTimeout                          time.Duration
}

func normalizeSessionLimits(l SessionLimits) (SessionLimits, error) {
	d := SessionLimits{MaxSessions: 128, MaxSessionsPerProfile: 128, MaxStreams: 4096, MaxStreamsPerProfile: 4096, MaxStreamsPerSession: 128, MaxDials: 256, MaxOpenedPerSession: 65536, MaxTombstones: 4096, MaxPendingBytes: 32 << 20, MaxPendingItems: 16384, MaxBatchBytes: 2 << 20, MaxFramePayload: relayPayloadMax, MaxPendingGlobalBytes: 512 << 20, MaxPendingGlobalItems: 262144, NewSessionsPerMinute: 600, NewSessionsBurst: 128, NewStreamsPerMinute: 6000, NewStreamsBurst: 512, IdleTimeout: 2 * time.Minute, DialTimeout: 5 * time.Second, WriteTimeout: 30 * time.Second, PollTimeout: 25 * time.Second}
	fields := []struct {
		p           *int
		def, lo, hi int
	}{
		{&l.MaxSessions, d.MaxSessions, 1, 8192}, {&l.MaxSessionsPerProfile, d.MaxSessionsPerProfile, 1, 8192},
		{&l.MaxStreams, d.MaxStreams, 1, 65536}, {&l.MaxStreamsPerProfile, d.MaxStreamsPerProfile, 1, 65536}, {&l.MaxStreamsPerSession, d.MaxStreamsPerSession, 1, 4096},
		{&l.MaxDials, d.MaxDials, 1, 4096}, {&l.MaxOpenedPerSession, d.MaxOpenedPerSession, 1, 1 << 20}, {&l.MaxTombstones, d.MaxTombstones, 1, 4096},
		{&l.MaxPendingBytes, d.MaxPendingBytes, 1, 128 << 20}, {&l.MaxPendingItems, d.MaxPendingItems, 1, 131072}, {&l.MaxBatchBytes, d.MaxBatchBytes, 12, 2 << 20}, {&l.MaxFramePayload, d.MaxFramePayload, 4, relayPayloadMax},
		{&l.MaxPendingGlobalBytes, d.MaxPendingGlobalBytes, 1, 1 << 30}, {&l.MaxPendingGlobalItems, d.MaxPendingGlobalItems, 1, 1 << 20},
		{&l.NewSessionsPerMinute, d.NewSessionsPerMinute, 1, 100000}, {&l.NewSessionsBurst, d.NewSessionsBurst, 1, 16384}, {&l.NewStreamsPerMinute, d.NewStreamsPerMinute, 1, 1000000}, {&l.NewStreamsBurst, d.NewStreamsBurst, 1, 65536},
	}
	for _, f := range fields {
		if *f.p == 0 {
			*f.p = f.def
		}
		if *f.p < f.lo || *f.p > f.hi {
			return l, ErrInvalid
		}
	}
	if l.MaxBatchBytes < l.MaxFramePayload+relayHeader || l.MaxPendingBytes < l.MaxBatchBytes+((l.MaxStreamsPerSession+2)*2*(relayItemCost+16))+min(relayChunk, l.MaxFramePayload) || l.MaxPendingItems < 2*l.MaxStreamsPerSession+8 || l.MaxPendingGlobalBytes < l.MaxPendingBytes || l.MaxPendingGlobalItems < l.MaxPendingItems {
		return l, ErrInvalid
	}
	l.MaxSessionsPerProfile = min(l.MaxSessions, l.MaxSessionsPerProfile)
	l.MaxStreamsPerProfile = min(l.MaxStreams, l.MaxStreamsPerProfile)
	l.MaxStreamsPerSession = min(l.MaxStreams, l.MaxStreamsPerSession)
	durations := []struct {
		p   *time.Duration
		def time.Duration
	}{{&l.IdleTimeout, d.IdleTimeout}, {&l.DialTimeout, d.DialTimeout}, {&l.WriteTimeout, d.WriteTimeout}, {&l.PollTimeout, d.PollTimeout}}
	for _, f := range durations {
		if *f.p == 0 {
			*f.p = f.def
		}
		if *f.p < time.Millisecond || *f.p > 30*time.Minute {
			return l, ErrInvalid
		}
	}
	if l.PollTimeout >= l.IdleTimeout {
		return l, ErrInvalid
	}
	return l, nil
}

type SessionStats struct {
	ActiveSessions, ActiveStreams, OpenedSessions, BackendRxBytes, BackendTxBytes, RejectedSessions uint64
}

type SessionManager struct {
	wsLanes                                      int
	wsLanesPerProfile                            map[string]int
	mu                                           sync.Mutex
	limits                                       SessionLimits
	sessions                                     map[string]*Session
	profiles, streamsPerProfile, dialsPerProfile map[string]int
	profileLimits                                map[string]ProfileLimits
	sessionRate, streamRate                      relayBucket
	profileSessionRate, profileStreamRate        map[string]*relayBucket
	pendingBytes, pendingItems                   int
	budgetChanged                                chan struct{}
	streams, dialing                             int
	closed                                       bool
	stop                                         chan struct{}
	done                                         chan struct{}
	opened, rx, tx, rejected                     atomic.Uint64
}

func NewSessionManager(l SessionLimits) (*SessionManager, error) {
	l, err := normalizeSessionLimits(l)
	if err != nil {
		return nil, err
	}
	m := &SessionManager{limits: l, wsLanesPerProfile: make(map[string]int), sessions: make(map[string]*Session), profiles: make(map[string]int), streamsPerProfile: make(map[string]int), dialsPerProfile: make(map[string]int), profileLimits: make(map[string]ProfileLimits), profileSessionRate: make(map[string]*relayBucket), profileStreamRate: make(map[string]*relayBucket), budgetChanged: make(chan struct{}), stop: make(chan struct{}), done: make(chan struct{})}
	go m.reap()
	return m, nil
}

func sessionModeValid(mode string) bool {
	return mode == "https" || mode == "https-lanes" || mode == "websocket" || mode == "websocket-lanes"
}
func sessionBackendValid(addr string) bool {
	a, e := netip.ParseAddrPort(addr)
	return e == nil && a.Port() != 0 && a.Addr().Zone() == "" && a.Addr().IsLoopback()
}

// relayBucket is a monotonic token bucket. It is always accessed under
// the manager lock; unsuccessful admission does not consume any bucket.
type relayBucket struct {
	at     time.Time
	tokens float64
}

func (b *relayBucket) refresh(now time.Time, perMinute, burst int) {
	if b.at.IsZero() {
		b.tokens = float64(burst)
	} else if now.After(b.at) {
		b.tokens = min(float64(burst), b.tokens+now.Sub(b.at).Seconds()*float64(perMinute)/60)
	}
	b.at = now
}
func effectiveLimit(global, profile int) int {
	if profile > 0 {
		return min(global, profile)
	}
	return global
}
func (m *SessionManager) admitRate(profile string, session bool, now time.Time) bool {
	g := &m.streamRate
	rates := m.profileStreamRate
	gr, gb := m.limits.NewStreamsPerMinute, m.limits.NewStreamsBurst
	p := m.profileLimits[profile]
	pr, pb := p.NewStreamsPerMinute, p.NewStreamsBurst
	if session {
		g = &m.sessionRate
		rates = m.profileSessionRate
		gr, gb = m.limits.NewSessionsPerMinute, m.limits.NewSessionsBurst
		pr, pb = p.NewSessionsPerMinute, p.NewSessionsBurst
	}
	g.refresh(now, gr, gb)
	if g.tokens < 1 {
		return false
	}
	if pr > 0 || pb > 0 {
		v := rates[profile]
		if v == nil {
			v = &relayBucket{}
			rates[profile] = v
		}
		v.refresh(now, effectiveLimit(gr, pr), effectiveLimit(gb, pb))
		if v.tokens < 1 {
			return false
		}
		v.tokens--
	}
	g.tokens--
	return true
}

// NewConfiguredSessionManager translates the immutable validated catalogue and
// all process/session/profile ceilings to the session admission policy.
func sessionLimitsFromConfig(cfg *Config) (SessionLimits, error) {
	if cfg == nil {
		return SessionLimits{}, ErrInvalid
	}
	g := cfg.Limits
	l := SessionLimits{MaxSessions: g.MaxSessionsGlobal, MaxSessionsPerProfile: g.MaxSessionsGlobal, MaxStreams: g.MaxStreamsGlobal, MaxStreamsPerProfile: g.MaxStreamsGlobal, MaxStreamsPerSession: g.MaxStreamsPerSession, MaxDials: g.MaxBackendDialsInFlight, MaxPendingGlobalBytes: g.MaxPendingGlobal, MaxPendingGlobalItems: g.MaxPendingItemsGlobal, MaxPendingBytes: g.MaxPendingPerSession, MaxPendingItems: g.MaxPendingItemsPerSession, MaxBatchBytes: g.CarrierBatchBytes, MaxFramePayload: g.MaxFramePayload, NewSessionsPerMinute: g.NewSessionsPerMinute, NewSessionsBurst: g.NewSessionsBurst, NewStreamsPerMinute: g.NewStreamsPerMinute, NewStreamsBurst: g.NewStreamsBurst, IdleTimeout: cfg.Timeouts.ReconnectGrace, PollTimeout: cfg.Timeouts.LongPoll, DialTimeout: cfg.Timeouts.BackendDial}
	return normalizeSessionLimits(l)
}

// ValidateSessionConfig permits the command's -check path to reject any
// configuration which cannot admit even one legal relay DATA/control batch.
func ValidateSessionConfig(cfg *Config) error {
	l, e := sessionLimitsFromConfig(cfg)
	if e != nil {
		return e
	}
	for _, p := range cfg.Profiles {
		sl := l
		sl.MaxStreamsPerSession = effectiveLimit(sl.MaxStreamsPerSession, p.Limits.MaxStreamsPerSession)
		sl.MaxPendingBytes = effectiveLimit(sl.MaxPendingBytes, p.Limits.MaxPendingPerSession)
		if _, e = normalizeSessionLimits(sl); e != nil {
			return e
		}
	}
	return nil
}
func NewConfiguredSessionManager(cfg *Config) (*SessionManager, error) {
	if e := ValidateSessionConfig(cfg); e != nil {
		return nil, e
	}
	l, _ := sessionLimitsFromConfig(cfg)
	m, e := NewSessionManager(l)
	if e != nil {
		return nil, e
	}
	m.mu.Lock()
	for _, p := range cfg.Profiles {
		m.profileLimits[p.Name] = p.Limits
	}
	m.mu.Unlock()
	return m, nil
}

func (m *SessionManager) reserveBudget(bytes, items int, data bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return false
	}
	b, i := m.limits.MaxPendingGlobalBytes, m.limits.MaxPendingGlobalItems
	if data {
		reserveItems := min(i/4, 2*m.limits.MaxStreams+2*m.limits.MaxSessions)
		b -= min(b/4, reserveItems*(relayItemCost+16))
		i -= reserveItems
	}
	if bytes < 0 || items < 0 || bytes > b-m.pendingBytes || items > i-m.pendingItems {
		return false
	}
	m.pendingBytes += bytes
	m.pendingItems += items
	return true
}
func (m *SessionManager) releaseBudget(bytes, items int) {
	if bytes == 0 && items == 0 {
		return
	}
	m.mu.Lock()
	m.pendingBytes -= bytes
	m.pendingItems -= items
	close(m.budgetChanged)
	m.budgetChanged = make(chan struct{})
	m.mu.Unlock()
}
func (m *SessionManager) budgetSignal() <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.budgetChanged
}

func (m *SessionManager) Open(ctx context.Context, profileID, backendAddr, mode string) (*Session, error) {
	if e := ctx.Err(); e != nil {
		return nil, e
	}
	if profileID == "" || len(profileID) > 256 || !sessionBackendValid(backendAddr) || !sessionModeValid(mode) {
		return nil, ErrInvalid
	}
	var nonce [32]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return nil, e
	}
	id := base64.RawURLEncoding.EncodeToString(nonce[:])
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, ErrClosed
	}
	if len(m.sessions) >= m.limits.MaxSessions || m.profiles[profileID] >= effectiveLimit(m.limits.MaxSessionsPerProfile, m.profileLimits[profileID].MaxSessions) || !m.admitRate(profileID, true, now) {
		m.rejected.Add(1)
		return nil, ErrLimit
	}
	if _, ok := m.sessions[id]; ok {
		return nil, ErrConflict
	}
	sl := m.limits
	sl.MaxStreamsPerSession = effectiveLimit(sl.MaxStreamsPerSession, m.profileLimits[profileID].MaxStreamsPerSession)
	sl.MaxPendingBytes = effectiveLimit(sl.MaxPendingBytes, m.profileLimits[profileID].MaxPendingPerSession)
	s := &Session{id: id, profile: profileID, backend: backendAddr, mode: mode, m: m, limits: sl, changed: make(chan struct{}), done: make(chan struct{}), lastActivity: now, streams: make(map[uint32]*relayStream), lanes: make(map[uint32]*relayLane), seen: make(map[uint32]struct{})}
	s.lanes[0] = &relayLane{}
	m.sessions[id] = s
	m.profiles[profileID]++
	m.opened.Add(1)
	return s, nil
}

func (m *SessionManager) Lookup(id, profileID string) (*Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.sessions[id]
	if s == nil || s.profile != profileID {
		return nil, ErrNotFound
	}
	return s, nil
}

// A WS lane owns a socket even before its first OPEN. Admission is
// bounded independently of TCP backend work, so half-open lane sockets
// cannot evade process/profile stream ceilings.
func (m *SessionManager) reserveWSLane(profile string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.wsLanes >= m.limits.MaxStreams || m.wsLanesPerProfile[profile] >= effectiveLimit(m.limits.MaxStreamsPerProfile, m.profileLimits[profile].MaxStreams) {
		return false
	}
	m.wsLanes++
	m.wsLanesPerProfile[profile]++
	return true
}
func (m *SessionManager) releaseWSLane(profile string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.wsLanes--
	m.wsLanesPerProfile[profile]--
	if m.wsLanesPerProfile[profile] == 0 {
		delete(m.wsLanesPerProfile, profile)
	}
}
func (m *SessionManager) reserveStream(profile string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.streams >= m.limits.MaxStreams || m.streamsPerProfile[profile] >= effectiveLimit(m.limits.MaxStreamsPerProfile, m.profileLimits[profile].MaxStreams) || m.dialing >= m.limits.MaxDials || m.dialsPerProfile[profile] >= effectiveLimit(m.limits.MaxDials, m.profileLimits[profile].MaxBackendDialsInFlight) || !m.admitRate(profile, false, time.Now()) {
		return false
	}
	m.streams++
	m.dialing++
	m.dialsPerProfile[profile]++
	m.streamsPerProfile[profile]++
	return true
}
func (m *SessionManager) releaseDial(profile string) {
	m.mu.Lock()
	m.dialing--
	m.dialsPerProfile[profile]--
	if m.dialsPerProfile[profile] == 0 {
		delete(m.dialsPerProfile, profile)
	}
	m.mu.Unlock()
}
func (m *SessionManager) releaseStream(profile string) {
	m.mu.Lock()
	m.streams--
	m.streamsPerProfile[profile]--
	if m.streamsPerProfile[profile] == 0 {
		delete(m.streamsPerProfile, profile)
	}
	m.mu.Unlock()
}
func (m *SessionManager) remove(s *Session) {
	m.mu.Lock()
	if m.sessions[s.id] == s {
		delete(m.sessions, s.id)
		m.profiles[s.profile]--
		if m.profiles[s.profile] == 0 {
			delete(m.profiles, s.profile)
		}
	}
	m.mu.Unlock()
}
func (m *SessionManager) Snapshot() SessionStats {
	m.mu.Lock()
	defer m.mu.Unlock()
	return SessionStats{ActiveSessions: uint64(len(m.sessions)), ActiveStreams: uint64(m.streams), OpenedSessions: m.opened.Load(), BackendRxBytes: m.rx.Load(), BackendTxBytes: m.tx.Load(), RejectedSessions: m.rejected.Load()}
}
func (m *SessionManager) reap() {
	defer close(m.done)
	interval := m.limits.IdleTimeout / 4
	if interval < time.Millisecond {
		interval = time.Millisecond
	}
	if interval > 10*time.Second {
		interval = 10 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-m.stop:
			return
		case now := <-t.C:
			m.mu.Lock()
			ss := make([]*Session, 0, len(m.sessions))
			for _, s := range m.sessions {
				ss = append(ss, s)
			}
			m.mu.Unlock()
			for _, s := range ss {
				s.mu.Lock()
				if !s.closed && now.Sub(s.lastActivity) >= m.limits.IdleTimeout {
					s.closeLocked()
				}
				s.mu.Unlock()
			}
		}
	}
}
func (m *SessionManager) Close() error {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.stop)
	}
	ss := make([]*Session, 0, len(m.sessions))
	for _, s := range m.sessions {
		ss = append(ss, s)
	}
	m.mu.Unlock()
	for _, s := range ss {
		_ = s.Close()
	}
	<-m.done
	return nil
}

type relayFrame struct {
	kind byte
	id   uint32
	data []byte
}

func decodeRelayFrames(body []byte, limit, maxPayload int) ([]relayFrame, error) {
	if len(body) == 0 || len(body) > limit {
		return nil, ErrInvalid
	}
	frames := make([]relayFrame, 0, 8)
	for len(body) > 0 {
		if len(frames) >= relayMaxFrames || len(body) < relayHeader {
			return nil, ErrInvalid
		}
		kind := body[0]
		id := uint32(body[1])<<16 | uint32(body[2])<<8 | uint32(body[3])
		n := uint64(binary.BigEndian.Uint32(body[4:8]))
		if n > uint64(maxPayload) || n > uint64(len(body)-relayHeader) {
			return nil, ErrInvalid
		}
		p := body[relayHeader : relayHeader+int(n)]
		switch kind {
		case relayOpen, relayClose:
			if id == 0 || len(p) != 0 {
				return nil, ErrInvalid
			}
		case relayData:
			if id == 0 || len(p) == 0 {
				return nil, ErrInvalid
			}
		case relayWindow:
			if id == 0 || len(p) != 4 || binary.BigEndian.Uint32(p) == 0 {
				return nil, ErrInvalid
			}
		case relayPong:
			if id != 0 {
				return nil, ErrInvalid
			}
		default:
			return nil, ErrInvalid
		}
		frames = append(frames, relayFrame{kind, id, p})
		body = body[relayHeader+int(n):]
	}
	return frames, nil
}
func encodedRelayFrame(kind byte, id uint32, data []byte) []byte {
	b := make([]byte, relayHeader+len(data))
	b[0] = kind
	b[1] = byte(id >> 16)
	b[2] = byte(id >> 8)
	b[3] = byte(id)
	binary.BigEndian.PutUint32(b[4:8], uint32(len(data)))
	copy(b[8:], data)
	return b
}

type relayQueuedFrame struct {
	kind byte
	id   uint32
	body []byte
	cost int
}
type relayWrite struct {
	body []byte
	cost int
}
type relayLane struct {
	attachmentCharged               bool
	lastSeq                         uint64
	lastHash                        [32]byte
	lastLength                      int
	cursor                          uint64
	replay                          []byte
	replayCost, replayItems         int
	wsInFlightCost, wsInFlightItems int
	pending                         []*relayQueuedFrame
	poll                            uint64
	attached                        bool
	opened                          bool
	closed                          bool
}
type relayStream struct {
	id                                  uint32
	conn                                net.Conn
	cancel                              context.CancelFunc
	closed                              bool
	recvCredit, sendCredit, outstanding int
	writes                              []relayWrite
	window                              *relayQueuedFrame
	readReservation, activeWriteCost    int
}

type Session struct {
	mu                                   sync.Mutex
	id, profile, backend, mode           string
	m                                    *SessionManager
	limits                               SessionLimits
	changed, done                        chan struct{}
	lastActivity                         time.Time
	closed                               bool
	streams                              map[uint32]*relayStream
	lanes                                map[uint32]*relayLane
	seen                                 map[uint32]struct{}
	tombstones                           []uint32
	pendingBytes, pendingItems           int
	batchReserveBytes, batchReserveItems int
}

func (s *Session) ID() string   { return s.id }
func (s *Session) Mode() string { return s.mode }

// Done is closed after the session is removed from manager admission and
// accounting, its streams canceled and pending reservations released.
func (s *Session) Done() <-chan struct{} { return s.done }
func (s *Session) signal()               { close(s.changed); s.changed = make(chan struct{}) }
func (s *Session) touch()                { s.lastActivity = time.Now() }
func (s *Session) lanesMode() bool       { return s.mode == "https-lanes" || s.mode == "websocket-lanes" }
func (s *Session) laneID(id uint32) uint32 {
	if s.lanesMode() {
		return id
	}
	return 0
}
func (s *Session) lane(id uint32) *relayLane {
	l := s.lanes[id]
	if l == nil {
		l = &relayLane{}
		s.lanes[id] = l
	}
	return l
}
func (s *Session) charge(bytes, items int) bool {
	if bytes <= s.batchReserveBytes && items <= s.batchReserveItems {
		s.batchReserveBytes -= bytes
		s.batchReserveItems -= items
		return true
	}
	if !s.m.reserveBudget(bytes, items, false) {
		return false
	}
	s.pendingBytes += bytes
	s.pendingItems += items
	return true
}
func (s *Session) release(bytes, items int) {
	s.pendingBytes -= bytes
	s.pendingItems -= items
	s.m.releaseBudget(bytes, items)
}
func (s *Session) reserveBatch(bytes, items int) bool {
	if bytes == 0 && items == 0 {
		return true
	}
	if !s.m.reserveBudget(bytes, items, true) {
		return false
	}
	s.pendingBytes += bytes
	s.pendingItems += items
	s.batchReserveBytes = bytes
	s.batchReserveItems = items
	return true
}
func (s *Session) finishBatch() {
	s.release(s.batchReserveBytes, s.batchReserveItems)
	s.batchReserveBytes = 0
	s.batchReserveItems = 0
}
func (s *Session) canData(bytes, items int, downRead bool) bool {
	l := s.limits
	// Leave one batch plus conservative space for WINDOW/CLOSE controls and
	// a read reservation per stream. Item bounds independently cap tiny writes.
	ctrl := (l.MaxStreamsPerSession + 2) * 2
	reserve := 0
	if downRead {
		reserve = l.MaxBatchBytes
	}
	return bytes >= 0 && items >= 0 && s.pendingBytes+bytes <= l.MaxPendingBytes-reserve-ctrl*(relayItemCost+16) && s.pendingItems+items <= l.MaxPendingItems-ctrl
}

// Keep independent lane queues bounded even while a peer polls only its
// interactive lane and does not drain a bulk lane.
func (s *Session) laneBudget(id uint32) (int, int) {
	if !s.lanesMode() {
		return 0, 0
	}
	b, i := 0, 0
	if l := s.lanes[id]; l != nil {
		b = l.replayCost + l.wsInFlightCost
		i = l.replayItems + l.wsInFlightItems
		for _, q := range l.pending {
			b += q.cost
			i++
		}
	}
	if st := s.streams[id]; st != nil {
		for _, w := range st.writes {
			b += w.cost
			i++
		}
		if st.activeWriteCost > 0 {
			b += st.activeWriteCost
			i++
		}
		if st.readReservation > 0 {
			b += st.readReservation
			i++
		}
	}
	return b, i
}
func (s *Session) canLaneData(id uint32, b, i int) bool {
	if !s.lanesMode() {
		return true
	}
	oldB, oldI := s.laneBudget(id)
	return b <= 8<<20-oldB && i <= 1024-oldI
}
func (s *Session) enqueue(kind byte, id uint32, data []byte) {
	lane := s.lane(s.laneID(id))
	body := encodedRelayFrame(kind, id, data)
	q := &relayQueuedFrame{kind: kind, id: id, body: body, cost: len(body) + relayItemCost}
	// The budget for controls is reserved separately. Refuse an irrecoverably
	// saturated session rather than allocate without bound.
	if (q.cost > s.batchReserveBytes || s.batchReserveItems < 1) && (s.pendingBytes+q.cost > s.limits.MaxPendingBytes || s.pendingItems+1 > s.limits.MaxPendingItems) {
		s.closeLocked()
		return
	}
	if !s.charge(q.cost, 1) {
		s.closeLocked()
		return
	}
	lane.pending = append(lane.pending, q)
	if kind == relayWindow {
		if st := s.streams[id]; st != nil {
			st.window = q
		}
	}
	s.signal()
}
func (s *Session) enqueueWindow(st *relayStream, n int) {
	if st.closed || n <= 0 {
		return
	}
	if st.window != nil {
		v := binary.BigEndian.Uint32(st.window.body[8:])
		if uint64(v)+uint64(n) <= math.MaxUint32 {
			binary.BigEndian.PutUint32(st.window.body[8:], v+uint32(n))
			s.signal()
			return
		}
	}
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(n))
	s.enqueue(relayWindow, st.id, b[:])
}
func (s *Session) removePendingID(id uint32) {
	l := s.lanes[s.laneID(id)]
	if l == nil {
		return
	}
	out := l.pending[:0]
	for _, q := range l.pending {
		if q.id == id {
			s.release(q.cost, 1)
		} else {
			out = append(out, q)
		}
	}
	for i := len(out); i < len(l.pending); i++ {
		l.pending[i] = nil
	}
	l.pending = out
}
func (s *Session) rememberTombstone(id uint32) {
	s.tombstones = append(s.tombstones, id)
	if len(s.tombstones) <= s.limits.MaxTombstones {
		return
	}
	old := s.tombstones[0]
	s.tombstones = s.tombstones[1:]
	if s.lanesMode() {
		if l := s.lanes[old]; l != nil && !l.attached {
			for _, q := range l.pending {
				s.release(q.cost, 1)
			}
			s.release(l.replayCost+l.wsInFlightCost, l.replayItems+l.wsInFlightItems)
			delete(s.lanes, old)
		}
	}
}
func (s *Session) closeStream(st *relayStream, notify bool) {
	if st.closed {
		return
	}
	st.closed = true
	if st.cancel != nil {
		st.cancel()
	}
	if st.conn != nil {
		_ = st.conn.Close()
	}
	for _, w := range st.writes {
		s.release(w.cost, 1)
	}
	st.writes = nil
	if st.readReservation > 0 {
		s.release(st.readReservation, 1)
		st.readReservation = 0
	}
	s.removePendingID(st.id)
	st.window = nil
	delete(s.streams, st.id)
	s.m.releaseStream(s.profile)
	if s.lanesMode() {
		s.lane(st.id).closed = true
	}
	if notify && !s.closed {
		s.enqueue(relayClose, st.id, nil)
	}
	s.rememberTombstone(st.id)
	s.signal()
}
func (s *Session) refuseStream(id uint32) {
	if s.lanesMode() {
		s.lane(id).closed = true
	}
	s.enqueue(relayClose, id, nil)
	s.rememberTombstone(id)
}
func (s *Session) closeLocked() {
	if s.closed {
		return
	}
	s.closed = true
	for _, l := range s.lanes {
		if l.attachmentCharged {
			l.attachmentCharged = false
			s.m.releaseWSLane(s.profile)
		}
	}
	for _, st := range s.streams {
		s.closeStream(st, false)
	}
	s.lanes = nil
	s.seen = nil
	s.tombstones = nil
	s.release(s.pendingBytes, s.pendingItems)
	s.batchReserveBytes = 0
	s.batchReserveItems = 0
	s.signal()
	s.m.remove(s)
	close(s.done)
}
func (s *Session) Close() error { s.mu.Lock(); defer s.mu.Unlock(); s.closeLocked(); return nil }

func (s *Session) newStream(id uint32) {
	s.seen[id] = struct{}{}
	if len(s.streams) >= s.limits.MaxStreamsPerSession || !s.m.reserveStream(s.profile) {
		s.refuseStream(id)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	st := &relayStream{id: id, cancel: cancel, recvCredit: relayCredit, sendCredit: relayCredit}
	s.streams[id] = st
	go s.connect(ctx, st)
}
func (s *Session) connect(ctx context.Context, st *relayStream) {
	d := net.Dialer{Timeout: s.limits.DialTimeout, KeepAlive: 30 * time.Second}
	c, e := d.DialContext(ctx, "tcp", s.backend)
	s.m.releaseDial(s.profile)
	s.mu.Lock()
	if st.closed || s.closed {
		if c != nil {
			_ = c.Close()
		}
		s.mu.Unlock()
		return
	}
	if e != nil {
		s.closeStream(st, true)
		s.mu.Unlock()
		return
	}
	st.conn = c
	s.signal()
	s.mu.Unlock()
	go s.readLoop(st, c)
	s.writeLoop(st, c)
}

func (s *Session) writeLoop(st *relayStream, c net.Conn) {
	for {
		s.mu.Lock()
		if s.closed || st.closed {
			s.mu.Unlock()
			return
		}
		if len(st.writes) == 0 {
			ch := s.changed
			s.mu.Unlock()
			<-ch
			continue
		}
		w := st.writes[0]
		st.writes[0] = relayWrite{}
		st.writes = st.writes[1:]
		st.activeWriteCost = w.cost
		s.mu.Unlock()
		// Active write remains charged until completion; on closeLocked the
		// session budget is reset, so no release is performed after closure.
		_ = c.SetWriteDeadline(time.Now().Add(s.limits.WriteTimeout))
		n, e := c.Write(w.body)
		if n > 0 {
			s.m.tx.Add(uint64(n))
		}
		if e == nil && n != len(w.body) {
			e = io.ErrShortWrite
		}
		s.mu.Lock()
		st.activeWriteCost = 0
		if !s.closed {
			s.release(w.cost, 1)
		}
		if s.closed || st.closed {
			s.signal()
			s.mu.Unlock()
			return
		}
		if e != nil {
			s.closeStream(st, true)
			s.mu.Unlock()
			return
		}
		st.recvCredit += n
		s.enqueueWindow(st, n)
		s.signal()
		s.mu.Unlock()
	}
}
func (s *Session) readLoop(st *relayStream, c net.Conn) {
	for {
		s.mu.Lock()
		if s.closed || st.closed {
			s.mu.Unlock()
			return
		}
		n := min(relayChunk, s.limits.MaxFramePayload, st.sendCredit)
		base := relayHeader + relayItemCost
		// Choose a bounded backend read size given credit and current queue room.
		l := s.limits
		ctrl := (l.MaxStreamsPerSession + 2) * 2
		n = min(n, l.MaxPendingBytes-l.MaxBatchBytes-ctrl*(relayItemCost+16)-s.pendingBytes-base)
		if s.lanesMode() {
			b, _ := s.laneBudget(st.id)
			n = min(n, (8<<20)-b-base)
		}
		if n <= 0 || !s.canData(n+base, 1, true) || !s.canLaneData(st.id, n+base, 1) {
			ch := s.changed
			s.mu.Unlock()
			<-ch
			continue
		}
		globalCh := s.m.budgetSignal()
		if !s.m.reserveBudget(n+base, 1, true) {
			ch := s.changed
			s.mu.Unlock()
			select {
			case <-ch:
			case <-globalCh:
			}
			continue
		}
		st.readReservation = n + base
		st.sendCredit -= n
		s.pendingBytes += st.readReservation
		s.pendingItems++
		s.mu.Unlock()
		b := make([]byte, n)
		got, e := c.Read(b)
		if got > 0 {
			s.m.rx.Add(uint64(got))
		}
		s.mu.Lock()
		if s.closed || st.closed {
			s.mu.Unlock()
			return
		}
		reserved := st.readReservation
		st.readReservation = 0
		st.sendCredit += n - got
		if got > 0 {
			s.batchReserveBytes = reserved
			s.batchReserveItems = 1
			s.enqueue(relayData, st.id, b[:got])
			s.finishBatch()
		} else {
			s.release(reserved, 1)
		}
		if e != nil || got == 0 {
			s.closeStream(st, true)
			s.mu.Unlock()
			return
		}
		s.signal()
		s.mu.Unlock()
	}
}

type relaySim struct {
	open              bool
	recv, outstanding int
}

// Validate every frame before applying any. A well-formed batch that cannot
// be admitted changes neither stream state nor sequence/cursor state.
func (s *Session) validateBatch(lane uint32, frames []relayFrame, newLane bool) (int, int, error) {
	sim := make(map[uint32]relaySim)
	newIDs := 0
	bytes, items := 0, 0
	if newLane && lane != 0 && (len(frames) == 0 || frames[0].kind != relayOpen) {
		return 0, 0, ErrInvalid
	}
	for _, f := range frames {
		if s.lanesMode() {
			if f.id != lane || (lane == 0 && f.kind != relayPong) {
				return 0, 0, ErrInvalid
			}
		} else if lane != 0 {
			return 0, 0, ErrInvalid
		}
		if f.kind == relayPong {
			return 0, 0, ErrInvalid
		} // v1 does not emit shared PINGs.
		v, ok := sim[f.id]
		if !ok {
			if st := s.streams[f.id]; st != nil {
				v = relaySim{true, st.recvCredit, st.outstanding}
			} else {
				_, ok = s.seen[f.id]
				if !ok && f.kind != relayOpen {
					return 0, 0, ErrInvalid
				}
			}
		}
		switch f.kind {
		case relayOpen:
			if _, seen := s.seen[f.id]; seen || ok {
				return 0, 0, ErrConflict
			}
			newIDs++
			v = relaySim{true, relayCredit, 0}
			// Reserve a CLOSE frame in case this OPEN cannot be admitted/dialed.
			bytes += relayHeader + relayItemCost
			items++
		case relayData:
			if v.open {
				if len(f.data) > v.recv {
					return 0, 0, ErrInvalid
				}
				v.recv -= len(f.data)
				bytes += len(f.data) + relayHeader + relayItemCost
				items++
			}
		case relayWindow:
			if v.open {
				n := uint64(binary.BigEndian.Uint32(f.data))
				if n > uint64(v.outstanding) {
					return 0, 0, ErrInvalid
				}
				v.outstanding -= int(n)
			}
		case relayClose:
			v.open = false
		}
		sim[f.id] = v
	}
	if len(s.seen)+newIDs > s.limits.MaxOpenedPerSession {
		return 0, 0, ErrLimit
	}
	if items != 0 && (!s.canData(bytes, items, false) || !s.canLaneData(lane, bytes, items)) {
		return 0, 0, ErrRetry
	}
	return bytes, items, nil
}
func (s *Session) applyFrames(frames []relayFrame) {
	for _, f := range frames {
		if s.closed {
			return
		}
		switch f.kind {
		case relayOpen:
			s.newStream(f.id)
			if s.lanesMode() && !s.closed {
				s.lane(f.id).opened = true
			}
		case relayData:
			if st := s.streams[f.id]; st != nil {
				b := append([]byte(nil), f.data...)
				cost := len(b) + relayHeader + relayItemCost
				if !s.charge(cost, 1) {
					s.closeLocked()
					return
				}
				st.recvCredit -= len(b)
				st.writes = append(st.writes, relayWrite{body: b, cost: cost})
			}
		case relayWindow:
			if st := s.streams[f.id]; st != nil {
				delta := int(binary.BigEndian.Uint32(f.data))
				st.sendCredit += delta
				st.outstanding -= delta
			}
		case relayClose:
			if st := s.streams[f.id]; st != nil {
				s.closeStream(st, true)
			}
		}
	}
	s.signal()
}

// Up atomically consumes the next sequence or acknowledges a byte-identical
// retry of the previous sequence. No data are duplicated on a retry.
func (s *Session) Up(ctx context.Context, lane uint32, seq uint64, body []byte) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if seq == 0 || lane > relayMaxID {
		return ErrInvalid
	}
	if s.mode != "https" && s.mode != "https-lanes" {
		return ErrInvalid
	}
	if !s.lanesMode() && lane != 0 {
		return ErrInvalid
	}
	frames, e := decodeRelayFrames(body, s.limits.MaxBatchBytes, s.limits.MaxFramePayload)
	if e != nil {
		return e
	}
	digest := sha256.Sum256(body)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	l := s.lanes[lane]
	if l == nil && lane != 0 {
		if _, seen := s.seen[lane]; seen {
			for _, f := range frames {
				if f.id != lane || f.kind == relayOpen {
					return ErrInvalid
				}
			}
			s.touch()
			return nil
		}
	}
	if l != nil && seq == l.lastSeq {
		if digest != l.lastHash || len(body) != l.lastLength {
			return ErrConflict
		}
		s.touch()
		return nil
	}
	if (l == nil && seq != 1) || (l != nil && (l.lastSeq == math.MaxUint64 || seq != l.lastSeq+1)) {
		return ErrConflict
	}
	b, n, e := s.validateBatch(lane, frames, l == nil || (lane != 0 && !l.opened))
	if e != nil {
		return e
	}
	if !s.reserveBatch(b, n) {
		return ErrRetry
	}
	l = s.lane(lane)
	s.applyFrames(frames)
	s.finishBatch()
	if s.closed {
		return ErrClosed
	}
	l.lastSeq = seq
	l.lastHash = digest
	l.lastLength = len(body)
	s.touch()
	return nil
}

func (s *Session) takePending(l *relayLane) (body []byte, cost, items int) {
	count, size := 0, 0
	for _, q := range l.pending {
		if count >= relayMaxFrames || size+len(q.body) > s.limits.MaxBatchBytes {
			break
		}
		count++
		size += len(q.body)
		cost += q.cost
	}
	if count == 0 {
		return nil, 0, 0
	}
	body = make([]byte, 0, size)
	for i := 0; i < count; i++ {
		q := l.pending[i]
		body = append(body, q.body...)
		if st := s.streams[q.id]; st != nil {
			if st.window == q {
				st.window = nil
			}
			if q.kind == relayData {
				st.outstanding += len(q.body) - relayHeader
			}
		}
		l.pending[i] = nil
	}
	l.pending = l.pending[count:]
	return body, cost, count
}

// Down serializes replay state per lane, with newest-poll-wins semantics.
// A cursor acknowledges the previous returned batch; an earlier cursor
// replays that exact byte sequence. Superseded polls return an empty body.
func (s *Session) Down(ctx context.Context, lane uint32, cursor uint64) (body []byte, next uint64, laneClosed bool, err error) {
	return s.downWithLease(ctx, lane, cursor, nil)
}

// The transport can reserve a bounded response-copy lease immediately before
// allocation, under the lane's mutex, without reserving any memory while a
// poll is merely parked. A busy response writer yields an unchanged empty
// cursor, leaving replay and queued frames intact. The caller releases its
// lease once the network write completes (including failure/cancellation).
// The reservation callback must never acquire a lock that can call Session.
func (s *Session) downWithLease(ctx context.Context, lane uint32, cursor uint64, reserve func(int) bool) (body []byte, next uint64, laneClosed bool, err error) {
	if lane > relayMaxID || (s.mode != "https" && s.mode != "https-lanes") || (!s.lanesMode() && lane != 0) {
		return nil, cursor, false, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return nil, cursor, false, e
	}
	timer := time.NewTimer(s.limits.PollTimeout)
	defer timer.Stop()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, cursor, true, ErrClosed
	}
	l := s.lanes[lane]
	if l == nil {
		_, seen := s.seen[lane]
		s.mu.Unlock()
		if seen {
			return nil, cursor, true, nil
		}
		return nil, cursor, false, ErrNotFound
	}
	if l.replay != nil && l.cursor > 0 && cursor == l.cursor-1 {
		s.touch()
		if reserve != nil && !reserve(len(l.replay)) {
			s.mu.Unlock()
			return nil, cursor, false, nil
		}
		b := append([]byte(nil), l.replay...)
		n := l.cursor
		s.mu.Unlock()
		return b, n, false, nil
	}
	if cursor != l.cursor {
		s.mu.Unlock()
		return nil, cursor, false, ErrConflict
	}
	if l.replay != nil {
		s.release(l.replayCost, l.replayItems)
		l.replay = nil
		l.replayCost = 0
		l.replayItems = 0
	}
	l.poll++
	poll := l.poll
	s.touch()
	s.signal()
	for {
		if s.closed {
			s.mu.Unlock()
			return nil, cursor, true, ErrClosed
		}
		if l.poll != poll {
			s.mu.Unlock()
			return nil, cursor, false, nil
		}
		if s.lanes[lane] != l {
			s.mu.Unlock()
			return nil, cursor, true, nil
		}
		if cursor != l.cursor {
			s.mu.Unlock()
			return nil, cursor, false, nil
		}
		if len(l.pending) > 0 {
			if l.cursor == math.MaxUint64 {
				s.mu.Unlock()
				return nil, cursor, false, ErrLimit
			}
			if reserve != nil {
				count, size := 0, 0
				for _, q := range l.pending {
					if count >= relayMaxFrames || size+len(q.body) > s.limits.MaxBatchBytes {
						break
					}
					count++
					size += len(q.body)
				}
				if size > 0 && !reserve(size) {
					s.mu.Unlock()
					return nil, cursor, false, nil
				}
			}
			b, c, n := s.takePending(l)
			if len(b) == 0 {
				s.mu.Unlock()
				return nil, cursor, false, ErrLimit
			}
			l.replay = b
			l.replayCost = c
			l.replayItems = n
			l.cursor++
			s.touch()
			s.signal()
			out := append([]byte(nil), b...)
			next = l.cursor
			s.mu.Unlock()
			return out, next, false, nil
		}
		if l.closed {
			s.mu.Unlock()
			return nil, cursor, true, nil
		}
		ch := s.changed
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, cursor, false, ctx.Err()
		case <-timer.C:
			return nil, cursor, false, nil
		case <-ch:
		}
		s.mu.Lock()
	}
}

func (s *Session) AttachWS(lane uint32) error {
	if lane > relayMaxID || (s.mode != "websocket" && s.mode != "websocket-lanes") || (s.lanesMode() && lane == 0) || (!s.lanesMode() && lane != 0) {
		return ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if _, seen := s.seen[lane]; lane != 0 && seen {
		return ErrConflict
	}
	l := s.lanes[lane]
	if l != nil && (l.attached || l.closed) {
		return ErrConflict
	}
	if s.lanesMode() {
		attached := 0
		for id, v := range s.lanes {
			if id != 0 && v.attached {
				attached++
			}
		}
		if attached >= s.limits.MaxStreamsPerSession || !s.m.reserveWSLane(s.profile) {
			return ErrLimit
		}
	}
	l = s.lane(lane)
	l.attachmentCharged = s.lanesMode()
	l.attached = true
	s.touch()
	s.signal()
	return nil
}
func (s *Session) DetachWS(lane uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	l := s.lanes[lane]
	if l == nil || !l.attached {
		return
	}
	l.attached = false
	if l.attachmentCharged {
		l.attachmentCharged = false
		s.m.releaseWSLane(s.profile)
	}
	if !s.lanesMode() {
		s.closeLocked()
		return
	}
	if st := s.streams[lane]; st != nil {
		s.closeStream(st, false)
	} else if !l.closed {
		if len(s.seen) >= s.limits.MaxOpenedPerSession {
			s.closeLocked()
			return
		}
		s.seen[lane] = struct{}{}
		l.closed = true
		s.rememberTombstone(lane)
	}
	if s.lanes[lane] == l {
		s.release(l.wsInFlightCost, l.wsInFlightItems)
		l.wsInFlightCost = 0
		l.wsInFlightItems = 0
		for _, q := range l.pending {
			s.release(q.cost, 1)
		}
		l.pending = nil
		retained := false
		for _, id := range s.tombstones {
			if id == lane {
				retained = true
				break
			}
		}
		if !retained {
			delete(s.lanes, lane)
		}
	}
	s.signal()
}
func (s *Session) WSUp(ctx context.Context, lane uint32, body []byte) error {
	if s.mode != "websocket" && s.mode != "websocket-lanes" {
		return ErrInvalid
	}
	frames, e := decodeRelayFrames(body, s.limits.MaxBatchBytes, s.limits.MaxFramePayload)
	if e != nil {
		return e
	}
	timer := time.NewTimer(s.limits.WriteTimeout)
	defer timer.Stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if e = ctx.Err(); e != nil {
			return e
		}
		if s.closed {
			return ErrClosed
		}
		l := s.lanes[lane]
		if l == nil || !l.attached {
			return ErrInvalid
		}
		b, n, vErr := s.validateBatch(lane, frames, !l.opened && lane != 0)
		e = vErr
		globalCh := s.m.budgetSignal()
		if e == nil && !s.reserveBatch(b, n) {
			e = ErrRetry
		}
		if e == nil {
			s.applyFrames(frames)
			s.finishBatch()
			if s.closed {
				return ErrClosed
			}
			l.opened = true
			s.touch()
			return nil
		}
		if !errors.Is(e, ErrRetry) {
			return e
		}
		ch := s.changed
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			s.mu.Lock()
			return ctx.Err()
		case <-timer.C:
			s.mu.Lock()
			return ErrRetry
		case <-ch:
		case <-globalCh:
		}
		s.mu.Lock()
	}
}
func (s *Session) WSDown(ctx context.Context, lane uint32) (body []byte, laneClosed bool, err error) {
	if s.mode != "websocket" && s.mode != "websocket-lanes" {
		return nil, false, ErrInvalid
	}
	timer := time.NewTimer(s.limits.PollTimeout)
	defer timer.Stop()
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if e := ctx.Err(); e != nil {
			return nil, false, e
		}
		if s.closed {
			return nil, true, ErrClosed
		}
		l := s.lanes[lane]
		if l == nil || !l.attached {
			return nil, true, ErrClosed
		}
		if l.wsInFlightItems > 0 {
			return nil, false, ErrConflict
		}
		if len(l.pending) > 0 {
			b, c, n := s.takePending(l)
			if len(b) == 0 {
				return nil, false, ErrLimit
			}
			l.wsInFlightCost = c
			l.wsInFlightItems = n
			s.touch()
			s.signal()
			return b, false, nil
		}
		if l.closed {
			return nil, true, nil
		}
		ch := s.changed
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			s.mu.Lock()
			return nil, false, ctx.Err()
		case <-timer.C:
			s.mu.Lock()
			return nil, false, nil
		case <-ch:
		}
		s.mu.Lock()
	}
}

// WSDelivered releases the one in-flight batch only after a transport has
// successfully written it. The transport must detach on write failure.
func (s *Session) WSDelivered(lane uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	if l := s.lanes[lane]; l != nil {
		b, i := l.wsInFlightCost, l.wsInFlightItems
		l.wsInFlightCost = 0
		l.wsInFlightItems = 0
		s.release(b, i)
		s.touch()
		s.signal()
	}
}

// WSPeerActivity records a valid inbound control frame from the attached
// authenticated peer. Server pings alone do not prolong session lifetime.
func (s *Session) WSPeerActivity(lane uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		if l := s.lanes[lane]; l != nil && l.attached {
			s.touch()
		}
	}
}
