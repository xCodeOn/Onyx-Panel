// SPDX-License-Identifier: MIT
package webrelay

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func sessionEcho(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	var n atomic.Int32
	var wg sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			n.Add(1)
			wg.Add(1)
			go func() { defer wg.Done(); defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	t.Cleanup(func() { _ = l.Close(); <-done; wg.Wait() })
	return l.Addr().String(), &n
}
func testSession(t *testing.T, mode string, limits SessionLimits) (*SessionManager, *Session, *atomic.Int32) {
	t.Helper()
	addr, n := sessionEcho(t)
	if limits.PollTimeout == 0 {
		limits.PollTimeout = 40 * time.Millisecond
	}
	m, e := NewSessionManager(limits)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = m.Close() })
	s, e := m.Open(context.Background(), "profile", addr, mode)
	if e != nil {
		t.Fatal(e)
	}
	return m, s, n
}
func sessionBatch(fs ...[]byte) []byte         { return bytes.Join(fs, nil) }
func sessF(k byte, id uint32, p []byte) []byte { return encodedRelayFrame(k, id, p) }
func sessCredit(n uint32) []byte               { var b [4]byte; binary.BigEndian.PutUint32(b[:], n); return b[:] }
func relayOutput(t *testing.T, body []byte) []relayFrame {
	t.Helper()
	var out []relayFrame
	for len(body) > 0 {
		if len(body) < 8 {
			t.Fatal("truncated output")
		}
		n := int(binary.BigEndian.Uint32(body[4:8]))
		if n > len(body)-8 {
			t.Fatal("invalid output length")
		}
		id := uint32(body[1])<<16 | uint32(body[2])<<8 | uint32(body[3])
		out = append(out, relayFrame{body[0], id, body[8 : 8+n]})
		body = body[8+n:]
	}
	return out
}
func pollUntil(t *testing.T, s *Session, lane uint32, cursor *uint64, want []byte) (int, []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var got []byte
	credit := 0
	for len(got) < len(want) || credit < len(want) {
		old := *cursor
		b, next, closed, e := s.Down(ctx, lane, old)
		if e != nil || closed {
			t.Fatalf("down closed=%v err=%v", closed, e)
		}
		if len(b) == 0 {
			continue
		}
		if next != old+1 {
			t.Fatalf("cursor %d -> %d", old, next)
		}
		again, n2, c2, e2 := s.Down(ctx, lane, old)
		if e2 != nil || c2 || n2 != next || !bytes.Equal(again, b) {
			t.Fatal("replay not exact")
		}
		*cursor = next
		for _, f := range relayOutput(t, b) {
			if lane != 0 && f.id != lane {
				t.Fatal("cross-lane frame")
			}
			switch f.kind {
			case relayData:
				if len(f.data) > relayChunk {
					t.Fatal("large downstream DATA")
				}
				got = append(got, f.data...)
			case relayWindow:
				credit += int(binary.BigEndian.Uint32(f.data))
			default:
				t.Fatalf("unexpected frame %d", f.kind)
			}
		}
	}
	return credit, got
}
func awaitCond(t *testing.T, f func() bool) {
	t.Helper()
	until := time.Now().Add(2 * time.Second)
	for time.Now().Before(until) {
		if f() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("condition timeout")
}

func TestRelaySessionHTTPReplayAndCredit(t *testing.T) {
	m, s, n := testSession(t, "https", SessionLimits{})
	ctx := context.Background()
	input := bytes.Repeat([]byte("opaque payload\x00"), 9000)
	first := sessionBatch(sessF(relayOpen, 1, nil), sessF(relayData, 1, input))
	if e := s.Up(ctx, 0, 1, first); e != nil {
		t.Fatal(e)
	}
	if e := s.Up(ctx, 0, 1, first); e != nil {
		t.Fatalf("retry: %v", e)
	}
	bad := append([]byte(nil), first...)
	bad[len(bad)-1] ^= 1
	if e := s.Up(ctx, 0, 1, bad); !errors.Is(e, ErrConflict) {
		t.Fatalf("changed retry accepted: %v", e)
	}
	if e := s.Up(ctx, 0, 3, sessF(relayData, 1, []byte("x"))); !errors.Is(e, ErrConflict) {
		t.Fatalf("gap accepted: %v", e)
	}
	var cur uint64
	credit, out := pollUntil(t, s, 0, &cur, input)
	if !bytes.Equal(out, input) || credit != len(input) {
		t.Fatalf("wrong payload/credit %d/%d", len(out), credit)
	}
	if e := s.Up(ctx, 0, 2, sessF(relayWindow, 1, sessCredit(uint32(len(input)+1)))); !errors.Is(e, ErrInvalid) {
		t.Fatalf("over-credit accepted: %v", e)
	}
	if e := s.Up(ctx, 0, 2, sessF(relayWindow, 1, sessCredit(uint32(len(input))))); e != nil {
		t.Fatal(e)
	}
	if e := s.Up(ctx, 0, 3, sessF(relayClose, 1, nil)); e != nil {
		t.Fatal(e)
	}
	if e := s.Up(ctx, 0, 4, sessF(relayData, 1, []byte("late"))); e != nil {
		t.Fatalf("late data refused %v", e)
	}
	if e := s.Up(ctx, 0, 5, sessF(relayOpen, 1, nil)); !errors.Is(e, ErrConflict) {
		t.Fatalf("stream reuse accepted %v", e)
	}
	if n.Load() != 1 || m.Snapshot().BackendTxBytes != uint64(len(input)) || m.Snapshot().BackendRxBytes != uint64(len(input)) {
		t.Fatalf("wrong actual TCP metrics: %+v backend accepts %d", m.Snapshot(), n.Load())
	}
	if v, e := m.Lookup(s.ID(), "other"); v != nil || !errors.Is(e, ErrNotFound) {
		t.Fatal("cross-profile session access")
	}
}

func TestRelayBatchAtomicAndGlobalPendingBudget(t *testing.T) {
	m, s, n := testSession(t, "https", SessionLimits{MaxPendingGlobalBytes: 32 << 20, MaxPendingGlobalItems: 16384})
	ctx := context.Background()
	wrong := sessionBatch(sessF(relayOpen, 7, nil), []byte{1, 2, 3})
	if e := s.Up(ctx, 0, 1, wrong); !errors.Is(e, ErrInvalid) {
		t.Fatal(e)
	}
	if n.Load() != 0 || m.Snapshot().ActiveStreams != 0 {
		t.Fatal("partial OPEN committed")
	}
	// Fill the process budget with a synthetic reservation as if another
	// session were holding a maximum backlog. The attempted request stays
	// uncommitted; releasing budget lets the exact same sequence succeed.
	if !m.reserveBudget(m.limits.MaxPendingGlobalBytes, 0, false) {
		t.Fatal("setup reserve")
	}
	payload := sessionBatch(sessF(relayOpen, 7, nil), sessF(relayData, 7, []byte("r")))
	if e := s.Up(ctx, 0, 1, payload); !errors.Is(e, ErrRetry) {
		t.Fatalf("expected retry: %v", e)
	}
	if n.Load() != 0 || m.Snapshot().ActiveStreams != 0 {
		t.Fatal("retry mutated state")
	}
	m.releaseBudget(m.limits.MaxPendingGlobalBytes, 0)
	if e := s.Up(ctx, 0, 1, payload); e != nil {
		t.Fatal(e)
	}
	var cur uint64
	_, got := pollUntil(t, s, 0, &cur, []byte("r"))
	if string(got) != "r" {
		t.Fatal("replay after retry failed")
	}
	_ = s.Close()
	awaitCond(t, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.pendingBytes == 0 && m.pendingItems == 0 && m.streams == 0 && m.dialing == 0
	})
}

func TestRelayNewestPollWins(t *testing.T) {
	_, s, _ := testSession(t, "https", SessionLimits{PollTimeout: 500 * time.Millisecond})
	type answer struct {
		b      []byte
		c      uint64
		closed bool
		e      error
	}
	first := make(chan answer, 1)
	second := make(chan answer, 1)
	go func() { b, c, v, e := s.Down(context.Background(), 0, 0); first <- answer{b, c, v, e} }()
	awaitCond(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.lanes[0].poll == 1 })
	go func() { b, c, v, e := s.Down(context.Background(), 0, 0); second <- answer{b, c, v, e} }()
	select {
	case a := <-first:
		if len(a.b) != 0 || a.c != 0 || a.closed || a.e != nil {
			t.Fatalf("superseded poll result %+v", a)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("superseded poll blocked")
	}
	select {
	case a := <-second:
		if len(a.b) != 0 || a.c != 0 || a.closed || a.e != nil {
			t.Fatalf("newest timeout %+v", a)
		}
	case <-time.After(time.Second):
		t.Fatal("new poll deadlocked")
	}
}

func TestRelayHTTPSLanesIndependentCloseAndEviction(t *testing.T) {
	m, s, n := testSession(t, "https-lanes", SessionLimits{MaxTombstones: 1})
	ctx := context.Background()
	for _, id := range []uint32{1, 2} {
		b := sessionBatch(sessF(relayOpen, id, nil), sessF(relayData, id, []byte{byte(id)}))
		if e := s.Up(ctx, id, 1, b); e != nil {
			t.Fatal(e)
		}
	}
	if e := s.Up(ctx, 1, 2, sessF(relayData, 2, []byte("wrong"))); !errors.Is(e, ErrInvalid) {
		t.Fatalf("cross-lane data: %v", e)
	}
	var a, b uint64
	_, x := pollUntil(t, s, 1, &a, []byte{1})
	_, y := pollUntil(t, s, 2, &b, []byte{2})
	if !bytes.Equal(x, []byte{1}) || !bytes.Equal(y, []byte{2}) {
		t.Fatal("lane misroute")
	}
	if e := s.Up(ctx, 1, 2, sessF(relayClose, 1, nil)); e != nil {
		t.Fatal(e)
	}
	closedBody, next, c, e := s.Down(ctx, 1, a)
	if e != nil || c || len(closedBody) == 0 {
		t.Fatalf("close missing: %v", e)
	}
	for _, f := range relayOutput(t, closedBody) {
		if f.kind != relayClose {
			t.Fatal("not CLOSE")
		}
	}
	_, n2, c, e := s.Down(ctx, 1, next)
	if e != nil || !c || n2 != next {
		t.Fatalf("closed lane not acknowledged: %v", e)
	}
	if e := s.Up(ctx, 2, 2, sessF(relayClose, 2, nil)); e != nil {
		t.Fatal(e)
	}
	if e := s.Up(ctx, 1, 17, sessF(relayWindow, 1, sessCredit(1))); e != nil {
		t.Fatalf("late evicted lane %v", e)
	}
	if _, _, c, e := s.Down(ctx, 1, next); e != nil || !c {
		t.Fatalf("evicted lane not complete: %v", e)
	}
	if e := s.Up(ctx, 1, 18, sessF(relayOpen, 1, nil)); e == nil {
		t.Fatal("evicted stream reused")
	}
	if n.Load() != 2 || m.Snapshot().ActiveStreams != 0 {
		t.Fatal("stream count")
	}
}

func TestRelayStreamCapRefusesOnlyNewStream(t *testing.T) {
	m, s, _ := testSession(t, "https", SessionLimits{MaxStreamsPerSession: 1})
	ctx := context.Background()
	if e := s.Up(ctx, 0, 1, sessionBatch(sessF(relayOpen, 1, nil), sessF(relayOpen, 2, nil))); e != nil {
		t.Fatal(e)
	}
	b, cur, closed, e := s.Down(ctx, 0, 0)
	if e != nil || closed || cur != 1 {
		t.Fatalf("refusal downstream %v", e)
	}
	fs := relayOutput(t, b)
	if len(fs) != 1 || fs[0].kind != relayClose || fs[0].id != 2 {
		t.Fatalf("wrong close: %+v", fs)
	}
	if e := s.Up(ctx, 0, 2, sessF(relayData, 1, []byte("alive"))); e != nil {
		t.Fatal(e)
	}
	_, out := pollUntil(t, s, 0, &cur, []byte("alive"))
	if string(out) != "alive" || m.Snapshot().ActiveStreams != 1 {
		t.Fatal("existing stream interrupted")
	}
}

func TestRelayWebSocketBothModes(t *testing.T) {
	for _, mode := range []string{"websocket", "websocket-lanes"} {
		t.Run(mode, func(t *testing.T) {
			m, s, _ := testSession(t, mode, SessionLimits{})
			ctx := context.Background()
			lane := uint32(0)
			if mode == "websocket-lanes" {
				lane = 3
			}
			if e := s.AttachWS(lane); e != nil {
				t.Fatal(e)
			}
			if e := s.AttachWS(lane); !errors.Is(e, ErrConflict) {
				t.Fatal("duplicate socket accepted")
			}
			if e := s.WSUp(ctx, lane, sessionBatch(sessF(relayOpen, 3, nil), sessF(relayData, 3, []byte("ws")))); e != nil {
				t.Fatal(e)
			}
			var out []byte
			credit := 0
			deadline, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			for len(out) < 2 || credit < 2 {
				b, closed, e := s.WSDown(deadline, lane)
				if e != nil || closed {
					t.Fatalf("WS down %v", e)
				}
				if len(b) == 0 {
					continue
				}
				s.mu.Lock()
				l := s.lanes[lane]
				charged := l.wsInFlightItems > 0
				s.mu.Unlock()
				if !charged {
					t.Fatal("outgoing frame not charged until delivery")
				}
				if _, _, e := s.WSDown(deadline, lane); !errors.Is(e, ErrConflict) {
					t.Fatal("concurrent send not prevented")
				}
				for _, f := range relayOutput(t, b) {
					switch f.kind {
					case relayData:
						out = append(out, f.data...)
					case relayWindow:
						credit += int(binary.BigEndian.Uint32(f.data))
					default:
						t.Fatalf("frame %d", f.kind)
					}
				}
				s.WSDelivered(lane)
			}
			if string(out) != "ws" || credit != 2 {
				t.Fatal("WS payload/credit")
			}
			s.DetachWS(lane)
			if mode == "websocket" {
				select {
				case <-s.Done():
				default:
					t.Fatal("multiplex disconnect must close parent")
				}
			} else {
				select {
				case <-s.Done():
					t.Fatal("lane disconnect closed parent")
				default:
				}
				if e := s.AttachWS(lane); !errors.Is(e, ErrConflict) {
					t.Fatal("WS lane reuse")
				}
				if e := s.AttachWS(4); e != nil {
					t.Fatal(e)
				}
				s.DetachWS(4)
			}
			awaitCond(t, func() bool { return m.Snapshot().ActiveStreams == 0 })
		})
	}
}

func TestRelayLaneItemBudgetAtomic(t *testing.T) {
	_, s, n := testSession(t, "https-lanes", SessionLimits{})
	ctx := context.Background()
	fs := [][]byte{sessF(relayOpen, 5, nil)}
	for i := 0; i < 1024; i++ {
		fs = append(fs, sessF(relayData, 5, []byte{'x'}))
	}
	if e := s.Up(ctx, 5, 1, sessionBatch(fs...)); !errors.Is(e, ErrRetry) {
		t.Fatalf("lane item cap %v", e)
	}
	if n.Load() != 0 {
		t.Fatal("partial lane accepted")
	}
	if e := s.Up(ctx, 5, 1, sessionBatch(fs[:2]...)); e != nil {
		t.Fatal(e)
	}
}

func TestRelaySessionAdmissionAndReaping(t *testing.T) {
	addr, _ := sessionEcho(t)
	m, e := NewSessionManager(SessionLimits{MaxSessions: 2, MaxSessionsPerProfile: 1, NewSessionsBurst: 2, IdleTimeout: 60 * time.Millisecond, PollTimeout: 10 * time.Millisecond})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	ctx := context.Background()
	for _, bad := range []string{"example.test:80", "0.0.0.0:80", "8.8.8.8:53", "[::ffff:8.8.8.8]:53", "127.0.0.1:0"} {
		if s, e := m.Open(ctx, "p", bad, "https"); s != nil || !errors.Is(e, ErrInvalid) {
			t.Fatalf("bad backend accepted: %s %v", bad, e)
		}
	}
	s, e := m.Open(ctx, "p", addr, "https")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = m.Open(ctx, "p", addr, "https"); !errors.Is(e, ErrLimit) {
		t.Fatal("profile cap")
	}
	s2, e := m.Open(ctx, "q", addr, "https")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = m.Open(ctx, "r", addr, "https"); !errors.Is(e, ErrLimit) {
		t.Fatal("session cap")
	}
	select {
	case <-s.Done():
	case <-time.After(time.Second):
		t.Fatal("session not reaped")
	}
	select {
	case <-s2.Done():
	case <-time.After(time.Second):
		t.Fatal("second not reaped")
	}
	if m.Snapshot().ActiveSessions != 0 {
		t.Fatal("reaper count")
	}
}

func TestRelayWSPreOpenGlobalAttachmentCap(t *testing.T) {
	addr, _ := sessionEcho(t)
	m, e := NewSessionManager(SessionLimits{MaxStreams: 1, MaxStreamsPerSession: 1, MaxStreamsPerProfile: 1})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	ctx := context.Background()
	a, e := m.Open(ctx, "a", addr, "websocket-lanes")
	if e != nil {
		t.Fatal(e)
	}
	b, e := m.Open(ctx, "b", addr, "websocket-lanes")
	if e != nil {
		t.Fatal(e)
	}
	if e = a.AttachWS(1); e != nil {
		t.Fatal(e)
	}
	if e = b.AttachWS(2); !errors.Is(e, ErrLimit) {
		t.Fatal("global attachment bypass")
	}
	if m.Snapshot().ActiveStreams != 0 {
		t.Fatal("attachment prematurely opens TCP")
	}
	a.DetachWS(1)
	if e = b.AttachWS(2); e != nil {
		t.Fatal(e)
	}
	_ = b.Close()
	m.mu.Lock()
	n := m.wsLanes
	m.mu.Unlock()
	if n != 0 {
		t.Fatal("attachment slots leaked")
	}
}
func TestRelayWSPeerActivityKeepsAuthenticatedIdlePeer(t *testing.T) {
	_, s, _ := testSession(t, "websocket", SessionLimits{IdleTimeout: 80 * time.Millisecond, PollTimeout: 10 * time.Millisecond})
	if e := s.AttachWS(0); e != nil {
		t.Fatal(e)
	}
	end := time.Now().Add(220 * time.Millisecond)
	for time.Now().Before(end) {
		time.Sleep(15 * time.Millisecond)
		s.WSPeerActivity(0)
		select {
		case <-s.Done():
			t.Fatal("authenticated idle peer expired despite activity")
		default:
		}
	}
	select {
	case <-s.Done():
	case <-time.After(time.Second):
		t.Fatal("inactive WS not reaped")
	}
}

func TestRelayBackendDialFailureIsOnlyStreamClose(t *testing.T) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := l.Addr().String()
	_ = l.Close()
	m, e := NewSessionManager(SessionLimits{PollTimeout: 20 * time.Millisecond, DialTimeout: 100 * time.Millisecond})
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	s, e := m.Open(context.Background(), "p", addr, "https")
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Up(context.Background(), 0, 1, sessF(relayOpen, 1, nil)); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	for {
		b, _, closed, e := s.Down(ctx, 0, 0)
		if e != nil || closed {
			t.Fatalf("parent closed: %v", e)
		}
		if len(b) == 0 {
			continue
		}
		f := relayOutput(t, b)
		if len(f) != 1 || f[0].kind != relayClose || f[0].id != 1 {
			t.Fatalf("dial refusal frame %+v", f)
		}
		break
	}
	if m.Snapshot().ActiveStreams != 0 {
		t.Fatal("dial slot leaked")
	}
}
func TestRelayConfiguredProfileLimits(t *testing.T) {
	addr, _ := sessionEcho(t)
	cfg := &Config{Limits: defaultRelayLimits(), Timeouts: defaultRelayTimeouts(), Profiles: []Profile{{Name: "narrow", Limits: ProfileLimits{MaxSessions: 1, MaxStreams: 1, MaxStreamsPerSession: 1, NewSessionsPerMinute: 1, NewSessionsBurst: 1, NewStreamsPerMinute: 1, NewStreamsBurst: 1}}}}
	m, e := NewConfiguredSessionManager(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	ctx := context.Background()
	s, e := m.Open(ctx, "narrow", addr, "https")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = m.Open(ctx, "narrow", addr, "https"); !errors.Is(e, ErrLimit) {
		t.Fatal("profile session limit ignored")
	}
	if e = s.Up(ctx, 0, 1, sessionBatch(sessF(relayOpen, 1, nil), sessF(relayOpen, 2, nil))); e != nil {
		t.Fatal(e)
	}
	if m.Snapshot().ActiveStreams != 1 {
		t.Fatal("profile stream limit ignored")
	}
	_ = s.Close()
	if _, e = m.Open(ctx, "narrow", addr, "https"); !errors.Is(e, ErrLimit) {
		t.Fatal("profile session rate ignored")
	}
	cfg.Profiles[0].Limits.MaxPendingPerSession = 1024
	if e = ValidateSessionConfig(cfg); !errors.Is(e, ErrInvalid) {
		t.Fatal("unusable profile pending ceiling accepted")
	}
}

// Deliberately stall manager reclamation while Close holds the session lock.
// This tests the real happens-before contract of Done, not scheduler timing:
// the old implementation closed Done before manager removal and could expose
// a completed session through Snapshot/Lookup until the manager lock released.
func TestRelayDoneSignalsAfterManagerReclamation(t *testing.T) {
	m, s, _ := testSession(t, "https", SessionLimits{})
	m.mu.Lock()
	locked := true
	defer func() {
		if locked {
			m.mu.Unlock()
		}
	}()
	closing := make(chan error, 1)
	go func() { closing <- s.Close() }()
	deadline := time.Now().Add(time.Second)
	for {
		if !s.mu.TryLock() {
			break
		}
		s.mu.Unlock()
		if time.Now().After(deadline) {
			t.Fatal("close did not acquire session lock")
		}
		time.Sleep(time.Millisecond)
	}
	// Close is blocked at manager removal. It cannot have completed yet.
	// Give the closing goroutine a turn in case we observed its lock directly
	// before it set the closed flag; the manager barrier remains held throughout.
	time.Sleep(10 * time.Millisecond)
	select {
	case <-s.Done():
		t.Fatal("Done signaled before manager reclamation")
	default:
	}
	select {
	case <-closing:
		t.Fatal("Close returned with manager barrier held")
	default:
	}
	m.mu.Unlock()
	locked = false
	select {
	case <-s.Done():
	case <-time.After(time.Second):
		t.Fatal("Done did not close after reclamation")
	}
	if v := m.Snapshot().ActiveSessions; v != 0 {
		t.Fatalf("Done exposed %d unreclaimed sessions", v)
	}
	if _, e := m.Lookup(s.ID(), "profile"); !errors.Is(e, ErrNotFound) {
		t.Fatalf("closed session remains lookupable: %v", e)
	}
	select {
	case e := <-closing:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not return")
	}
}

func TestRelayConcurrentCloseAndIdleReclamation(t *testing.T) {
	addr, _ := sessionEcho(t)
	m, e := NewSessionManager(SessionLimits{IdleTimeout: 20 * time.Millisecond, PollTimeout: 5 * time.Millisecond})
	if e != nil {
		t.Fatal(e)
	}
	sessions := make([]*Session, 8)
	for i := range sessions {
		sessions[i], e = m.Open(context.Background(), "race-close", addr, "https")
		if e != nil {
			t.Fatal(e)
		}
	}
	start := make(chan struct{})
	done := make(chan struct{})
	var wg sync.WaitGroup
	for i, s := range sessions {
		wg.Add(1)
		go func(i int, s *Session) {
			defer wg.Done()
			<-start // stagger to overlap the real idle reaper
			time.Sleep(time.Duration(i%3) * 10 * time.Millisecond)
			_ = s.Close()
			<-s.Done()
		}(i, s)
	}
	wg.Add(1)
	go func() { defer wg.Done(); <-start; time.Sleep(20 * time.Millisecond); _ = m.Close() }()
	close(start)
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("concurrent manager/session/reaper closure deadlocked")
	}
	if v := m.Snapshot(); v.ActiveSessions != 0 || v.ActiveStreams != 0 {
		t.Fatalf("reclamation leak: %+v", v)
	}
	m.mu.Lock()
	b, i := m.pendingBytes, m.pendingItems
	m.mu.Unlock()
	if b != 0 || i != 0 {
		t.Fatalf("pending reservation leak: %d/%d", b, i)
	}
}

// A real TCP Write can become visible to its peer before the goroutine
// resumes after the syscall. This wrapper makes that scheduling boundary
// deterministic while leaving the actual inert loopback I/O intact.
type relayDelayedWriteReturn struct {
	net.Conn
	wrote  chan struct{}
	resume chan struct{}
	once   sync.Once
}

func (d *relayDelayedWriteReturn) Write(p []byte) (int, error) {
	n, e := d.Conn.Write(p)
	d.once.Do(func() { close(d.wrote) })
	<-d.resume
	return n, e
}

func TestRelayBackendCountingUsesWriteCompletion(t *testing.T) {
	m, s, _ := testSession(t, "https", SessionLimits{PollTimeout: 100 * time.Millisecond})
	c, e := net.DialTimeout("tcp", s.backend, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	d := &relayDelayedWriteReturn{Conn: c, wrote: make(chan struct{}), resume: make(chan struct{})}
	var resumed sync.Once
	defer resumed.Do(func() { close(d.resume) })
	// Install a single established test stream, with genuine manager socket
	// admission bookkeeping. The production read/write loops remain unchanged.
	if !m.reserveStream(s.profile) {
		t.Fatal("stream admission")
	}
	m.releaseDial(s.profile)
	st := &relayStream{id: 7, conn: d, recvCredit: relayCredit, sendCredit: relayCredit}
	s.mu.Lock()
	s.streams[7] = st
	s.seen[7] = struct{}{}
	s.mu.Unlock()
	go s.readLoop(st, d)
	go s.writeLoop(st, d)
	payload := []byte("already echoed before Write return")
	if e = s.Up(context.Background(), 0, 1, sessF(relayData, 7, payload)); e != nil {
		t.Fatal(e)
	}
	select {
	case <-d.wrote:
	case <-time.After(time.Second):
		t.Fatal("socket write didn't reach peer")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	cursor := uint64(0)
	got := []byte{}
	for len(got) < len(payload) {
		b, next, closed, e := s.Down(ctx, 0, cursor)
		if e != nil || closed {
			t.Fatalf("down failed: %v", e)
		}
		cursor = next
		for _, f := range relayOutput(t, b) {
			if f.kind != relayData || f.id != 7 {
				t.Fatalf("credit unexpectedly granted before Write completion: %+v", f)
			}
			got = append(got, f.data...)
		}
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch %q", got)
	}
	before := m.Snapshot()
	if before.BackendTxBytes != 0 || before.BackendRxBytes != uint64(len(payload)) {
		t.Fatalf("incorrect premature metric %+v", before)
	}
	// Only now allow Write() to return. WINDOW is generated after the actual
	// completed write byte count is committed; no fake or duplicate bytes.
	resumed.Do(func() { close(d.resume) })
	credit := uint64(0)
	for credit < uint64(len(payload)) {
		b, next, closed, e := s.Down(ctx, 0, cursor)
		if e != nil || closed {
			t.Fatalf("window down failed: %v", e)
		}
		cursor = next
		for _, f := range relayOutput(t, b) {
			if f.kind != relayWindow || f.id != 7 || len(f.data) != 4 {
				t.Fatalf("unexpected completion frame %+v", f)
			}
			credit += uint64(binary.BigEndian.Uint32(f.data))
		}
	}
	after := m.Snapshot()
	if credit != uint64(len(payload)) || after.BackendTxBytes != credit || after.BackendRxBytes != credit {
		t.Fatalf("byte metric did not converge exactly: %+v credit=%d", after, credit)
	}
}
