package workers

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/securitypolicy"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// SocketListener requires explicit authorization of a literal bind address and
// one decoy port. No call to Job() or the preview process opens a socket.
type SocketListener struct {
	Address      string
	Port         int
	SequencePath string
	Authorize    func() bool
	// ValidateBind is an optional live-policy collision check before binding
	// and at every reconciliation. The exclusive socket remains final proof.
	ValidateBind func(context.Context, int) error
	Listen       func(context.Context, string, string) (net.Listener, error)
	mu           sync.Mutex
	run          *socketRun
	next, last   uint64
	ring         []DefenseEvent
}
type socketRun struct {
	listener net.Listener
	conn     net.Conn
	done     chan struct{}
}

const reserveDefenseSequence = 4096
const listenerRing = 2048

func (s *SocketListener) reserve() error {
	// Reserve sequences durably BEFORE emitting events. Unused sequence numbers
	// after crash are gaps, not duplicates; ring contents are ephemeral.
	if s.next < s.last {
		return nil
	}
	if s.SequencePath == "" {
		return errors.New("defense sequence journal required")
	}
	var first, last uint64
	e := store.UpdateObject(s.SequencePath, func(d store.Document) error {
		var old int64
		if raw, exists := d["reserved"]; exists {
			n, ok := raw.(json.Number)
			if !ok {
				return errors.New("invalid defense sequence type")
			}
			v, err := n.Int64()
			if err != nil {
				return errors.New("invalid defense sequence value")
			}
			old = v
		}
		if old < 0 || old > (1<<62)-reserveDefenseSequence {
			return errors.New("invalid defense sequence")
		}
		if uint64(old) < s.last {
			return errors.New("defense sequence regressed")
		}
		first = uint64(old) + 1
		last = uint64(old) + reserveDefenseSequence
		d["reserved"] = last
		return nil
	})
	if e == nil {
		s.next = first
		s.last = last
	}
	return e
}
func (s *SocketListener) stopLocked() *socketRun {
	r := s.run
	if r != nil {
		s.run = nil
		_ = r.listener.Close()
		if r.conn != nil {
			_ = r.conn.Close()
		}
	}
	return r
}
func (s *SocketListener) Close() error {
	s.mu.Lock()
	r := s.stopLocked()
	s.ring = nil
	s.mu.Unlock()
	if r != nil {
		<-r.done
	}
	return nil
}
func (s *SocketListener) SetListener(ctx context.Context, on bool, port int) (bool, error) {
	s.mu.Lock()
	var stopped *socketRun
	defer func() {
		s.mu.Unlock()
		if stopped != nil {
			<-stopped.done
		}
	}()
	if !on {
		stopped = s.stopLocked()
		s.ring = nil
		return false, nil
	}
	ip, e := netip.ParseAddr(s.Address)
	if e != nil || ip.Zone() != "" || ip.IsMulticast() || port != s.Port || port < 1024 || port > 65535 || s.Authorize == nil || !s.Authorize() {
		stopped = s.stopLocked()
		s.ring = nil
		return false, errors.New("decoy bind not authorized")
	}
	if s.ValidateBind != nil {
		if e := s.ValidateBind(ctx, port); e != nil {
			stopped = s.stopLocked()
			s.ring = nil
			return false, errors.New("decoy bind policy unconfirmed")
		}
	}
	if s.run != nil {
		return true, nil
	}
	if e = s.reserve(); e != nil {
		return false, e
	}
	listen := s.Listen
	if listen == nil {
		listen = (&net.ListenConfig{}).Listen
	}
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	// Avoid Go's wildcard dual-stack behavior: authorize exactly the
	// configured address family, not an implicit second listener.
	network := "tcp6"
	if ip.Is4() {
		network = "tcp4"
	}
	l, e := listen(ctx, network, net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if e != nil {
		return false, errors.New("decoy bind failed")
	}
	if l == nil {
		return false, errors.New("decoy listener missing")
	}
	a, ok := l.Addr().(*net.TCPAddr)
	if !ok || a.Port != port || !a.IP.Equal(net.IP(ip.AsSlice())) {
		_ = l.Close()
		return false, errors.New("decoy listener address mismatch")
	}
	r := &socketRun{listener: l, done: make(chan struct{})}
	s.run = r
	go s.accept(r, port)
	return true, nil
}

// Keep only a fixed protocol classification token, never actual payload.
func defensePrefix(b []byte) []byte {
	switch securitypolicy.Signature(b) {
	case "SSH":
		return []byte("SSH-")
	case "HTTP":
		return []byte("GET ")
	case "SMTP":
		return []byte("EHLO")
	case "TLS":
		return []byte{0x16, 0x03}
	case "IMAP":
		return []byte("CAPABILITY")
	case "POP3/FTP":
		return []byte("USER ")
	}
	return nil
}
func (s *SocketListener) accept(r *socketRun, port int) {
	defer close(r.done)
	defer r.listener.Close()
	defer func() {
		s.mu.Lock()
		if s.run == r {
			s.run = nil
		}
		s.mu.Unlock()
	}()
	for {
		c, e := r.listener.Accept()
		if e != nil {
			return
		}
		s.mu.Lock()
		if s.run != r || !s.Authorize() {
			s.mu.Unlock()
			c.Close()
			return
		}
		r.conn = c
		s.mu.Unlock()
		peer, ok := c.RemoteAddr().(*net.TCPAddr)
		var b [512]byte
		deadlineErr := c.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
		n := 0
		if deadlineErr == nil {
			n, _ = c.Read(b[:])
		}
		_ = c.Close()
		s.mu.Lock()
		r.conn = nil
		if s.run != r {
			s.mu.Unlock()
			return
		}
		if ok {
			if rule, e := securitypolicy.BanFor(peer.IP.String()); e == nil {
				if s.reserve() != nil {
					s.mu.Unlock()
					return
				}
				ev := DefenseEvent{Sequence: s.next, Peer: rule.IP, Port: port, FirstBytes: defensePrefix(b[:n]), ObservedAt: time.Now()}
				s.next++
				if len(s.ring) >= listenerRing {
					copy(s.ring, s.ring[1:])
					s.ring = s.ring[:listenerRing-1]
				}
				s.ring = append(s.ring, ev)
			}
		}
		s.mu.Unlock()
	}
}
func (s *SocketListener) Events(ctx context.Context, after uint64, max int) ([]DefenseEvent, error) {
	if max < 1 || max > maxDefenseEvents {
		return nil, errors.New("invalid defense event cap")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if s.run == nil || s.Authorize == nil || !s.Authorize() {
		return nil, errors.New("listener not running")
	}
	out := make([]DefenseEvent, 0, max)
	for _, ev := range s.ring {
		if ev.Sequence <= after {
			continue
		}
		ev.FirstBytes = append([]byte(nil), ev.FirstBytes...)
		out = append(out, ev)
		if len(out) == max {
			break
		}
	}
	return out, nil
}
