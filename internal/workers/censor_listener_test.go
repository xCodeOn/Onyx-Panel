package workers

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type fakeCensor struct {
	calls   int
	verdict string
	blocked bool
}

func (f *fakeCensor) ProbeCensor(_ context.Context, t CensorTarget) (CensorReceipt, error) {
	f.calls++
	return CensorReceipt{Verdict: f.verdict, ConfirmedBlocking: f.blocked, Elapsed: time.Millisecond}, nil
}
func TestCensorApprovedReceiptTransitions(t *testing.T) {
	p := store.Under(t.TempDir())
	if e := store.AtomicJSON(p.Data, store.Document{}); e != nil {
		t.Fatal(e)
	}
	f := &fakeCensor{verdict: "ok"}
	var messages []string
	w := &CensorWorkflow{Paths: p, Approved: []CensorTarget{{Host: "panel.example", Port: 443, SNI: "panel.example", Label: "TLS"}}, Probe: f, Notify: func(_ context.Context, msg string) error { messages = append(messages, msg); return nil }}
	ctx := context.Background()
	now := time.Now()
	if e := w.Tick(ctx, now); e != nil {
		t.Fatal(e)
	}
	f.verdict = "blocked" // unverified negative receipt must NOT claim censorship
	if e := w.Tick(ctx, now.Add(time.Hour)); e == nil {
		t.Fatal("unconfirmed result accepted")
	}
	if len(messages) != 1 || strings.Contains(messages[0], "Блокировка") {
		t.Fatal(messages)
	}
	d, _ := store.ReadObject(p.Data)
	cfg := store.Object(d["censor"])
	rows := store.Array(cfg["results"])
	if store.String(store.Object(rows[0])["verdict"]) != "timeout" {
		t.Fatal(rows)
	}
	f.blocked = true
	if e := w.Tick(ctx, now.Add(2*time.Hour)); e != nil {
		t.Fatal(e)
	}
	if len(messages) != 2 || !strings.Contains(messages[1], "подтверждена") {
		t.Fatal(messages)
	}
	if e := store.UpdateObject(p.Data, func(d store.Document) error {
		store.Object(d["censor"])["targets"] = []store.Document{{"host": "evil.example", "port": 443}}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	calls := f.calls
	if e := w.Tick(ctx, now); e == nil || f.calls != calls {
		t.Fatal("unapproved egress")
	}
}

type fixtureListener struct {
	port     int
	incoming chan net.Conn
	done     chan struct{}
}

func (l *fixtureListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: l.port}
}
func (l *fixtureListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.incoming:
		return c, nil
	case <-l.done:
		return nil, errors.New("closed")
	}
}
func (l *fixtureListener) Close() error {
	select {
	case <-l.done:
	default:
		close(l.done)
	}
	return nil
}

type fixturePeer struct{ net.Conn }

func (f fixturePeer) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(8, 8, 4, 4), Port: 12345}
}
func TestSocketListenerBoundAndPrivateCursor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sequence.json")
	var f *fixtureListener
	var starts int
	makeSocket := func() *SocketListener {
		return &SocketListener{Address: "127.0.0.1", Port: 8081, SequencePath: path, Authorize: func() bool { return true }, Listen: func(_ context.Context, network, addr string) (net.Listener, error) {
			starts++
			if network != "tcp4" || addr != "127.0.0.1:8081" {
				t.Fatal(network, addr)
			}
			f = &fixtureListener{port: 8081, incoming: make(chan net.Conn, 1), done: make(chan struct{})}
			return f, nil
		}}
	}
	ctx := context.Background()
	s := makeSocket()
	if running, e := s.SetListener(ctx, true, 8082); e == nil || running || starts != 0 {
		t.Fatal("unapproved port")
	}
	if running, e := s.SetListener(ctx, true, 8081); e != nil || !running {
		t.Fatal(e)
	}
	emit := func(s *SocketListener, after uint64) DefenseEvent {
		a, b := net.Pipe()
		f.incoming <- fixturePeer{a}
		if _, e := b.Write([]byte("GET /secret-token HTTP/1.1")); e != nil {
			t.Fatal(e)
		}
		b.Close()
		until := time.Now().Add(time.Second)
		for time.Now().Before(until) {
			out, e := s.Events(ctx, after, 5)
			if e != nil {
				t.Fatal(e)
			}
			if len(out) == 1 {
				if string(out[0].FirstBytes) != "GET " || out[0].Peer != "8.8.4.4" {
					t.Fatal(out)
				}
				return out[0]
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatal("no event")
		return DefenseEvent{}
	}
	first := emit(s, 0)
	// A stored configuration drift may request a different port after the
	// qualified listener starts. It must close, not bind the new port.
	if running, e := s.SetListener(ctx, true, 8082); e == nil || running || starts != 1 {
		t.Fatal("port drift rebound")
	}
	if _, e := s.Events(ctx, 0, 5); e == nil {
		t.Fatal("old listener remained active")
	}
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	s = makeSocket()
	defer s.Close()
	if ok, e := s.SetListener(ctx, true, 8081); e != nil || !ok {
		t.Fatal(e)
	}
	next := emit(s, first.Sequence)
	if next.Sequence <= first.Sequence {
		t.Fatal("sequence reused")
	}
	if out, e := s.Events(ctx, next.Sequence, 5); e != nil || len(out) != 0 {
		t.Fatal(out, e)
	}
}

func TestWorkerGroupWaitsForResourceDrainAndCanRestart(t *testing.T) {
	r, e := New([]Spec{{Name: "listener", Initial: 0, Interval: time.Hour, Timeout: time.Second, Run: func(context.Context, time.Time) error { return nil }}})
	if e != nil {
		t.Fatal(e)
	}
	started := make(chan struct{}, 2)
	release := make(chan struct{}, 2)
	if e = r.AddStopHook(func() { started <- struct{}{}; <-release }); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- r.Run(ctx) }()
		cancel()
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("stop hook not called")
		}
		select {
		case <-done:
			t.Fatal("worker group returned before resource drained")
		default:
		}
		release <- struct{}{}
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		case <-time.After(time.Second):
			t.Fatal("worker group did not drain")
		}
	}
}
