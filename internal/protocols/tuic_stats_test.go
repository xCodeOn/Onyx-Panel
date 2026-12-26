package protocols

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/metrics"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"google.golang.org/grpc"
)

type fixtureTUICService interface {
	query(context.Context, *tuicQueryRequest) (*tuicQueryResponse, error)
}
type fixtureTUICStats struct {
	mu    sync.Mutex
	rows  []tuicStat
	calls int
	fail  bool
}

func (s *fixtureTUICStats) query(_ context.Context, r *tuicQueryRequest) (*tuicQueryResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	if r.Reset || r.Regexp || len(r.Patterns) != 1 || r.Patterns[0] != "user>>>panel:" {
		return nil, fmt.Errorf("unsafe/unexpected request")
	}
	if s.fail {
		return nil, fmt.Errorf("fixture API unavailable")
	}
	return &tuicQueryResponse{Stats: append([]tuicStat{}, s.rows...)}, nil
}
func fixtureQueryHandler(s any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
	r := new(tuicQueryRequest)
	if e := dec(r); e != nil {
		return nil, e
	}
	if interceptor == nil {
		return s.(fixtureTUICService).query(ctx, r)
	}
	info := &grpc.UnaryServerInfo{Server: s, FullMethod: "/" + TUICStatsService + "/QueryStats"}
	return interceptor(ctx, r, info, func(ctx context.Context, req any) (any, error) {
		return s.(fixtureTUICService).query(ctx, req.(*tuicQueryRequest))
	})
}
func TestTUICStatsRPCAndAccumulation(t *testing.T) {
	listener, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	server := grpc.NewServer(grpc.ForceServerCodec(tuicStatsCodec{}))
	fixture := &fixtureTUICStats{}
	server.RegisterService(&grpc.ServiceDesc{ServiceName: TUICStatsService, HandlerType: (*fixtureTUICService)(nil), Methods: []grpc.MethodDesc{{MethodName: "QueryStats", Handler: fixtureQueryHandler}}}, fixture)
	go server.Serve(listener)
	t.Cleanup(func() { server.Stop(); listener.Close() })
	id := "0123456789abcdef"
	list := []Object{{"id": id, "protocol": "tuic", "enabled": true}, {"id": "1234567890abcdef", "protocol": "vless"}}
	set := func(rows ...tuicStat) { fixture.mu.Lock(); defer fixture.mu.Unlock(); fixture.rows = rows }
	stat := func(d string, n int64) tuicStat { return tuicStat{"user>>>panel:" + id + ">>>traffic>>>" + d, n} }
	set(stat("uplink", 100), stat("downlink", 200), tuicStat{"user>>>panel:1234567890abcdef>>>traffic>>>uplink", 999})
	path := filepath.Join(t.TempDir(), "traffic.json")
	previous := Object{id: Object{"up": 1000, "down": 500, "raw_up": 900, "raw_down": 400, "protocol": "tuic", "legacy": "keep"}, "other": Object{"up": 99}}
	if e = store.AtomicJSON(path, previous); e != nil {
		t.Fatal(e)
	}
	now := time.Unix(1700000000, 0)
	collect := func(gen string, active bool) {
		t.Helper()
		if e := CollectTUICStats(context.Background(), path, listener.Addr().String(), list, gen, active, now); e != nil {
			t.Fatal(e)
		}
	}
	totals := func(up, down int64) {
		t.Helper()
		d, e := store.ReadObject(path)
		if e != nil {
			t.Fatal(e)
		}
		info := metrics.TrafficInfo(d, id, now)
		if store.Integer(info["up"]) != up || store.Integer(info["down"]) != down {
			t.Fatalf("expected %d,%d, got %+v", up, down, info)
		}
		if store.String(store.Object(d[id])["legacy"]) != "keep" || store.Integer(store.Object(d["other"])["up"]) != 99 {
			t.Fatal("unrelated state lost")
		}
	}
	collect("gen1", true)
	totals(1100, 700)
	collect("gen1", true)
	totals(1100, 700)
	// Missing downlink is not a reset. Upstream counters normally include both.
	set(stat("uplink", 150))
	collect("gen1", true)
	totals(1150, 700)
	set(stat("uplink", 170), stat("downlink", 250))
	collect("gen1", true)
	totals(1170, 750)
	// New generation raw counters can exceed the old generation: count all new
	// generation bytes, not just value minus previous.
	set(stat("uplink", 500), stat("downlink", 300))
	collect("gen2", true)
	totals(1670, 1050)
	collect("gen2", true)
	totals(1670, 1050)
	// A same-generation reset by an outside observer is recorded and counted.
	set(stat("uplink", 5))
	collect("gen2", true)
	totals(1675, 1050)
	before, _ := store.ReadObject(path)
	fixture.mu.Lock()
	fixture.fail = true
	fixture.mu.Unlock()
	if e = CollectTUICStats(context.Background(), path, listener.Addr().String(), list, "gen2", true, now); e == nil {
		t.Fatal("failed API accepted")
	}
	after, _ := store.ReadObject(path)
	equivalent(t, before, after)
	collect("", false)
	totals(1675, 1050)
	inactive, _ := store.ReadObject(path)
	if store.Boolean(store.Object(inactive[id])["service_active"]) {
		t.Fatal("inactive core flagged active")
	}
	if _, e = QueryTUICStats(context.Background(), "192.0.2.1:10086", list); e == nil {
		t.Fatal("non-loopback endpoint accepted")
	}
	if _, e = MergeTUICStats(previous, Object{}, list, "", true, now); e == nil {
		t.Fatal("missing generation accepted")
	}
}
