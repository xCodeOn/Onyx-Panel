package app

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/workers"
)

func TestNativeCensorProbeOwnDomainAndPinnedAddress(t *testing.T) {
	calls := 0
	p := NativeNetworkProber{OwnDomain: "panel.example", AllowExternalProbe: true, Resolver: fixturePublicDNS, DialContext: func(_ context.Context, network, addr string) (net.Conn, error) {
		calls++
		if network != "tcp" || addr != "8.8.8.8:8443" {
			t.Fatal(network, addr)
		}
		return nil, errors.New("fixture refused")
	}}
	ctx := context.Background()
	if r, e := p.ProbeCensor(ctx, workers.CensorTarget{Host: "panel.example", Port: 8443}); e != nil || r.Verdict != "timeout" || r.ConfirmedBlocking || calls != 1 {
		t.Fatal(r, e, calls)
	}
	if _, e := p.ProbeCensor(ctx, workers.CensorTarget{Host: "other.example", Port: 8443}); e == nil || calls != 1 {
		t.Fatal("unapproved host")
	}
	p.Resolver = func(context.Context, string) ([]net.IP, error) { return []net.IP{net.ParseIP("127.0.0.1")}, nil }
	if _, e := p.ProbeCensor(ctx, workers.CensorTarget{Host: "panel.example", Port: 8443}); e == nil || calls != 1 {
		t.Fatal("private resolution permitted")
	}
	p.Resolver = fixturePublicDNS
	p.DialContext = func(context.Context, string, string) (net.Conn, error) { a, b := net.Pipe(); b.Close(); return a, nil }
	if r, e := p.ProbeCensor(ctx, workers.CensorTarget{Host: "panel.example", Port: 8443}); e != nil || r.Verdict != "ok" || r.ConfirmedBlocking {
		t.Fatal(r, e)
	}
}
