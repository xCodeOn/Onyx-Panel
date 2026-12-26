package workers

import (
	"context"
	"errors"
	"testing"
	"time"
)

type dnsWorkerProbe struct {
	healthy, restart bool
	calls            int
}

func (p *dnsWorkerProbe) Healthy(context.Context) error {
	p.calls++
	if p.healthy {
		return nil
	}
	return errors.New("down")
}
func (p *dnsWorkerProbe) Restart(context.Context) error {
	p.calls++
	if p.restart {
		return nil
	}
	return errors.New("down")
}
func TestDNSWorkersDueAndFallback(t *testing.T) {
	now := time.Unix(1700000000, 0)
	state := DNSState{Unbound: true, Adblock: true, UpdatedTS: now.Unix()}
	refresh, record, fall := 0, 0, 0
	p := &dnsWorkerProbe{}
	d := DNSJobs{Read: func(context.Context) (DNSState, error) { return state, nil }, Refresh: func(context.Context, time.Time) error { refresh++; return errors.New("fixture") }, RecordRefreshFailure: func(context.Context, string) error { record++; return nil }, Resolver: p, Failover: func(context.Context) error { fall++; return nil }}
	if e := d.AdblockTick(context.Background(), now); e != nil || refresh != 0 {
		t.Fatal("early update")
	}
	if e := d.AdblockTick(context.Background(), now.Add(24*time.Hour)); e == nil || refresh != 1 || record != 1 {
		t.Fatal("failed refresh not reported")
	}
	p.restart = true
	if e := d.UnboundTick(context.Background(), now); e != nil || fall != 0 {
		t.Fatal("restart ignored")
	}
	p.restart = false
	if e := d.UnboundTick(context.Background(), now); e == nil || fall != 1 {
		t.Fatal("degradation hidden")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if e := d.UnboundTick(ctx, now); e == nil || fall != 1 {
		t.Fatal("canceled watchdog changed state")
	}
}
