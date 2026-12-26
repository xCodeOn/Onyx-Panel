package platform

import (
	"context"
	"errors"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"os"
	"strings"
	"testing"
	"time"
)

type trafficCommands struct {
	fail       bool
	calls      []Command
	generation string
	raw        string
}

func (f *trafficCommands) Run(_ context.Context, c Command) (Result, error) {
	f.calls = append(f.calls, c)
	switch c.Executable {
	case Systemctl:
		return Result{Stdout: "ActiveState=active\nInvocationID=" + f.generation + "\n"}, nil
	case counterNFTExecutable:
		return Result{Stdout: `{"nftables":[{"rule":{"comment":"onyx:primary:up","expr":[{"counter":{"bytes":12}}]}}]}`}, nil
	case Xray:
		if f.fail {
			return Result{}, errors.New("fixture offline")
		}
		return Result{Stdout: `{"stat":[{"name":"user>>>panel:0123456789abcdef>>>traffic>>>uplink","value":"` + f.raw + `"}]}`}, nil
	default:
		return Result{}, errors.New("unexpected command")
	}
}
func TestTrafficCollectorMissingSampleAndGeneration(t *testing.T) {
	p := store.Under(t.TempDir())
	for _, d := range []string{p.StateDir, p.ConfigDir} {
		if e := os.MkdirAll(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	id := "0123456789abcdef"
	if e := store.AtomicJSON(p.Users, store.Document{"users": []any{store.Document{"id": id, "protocol": "vless", "enabled": true}}}); e != nil {
		t.Fatal(e)
	}
	fake := &trafficCommands{generation: strings.Repeat("a", 32), raw: "150"}
	c := TrafficCollector{Commands: fake, Paths: p, Clock: func() time.Time { return time.Unix(1000, 0) }}
	ctx := context.Background()
	if e := c.Collect(ctx); e != nil {
		t.Fatal(e)
	}
	d, e := store.ReadObject(p.Traffic)
	if e != nil || store.Integer(store.Object(d[id])["up"]) != 150 {
		t.Fatal(d, e)
	}
	fake.fail = true
	if e = c.Collect(ctx); e == nil {
		t.Fatal("partial sample reported complete")
	}
	d, e = store.ReadObject(p.Traffic)
	if e != nil || store.Integer(store.Object(d[id])["raw_up"]) != 150 {
		t.Fatal("lost missing sample", d, e)
	}
	fake.fail = false
	fake.generation = strings.Repeat("b", 32)
	fake.raw = "200"
	if e = c.Collect(ctx); e != nil {
		t.Fatal(e)
	}
	d, e = store.ReadObject(p.Traffic)
	if e != nil || store.Integer(store.Object(d[id])["up"]) != 350 {
		t.Fatal("reset math wrong", d, e)
	}
	for _, cmd := range fake.calls {
		if cmd.Executable == Xray && !equal(cmd.Args, []string{"api", "statsquery", "--server=127.0.0.1:10085"}) {
			t.Fatal("unexpected Xray argv")
		}
	}
}

func TestTrafficCollectorTUICSeparateStats(t *testing.T) {
	p := store.Under(t.TempDir())
	for _, d := range []string{p.StateDir, p.ConfigDir} {
		if e := os.MkdirAll(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	id := "0123456789abcdef"
	if e := store.AtomicJSON(p.Users, store.Document{"users": []any{store.Document{"id": id, "protocol": "tuic", "enabled": true}}}); e != nil {
		t.Fatal(e)
	}
	fake := &trafficCommands{generation: strings.Repeat("a", 32)}
	fail := false
	c := TrafficCollector{Commands: fake, Paths: p, TUICStatsAddress: "127.0.0.1:10086", TUICQuery: func(_ context.Context, addr string, list []protocols.Object) (protocols.Object, error) {
		if addr != "127.0.0.1:10086" || len(list) != 1 {
			t.Fatal("wrong TUIC request")
		}
		if fail {
			return nil, errors.New("fixture API down")
		}
		return protocols.Object{id: protocols.Object{"up": int64(99), "down": int64(44)}}, nil
	}}
	if e := c.Collect(context.Background()); e != nil {
		t.Fatal(e)
	}
	d, e := store.ReadObject(p.Traffic)
	if e != nil || store.Integer(store.Object(d[id])["up"]) != 99 {
		t.Fatal(d, e)
	}
	fail = true
	if e = c.Collect(context.Background()); e == nil {
		t.Fatal("TUIC failure reported complete")
	}
	d, e = store.ReadObject(p.Traffic)
	if e != nil || store.Integer(store.Object(d[id])["raw_up"]) != 99 {
		t.Fatal("TUIC failure lost raw baseline", d, e)
	}
}
