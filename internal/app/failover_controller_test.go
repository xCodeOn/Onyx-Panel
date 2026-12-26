package app

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/workers"
)

type failoverFixtureNetwork struct {
	paths                  store.Paths
	applyCalls, probeCalls int
	failSwitch             bool
}

func (m *failoverFixtureNetwork) ApplyNetwork(ctx context.Context, fn func(NetworkState) (NetworkState, error)) error {
	m.applyCalls++
	return store.WithLock(m.paths.Data+".lock", func() error {
		return store.WithLock(m.paths.Users+".lock", func() error {
			d, e := store.ReadObject(m.paths.Data)
			if e != nil {
				return e
			}
			s := NetworkState{Failover: store.Object(d["failover"])}
			path := filepath.Join(m.paths.StateDir, "cascades.json")
			if e = store.ReadJSON(path, &s.Cascades); e != nil {
				return e
			}
			old := s.Cascades[0]["enabled"]
			next, e := fn(s)
			if e != nil {
				return e
			}
			if old != next.Cascades[0]["enabled"] && m.failSwitch {
				return errors.New("fixture runtime switch rejected")
			}
			return store.AtomicJSON(path, next.Cascades)
		})
	})
}
func (m *failoverFixtureNetwork) ProbeNetwork(_ context.Context, p NetworkProbe) (store.Document, error) {
	m.probeCalls++
	if p.Kind != "cascade-ping" {
		return nil, errors.New("bad probe")
	}
	return store.Document{"ok": false, "ms": 0, "message": "private fixture"}, nil
}
func TestNativeFailoverBridgeAtomicTransition(t *testing.T) {
	a, p, _, _ := fixture(t)
	if a.FailoverJob(nil) != nil {
		t.Fatal("unconfigured controller advertised")
	}
	if e := store.UpdateObject(p.Data, func(d store.Document) error { d["failover"] = store.Document{"enabled": true}; return nil }); e != nil {
		t.Fatal(e)
	}
	ids := []string{strings.Repeat("a", 16), strings.Repeat("b", 16)}
	path := filepath.Join(p.StateDir, "cascades.json")
	if e := store.AtomicJSON(path, []store.Document{{"id": ids[0], "enabled": true, "mode": "all"}, {"id": ids[1], "enabled": false, "mode": "all"}}); e != nil {
		t.Fatal(e)
	}
	m := &failoverFixtureNetwork{paths: p}
	a.cfg.Network = m
	notes := 0
	job := a.FailoverJob(func(_ context.Context, n workers.FailoverNotification) error {
		notes++
		if n.DisabledID != ids[0] || n.EnabledID != ids[1] {
			t.Fatal("wrong transition")
		}
		return nil
	})
	if job == nil {
		t.Fatal("missing hook")
	}
	now := a.now()
	if e := job(context.Background(), now); e != nil {
		t.Fatal(e)
	}
	m.failSwitch = true
	if e := job(context.Background(), now.Add(90*time.Second)); e == nil || notes != 0 {
		t.Fatal("failed switch announced")
	}
	m.failSwitch = false
	if e := job(context.Background(), now.Add(180*time.Second)); e != nil || notes != 1 {
		t.Fatalf("confirmed switch missing %v", e)
	}
	var rows []store.Document
	if e := store.ReadJSON(path, &rows); e != nil || rows[0]["enabled"] != false || rows[1]["enabled"] != true {
		t.Fatal("state not committed")
	}
	check := store.Object(rows[0]["last_check"])
	if check["ok"] != false || strings.Contains(store.String(check["message"]), "private fixture") {
		t.Fatal("unsafe or missing receipt")
	}
}
