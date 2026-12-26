package app

import (
	"context"
	"errors"
	"github.com/xCodeOn/Onyx-Panel/next/internal/openflux"
	"github.com/xCodeOn/Onyx-Panel/next/internal/workers"
	"path/filepath"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type fakeFluxWorkerController struct{ s OpenFluxState }

func (f *fakeFluxWorkerController) ReadOpenFlux(context.Context) (OpenFluxState, error) {
	return f.s, nil
}
func (f *fakeFluxWorkerController) ApplyOpenFlux(_ context.Context, fn func(OpenFluxState) (OpenFluxState, error)) error {
	out, e := fn(f.s)
	if e == nil {
		f.s = out
	}
	return e
}

type fakeFluxActive struct{ fail bool }

func (f fakeFluxActive) ActiveOpenFlux(context.Context, string) (bool, error) {
	if f.fail {
		return false, errors.New("fixture unknown")
	}
	return true, nil
}
func TestOpenFluxWorkerCannotOverwriteConcurrentProfile(t *testing.T) {
	c := &fakeFluxWorkerController{s: OpenFluxState{Profiles: []store.Document{{"id": "0123456789abcdef", "url": "https://disk.yandex.ru/d/test", "key": "fixture-key", "enabled": true}}}}
	w := &openFluxWorker{controller: c, active: fakeFluxActive{}}
	out, e := w.Profiles(context.Background())
	if e != nil || len(out) != 1 || !store.Boolean(out[0]["active"]) {
		t.Fatal(out, e)
	}
	c.s.Profiles[0]["key"] = "user-rotated"
	next := cloneFluxWorker(out[0])
	next["enabled"] = false
	if e = w.Apply(context.Background(), "0123456789abcdef", next); e == nil {
		t.Fatal("stale worker overwrote user")
	}
	if c.s.Profiles[0]["key"] != "user-rotated" || !store.Boolean(c.s.Profiles[0]["enabled"]) {
		t.Fatal("concurrent state lost")
	}
	out, e = w.Profiles(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	next = cloneFluxWorker(out[0])
	next["enabled"] = false
	if e = w.Apply(context.Background(), "0123456789abcdef", next); e != nil {
		t.Fatal(e)
	}
	if store.Boolean(c.s.Profiles[0]["enabled"]) {
		t.Fatal("valid disable not applied")
	}
	if _, ok := c.s.Profiles[0]["active"]; ok {
		t.Fatal("transient probe leaked into registry")
	}
}
func TestOpenFluxWorkerDropsStaleHealthAndNotificationWithoutApply(t *testing.T) {
	id := "0123456789abcdef"
	now := time.Unix(1700000000, 0)
	c := &fakeFluxWorkerController{s: OpenFluxState{Profiles: []store.Document{{"id": id, "url": "https://disk.yandex.ru/d/old", "key": "fixture-key", "enabled": true, "transport": "yandex"}}}}
	worker := &openFluxWorker{controller: c, active: fakeFluxActive{}}
	health := filepath.Join(t.TempDir(), "health.json")
	if e := store.AtomicJSON(health, store.Document{id: store.Document{"alerted": true, "failures": 2, "document_identity": openflux.HealthIdentity(c.s.Profiles[0])}}); e != nil {
		t.Fatal(e)
	}
	var sent int
	set := workers.WorkerSet{Deps: workers.Dependencies{OpenFlux: worker, OpenFluxHealth: health, CheckOpenFlux: func(context.Context, string, string) (openflux.Check, error) {
		c.s.Profiles[0]["url"] = "https://disk.yandex.ru/d/new"
		return openflux.Check{Status: "ok"}, nil
	}, Bell: func(context.Context, string, string, string) error { sent++; return nil }}}
	if e := set.OpenFluxTick(context.Background(), now); e != nil {
		t.Fatal(e)
	}
	h, e := store.ReadObject(health)
	if e != nil || len(h) != 0 || sent != 0 {
		t.Fatal("stale recovery notification/history survived", h, sent, e)
	}
}
