package engine

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type runner struct {
	restarts, checks []string
	fail             bool
}

func (r *runner) Validate(_ context.Context, files []host.StagedConfig) error {
	for _, f := range files {
		b, e := os.ReadFile(f.File)
		if e != nil {
			return e
		}
		if !json.Valid(b) {
			return errors.New("invalid rendered JSON")
		}
	}
	return nil
}
func (r *runner) Restart(_ context.Context, unit string) error {
	r.restarts = append(r.restarts, unit)
	return nil
}
func (r *runner) Health(_ context.Context, unit string) error {
	r.checks = append(r.checks, unit)
	if r.fail {
		r.fail = false
		return errors.New("fixture health failure")
	}
	return nil
}
func fixture(t *testing.T) (*FixtureManager, store.Paths, *runner) {
	t.Helper()
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	p := store.Under(root)
	for _, dir := range []string{p.ConfigDir, p.StateDir, filepath.Join(root, "etc/tproxy-server"), filepath.Join(root, "etc/onyx-panel-xray")} {
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	for _, v := range []struct {
		path string
		data store.Document
	}{{p.Data, store.Document{}}, {p.Users, store.Document{"users": []any{}, "subscriptions": []any{}, "untouched": "retained"}}, {filepath.Join(root, "etc/tproxy-server/profiles.json"), store.Document{"profiles": []any{}}}} {
		if e := store.AtomicJSON(v.path, v.data); e != nil {
			t.Fatal(e)
		}
	}
	r := new(runner)
	m, e := NewFixture(Config{Root: root, Path: "/vless-0123456789abcdef01234567", TLSReady: true, Runner: r})
	if e != nil {
		t.Fatal(e)
	}
	return m, p, r
}
func TestNativeRegistryAndRendererAtomicTransaction(t *testing.T) {
	m, p, r := fixture(t)
	ctx := context.Background()
	u, e := m.Create(ctx, "First native", "vless", 1)
	if e != nil {
		t.Fatal(e)
	}
	id := store.String(u["id"])
	if id == "" {
		t.Fatal("missing id", u)
	}
	data, e := store.ReadObject(p.Users)
	if e != nil || len(store.Array(data["users"])) != 1 || data["untouched"] != "retained" {
		t.Fatal("registry", data, e)
	}
	// Only fixture unit intents recorded; Xray generated from real user config.
	if len(r.restarts) == 0 {
		t.Fatal("no affected unit intent")
	}
	before, e := os.ReadFile(p.Users)
	if e != nil {
		t.Fatal(e)
	}
	r.fail = true
	if e = m.Toggle(ctx, id, false); e == nil {
		t.Fatal("unhealthy profile applied")
	}
	after, e := os.ReadFile(p.Users)
	if e != nil || string(before) != string(after) {
		t.Fatal("rollback lost original registry")
	}
	if e = m.Rename(ctx, id, "Renamed"); e != nil {
		t.Fatal(e)
	}
	rr, e := store.ReadObject(p.Users)
	if e != nil || store.String(store.Object(store.Array(rr["users"])[0])["name"]) != "Renamed" {
		t.Fatal("rename")
	}
	if e = m.Delete(ctx, id); e != nil {
		t.Fatal(e)
	}
	rr, e = store.ReadObject(p.Users)
	if e != nil || len(store.Array(rr["users"])) != 0 {
		t.Fatal("delete")
	}
	// Unwired per-user service fails closed instead of creating unused credentials.
	if _, e = m.Create(ctx, "MTProto preview", "mtproto", 1); e == nil {
		t.Fatal("missing runtime falsely accepted")
	}
}
