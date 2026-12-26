package components

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type legacyRelease struct {
	Tag        string `json:"tag_name"`
	Prerelease bool
	Assets     []struct{ Name string }
}

func convert(items []legacyRelease) []Release {
	out := []Release{}
	for _, it := range items {
		r := Release{Tag: it.Tag, Prerelease: it.Prerelease}
		for _, a := range it.Assets {
			r.Assets = append(r.Assets, a.Name)
		}
		out = append(out, r)
	}
	return out
}
func TestLegacyOpenFluxCatalog(t *testing.T) {
	raw, e := os.ReadFile("testdata/baseline.json")
	if e != nil {
		t.Fatal(e)
	}
	var d struct {
		Version        string
		Fork, Upstream []legacyRelease
		Expected       struct {
			Suitable, Unsuitable []string
			Prerelease           []store.Document
		}
	}
	if e = json.Unmarshal(raw, &d); e != nil {
		t.Fatal(e)
	}
	if d.Version != "3.1.5" {
		t.Fatal("baseline")
	}
	s, u, p := OpenFluxCatalog(convert(d.Fork), convert(d.Upstream))
	if !reflect.DeepEqual(s, d.Expected.Suitable) || !reflect.DeepEqual(u, d.Expected.Unsuitable) || !reflect.DeepEqual(p, d.Expected.Prerelease) {
		t.Fatal(s, u, p)
	}
	_, _, p = OpenFluxCatalog(nil, []Release{{Tag: "../malicious", Prerelease: true, Assets: []string{OpenFluxAsset}}})
	if len(p) != 0 {
		t.Fatal("path traversal accepted")
	}
}

type mockController struct {
	mu                sync.Mutex
	tags              []string
	fork, upstream    []Release
	verified          []Target
	started           []Target
	status            []Target
	startJob, pollJob Job
	currentCalls      int
	available         bool
	startErr          error
	wait              chan struct{}
	entered           chan struct{}
}

func (m *mockController) Current(context.Context, Spec) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.currentCalls++
	return "1.0.0", nil
}
func (m *mockController) Tags(context.Context, Spec) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string{}, m.tags...), nil
}
func (m *mockController) Releases(_ context.Context, repo string) ([]Release, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if repo == specs["openflux"].Repo {
		return append([]Release{}, m.fork...), nil
	}
	if repo == specs["openflux"].Upstream {
		return append([]Release{}, m.upstream...), nil
	}
	return nil, errors.New("wrong repo")
}
func (m *mockController) Verify(_ context.Context, t Target) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.verified = append(m.verified, t)
	return m.available, nil
}
func (m *mockController) Start(_ context.Context, t Target) (Job, error) {
	m.mu.Lock()
	m.started = append(m.started, t)
	job, e := m.startJob, m.startErr
	m.mu.Unlock()
	if m.entered != nil {
		close(m.entered)
		<-m.wait
	}
	return job, e
}
func (m *mockController) Status(_ context.Context, t Target) (Job, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.status = append(m.status, t)
	return m.pollJob, nil
}
func testManager(t *testing.T) (*Manager, *mockController) {
	t.Helper()
	mock := &mockController{tags: []string{"v1.2.0", "v1.10.0", "v2.0.0", "v1.2.0", "../evil", "v0.9.9"}, fork: []Release{{Tag: "v1.2.0", Assets: []string{OpenFluxAsset}}, {Tag: "v1.1.0"}}, upstream: []Release{{Tag: "nightly-20261004-f9d4d75", Prerelease: true, Assets: []string{OpenFluxAsset}}}, startJob: Job{"running", "Fixture running"}, pollJob: Job{"done", "Verified fixture"}, available: true}
	m := New(filepath.Join(t.TempDir(), "status.json"), mock)
	m.Clock = func() time.Time { return time.Unix(1700000000, 0) }
	return m, mock
}
func TestControllerCatalogVerifyAndSecureTargets(t *testing.T) {
	m, b := testManager(t)
	ctx := context.Background()
	catalog, e := m.Catalog(ctx, true)
	if e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(store.Object(catalog["catalog"])["xray"], []string{"v2.0.0", "v1.10.0", "v1.2.0", "v0.9.9"}) || catalog["phase"] != "checked" {
		t.Fatal(catalog)
	}
	if _, e = m.Catalog(ctx, false); e != nil || b.currentCalls != 4 {
		t.Fatal("current cache failed", e, b.currentCalls)
	}
	if _, e = m.Verify(ctx, "bad", "v1.2.0"); e == nil {
		t.Fatal("bad component")
	}
	if _, e = m.Verify(ctx, "xray", "../../other"); e == nil {
		t.Fatal("bad tag")
	}
	if len(b.verified) != 0 {
		t.Fatal("invalid request reached controller")
	}
	if v, e := m.Verify(ctx, "awg", "v1.2.0"); e != nil || v["ok"] != true || !strings.HasPrefix(b.verified[0].URL, "https://codeload.github.com/amnezia-vpn/amneziawg-go/archive/") {
		t.Fatal("AWG source URL", v, e)
	}
	if v, e := m.Verify(ctx, "mtproto", "refresh"); e != nil || v["ok"] != true || b.verified[1].Mode != "refresh" || b.verified[1].URL != "" {
		t.Fatal("refresh verify", v, e)
	}
	if _, e = m.Verify(ctx, "mtproto", "v1.2.0"); e == nil {
		t.Fatal("refresh arbitrary version")
	}
	// Even corrupt stored prerelease URL cannot steer fetching outside allowlist.
	if e = store.UpdateObject(m.Path, func(d store.Document) error {
		d["prerelease"] = store.Document{"openflux": []store.Document{{"tag": "nightly-20261004-f9d4d75", "url": "https://evil.example/asset"}}}
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Verify(ctx, "openflux", "nightly-20261004-f9d4d75"); e != nil {
		t.Fatal(e)
	}
	if !strings.HasPrefix(b.verified[2].URL, "https://github.com/p1neappleXpress/OpenFlux/releases/download/") {
		t.Fatal("untrusted URL used")
	}
	if _, e = m.Verify(ctx, "openflux", "nightly-20261004-f9d4d75"); e != nil || len(b.verified) != 3 {
		t.Fatal("verify cache")
	}
	if _, e = m.Start(ctx, "xray", "v9.9.9"); e == nil || len(b.started) != 0 {
		t.Fatal("unlisted version started")
	}
	if _, e = m.Start(ctx, "openflux", "v1.1.0"); e == nil || len(b.started) != 0 {
		t.Fatal("unsuitable started")
	}
	state, e := m.Start(ctx, "openflux", "nightly-20261004-f9d4d75")
	if e != nil || state["phase"] != "running" || len(b.started) != 1 {
		t.Fatal(state, e)
	}
	if _, e = m.Start(ctx, "awg", "v1.2.0"); e == nil {
		t.Fatal("parallel update accepted")
	}
	// A new release refresh may remove this older prerelease, but cannot clobber
	// or redirect the in-flight job.
	b.upstream = nil
	if c, e := m.Catalog(ctx, true); e != nil || c["phase"] != "running" {
		t.Fatal("catalog overwrote job", c, e)
	}
	state, e = m.Status(ctx)
	if e != nil || state["phase"] != "done" || store.Object(state["installed"])["openflux"] != "nightly-20261004-f9d4d75" {
		t.Fatal("job not finished", state, e)
	}
	if len(b.status) != 1 || b.status[0].URL != b.started[0].URL || b.status[0].JobID != b.started[0].JobID {
		t.Fatal("job identity changed")
	}
	if state, e = m.Start(ctx, "awg", "v1.2.0"); e != nil || state["asset_url"] != "https://codeload.github.com/amnezia-vpn/amneziawg-go/archive/v1.2.0.tar.gz" {
		t.Fatal(state, e)
	}
}
func TestNoSyntheticSuccessAndConcurrentStart(t *testing.T) {
	m, b := testManager(t)
	ctx := context.Background()
	if _, e := New(m.Path, nil).Status(ctx); e == nil {
		t.Fatal("nil controller accepted")
	}
	if _, e := m.Catalog(ctx, true); e != nil {
		t.Fatal(e)
	}
	b.startJob = Job{"queued", "queued"}
	if _, e := m.Start(ctx, "xray", "v2.0.0"); e == nil {
		t.Fatal("unconfirmed pickup accepted")
	}
	d, _ := store.ReadObject(m.Path)
	if d["phase"] != "failed" {
		t.Fatal(d)
	}
	b.startJob = Job{"running", "confirmed"}
	b.entered = make(chan struct{})
	b.wait = make(chan struct{})
	done := make(chan error, 1)
	go func() { _, e := m.Start(ctx, "xray", "v2.0.0"); done <- e }()
	<-b.entered
	if _, e := m.Start(ctx, "awg", "v1.2.0"); e == nil {
		close(b.wait)
		t.Fatal("concurrent job accepted")
	}
	close(b.wait)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
}
