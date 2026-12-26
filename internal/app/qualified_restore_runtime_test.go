package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/auth"
	"github.com/xCodeOn/Onyx-Panel/next/internal/backup"
	"github.com/xCodeOn/Onyx-Panel/next/internal/engine"
	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/landing"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type restoreHealthFixture struct {
	s        *ExternalRestoreScheduler
	failFull bool
	seen     []string
}

func (h *restoreHealthFixture) RoundTrip(req *http.Request) (*http.Response, error) {
	m, ex, e := h.s.marker()
	if e != nil || !ex {
		return nil, errors.New("maintenance marker absent")
	}
	phase := m.Phase
	route := req.URL.Path
	if strings.HasSuffix(route, "/__drain-health") && phase != "candidate" || strings.HasSuffix(route, "/__candidate-health") && phase != "candidate" && phase != "rollback" || strings.HasSuffix(route, "/__health") && phase != "finalizing" && phase != "rollback-finalizing" {
		return nil, errors.New("invalid restore health phase")
	}
	h.seen = append(h.seen, phase+":"+req.URL.Scheme+":"+route)
	if h.failFull && phase == "finalizing" && strings.HasSuffix(route, "/__health") {
		// Return exact failure immediately by cancelling the probe request through
		// context; use candidate failure fixture instead for lengthy live polling.
		return &http.Response{StatusCode: 503, Body: io.NopCloser(strings.NewReader("unready")), Header: http.Header{}}, nil
	}
	headers := http.Header{}
	headers.Set("X-Onyx-Version", h.s.Version)
	headers.Set("X-Onyx-Binary-SHA256", strings.Repeat("a", 64))
	headers.Set("X-Onyx-Maintenance-ID", m.ID)
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("OK")), Header: headers}, nil
}

type restoreTrackingRunner struct {
	fixtureNetworkRuntime
	root         string
	service      *serviceFake
	activeXray   string
	snapshotXray []string
	appliedXray  []string
}

func (r *restoreTrackingRunner) Snapshot(ctx context.Context, s []host.RuntimeStep) ([]byte, error) {
	b, e := os.ReadFile(filepath.Join(r.root, host.XrayConfig))
	if e == nil {
		r.snapshotXray = append(r.snapshotXray, string(b))
	}
	return []byte(r.activeXray), nil
}
func (r *restoreTrackingRunner) Execute(ctx context.Context, s host.RuntimeStep) error {
	if s.Action == protocols.DeployXray {
		b, e := os.ReadFile(filepath.Join(r.root, host.XrayConfig))
		if e != nil {
			return e
		}
		r.activeXray = string(b)
		r.appliedXray = append(r.appliedXray, r.activeXray)
		in, e := parseReadyInbounds(b)
		if e != nil {
			return e
		}
		if r.service != nil {
			r.service.active[host.XrayUnit] = len(in) > 0
			r.service.enabled[host.XrayUnit] = len(in) > 0
		}
	}
	return r.fixtureNetworkRuntime.Execute(ctx, s)
}
func (r *restoreTrackingRunner) Restore(_ context.Context, b []byte, _ []host.RuntimeStep) error {
	r.activeXray = string(b)
	return nil
}
func TestQualifiedRestoreRuntimeFixtureRealTypedReconcile(t *testing.T) {
	runQualifiedTypedRestoreFixture(t, false, true)
}
func TestQualifiedRestoreHealthFailureForcesOldRuntimeReapply(t *testing.T) {
	runQualifiedTypedRestoreFixture(t, true, true)
}
func TestQualifiedRestoreEmptyRegistryKeepsXrayDormant(t *testing.T) {
	runQualifiedTypedRestoreFixture(t, false, false)
}
func runQualifiedTypedRestoreFixture(t *testing.T, failFull bool, candidateEnabled bool) {
	f, _, _ := fixtureSystem(t)
	root := f.Root
	paths := store.Under(root)
	for _, p := range []string{"etc/tproxy-server", "etc/onyx-panel-xray", "etc/onyx-panel-tuic", "etc/onyx-panel/awg", "usr/local/sbin"} {
		if e := os.MkdirAll(filepath.Join(root, p), 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e := store.AtomicJSON(paths.Users, store.Document{"users": []any{}, "subscriptions": []any{}}); e != nil {
		t.Fatal(e)
	}
	if e := store.AtomicJSON(filepath.Join(root, "etc/tproxy-server/profiles.json"), store.Document{"profiles": []any{}}); e != nil {
		t.Fatal(e)
	}
	oldKey, e := auth.LoadOrCreateSessionKey(paths.SessionKey)
	if e != nil {
		t.Fatal(e)
	}
	runner := &restoreTrackingRunner{root: root}
	inventory := func(context.Context) (protocols.DeploymentState, error) {
		u, a, e := engine.InspectInventoryFiles(root)
		return protocols.DeploymentState{ExistingUnits: u, AWGFiles: a, AWGActive: map[string]bool{}, ExternalInterface: "eth0"}, e
	}
	manager, e := engine.NewFixture(engine.Config{Root: root, Path: "/vless-0123456789abcdef01234567", TLSReady: true, DeploymentRunner: runner, Inventory: inventory, TUICCoreVersion: "sing-box fixture\nTags: with_quic,with_v2ray_api", TUICStatsAddress: "127.0.0.1:10086", TUICBridgeKey: []byte(strings.Repeat("k", 32)), TUICBridgePort: 10087, TUICBridgeOccupied: []int{}})
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	initial, _ := os.ReadFile(paths.Users)
	if e = manager.ReconcileRestore(ctx, initial, nil); e != nil {
		t.Fatal(e)
	}
	before, e := manager.CaptureRestoreRuntime(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if candidateEnabled {
		if _, e = manager.Create(ctx, "restored VLESS", "vless", 1); e != nil {
			t.Fatal(e)
		}
	}
	pubDir := filepath.Join(root, "srv/tproxy-site")
	os.MkdirAll(pubDir, 0700)
	gid := os.Getegid()
	publisher, e := landing.New(landing.Config{StateDir: paths.StateDir, PublicDir: pubDir, PublicGID: &gid,
		VerifyPublicHeaders: func(context.Context) (http.Header, error) {
			h := http.Header{}
			h.Set("Content-Security-Policy", landing.PublicCSP)
			return h, nil
		},
		Activate: func(_ context.Context, p landing.Publication) error {
			b, e := os.ReadFile(filepath.Join(pubDir, "index.html"))
			if e != nil || string(b) != p.HTML {
				return errors.New("public site not activated")
			}
			return nil
		}})
	if e != nil {
		t.Fatal(e)
	}
	oldSite := "<html><head><style>body{color:red}</style></head><body>Old</body></html>"
	newSite := "<html><head><style>body{color:blue}</style></head><body>New</body></html>"
	if _, e = publisher.Publish(ctx, oldSite); e != nil {
		t.Fatal(e)
	}
	if e = publisher.SaveDraft("<p>Draft untouched</p>"); e != nil {
		t.Fatal(e)
	}
	now := time.Unix(1800000000, 0)
	raw, e := backup.Build(root, "example.test", "3.1.5", now)
	if e != nil {
		t.Fatal(e)
	}
	archive, e := backup.Parse(raw)
	if e != nil {
		t.Fatal(e)
	}
	var imported store.Document
	if e = json.Unmarshal(archive.Files["panel/data.json"], &imported); e != nil {
		t.Fatal(e)
	}
	if _, ok := archive.Files["panel/site-source.html"]; !ok {
		t.Fatal("native published site not archived")
	}
	if !failFull {
		archive.Files["panel/site-source.html"] = []byte(newSite)
		imported["restored-marker"] = "new"
		imported["site"] = store.Document{"style": "new"}
		imported["failover"] = store.Document{"enabled": true}
	}
	archive.Files["panel/data.json"], _ = json.Marshal(imported)
	candidate := archive.Files["onyx-panel/users.json"]
	if e = os.WriteFile(paths.Users, before.Registry, 0600); e != nil {
		t.Fatal(e)
	}
	preserve := map[string][]byte{}
	for _, a := range before.Artifacts {
		preserve[a.Path] = a.Data
	}
	if e = manager.ReconcileRestore(ctx, candidate, preserve); e != nil {
		t.Fatal(e)
	}
	if e = manager.VerifyRestoreRuntimeSnapshot(before); e != nil {
		t.Fatal(e)
	}
	scheduler := &ExternalRestoreScheduler{Root: root, Domain: "example.test", Version: "3.1.5", WorkerReady: true, Clock: func() time.Time { return now }}
	health := &restoreHealthFixture{s: scheduler, failFull: failFull}
	fake := &serviceFake{root: root, active: map[string]bool{}, enabled: map[string]bool{}, gen: map[string]int{}, fixed: map[string]bool{}}
	for _, u := range []string{platform.PanelService, platform.CaddyService, platform.PrimaryService, host.XrayUnit, host.RelayUnit} {
		fake.fixed[u] = true
		fake.active[u] = true
		fake.enabled[u] = true
		fake.gen[u] = 1
	}
	fake.fixed[host.TUICUnit] = true
	// The old registry is empty and the real typed runner disables Xray.
	// An archive with enabled VLESS must start it; rollback must disable it.
	fake.active[host.XrayUnit] = false
	fake.enabled[host.XrayUnit] = false
	runner.service = fake
	for _, u := range restoreWriterTimers {
		fake.fixed[u] = true
		fake.active[u] = true
		fake.enabled[u] = true
		fake.gen[u] = 1
	}
	for _, u := range restoreWriterServices {
		fake.fixed[u] = true
	}
	traffic := 0
	runtime := &QualifiedRestoreRuntime{Root: root, Prefix: "/panel-test", Services: platform.ServiceJobs{Root: root, Commands: fake, CheckTimeout: 100 * time.Millisecond, CheckInterval: time.Millisecond}, Probe: SystemMaintenanceProbe{Root: root, Domain: scheduler.Domain, Version: scheduler.Version, BinarySHA256: strings.Repeat("a", 64), Transport: health, FixtureTimeout: 20 * time.Millisecond}, Manager: manager, Landing: publisher, PublicGID: gid, FailoverReady: true, Traffic: func(context.Context) error { traffic++; return nil }}
	queueAndFlush(t, scheduler, archive, &now)
	worker := ExternalRestoreWorker{Scheduler: scheduler, Runtime: runtime}
	oldActive := runner.activeXray
	oldCalls := len(runner.appliedXray)
	oldSnapshots := len(runner.snapshotXray)
	ran, e := worker.RunPending(ctx)
	if failFull {
		if !ran || e == nil {
			t.Fatal("full health failure not rolled back", ran, e)
		}
		if len(runner.appliedXray) < oldCalls+2 || runner.activeXray != oldActive {
			t.Fatal("old Xray runtime not actively reapplied after candidate health failure", len(runner.appliedXray)-oldCalls)
		}
		if len(runner.snapshotXray) <= oldSnapshots || runner.snapshotXray[oldSnapshots] != oldActive {
			t.Fatal("inner transaction captured archived candidate instead of original Xray")
		}
		if e = manager.VerifyRestoreRuntimeSnapshot(before); e != nil {
			t.Fatal("exact old runtime artifact rollback failed", e)
		}
		if fake.active[host.XrayUnit] || fake.enabled[host.XrayUnit] {
			t.Fatal("rollback started previously dormant Xray")
		}
		return
	}
	if !ran || e != nil {
		t.Fatal("concrete restore", ran, e)
	}
	if fake.active[host.XrayUnit] != candidateEnabled || fake.enabled[host.XrayUnit] != candidateEnabled {
		t.Fatal("Xray lifecycle does not match candidate inbound policy")
	}
	got, _ := os.ReadFile(paths.Users)
	if string(got) != string(candidate) {
		t.Fatal("archive registry bytes not preserved")
	}
	newKey, e := auth.ReadExistingSessionKey(paths.SessionKey)
	if e != nil || string(newKey) == string(oldKey) {
		t.Fatal("session invalidation not confirmed")
	}
	published, e := publisher.Read()
	if e != nil || published != newSite {
		t.Fatal("published site not restored", e)
	}
	draft, exists, e := publisher.Draft()
	if e != nil || !exists || draft != "<p>Draft untouched</p>" {
		t.Fatal("draft lost during site restore")
	}
	restored, e := store.ReadObject(paths.Data)
	if e != nil || !store.Boolean(store.Object(restored["failover"])["enabled"]) {
		t.Fatal("failover restore not retained")
	}
	if traffic != 1 || !fake.active[platform.PanelService] || !fake.active[restoreWriterTimers[0]] {
		t.Fatal("service/timer/traffic state incorrect")
	}
	if len(health.seen) < 5 || !strings.Contains(strings.Join(health.seen, " "), "candidate:https:/panel-test/__candidate-health") || !strings.Contains(strings.Join(health.seen, " "), "finalizing:https:/panel-test/__health") {
		t.Fatal("missing separate candidate and full TLS proofs", health.seen)
	}
}
