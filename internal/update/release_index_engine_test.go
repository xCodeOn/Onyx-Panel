package update

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Actual TLS fixture and real transaction engine, intentionally inert
// controller. Synthetic qualification bytes are only index-bound metadata;
// this test cannot create or authorize a production release.
func TestSignedIndexToTransactionalEngineFixture(t *testing.T) {
	ctx := context.Background()
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	root, e := os.MkdirTemp("/tmp", "onyx-index-engine-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(root)
	checkpoints := filepath.Join(root, "checkpoint")
	stage := filepath.Join(root, "stage")
	for _, p := range []string{checkpoints, stage} {
		if e = os.Mkdir(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	ctl := &recordController{}
	engine := Engine{Root: filepath.Join(root, "install"), PublicKey: pub, Controller: ctl}
	q, qs := []byte("synthetic lab metadata only, not a qualification"), bytes.Repeat([]byte{9}, 64)
	now := time.Unix(1800000000, 0)
	var mu sync.Mutex
	data := map[string][]byte{}
	seen := map[string]int{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := r.Header.Get("X-Fixture-URL")
		mu.Lock()
		raw, ok := data[u]
		seen[u]++
		mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(raw)
	}))
	defer server.Close()
	fixtureURL, _ := url.Parse(server.URL)
	tr := indexRoundTripper(func(r *http.Request) (*http.Response, error) {
		c := r.Clone(r.Context())
		c.Header.Set("X-Fixture-URL", r.URL.String())
		c.URL = fixtureURL
		c.Host = fixtureURL.Host
		return server.Client().Transport.RoundTrip(c)
	})
	c := releaseMetadataClient(tr)
	var identity ReleaseIdentity
	makeRelease := func(version string, seq uint64, panel string) SignedReleaseIndex {
		m := signed(t, priv, version, seq, artifact("bin/panel", panel, "onyx-panel"), artifact("bin/core", "unchanged-core", "xray"))
		i := ReleaseIndex{Format: 1, Channel: "stable", OS: "linux", Architecture: "amd64", Generation: seq, IssuedAt: now.Unix() - 10, ExpiresAt: now.Unix() + 600, Release: ReleaseIdentity{version, seq, indexBlob(m.Manifest).SHA256}, Manifest: indexBlob(m.Manifest), ManifestSignature: indexBlob(m.Signature), Qualification: indexBlob(q), QualificationSignature: indexBlob(qs)}
		si, e := SignReleaseIndex(i, priv)
		if e != nil {
			t.Fatal(e)
		}
		v, e := si.Verify(pub, now, IndexCheckpoint{})
		if e != nil {
			t.Fatal(e)
		}
		metadata, _ := v.MetadataAssets()
		_, assets, e := v.BindManifest(m, pub, q, qs)
		if e != nil {
			t.Fatal(e)
		}
		mu.Lock()
		defer mu.Unlock()
		data = map[string][]byte{releaseIndexCatalogJSON: si.Index, releaseIndexCatalogSIG: si.Signature}
		seen = map[string]int{}
		for j, ref := range metadata {
			data[ref.URL] = [][]byte{m.Manifest, m.Signature, q, qs}[j]
		}
		for _, ref := range assets {
			if ref.Blob.Match([]byte(panel)) {
				data[ref.URL] = []byte(panel)
			}
			if ref.Blob.Match([]byte("unchanged-core")) {
				data[ref.URL] = []byte("unchanged-core")
			}
		}
		return si
	}
	get := func(init bool) (VerifiedReleaseIndex, IndexedReleaseMetadata, Plan) {
		raw, e := fetchSignedReleaseIndex(ctx, c)
		if e != nil {
			t.Fatal(e)
		}
		v, e := AcceptReleaseIndex(ctx, checkpoints, raw, pub, now, identity, init)
		if e != nil {
			t.Fatal(e)
		}
		m, e := fetchIndexedMetadata(ctx, c, v, pub)
		if e != nil {
			t.Fatal(e)
		}
		p, e := engine.Plan(ctx, m.SignedManifest)
		if e != nil {
			t.Fatal(e)
		}
		return v, m, p
	}
	apply := func(v VerifiedReleaseIndex, m IndexedReleaseMetadata, p Plan) IndexedArtifactStageReport {
		t.Helper()
		wanted := []string{}
		for _, a := range p.Download {
			wanted = append(wanted, a.Path)
		}
		r, e := stageIndexedArtifacts(ctx, c, stage, v, m.SignedManifest, pub, m.Qualification, m.QualificationSignature, wanted)
		if e != nil {
			t.Fatal(e)
		}
		f, e := NewIndexedStageFetcher(stage, v, m.SignedManifest, pub, m.Qualification, m.QualificationSignature)
		if e != nil {
			t.Fatal(e)
		}
		engine.Fetcher = f
		got, e := engine.Apply(ctx, m.SignedManifest)
		if e != nil || got.To != p.To {
			t.Fatal(e, got)
		}
		identity, e = engine.CurrentReleaseIdentity(ctx)
		if e != nil {
			t.Fatal(e)
		}
		expected, _, _ := v.IndexCheckpointCandidate()
		if identity != expected {
			t.Fatal("actual installed identity mismatch")
		}
		return r
	}
	// Fresh fixture from signed catalog.
	first := makeRelease("4.0.0", 1, "panel-v1")
	_ = first
	v, m, p := get(true)
	if len(p.Download) != 2 {
		t.Fatal(p)
	}
	r := apply(v, m, p)
	if r.Downloaded != 2 || r.Reused != 0 {
		t.Fatal(r)
	}
	ensureContent(t, filepath.Join(engine.Root, "current/bin/core"), "unchanged-core")
	seedDir := filepath.Join(root, "seeded")
	if e = os.Mkdir(seedDir, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = SeedReleaseIndexForInstalled(ctx, seedDir, first, pub, now, identity); e != nil {
		t.Fatal(e)
	}
	if _, e = SeedReleaseIndexForInstalled(ctx, seedDir, first, pub, now, identity); e == nil {
		t.Fatal("existing checkpoint re-seeded")
	}
	invalidDir := filepath.Join(root, "seed-wrong")
	if e = os.Mkdir(invalidDir, 0700); e != nil {
		t.Fatal(e)
	}
	wrong := identity
	wrong.ManifestID = strings.Repeat("a", 64)
	if _, e = SeedReleaseIndexForInstalled(ctx, invalidDir, first, pub, now, wrong); e == nil {
		t.Fatal("wrong installed digest accepted")
	}
	// Update only panel; unchanged core must not be fetched.
	second := makeRelease("4.0.1", 2, "panel-v2")
	v, m, p = get(false)
	if len(p.Download) != 1 || len(p.Reuse) != 1 || p.Download[0].Path != "bin/panel" {
		t.Fatal(p)
	}
	r = apply(v, m, p)
	if r.Downloaded != 1 || r.Reused != 0 {
		t.Fatal(r)
	}
	mu.Lock()
	for u, n := range seen {
		if strings.Contains(u, indexedArtifactName(indexBlob([]byte("unchanged-core")))) && n != 0 {
			t.Error("unchanged core fetched")
		}
	}
	mu.Unlock()
	ensureContent(t, filepath.Join(engine.Root, "current/bin/panel"), "panel-v2")
	// Same signed catalog read from disk checkpoint after successful apply.
	_, _, p = get(false)
	if !p.NoOp || len(p.Download) != 0 {
		t.Fatal(p)
	}
	// Tampered stage and forced-health rollback must never replace active panel.
	third := makeRelease("4.0.2", 3, "panel-v3")
	v, m, p = get(false)
	if len(p.Download) != 1 {
		t.Fatal(p)
	}
	b := indexBlob([]byte("panel-v3"))
	name := indexedArtifactName(b)
	for _, ref := range m.Artifacts {
		if ref.Blob == b {
			mu.Lock()
			data[ref.URL] = []byte("bad-data")
			mu.Unlock()
		}
	}
	if _, e = stageIndexedArtifacts(ctx, c, stage, v, m.SignedManifest, pub, q, qs, []string{"bin/panel"}); e == nil {
		t.Fatal("corrupt artifact accepted")
	}
	if _, e = os.Stat(filepath.Join(stage, name)); !os.IsNotExist(e) {
		t.Fatal("corrupt artifact published")
	}
	// Retry same signed index, restore only authentic exact content.
	for _, ref := range m.Artifacts {
		if ref.Blob == b {
			mu.Lock()
			data[ref.URL] = []byte("panel-v3")
			mu.Unlock()
		}
	}
	if _, e = stageIndexedArtifacts(ctx, c, stage, v, m.SignedManifest, pub, q, qs, []string{"bin/panel"}); e != nil {
		t.Fatal(e)
	}
	f, e := NewIndexedStageFetcher(stage, v, m.SignedManifest, pub, q, qs)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(stage, name), []byte("bad-data"), 0600); e != nil {
		t.Fatal(e)
	}
	engine.Fetcher = f
	if _, e = engine.Apply(ctx, m.SignedManifest); e == nil {
		t.Fatal("replaced staged payload accepted")
	}
	ensureContent(t, filepath.Join(engine.Root, "current/bin/panel"), "panel-v2")
	if e = os.WriteFile(filepath.Join(stage, name), []byte("panel-v3"), 0600); e != nil {
		t.Fatal(e)
	}
	ctl.failHealth = 1
	if _, e = engine.Apply(ctx, m.SignedManifest); e == nil {
		t.Fatal("forced health failure committed")
	}
	ensureContent(t, filepath.Join(engine.Root, "current/bin/panel"), "panel-v2")
	// Highest seen survives failed activation. A stale index cannot roll back
	// discovery, and the same exact third release is retryable.
	if _, e = AcceptReleaseIndex(ctx, checkpoints, second, pub, now, identity, false); e == nil {
		t.Fatal("older signed index accepted")
	}
	if _, e = AcceptReleaseIndex(ctx, checkpoints, third, pub, now, identity, false); e != nil {
		t.Fatal(e)
	}
	if _, e = engine.Apply(ctx, m.SignedManifest); e != nil {
		t.Fatal(e)
	}
	ensureContent(t, filepath.Join(engine.Root, "current/bin/panel"), "panel-v3")
	identity, e = engine.CurrentReleaseIdentity(ctx)
	if e != nil || identity.Version != "4.0.2" {
		t.Fatal("final identity mismatch", e)
	}
	if _, e = f.Open(ctx, artifact("bin/not-in-manifest", "bad", "onyx-panel")); e == nil {
		t.Fatal("unknown manifest path accepted")
	}
	if _, e = os.Stat(filepath.Join(engine.Root, journalName)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("transaction journal remained", e)
	}
}
