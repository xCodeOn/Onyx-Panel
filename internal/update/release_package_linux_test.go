package update

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMaterializeIndexedLocalPackage(t *testing.T) {
	ctx := context.Background()
	engine, fetch, ctl, priv := makeEngine(t)
	pub := engine.PublicKey
	old := signed(t, priv, "4.0.0", 1, artifact("bin/panel", "old", "onyx-panel"), artifact("bin/core", "unchanged", "xray"))
	fetch.files["bin/panel"] = []byte("old")
	fetch.files["bin/core"] = []byte("unchanged")
	if _, e := engine.Apply(ctx, old); e != nil {
		t.Fatal(e)
	}
	ctl.active = nil
	next := signed(t, priv, "4.0.1", 2, artifact("bin/panel", "updated", "onyx-panel"), artifact("nested/deep/file", "asset", ""), artifact("bin/core", "unchanged", "xray"))
	p, e := engine.Plan(ctx, next)
	if e != nil || len(p.Download) != 2 || len(p.Reuse) != 1 {
		t.Fatal(p, e)
	}
	q, qs := []byte("synthetic receipt only"), bytes.Repeat([]byte{7}, 64)
	now := time.Unix(1800000000, 0)
	i := ReleaseIndex{Format: 1, Channel: "stable", OS: "linux", Architecture: "amd64", Generation: 2, IssuedAt: now.Unix() - 10, ExpiresAt: now.Unix() + 600,
		Release: ReleaseIdentity{"4.0.1", 2, indexBlob(next.Manifest).SHA256}, Manifest: indexBlob(next.Manifest), ManifestSignature: indexBlob(next.Signature), Qualification: indexBlob(q), QualificationSignature: indexBlob(qs)}
	si, e := SignReleaseIndex(i, priv)
	if e != nil {
		t.Fatal(e)
	}
	v, e := si.Verify(pub, now, IndexCheckpoint{})
	if e != nil {
		t.Fatal(e)
	}
	stage, work, packages := privateCheckpointFixtureDir(t), privateCheckpointFixtureDir(t), privateCheckpointFixtureDir(t)
	for _, raw := range [][]byte{[]byte("updated"), []byte("asset")} {
		if e = os.WriteFile(filepath.Join(stage, indexedArtifactName(indexBlob(raw))), raw, 0600); e != nil {
			t.Fatal(e)
		}
	}
	f, e := NewIndexedStageFetcher(stage, v, next, pub, q, qs)
	if e != nil {
		t.Fatal(e)
	}
	materialize := func(index SignedReleaseIndex, p Plan) (IndexedLocalPackage, error) {
		return MaterializeIndexedLocalPackage(ctx, work, packages, v, index, pub, now, next, pub, q, qs, p, f)
	}
	empty := func() {
		t.Helper()
		for _, d := range []string{work, packages} {
			if files, _ := os.ReadDir(d); len(files) != 0 {
				t.Fatal("failed package left files", files)
			}
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Plan)
	}{
		{"wrong ID", func(p *Plan) { p.ReleaseID = strings.Repeat("a", 64) }},
		{"wrong version", func(p *Plan) { p.To = "4.0.2" }},
		{"incomplete partition", func(p *Plan) { p.Reuse = nil }},
		{"wrong byte count", func(p *Plan) { p.DownloadBytes++ }},
		{"duplicate path", func(p *Plan) { p.Download = append(p.Download, p.Download[0]) }},
		{"no-op", func(p *Plan) { p.NoOp = true }},
		{"wrong artifact", func(p *Plan) { p.Download = append([]Artifact{}, p.Download...); p.Download[0].Mode = 0600 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := p
			tc.mutate(&bad)
			if _, e := materialize(si, bad); e == nil {
				t.Fatal("malformed plan accepted")
			}
			empty()
		})
	}
	if _, e = materialize(SignedReleaseIndex{si.Index, bytes.Repeat([]byte{9}, 64)}, p); e == nil {
		t.Fatal("bad index signature accepted")
	}
	empty()
	newer := i
	newer.Generation++
	wrongIndex, e := SignReleaseIndex(newer, priv)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = materialize(wrongIndex, p); e == nil {
		t.Fatal("different verified index accepted")
	}
	empty()
	target := filepath.Join(packages, "indexed-"+p.ReleaseID+"-g00000000000000000002")
	if e = os.Symlink("/dev/null", target); e != nil {
		t.Fatal(e)
	}
	if _, e = materialize(si, p); e == nil {
		t.Fatal("existing symlink overwritten")
	}
	if e = os.Remove(target); e != nil {
		t.Fatal(e)
	}
	empty()
	stageName := filepath.Join(stage, indexedArtifactName(indexBlob([]byte("asset"))))
	if e = os.WriteFile(stageName, []byte("wrong"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = materialize(si, p); e == nil {
		t.Fatal("corrupt stage accepted")
	}
	empty()
	if e = os.WriteFile(stageName, []byte("asset"), 0600); e != nil {
		t.Fatal(e)
	}
	r, e := materialize(si, p)
	if e != nil || r.Directory != target || r.ArtifactsDir != filepath.Join(target, "files") || r.ChangedFiles != 2 || r.ReleaseID != p.ReleaseID || r.Bytes != p.DownloadBytes {
		t.Fatal(r, e)
	}
	for name, raw := range map[string][]byte{"manifest.json": next.Manifest, "manifest.sig": next.Signature, "qualification.json": q, "qualification.sig": qs, "release-index.json": si.Index, "release-index.sig": si.Signature, "files/bin/panel": []byte("updated"), "files/nested/deep/file": []byte("asset")} {
		got, e := os.ReadFile(filepath.Join(target, name))
		if e != nil || !bytes.Equal(got, raw) {
			t.Fatal(name, e)
		}
		st, e := os.Stat(filepath.Join(target, name))
		mode := os.FileMode(0600)
		if strings.HasPrefix(name, "files/") {
			mode = 0755
		}
		if e != nil || st.Mode().Perm() != mode {
			t.Fatal(name, st, e)
		}
	}
	if _, e = os.Stat(filepath.Join(target, "files/bin/core")); !os.IsNotExist(e) {
		t.Fatal("unchanged payload copied")
	}
	if files, _ := os.ReadDir(work); len(files) != 0 {
		t.Fatal("temporary directory remained")
	}
	if _, e = materialize(si, p); e == nil {
		t.Fatal("existing package overwritten")
	}
	// Renewal of the exact same manifest at a new generation keeps both
	// immutable packages; the checkpoint filter will admit only the latest.
	renewed := i
	renewed.Generation++
	renewed.ExpiresAt += 60
	renewedS, e := SignReleaseIndex(renewed, priv)
	if e != nil {
		t.Fatal(e)
	}
	renewedV, e := renewedS.Verify(pub, now, IndexCheckpoint{})
	if e != nil {
		t.Fatal(e)
	}
	newName, e := IndexedPackageDirectoryName(renewedV)
	if e != nil || newName != "indexed-"+p.ReleaseID+"-g00000000000000000003" {
		t.Fatal(newName, e)
	}
	newPackage, e := MaterializeIndexedLocalPackage(ctx, work, packages, renewedV, renewedS, pub, now, next, pub, q, qs, p, f)
	if e != nil || newPackage.Directory != filepath.Join(packages, newName) {
		t.Fatal(newPackage, e)
	}
	if oldRaw, e := os.ReadFile(filepath.Join(target, "release-index.json")); e != nil || !bytes.Equal(oldRaw, si.Index) {
		t.Fatal("old index replaced", e)
	}
	if newRaw, e := os.ReadFile(filepath.Join(newPackage.Directory, "release-index.json")); e != nil || !bytes.Equal(newRaw, renewedS.Index) {
		t.Fatal("renewal index absent", e)
	}
	if len(ctl.active) != 0 {
		t.Fatal("materialization executed controller")
	}
	// Consume the package using the actual offline Engine in inert fixture;
	// unchanged core is unavailable in materialized package and must be reused.
	engine.Fetcher = DirectoryFetcher{r.ArtifactsDir}
	applied, e := engine.Apply(ctx, next)
	if e != nil || len(applied.Download) != 2 || len(applied.Reuse) != 1 {
		t.Fatal(applied, e)
	}
	ensureContent(t, filepath.Join(engine.Root, "current/bin/panel"), "updated")
	ensureContent(t, filepath.Join(engine.Root, "current/bin/core"), "unchanged")
	ensureContent(t, filepath.Join(engine.Root, "current/nested/deep/file"), "asset")
}
