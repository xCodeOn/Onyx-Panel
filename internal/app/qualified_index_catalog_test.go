package app

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

// Synthetic independently keyed unit fixture only: never a runtime permit or
// production authorization. The current installed identity comes from the
// actual isolated transaction engine, then two catalog generations coexist.
func TestQualifiedIndexedCatalogShowsOnlyAcceptedGeneration(t *testing.T) {
	ctx := context.Background()
	root, e := os.MkdirTemp("/tmp", "onyx-index-ui-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(root)
	r := ed25519.NewKeyFromSeed([]byte(strings.Repeat("r", 32)))
	q := ed25519.NewKeyFromSeed([]byte(strings.Repeat("q", 32)))
	pub := r.Public().(ed25519.PublicKey)
	sched := &ExternalUpdateScheduler{Root: root, Commands: &updateSystemdFixture{phase: "inactive", job: "0"}}
	oldDir := filepath.Join(root, "old")
	old, _ := qualifiedPackageFixture(t, oldDir, "4.0.0", 1, r, q, migrate.SourceFresh)
	eng := update.Engine{Root: sched.path(qualifiedReleaseTree), PublicKey: pub, Fetcher: update.DirectoryFetcher{Directory: filepath.Join(oldDir, "files")}, Controller: &updateFixtureController{}}
	if _, e = eng.Apply(ctx, old); e != nil {
		t.Fatal(e)
	}
	installed, e := eng.CurrentReleaseIdentity(ctx)
	if e != nil {
		t.Fatal(e)
	}
	checkpoint := sched.path(migrate.NativeIndexCheckpointPath)
	base := sched.path(migrate.UpdatePackagesPath)
	for _, p := range []string{checkpoint, base} {
		if e = os.MkdirAll(p, 0700); e != nil {
			t.Fatal(e)
		}
	}
	now := time.Now()
	blob := func(b []byte) update.IndexBlob {
		h := sha256.Sum256(b)
		return update.IndexBlob{SHA256: hex.EncodeToString(h[:]), Size: int64(len(b))}
	}
	makeIndex := func(dir string, s update.SignedManifest, gen uint64) update.SignedReleaseIndex {
		m, id, e := s.Verify(pub)
		if e != nil {
			t.Fatal(e)
		}
		qb, e := os.ReadFile(filepath.Join(dir, "qualification.json"))
		if e != nil {
			t.Fatal(e)
		}
		qs, e := os.ReadFile(filepath.Join(dir, "qualification.sig"))
		if e != nil {
			t.Fatal(e)
		}
		i := update.ReleaseIndex{Format: 1, Channel: "stable", OS: "linux", Architecture: "amd64", Generation: gen, IssuedAt: now.Unix() - 10, ExpiresAt: now.Unix() + 600, Release: update.ReleaseIdentity{Version: m.Version, Sequence: m.Sequence, ManifestID: id}, Manifest: blob(s.Manifest), ManifestSignature: blob(s.Signature), Qualification: blob(qb), QualificationSignature: blob(qs)}
		si, e := update.SignReleaseIndex(i, r)
		if e != nil {
			t.Fatal(e)
		}
		return si
	}
	if _, e = update.SeedReleaseIndexForInstalled(ctx, checkpoint, makeIndex(oldDir, old, 1), pub, now, installed); e != nil {
		t.Fatal(e)
	}
	makePackage := func(gen uint64) (string, update.SignedReleaseIndex) {
		tmp := filepath.Join(root, "candidate-"+string(rune('0'+gen)))
		s, _ := qualifiedPackageFixture(t, tmp, "4.0.1", 2, r, q, "4.0.0")
		si := makeIndex(tmp, s, gen)
		v, e := si.Verify(pub, now, update.IndexCheckpoint{})
		if e != nil {
			t.Fatal(e)
		}
		name, e := update.IndexedPackageDirectoryName(v)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(tmp, "release-index.json"), si.Index, 0600); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(tmp, "release-index.sig"), si.Signature, 0600); e != nil {
			t.Fatal(e)
		}
		dir := filepath.Join(base, name)
		if e = os.Rename(tmp, dir); e != nil {
			t.Fatal(e)
		}
		return dir, si
	}
	dir2, si2 := makePackage(2)
	dir3, si3 := makePackage(3)
	src := QualifiedLocalUpdateSource{scheduler: sched, ReleaseKey: pub, QualificationKey: q.Public().(ed25519.PublicKey), CurrentVersion: installed.Version, CurrentSequence: installed.Sequence, CurrentManifestID: installed.ManifestID}
	if releases, e := src.List(ctx); e != nil || len(releases) != 0 {
		t.Fatal("unaccepted index advertised", releases, e)
	}
	if _, e = update.AcceptReleaseIndex(ctx, checkpoint, si2, pub, now, installed, false); e != nil {
		t.Fatal(e)
	}
	if releases, e := src.List(ctx); e != nil || len(releases) != 1 || releases[0].ArtifactsDir != filepath.Join(dir2, "files") {
		t.Fatal("wrong accepted release", releases, e)
	}
	if _, e = update.AcceptReleaseIndex(ctx, checkpoint, si3, pub, now, installed, false); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(dir2, "manifest.json"), []byte("corrupt stale package"), 0600); e != nil {
		t.Fatal(e)
	}
	if releases, e := src.List(ctx); e != nil || len(releases) != 1 || releases[0].ArtifactsDir != filepath.Join(dir3, "files") {
		t.Fatal("stale generation advertised", releases, e)
	}
	if e = os.Remove(filepath.Join(dir3, "release-index.sig")); e != nil {
		t.Fatal(e)
	}
	if releases, e := src.List(ctx); e != nil || len(releases) != 0 {
		t.Fatal("missing index or stale candidate advertised", releases, e)
	}
}
