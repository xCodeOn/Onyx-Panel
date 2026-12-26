package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func checkpointFixture(t *testing.T) (ed25519.PublicKey, func(uint64, uint64, string) SignedReleaseIndex, time.Time) {
	t.Helper()
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Unix(1800000000, 0)
	makeIndex := func(gen, seq uint64, version string) SignedReleaseIndex {
		b := indexBlob([]byte(version))
		sig := IndexBlob{SHA256: strings.Repeat("3", 64), Size: 64}
		i := ReleaseIndex{Format: 1, Channel: "stable", OS: "linux", Architecture: "amd64", Generation: gen, IssuedAt: now.Unix() - 10, ExpiresAt: now.Unix() + 600, Release: ReleaseIdentity{version, seq, b.SHA256}, Manifest: b, ManifestSignature: sig, Qualification: IndexBlob{SHA256: strings.Repeat("4", 64), Size: 18}, QualificationSignature: sig}
		s, e := SignReleaseIndex(i, priv)
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	return pub, makeIndex, now
}

func privateCheckpointFixtureDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	return dir
}

func TestReleaseCheckpoint(t *testing.T) {
	pub, newIndex, now := checkpointFixture(t)
	ctx := context.Background()
	dir := privateCheckpointFixtureDir(t)
	empty := ReleaseIdentity{}
	first := newIndex(1, 1, "4.0.0")
	next := newIndex(2, 2, "4.0.1")
	initialID := ReleaseIdentity{"4.0.0", 1, indexBlob([]byte("4.0.0")).SHA256}
	accept := func(s SignedReleaseIndex, installed ReleaseIdentity, init bool) (VerifiedReleaseIndex, error) {
		return AcceptReleaseIndex(ctx, dir, s, pub, now, installed, init)
	}
	if _, e := accept(first, initialID, false); e == nil {
		t.Fatal("missing existing checkpoint accepted")
	}
	if files, _ := os.ReadDir(dir); len(files) != 0 {
		t.Fatal("missing existing checkpoint created files")
	}
	if _, e := accept(first, initialID, true); e == nil {
		t.Fatal("existing init accepted")
	}
	if _, e := accept(first, empty, true); e != nil {
		t.Fatal(e)
	}
	if _, e := accept(first, empty, true); e == nil {
		t.Fatal("reinitialize accepted")
	}
	before, e := os.ReadFile(filepath.Join(dir, checkpointName))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = accept(first, empty, false); e != nil {
		t.Fatal(e)
	}
	after, _ := os.ReadFile(filepath.Join(dir, checkpointName))
	if string(after) != string(before) {
		t.Fatal("retry rewrote checkpoint")
	}
	if _, e = accept(next, initialID, false); e != nil {
		t.Fatal(e)
	}
	if _, e = accept(first, initialID, false); e == nil {
		t.Fatal("replay accepted")
	}
	if _, e = accept(next, empty, false); e == nil {
		t.Fatal("installed downgrade accepted")
	}
	if _, e = accept(newIndex(3, 1, "4.0.0"), initialID, false); e == nil {
		t.Fatal("higher generation rollback accepted")
	}
	if _, e = accept(newIndex(2, 3, "4.0.2"), initialID, false); e == nil {
		t.Fatal("same generation conflicting release accepted")
	}
	if st, e := os.Stat(filepath.Join(dir, checkpointName)); e != nil || st.Mode().Perm() != 0600 {
		t.Fatal(st, e)
	}
	if st, e := os.Stat(filepath.Join(dir, checkpointLockName)); e != nil || st.Mode().Perm() != 0600 {
		t.Fatal(st, e)
	}
	// Competing generations must serialize, never lose the maximum.
	var wg sync.WaitGroup
	for i, s := range []SignedReleaseIndex{newIndex(3, 3, "4.0.2"), newIndex(4, 4, "4.0.3")} {
		wg.Add(1)
		go func(i int, s SignedReleaseIndex) {
			defer wg.Done()
			_, e := accept(s, initialID, false)
			if i == 1 && e != nil {
				t.Error("higher generation rejected", e)
			}
		}(i, s)
	}
	wg.Wait()
	fd, e := trustedCheckpointDir(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer unix.Close(fd)
	checkpoint, found, e := readCheckpoint(fd)
	if e != nil || !found || checkpoint.SeenGeneration != 4 {
		t.Fatal(checkpoint, found, e)
	}
	if _, e = accept(newIndex(3, 3, "4.0.2"), initialID, false); e == nil {
		t.Fatal("race lost highest generation")
	}
	// Context cancellation while another operation holds lock.
	lock, e := lockCheckpoint(ctx, fd)
	if e != nil {
		t.Fatal(e)
	}
	short, cancel := context.WithTimeout(ctx, 60*time.Millisecond)
	defer cancel()
	if _, e = AcceptReleaseIndex(short, dir, newIndex(5, 5, "4.0.4"), pub, now, initialID, false); e == nil {
		t.Fatal("lock timeout ignored")
	}
	unix.Close(lock)
	if _, e = accept(newIndex(5, 5, "4.0.4"), initialID, false); e != nil {
		t.Fatal(e)
	}
}

func TestReleaseCheckpointUnsafe(t *testing.T) {
	pub, newIndex, now := checkpointFixture(t)
	s := newIndex(1, 1, "4.0.0")
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		setup func(string) error
		init  bool
	}{
		{"writable directory", func(dir string) error { return os.Chmod(dir, 0777) }, true},
		{"symlink lock", func(dir string) error { return os.Symlink("/dev/null", filepath.Join(dir, checkpointLockName)) }, true},
		{"fifo lock", func(dir string) error { return unix.Mkfifo(filepath.Join(dir, checkpointLockName), 0600) }, true},
		{"public lock", func(dir string) error { return os.WriteFile(filepath.Join(dir, checkpointLockName), nil, 0644) }, true},
		{"nonempty lock", func(dir string) error { return os.WriteFile(filepath.Join(dir, checkpointLockName), []byte("x"), 0600) }, true},
		{"symlink checkpoint", func(dir string) error { return os.Symlink("/dev/null", filepath.Join(dir, checkpointName)) }, false},
		{"fifo checkpoint", func(dir string) error { return unix.Mkfifo(filepath.Join(dir, checkpointName), 0600) }, false},
		{"hardlink checkpoint", func(dir string) error {
			p := filepath.Join(dir, "target")
			if e := os.WriteFile(p, []byte("x"), 0600); e != nil {
				return e
			}
			return os.Link(p, filepath.Join(dir, checkpointName))
		}, false},
		{"public checkpoint", func(dir string) error { return os.WriteFile(filepath.Join(dir, checkpointName), []byte("x"), 0644) }, false},
		{"malformed checkpoint", func(dir string) error {
			return os.WriteFile(filepath.Join(dir, checkpointName), []byte(`{"format":1}`), 0600)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := privateCheckpointFixtureDir(t)
			if e := tc.setup(dir); e != nil {
				t.Fatal(e)
			}
			if _, e := AcceptReleaseIndex(ctx, dir, s, pub, now, ReleaseIdentity{}, tc.init); e == nil {
				t.Fatal("unsafe checkpoint accepted")
			}
		})
	}
	dir := privateCheckpointFixtureDir(t)
	target := filepath.Join(dir, "private")
	if e := os.Mkdir(target, 0700); e != nil {
		t.Fatal(e)
	}
	alias := filepath.Join(dir, "alias")
	if e := os.Symlink(target, alias); e != nil {
		t.Fatal(e)
	}
	if _, e := AcceptReleaseIndex(ctx, alias, s, pub, now, ReleaseIdentity{}, true); e == nil {
		t.Fatal("symlink directory accepted")
	}
	if files, _ := os.ReadDir(target); len(files) != 0 {
		t.Fatal("symlink target modified")
	}
	// No mutable ancestor traversal.
	if e := os.Chmod(dir, 0777); e != nil {
		t.Fatal(e)
	}
	if _, e := AcceptReleaseIndex(ctx, target, s, pub, now, ReleaseIdentity{}, true); e == nil {
		t.Fatal("writable ancestor accepted")
	}
}

func TestVerifyAcceptedReleaseIndexReadOnly(t *testing.T) {
	pub, newIndex, now := checkpointFixture(t)
	ctx := context.Background()
	dir := privateCheckpointFixtureDir(t)
	empty := ReleaseIdentity{}
	first := newIndex(1, 1, "4.0.0")
	renewed := newIndex(2, 1, "4.0.0")
	if _, e := VerifyAcceptedReleaseIndex(ctx, dir, first, pub, now, empty); e == nil {
		t.Fatal("missing checkpoint accepted")
	}
	if files, _ := os.ReadDir(dir); len(files) != 0 {
		t.Fatal("read-only check created files")
	}
	if _, e := AcceptReleaseIndex(ctx, dir, first, pub, now, empty, true); e != nil {
		t.Fatal(e)
	}
	checkpoint := filepath.Join(dir, checkpointName)
	before, e := os.ReadFile(checkpoint)
	if e != nil {
		t.Fatal(e)
	}
	st, e := os.Stat(checkpoint)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = VerifyAcceptedReleaseIndex(ctx, dir, first, pub, now, empty); e != nil {
		t.Fatal(e)
	}
	if _, e = VerifyAcceptedReleaseIndex(ctx, dir, renewed, pub, now, empty); e == nil {
		t.Fatal("unaccepted renewal accepted")
	}
	if _, e = VerifyAcceptedReleaseIndex(ctx, dir, first, pub, now.Add(time.Hour), empty); e == nil {
		t.Fatal("expired accepted index allowed")
	}
	if raw, e := os.ReadFile(checkpoint); e != nil || string(raw) != string(before) {
		t.Fatal("read-only check rewrote checkpoint")
	}
	if after, e := os.Stat(checkpoint); e != nil || !os.SameFile(st, after) || !st.ModTime().Equal(after.ModTime()) {
		t.Fatal("read-only check changed checkpoint inode/time")
	}
	id := ReleaseIdentity{"4.0.0", 1, indexBlob([]byte("4.0.0")).SHA256}
	if _, e = AcceptReleaseIndex(ctx, dir, renewed, pub, now, id, false); e != nil {
		t.Fatal(e)
	}
	if _, e = VerifyAcceptedReleaseIndex(ctx, dir, first, pub, now, id); e == nil {
		t.Fatal("stale index accepted")
	}
	if _, e = VerifyAcceptedReleaseIndex(ctx, dir, renewed, pub, now, id); e != nil {
		t.Fatal(e)
	}
	if _, e = VerifyAcceptedReleaseIndex(ctx, dir, renewed, pub, now, empty); e == nil {
		t.Fatal("installed downgrade accepted")
	}
	if e = os.Remove(filepath.Join(dir, checkpointLockName)); e != nil {
		t.Fatal(e)
	}
	if _, e = VerifyAcceptedReleaseIndex(ctx, dir, renewed, pub, now, id); e == nil {
		t.Fatal("missing lock accepted")
	}
	if _, e = os.Stat(filepath.Join(dir, checkpointLockName)); !os.IsNotExist(e) {
		t.Fatal("missing lock recreated")
	}
}
