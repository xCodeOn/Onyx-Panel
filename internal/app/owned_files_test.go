package app

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/openflux"
	"golang.org/x/sys/unix"
)

func TestFixtureSystemOwnershipAndACL(t *testing.T) {
	f, r, _ := fixtureSystem(t)
	uid, gid := os.Geteuid(), os.Getegid()
	if uid == 0 {
		uid, gid = 12345, 12346
	}
	f.Ownership = TrustedFilePolicy{systemUnbound: {UID: uid, GID: gid, Mode: 0400}}
	call := func(on bool) error {
		req := SystemRequest{Kind: "unbound-toggle", Enabled: on}
		_, e := f.ApplySystem(context.Background(), req, func(s SystemState) (SystemState, error) { return systemTransition(s, req, "", "") })
		return e
	}
	if e := call(true); e != nil {
		t.Fatal(e)
	}
	b, m, ex, o, e := readSystemOwned(f.Root, systemUnbound)
	if e != nil || !ex || m != 0400 || !sameFileOwner(o, &fileOwner{uid, gid}) {
		t.Fatal("trusted marker ownership not applied", e)
	}
	r.fail = true
	if e = call(false); e == nil {
		t.Fatal("runtime failure ignored")
	}
	bb, mm, xx, oo, e := readSystemOwned(f.Root, systemUnbound)
	if e != nil || !xx || m != mm || !sameFileOwner(o, oo) || string(b) != string(bb) {
		t.Fatal("marker metadata rollback failed", e)
	}
	r.fail = false
	// An unprivileged owner needs write permission to add a user xattr.
	// Restore the exact tested mode before exercising the metadata rejection.
	if err := os.Chmod(f.path(systemUnbound), 0600); err != nil {
		t.Skip(err)
	}
	if err := unix.Setxattr(f.path(systemUnbound), "user.onyx-fixture", []byte("x"), 0); err != nil {
		t.Skip(err)
	}
	if err := os.Chmod(f.path(systemUnbound), 0400); err != nil {
		t.Fatal(err)
	}
	if e = call(false); e == nil {
		t.Fatal("extended metadata silently removed")
	}
}
func TestFixtureOpenFluxOwnershipAndOldJournal(t *testing.T) {
	root := t.TempDir()
	os.Chmod(root, 0700)
	r := &fixtureFluxRuntime{}
	f := FixtureOpenFlux{Root: root, Runtime: r}
	p, _ := openflux.ProfilePaths(root, "main")
	uid, gid := os.Geteuid(), os.Getegid()
	if uid == 0 {
		uid, gid = 12345, 12346
	}
	rel, _ := filepath.Rel(root, p.Key)
	f.Ownership = TrustedFilePolicy{"/" + rel: {UID: uid, GID: gid, Mode: 0440}}
	now := time.Now()
	ctx := context.Background()
	create := func(s OpenFluxState) (OpenFluxState, error) {
		x, e := openflux.MainConfig(nil, "https://docs.yandex.ru/d", "yandex", false, now)
		s.Main = x
		return s, e
	}
	if e := f.ApplyOpenFlux(ctx, create); e != nil {
		t.Fatal(e)
	}
	b, m, ex, o, e := readFluxOwned(root, p.Key)
	if e != nil || !ex || m != 0440 || !sameFileOwner(o, &fileOwner{uid, gid}) {
		t.Fatal("profile key ownership incorrect", e)
	}
	r.fail = true
	rotate := func(s OpenFluxState) (OpenFluxState, error) {
		s.Main, e = openflux.Rotate(s.Main, now.Add(time.Hour))
		return s, e
	}
	if e = f.ApplyOpenFlux(ctx, rotate); e == nil {
		t.Fatal("rotation failure ignored")
	}
	bb, mm, xx, oo, e := readFluxOwned(root, p.Key)
	if e != nil || !xx || m != mm || !sameFileOwner(o, oo) || string(b) != string(bb) {
		t.Fatal("profile key rollback metadata mismatch", e)
	}
	if e = os.WriteFile(f.journal(), []byte(`{"Version":1,"Phase":"prepared"}`), 0600); e != nil {
		t.Fatal(e)
	}
	if e = f.Recover(ctx); e == nil {
		t.Fatal("unknown old journal restored")
	}
	if _, e = os.Stat(f.journal()); e != nil {
		t.Fatal("old journal removed")
	}
}
