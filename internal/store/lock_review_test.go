package store

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWithLockRejectsHardlinkAndUnrelatedFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	linked := filepath.Join(dir, "linked.lock")
	if e := os.WriteFile(target, []byte("unrelated"), 0644); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(target, 0644); e != nil {
		t.Fatal(e)
	}
	if e := os.Link(target, linked); e != nil {
		t.Fatal(e)
	}
	callback := func() error { t.Fatal("unsafe lock callback executed"); return nil }
	if e := WithLock(linked, callback); e == nil {
		t.Fatal("hardlink accepted")
	}
	if fi, e := os.Stat(target); e != nil || fi.Mode().Perm() != 0644 {
		t.Fatal("target changed", e)
	}
	if e := WithLock(target, callback); e == nil {
		t.Fatal("nonempty existing file accepted")
	}
	empty := filepath.Join(dir, "public.lock")
	if e := os.WriteFile(empty, nil, 0644); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(empty, 0644); e != nil {
		t.Fatal(e)
	}
	if e := WithLock(empty, callback); e == nil {
		t.Fatal("public existing lock accepted")
	}
	if fi, e := os.Stat(empty); e != nil || fi.Mode().Perm() != 0644 {
		t.Fatal("public lock chmod", e)
	}
	private := filepath.Join(dir, "real.lock")
	count := 0
	for i := 0; i < 2; i++ {
		if e := WithLock(private, func() error { count++; return nil }); e != nil {
			t.Fatal(e)
		}
	}
	if count != 2 {
		t.Fatal(count)
	}
}
