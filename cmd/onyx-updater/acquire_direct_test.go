package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAcquireDirectMetadataRegularAndLength(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trusted-key")
	want := strings.Repeat("q", 32)
	if e := os.WriteFile(path, []byte(want), 0644); e != nil {
		t.Fatal(e)
	}
	if b, e := readAcquisitionMetadata(path, 32, true); e != nil || string(b) != want {
		t.Fatal("valid explicit public key refused", e)
	}
	if _, e := readAcquisitionMetadata(path, 33, true); e == nil {
		t.Fatal("wrong key length accepted")
	}
	if _, e := readAcquisitionMetadata(path, 31, false); e == nil {
		t.Fatal("oversized metadata accepted")
	}
	if b, e := readAcquisitionMetadata(path, 64, false); e != nil || string(b) != want {
		t.Fatal("bounded manifest mode failed", e)
	}
}

func TestAcquireDirectMetadataRejectsUnsafeFilesAndParents(t *testing.T) {
	for _, kind := range []string{"final symlink", "hardlink", "FIFO", "writable file", "writable ancestor", "symlink ancestor"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "key")
			other := filepath.Join(dir, "other")
			want := []byte(strings.Repeat("q", 32))
			switch kind {
			case "final symlink":
				if e := os.WriteFile(other, want, 0600); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(other, path); e != nil {
					t.Fatal(e)
				}
			case "hardlink":
				if e := os.WriteFile(other, want, 0600); e != nil {
					t.Fatal(e)
				}
				if e := os.Link(other, path); e != nil {
					t.Fatal(e)
				}
			case "FIFO":
				if e := unix.Mkfifo(path, 0600); e != nil {
					t.Fatal(e)
				}
			case "writable file":
				if e := os.WriteFile(path, want, 0600); e != nil {
					t.Fatal(e)
				}
				if e := os.Chmod(path, 0666); e != nil {
					t.Fatal(e)
				}
			case "writable ancestor":
				if e := os.WriteFile(path, want, 0600); e != nil {
					t.Fatal(e)
				}
				if e := os.Chmod(dir, 0777); e != nil {
					t.Fatal(e)
				}
			case "symlink ancestor":
				if e := os.WriteFile(path, want, 0600); e != nil {
					t.Fatal(e)
				}
				link := filepath.Join(t.TempDir(), "link")
				if e := os.Symlink(dir, link); e != nil {
					t.Fatal(e)
				}
				path = filepath.Join(link, "key")
			}
			if _, e := readAcquisitionMetadata(path, 32, true); e == nil {
				t.Fatal("unsafe key accepted")
			}
		})
	}
}

func TestAcquireDirectKeysOutsidePackageAndStage(t *testing.T) {
	base := t.TempDir()
	pkg := filepath.Join(base, "package")
	stage := filepath.Join(pkg, "files")
	pub := filepath.Join(base, "release.pub")
	qkey := filepath.Join(base, "review.pub")
	if e := validateAcquisitionInputs(pkg, stage, pub, qkey); e != nil {
		t.Fatal("operator-separated key paths refused", e)
	}
	for _, v := range [][2]string{{pub, pub}, {filepath.Join(pkg, "untrusted.pub"), qkey}, {pub, filepath.Join(pkg, "untrusted.pub")}, {filepath.Join(stage, "untrusted.pub"), qkey}, {pub, filepath.Join(stage, "untrusted.pub")}, {"relative.pub", qkey}} {
		if e := validateAcquisitionInputs(pkg, stage, v[0], v[1]); e == nil {
			t.Fatal("untrusted key path accepted", v)
		}
	}
	unrelatedStage := filepath.Join(base, "stage-other")
	if e := validateAcquisitionInputs(pkg, unrelatedStage, pub, filepath.Join(unrelatedStage, "review.pub")); e == nil {
		t.Fatal("stage-owned key accepted")
	}
	// This CLI refusal must occur before reading any signed metadata or doing
	// networking. Deliberately leave metadata/package paths absent.
	e := acquireDirect(context.Background(), []string{"--package", pkg, "--stage", stage, "--public-key", filepath.Join(pkg, "key.pub"), "--qualification-key", qkey})
	if e == nil || !strings.Contains(e.Error(), "outside package and staging trees") {
		t.Fatal("CLI did not refuse package-controlled trusted key before IO", e)
	}
}
