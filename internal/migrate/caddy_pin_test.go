package migrate

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPinnedCaddyCoreIdentity(t *testing.T) {
	if ProductionAllowed() {
		t.Fatal("test must not execute real production path")
	}
	if _, e := OpenPinnedCaddyCore(nil); !errors.Is(e, ErrProductionLocked) {
		t.Fatal(e)
	}
	p, e := RenderBootstrap(bootstrapInput())
	if e != nil {
		t.Fatal(e)
	}
	a, ok := p.Artifact("/etc/systemd/system/caddy.service")
	if !ok || !strings.Contains(string(a.Content), "ExecStart="+CaddyCorePath+" run ") {
		t.Fatal("bootstrap service does not use exact approved Caddy")
	}
	root := t.TempDir()
	path := filepath.Join(root, CaddyCorePath)
	if e = os.MkdirAll(filepath.Dir(path), 0755); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, make([]byte, 100000), 0755); e != nil {
		t.Fatal(e)
	}
	if f, e := openPinnedCaddyAt(root, uint32(os.Geteuid())); e == nil {
		f.Close()
		t.Fatal("unapproved binary accepted")
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	archive := os.Getenv("ONYX_CADDY_PINNED_ARCHIVE")
	if archive == "" {
		t.Log("actual signed baseline Caddy archive not supplied; structural and tamper gates verified")
		return
	}
	b, _, e := read(archive, 32<<20)
	if e != nil {
		t.Fatal(e)
	}
	h256, h512 := sha256.Sum256(b), sha512.Sum512(b)
	if hex.EncodeToString(h256[:]) != caddyArchiveSHA256 || hex.EncodeToString(h512[:]) != caddyArchiveSHA512 {
		t.Fatal("archive pin mismatch")
	}
	src, e := os.Open(archive)
	if e != nil {
		t.Fatal(e)
	}
	defer src.Close()
	gz, e := gzip.NewReader(src)
	if e != nil {
		t.Fatal(e)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	found := false
	for {
		hdr, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			t.Fatal(e)
		}
		if hdr.Name != "caddy" {
			continue
		}
		if found || hdr.Typeflag != tar.TypeReg || hdr.Size < 1 || hdr.Size > 64<<20 {
			t.Fatal("unexpected pinned member")
		}
		found = true
		out, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
		if e != nil {
			t.Fatal(e)
		}
		n, e := io.Copy(out, tr)
		ce := out.Close()
		if e != nil || ce != nil || n != hdr.Size {
			t.Fatal("copy failure", e, ce)
		}
	}
	if !found {
		t.Fatal("missing Caddy member")
	}
	f, e := openPinnedCaddyAt(root, uint32(os.Geteuid()))
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil || hex.EncodeToString(h.Sum(nil)) != CaddyCoreSHA256 {
		t.Fatal("opened inode digest invalid", e)
	}
	// Hardlink and substitution cannot reuse an otherwise correct binary.
	link := path + ".link"
	if e = os.Link(path, link); e != nil {
		t.Fatal(e)
	}
	if bad, e := openPinnedCaddyAt(root, uint32(os.Geteuid())); e == nil {
		bad.Close()
		t.Fatal("hardlinked core accepted")
	}
	if e = os.Remove(link); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(path, link); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(link, path); e != nil {
		t.Fatal(e)
	}
	if bad, e := openPinnedCaddyAt(root, uint32(os.Geteuid())); e == nil {
		bad.Close()
		t.Fatal("symlinked core accepted")
	}
}

func TestCaddyValidationEnvironmentPrivateCleanup(t *testing.T) {
	if _, _, e := NewCaddyValidationEnvironment(nil); !errors.Is(e, ErrProductionLocked) {
		t.Fatal(e)
	}
	base := t.TempDir()
	if e := os.Chmod(base, 0700); e != nil {
		t.Fatal(e)
	}
	existing := filepath.Join(base, "existing-service-state")
	if e := os.WriteFile(existing, []byte("unchanged"), 0600); e != nil {
		t.Fatal(e)
	}
	env, cleanup, e := newCaddyValidationEnvironment(base, uint32(os.Geteuid()))
	if e != nil {
		t.Fatal(e)
	}
	if len(env) != 4 {
		t.Fatal(env)
	}
	for _, item := range env {
		_, p, ok := strings.Cut(item, "=")
		if !ok || !strings.HasPrefix(p, base+"/") {
			t.Fatal("wrong environment", item)
		}
		fi, e := os.Lstat(p)
		if e != nil || !fi.IsDir() || fi.Mode().Perm() != 0700 {
			t.Fatal("unsafe scratch", e)
		}
		if e = os.WriteFile(filepath.Join(p, "parser-owned"), []byte("temporary"), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e = cleanup(); e != nil {
		t.Fatal(e)
	}
	entries, e := os.ReadDir(base)
	if e != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(existing) {
		t.Fatal("unexpected parser leftovers", entries, e)
	}
	got, e := os.ReadFile(existing)
	if e != nil || string(got) != "unchanged" {
		t.Fatal("existing storage changed", e)
	}
}
