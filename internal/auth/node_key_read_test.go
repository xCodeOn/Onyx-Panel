package auth

import (
	"bytes"
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestReadExistingNodeAPIKeyNeverMutates(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	p := filepath.Join(root, "api.key")
	if _, e := ReadExistingNodeAPIKey(p); !os.IsNotExist(e) {
		t.Fatal(e)
	}
	if _, e := os.Lstat(p); !os.IsNotExist(e) {
		t.Fatal("missing key created")
	}
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	if e := os.WriteFile(p, []byte(key+"\n"), 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := ReadExistingNodeAPIKey(p); e == nil {
		t.Fatal("insecure mode accepted")
	}
	if st, e := os.Lstat(p); e != nil || st.Mode().Perm() != 0644 {
		t.Fatal("read unexpectedly changed mode")
	}
	if e := os.Chmod(p, 0600); e != nil {
		t.Fatal(e)
	}
	if got, e := ReadExistingNodeAPIKey(p); e != nil || got != key {
		t.Fatal("valid existing key rejected", e)
	}
	link := p + ".link"
	if e := os.Link(p, link); e != nil {
		t.Fatal(e)
	}
	if _, e := ReadExistingNodeAPIKey(p); e == nil {
		t.Fatal("hardlink accepted")
	}
	if e := os.Remove(link); e != nil {
		t.Fatal(e)
	}
	if e := os.Rename(p, link); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(link, p); e != nil {
		t.Fatal(e)
	}
	if _, e := ReadExistingNodeAPIKey(p); e == nil {
		t.Fatal("symlink accepted")
	}
	if e := os.Remove(p); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(p, []byte("malformed"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := ReadExistingNodeAPIKey(p); e == nil {
		t.Fatal("malformed key accepted")
	}
	if got, e := os.ReadFile(p); e != nil || string(got) != "malformed" {
		t.Fatal("malformed key changed", e)
	}
}
