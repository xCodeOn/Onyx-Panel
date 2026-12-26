package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/auth"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
)

func TestPrepareBootstrapInputPrivateFixture(t *testing.T) {
	root, e := os.MkdirTemp("/tmp", "onyx-prepare-test-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(root)
	if e = os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	r, q := filepath.Join(root, "release.pub"), filepath.Join(root, "qualification.pub")
	for p, b := range map[string][]byte{r: bytes.Repeat([]byte{1}, 32), q: bytes.Repeat([]byte{2}, 32)} {
		if e = os.WriteFile(p, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	args := func(out string) []string {
		return []string{"--domain", "fixture.example", "--email", "admin@fixture.example", "--admin", "fixture-admin", "--tuic-sha256", strings.Repeat("a", 64), "--public-key", r, "--qualification-key", q, "--output", out}
	}
	out := filepath.Join(root, "settings.json")
	const pw = "StrongFixturePassword!123"
	if e = prepareBootstrap(args(out), strings.NewReader(pw+"\n")); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(out)
	if e != nil {
		t.Fatal(e)
	}
	if bytes.Contains(raw, []byte(pw)) {
		t.Fatal("plaintext password persisted")
	}
	if fi, e := os.Stat(out); e != nil || fi.Mode().Perm() != 0600 {
		t.Fatal("output not private")
	}
	var input migrate.BootstrapInput
	if e = json.Unmarshal(raw, &input); e != nil || !auth.CheckPassword(pw, input.AdminHash) {
		t.Fatal("invalid generated settings/hash")
	}
	if input.Domain != "fixture.example" || input.MTProtoHost != input.Domain || bytes.Equal(input.SessionKey, input.TUICBridgeKey) {
		t.Fatal("bootstrap settings incorrect")
	}
	plan, e := migrate.RenderBootstrap(input)
	if e != nil || plan.ProductionAllowed {
		t.Fatal("settings changed production contract")
	}
	if e = prepareBootstrap(args(out), strings.NewReader(pw+"\n")); e == nil {
		t.Fatal("overwrote private input")
	}
	raw2, _ := os.ReadFile(out)
	if !bytes.Equal(raw, raw2) {
		t.Fatal("existing settings modified")
	}
	out2 := filepath.Join(root, "second.json")
	if e = prepareBootstrap(args(out2), strings.NewReader(pw+"\r\n")); e != nil {
		t.Fatal(e)
	}
	var second migrate.BootstrapInput
	b2, _ := os.ReadFile(out2)
	if e = json.Unmarshal(b2, &second); e != nil || input.PrimarySecret == second.PrimarySecret || input.PanelPath == second.PanelPath || input.XrayPath == second.XrayPath || bytes.Equal(input.SessionKey, second.SessionKey) {
		t.Fatal("generated values unexpectedly reused")
	}
	for name, password := range map[string]string{"short": "short", "too-long": strings.Repeat("a", 131), "control": pw + "\x00", "bare-CR": pw + "\r"} {
		p := filepath.Join(root, name+".json")
		if e = prepareBootstrap(args(p), strings.NewReader(password)); e == nil {
			t.Fatalf("%s password accepted", name)
		}
		if _, e = os.Lstat(p); !os.IsNotExist(e) {
			t.Fatalf("%s output created", name)
		}
	}
	unsecured := filepath.Join(root, "public")
	if e = os.Mkdir(unsecured, 0755); e != nil {
		t.Fatal(e)
	}
	if e = prepareBootstrap(args(filepath.Join(unsecured, "bad.json")), strings.NewReader(pw)); e == nil {
		t.Fatal("public output dir accepted")
	}
	symlink := filepath.Join(root, "link")
	if e = os.Symlink(root, symlink); e != nil {
		t.Fatal(e)
	}
	if e = prepareBootstrap(args(filepath.Join(symlink, "bad.json")), strings.NewReader(pw)); e == nil {
		t.Fatal("symlink output ancestor accepted")
	}
	if e = os.Symlink(out, filepath.Join(root, "existing-link")); e != nil {
		t.Fatal(e)
	}
	if e = prepareBootstrap(args(filepath.Join(root, "existing-link")), strings.NewReader(pw)); e == nil {
		t.Fatal("existing output symlink accepted")
	}
	if e = os.WriteFile(q, bytes.Repeat([]byte{1}, 32), 0600); e != nil {
		t.Fatal(e)
	}
	if e = prepareBootstrap(args(filepath.Join(root, "duplicate-key.json")), strings.NewReader(pw)); e == nil {
		t.Fatal("non-independent keys accepted")
	}
}
