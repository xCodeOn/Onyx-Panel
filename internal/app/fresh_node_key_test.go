package app

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/auth"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/ui"
)

func TestFreshBootstrapNodeAPIKeyAuthenticatesWithoutMutation(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	in := migrate.BootstrapInput{Domain: "fixture.example", Email: "admin@fixture.example", MTProtoHost: "192.0.2.1", PanelPath: "/panel-0123456789abcdef0123456789abcdef", XrayPath: "/vless-0123456789abcdef01234567", AdminName: "fixture-admin", AdminHash: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 48)), PrimarySecret: strings.Repeat("a", 32), SessionKey: bytes.Repeat([]byte{11}, 32), TUICBridgeKey: bytes.Repeat([]byte{12}, 32), ReleasePublicKey: ed25519.PublicKey(bytes.Repeat([]byte{13}, 32)), QualificationPublicKey: ed25519.PublicKey(bytes.Repeat([]byte{14}, 32)), TUICCoreSHA256: strings.Repeat("b", 64), XrayCoreSHA256: migrate.XrayVerifiedBaselineBinarySHA256}
	p, e := migrate.RenderBootstrapFixture(root, in)
	if e != nil {
		t.Fatal(e)
	}
	const apiPath = "/var/lib/onyx-panel/api.key"
	artifact, ok := p.Artifact(apiPath)
	if !ok || artifact.Mode != 0600 || !artifact.Sensitive || artifact.Owner != "root" || artifact.Group != "root" {
		t.Fatal("missing private bootstrap node credential")
	}
	keyBytes := artifact.Content
	key := strings.TrimSpace(string(keyBytes))
	decoded, e := base64.RawURLEncoding.DecodeString(key)
	if e != nil || len(decoded) != 32 || len(key) != 43 || bytes.Equal(decoded, in.SessionKey) || !auth.NodeBearerValid("Bearer "+key, key) {
		t.Fatal("invalid or non-separated bootstrap node credential")
	}
	other := in
	other.SessionKey = bytes.Repeat([]byte{15}, 32)
	q, e := migrate.RenderBootstrap(other)
	if e != nil {
		t.Fatal(e)
	}
	otherKey, ok := q.Artifact(apiPath)
	if !ok || bytes.Equal(otherKey.Content, keyBytes) {
		t.Fatal("node credential not unique to installation")
	}
	repeat, e := migrate.RenderBootstrap(in)
	if e != nil {
		t.Fatal(e)
	}
	same, ok := repeat.Artifact(apiPath)
	if !ok || !bytes.Equal(same.Content, keyBytes) {
		t.Fatal("node credential not stable for deterministic recovery")
	}
	public, e := json.Marshal(p)
	if e != nil || bytes.Contains(public, []byte(key)) {
		t.Fatal("private credential leaks into plan")
	}
	path := filepath.Join(root, apiPath)
	before, e := os.Lstat(path)
	if e != nil || before.Mode().Perm() != 0600 {
		t.Fatal("node key mode", e)
	}
	stageFixtureDashboardFonts(t, root)
	cfg := Config{Root: root, Paths: store.Under(root), Prefix: in.PanelPath, Domain: in.Domain, Version: "4.0.0-candidate", Lifetime: context.Background()}
	if e = ValidateCandidate(cfg); e != nil {
		t.Fatal(e)
	}
	a, e := New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	if a.nodeKey != key {
		t.Fatal("node runtime failed to load exact bootstrap key")
	}
	w := req(a, "GET", "/onyx-api/v1/status", "", "", key, "")
	if w.Code != 200 {
		t.Fatal("valid bootstrap node key rejected", w.Code)
	}
	var status store.Document
	if json.Unmarshal(w.Body.Bytes(), &status) != nil || !store.Boolean(status["ok"]) || store.String(status["domain"]) != in.Domain || store.Integer(status["api_version"]) != 1 {
		t.Fatal("incorrect node status")
	}
	for _, bad := range []string{"", strings.Repeat("z", 43)} {
		if w = req(a, "GET", "/onyx-api/v1/status", "", "", bad, ""); w.Code != 401 {
			t.Fatal("wrong node key accepted", w.Code)
		}
	}
	after, e := os.Lstat(path)
	actual, readErr := os.ReadFile(path)
	if e != nil || readErr != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() || before.ModTime() != after.ModTime() || !bytes.Equal(actual, keyBytes) {
		t.Fatal("candidate startup modified node key")
	}
	// Exercise live-required branch exclusively with explicitly supplied fixture
	// paths. Missing key must never be silently created or permit readiness.
	strict := cfg
	strict.Root = "/"
	fixtureRenderer := func(path, version string) (*ui.Renderer, error) { return ui.NewForRoot(path, version, root) }
	if e = validateCandidateWithRenderer(strict, fixtureRenderer); e != nil {
		t.Fatal(e)
	}
	if _, e = newWithRenderer(strict, fixtureRenderer); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e = validateCandidateWithRenderer(strict, fixtureRenderer); e == nil {
		t.Fatal("production candidate accepted missing node key")
	}
	if _, e = newWithRenderer(strict, fixtureRenderer); e == nil {
		t.Fatal("production app accepted missing node key")
	}
	if _, e = os.Lstat(path); !os.IsNotExist(e) {
		t.Fatal("missing key silently created", e)
	}
	if _, e = New(cfg); e != nil {
		t.Fatal("isolated no-node fixture compatibility changed", e)
	}

}
