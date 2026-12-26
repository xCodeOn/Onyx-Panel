package app

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/components"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
)

func addFluxSignedPackage(t *testing.T, c *NativeComponentController, tag, payload string) string {
	t.Helper()
	dir := filepath.Join(c.path(componentPackages), "openflux", tag)
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	b := componentELFFixture(payload)
	h := sha256.Sum256(b)
	digest := hex.EncodeToString(h[:])
	m := ComponentManifest{Format: 1, Component: "openflux", Tag: tag, Version: strings.TrimPrefix(tag, "v"), SHA256: digest, Size: int64(len(b))}
	raw, _ := json.Marshal(m)
	key := ed25519.NewKeyFromSeed([]byte(strings.Repeat("x", 32)))
	for name, bytes := range map[string][]byte{"manifest.json": raw, "manifest.sig": ed25519.Sign(key, raw), "binary": b} {
		if e := os.WriteFile(filepath.Join(dir, name), bytes, 0600); e != nil {
			t.Fatal(e)
		}
	}
	return digest
}
func TestOpenFluxComponentPinCommitAndInterruptedRollback(t *testing.T) {
	c, r, f, _ := componentFixture(t)
	ctx := context.Background()
	spec := components.Specs()["openflux"]
	initial := addFluxSignedPackage(t, c, "v1.0.0", "old-flux")
	next := addFluxSignedPackage(t, c, "v2.0.0", "new-flux")
	_ = addFluxSignedPackage(t, c, "v3.0.0", "failed-flux")
	if e := os.MkdirAll(filepath.Dir(c.path(spec.Binary)), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(c.path(spec.Binary), componentELFFixture("old-flux"), 0755); e != nil {
		t.Fatal(e)
	}
	// Preserve exact pin formatting on rollback, not only its digest.
	if e := os.WriteFile(c.path(migrate.OpenFluxDigestPath), []byte(initial+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(filepath.Dir(c.path(migrate.OpenFluxDigestPath)), 0710); e != nil {
		t.Fatal(e)
	}

	runtime := &OpenFluxServiceRuntime{Root: c.Root, CoreSHA256: initial, CoreDigest: func() (string, error) { return c.readQualifiedCoreDigest("openflux", initial) }}
	if e := runtime.verifyCore(); e != nil {
		t.Fatal(e)
	}
	target := components.Target{Component: "openflux", Tag: "v2.0.0", Mode: "asset", JobID: strings.Repeat("e", 32)}
	if _, e := c.Start(ctx, target); e != nil {
		t.Fatal(e)
	}
	if e := c.RunComponentJob(ctx); e != nil {
		t.Fatal(e)
	}
	if job, e := c.Status(ctx, target); e != nil || job.Phase != "done" {
		t.Fatal(job, e)
	}
	if pin, e := os.ReadFile(c.path(migrate.OpenFluxDigestPath)); e != nil || string(pin) != next+"\n" {
		t.Fatal("new OpenFlux pin not published", e)
	}
	if e := runtime.verifyCore(); e != nil {
		t.Fatal("stale static digest not refreshed", e)
	}
	if r.rebinds != 0 || r.preSwitch != 0 {
		t.Fatal("OpenFlux unexpectedly used Xray rebinding")
	}
	proof, e := os.ReadFile(c.path(openFluxInstalledProofPath))
	if e != nil {
		t.Fatal(e)
	}
	f.phase = "inactive"
	f.job = "0"
	r.fail = true
	r.restoreFail = true
	target.Tag = "v3.0.0"
	target.JobID = strings.Repeat("f", 32)
	if _, e = c.Start(ctx, target); e != nil {
		t.Fatal(e)
	}
	if e = c.RunComponentJob(ctx); e == nil {
		t.Fatal("interrupted service restore incorrectly succeeded")
	}
	if e = runtime.verifyCore(); e == nil {
		t.Fatal("OpenFlux operation allowed during maintenance")
	}
	if job, e := c.Status(ctx, target); e != nil || job.Phase != "running" {
		t.Fatal(job, e)
	}
	r.restoreFail = false
	if e = c.RunComponentJob(ctx); e != nil {
		t.Fatal(e)
	}
	if pin, e := os.ReadFile(c.path(migrate.OpenFluxDigestPath)); e != nil || string(pin) != next+"\n" {
		t.Fatal("prior OpenFlux pin not restored", e)
	}
	if got, e := os.ReadFile(c.path(openFluxInstalledProofPath)); e != nil || string(got) != string(proof) {
		t.Fatal("prior committed proof lost")
	}
	if job, e := c.Status(ctx, target); e != nil || job.Phase != "failed" {
		t.Fatal(job, e)
	}
	if e = runtime.verifyCore(); e != nil {
		t.Fatal("prior OpenFlux runtime not restored", e)
	}
	if e = os.WriteFile(c.path(openFluxInstalledProofPath), []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = runtime.verifyCore(); e == nil {
		t.Fatal("tampered OpenFlux proof accepted")
	}
}
