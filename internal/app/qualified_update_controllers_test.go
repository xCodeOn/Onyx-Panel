package app

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/components"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

func qualifiedPackageFixture(t *testing.T, dir, version string, seq uint64, releaseKey, qualificationKey ed25519.PrivateKey, source string) (update.SignedManifest, string) {
	t.Helper()
	artifacts := filepath.Join(dir, "files")
	if e := os.MkdirAll(filepath.Join(artifacts, "bin"), 0700); e != nil {
		t.Fatal(e)
	}
	m := update.Manifest{Format: 1, Version: version, Sequence: seq}
	panelDigest := ""
	for _, name := range []string{"onyx-panel", "onyx-updater", "onyx-helper"} {
		b := []byte(name + version)
		hash := sha256.Sum256(b)
		svc := ""
		if name == "onyx-panel" {
			svc = "onyx-panel"
			panelDigest = hex.EncodeToString(hash[:])
		}
		m.Files = append(m.Files, update.Artifact{Path: "bin/" + name, SHA256: hex.EncodeToString(hash[:]), Size: int64(len(b)), Mode: 0755, Service: svc})
		if e := os.WriteFile(filepath.Join(artifacts, "bin", name), b, 0755); e != nil {
			t.Fatal(e)
		}
	}
	signed, e := update.Sign(m, releaseKey)
	if e != nil {
		t.Fatal(e)
	}
	qual, e := migrate.Sign(migrate.Manifest{Format: 1, Source: source, Target: version, Scope: migrate.ScopeProduction, BinarySHA256: panelDigest, Passed: migrate.RequiredQualifications()}, qualificationKey)
	if e != nil {
		t.Fatal(e)
	}
	for name, b := range map[string][]byte{"manifest.json": signed.Manifest, "manifest.sig": signed.Signature, "qualification.json": qual.Manifest, "qualification.sig": qual.Signature} {
		if e = os.WriteFile(filepath.Join(dir, name), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	return signed, panelDigest
}
func TestQualifiedCurrentAndPackageSelection(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	_ = os.Chmod(root, 0700)
	release := ed25519.NewKeyFromSeed([]byte(strings.Repeat("r", 32)))
	qual := ed25519.NewKeyFromSeed([]byte(strings.Repeat("q", 32)))
	sched := &ExternalUpdateScheduler{Root: root, Commands: &updateSystemdFixture{phase: "inactive", job: "0"}}
	olddir := filepath.Join(root, "old")
	old, digest := qualifiedPackageFixture(t, olddir, "3.1.5", 1, release, qual, migrate.SourceFresh)
	pub := release.Public().(ed25519.PublicKey)
	engine := update.Engine{Root: sched.path(qualifiedReleaseTree), PublicKey: pub, Fetcher: update.DirectoryFetcher{Directory: filepath.Join(olddir, "files")}, Controller: &updateFixtureController{}}
	if _, e := engine.Apply(ctx, old); e != nil {
		t.Fatal(e)
	}
	id, e := readQualifiedIdentity(ctx, sched, pub)
	if e != nil || id.Version != "3.1.5" || id.Sequence != 1 || id.BinarySHA256 != digest || !updateHex(id.ID, 32) {
		t.Fatal(id, e)
	}
	// Current signed tree must remain read-only verifiable during exactly the
	// externally supervised finalizing or rollback-finalizing phase.
	journal := filepath.Join(engine.Root, ".onyx-update-journal.json")
	type tx struct {
		Previous string   `json:"previous,omitempty"`
		Next     string   `json:"next"`
		Services []string `json:"services"`
		Phase    string   `json:"phase,omitempty"`
	}
	other := strings.Repeat("a", 64)
	if other == id.ID {
		other = strings.Repeat("b", 64)
	}
	writeJ := func(j tx) {
		b, _ := json.Marshal(j)
		if e := os.WriteFile(journal, b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	for _, j := range []tx{{other, id.ID, []string{"onyx-panel"}, "finalizing"}, {id.ID, other, []string{"onyx-panel"}, "rollback-finalizing"}} {
		writeJ(j)
		if got, e := readQualifiedIdentity(ctx, sched, pub); e != nil || got != id {
			t.Fatal("valid finalizing identity blocked", got, e)
		}
		if _, e := engine.Plan(ctx, old); e == nil {
			t.Fatal("normal planning permitted during journal")
		}
	}
	for _, j := range []tx{{other, id.ID, []string{"onyx-panel"}, "switching"}, {other, id.ID, []string{"onyx-panel"}, "rollback-finalizing"}, {other, id.ID, []string{"xray"}, "finalizing"}} {
		writeJ(j)
		if _, e := readQualifiedIdentity(ctx, sched, pub); e == nil {
			t.Fatal("invalid finalizing journal accepted")
		}
	}
	if e = os.Remove(journal); e != nil {
		t.Fatal(e)
	}

	dir := filepath.Join(sched.path(migrate.UpdatePackagesPath), "v4")
	qualifiedPackageFixture(t, dir, "4.0.0", 2, release, qual, id.Version)
	source := QualifiedLocalUpdateSource{scheduler: sched, ReleaseKey: pub, QualificationKey: qual.Public().(ed25519.PublicKey), CurrentVersion: id.Version, CurrentSequence: id.Sequence}
	packages, e := source.List(ctx)
	if e != nil || len(packages) != 1 || packages[0].ArtifactsDir != filepath.Join(dir, "files") {
		t.Fatal(packages, e)
	}
	// Independent qualification receipt must be bound to exact old release.
	qualifiedPackageFixture(t, dir, "4.0.0", 2, release, qual, "3.1.4")
	if _, e = source.List(ctx); e == nil {
		t.Fatal("qualification for different old release accepted")
	}
	// Signature and complete current tree, not version string, are authoritative.
	if e = os.WriteFile(filepath.Join(engine.Root, "current/bin/onyx-helper"), []byte("tampered"), 0755); e != nil {
		t.Fatal(e)
	}
	if _, e = readQualifiedIdentity(ctx, sched, pub); e == nil {
		t.Fatal("corrupt active release reported qualified")
	}
}

type inventoryFixture func(platform.Command) (platform.Result, error)

func (f inventoryFixture) Run(_ context.Context, c platform.Command) (platform.Result, error) {
	return f(c)
}
func TestQualifiedComponentInventoryAndGate(t *testing.T) {
	if _, e := PrepareQualifiedUpdateControllers(context.Background(), QualifiedUpdateControllerInput{}); !errors.Is(e, migrate.ErrProductionLocked) {
		t.Fatal("factory preview gate bypass", e)
	}
	c := &NativeComponentController{Root: "/"}
	if e := c.ValidateQualifiedComponentBinary(context.Background(), components.Specs()["xray"], "/tmp/candidate"); !errors.Is(e, migrate.ErrProductionLocked) {
		t.Fatal("validator preview gate bypass", e)
	}
	f := inventoryFixture(func(cmd platform.Command) (platform.Result, error) {
		if cmd.Executable != platform.Systemctl || cmd.Args[len(cmd.Args)-1] != "onyx-panel-openflux*.service" {
			t.Fatal("unexpected inventory command")
		}
		return platform.Result{Stdout: "onyx-panel-openflux.service loaded active running Main\nonyx-panel-openflux-0123456789abcdef.service loaded inactive dead Profile\n"}, nil
	})
	units, e := qualifiedComponentInventory(f)(context.Background(), components.Specs()["openflux"])
	if e != nil || len(units) != 2 {
		t.Fatal(units, e)
	}
	f = inventoryFixture(func(platform.Command) (platform.Result, error) {
		return platform.Result{Stdout: "onyx-panel.service loaded active running Wrong\n"}, nil
	})
	if _, e = qualifiedComponentInventory(f)(context.Background(), components.Specs()["openflux"]); e == nil {
		t.Fatal("unapproved unit accepted")
	}
	f = inventoryFixture(func(platform.Command) (platform.Result, error) {
		return platform.Result{Stdout: "onyx-panel-openflux.service loaded failed failed Main\n"}, nil
	})
	if _, e = qualifiedComponentInventory(f)(context.Background(), components.Specs()["openflux"]); e == nil {
		t.Fatal("unhealthy profile silently omitted")
	}
}
