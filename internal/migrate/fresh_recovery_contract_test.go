package migrate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// A fresh artifact target traversing a symlink outside the authorized fixture
// must be rejected before *any* account, service or publication side effect.
func TestFreshRecoveryContractRejectAncestorSymlink(t *testing.T) {
	eng, p, r, _ := freshFixturePrepared(t, false)
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(eng.Root, "usr"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(eng.Root, "usr/local")); err != nil {
		t.Fatal(err)
	}
	if err := eng.preflight(context.Background(), p); err == nil {
		t.Fatal("fresh plan accepted symlink ancestor outside authorized root")
	}
	for _, state := range []map[string]bool{r.accounts, r.active, r.enabled} {
		if len(state) != 0 {
			t.Fatal("preflight mutated runtime", state)
		}
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
		t.Fatalf("outside state changed: %v %v", entries, err)
	}
}

// A recovered receipt is constrained by actual deterministic bootstrap policy.
// A forged 'owned' flag can otherwise quarantine an entire unrelated /usr or
// /etc ancestor when rollback attempts to remove a nonempty directory.
func TestFreshRecoveryContractRejectForgedDirectoryMetadata(t *testing.T) {
	_, p, _, _ := freshFixturePrepared(t, false)
	base := freshReceipt{Kind: "fresh", Phase: "rollback", ReleaseID: p.id, Target: p.manifest.Version, BinaryHash: p.digest}
	tests := []freshCreated{
		{Path: "/usr", Mode: 0755, UID: 0, GID: 0, Owned: true},
		{Path: "/etc/onyx-panel", Mode: 0777, UID: 0, GID: 0, Owned: true},
		{Path: "/etc/onyx-panel", Mode: 0710, UID: 0, GID: 0, Owned: false},
	}
	for _, d := range tests {
		t.Run(fmt.Sprintf("%s/%04o", d.Path, d.Mode), func(t *testing.T) {
			j := base
			j.Directories = []freshCreated{d}
			if err := validateFreshJournal(p, j); err == nil {
				t.Fatalf("unsafe fresh recovery directory receipt accepted: %+v", d)
			}
		})
	}
}

// A fresh transaction may use a pre-existing, safe root directory but never
// owns its unrelated files. The failed candidate must leave its pointer absent
// and keep even unrelated bytes in that shared root unchanged.
func TestFreshRecoveryContractPreserveSharedReleaseRoot(t *testing.T) {
	eng, p, _, stage := freshFixturePrepared(t, true)
	releaseRoot := filepath.Join(eng.Root, "opt/onyx-next")
	if err := os.MkdirAll(releaseRoot, 0755); err != nil {
		t.Fatal(err)
	}
	unrelated := filepath.Join(releaseRoot, "independent-admin-note")
	const keep = "retain original bytes\n"
	if err := os.WriteFile(unrelated, []byte(keep), 0640); err != nil {
		t.Fatal(err)
	}
	report, e := eng.applyPrepared(context.Background(), SignedManifest{}, p, stage)
	if e == nil || !report.RolledBack || report.Committed {
		t.Fatalf("unexpected result %+v %v", report, e)
	}
	if _, err := os.Lstat(filepath.Join(releaseRoot, "current")); !os.IsNotExist(err) {
		t.Fatal("failed candidate pointer retained", err)
	}
	got, err := os.ReadFile(unrelated)
	if err != nil || string(got) != keep {
		t.Fatalf("unrelated bytes lost: %q %v", got, err)
	}
	fi, err := os.Lstat(unrelated)
	if err != nil || fi.Mode().Perm() != 0640 {
		t.Fatalf("unrelated metadata changed: %v %v", fi, err)
	}
}

func TestFreshRecoveryContractInterruptedPublication(t *testing.T) {
	for _, kind := range []string{"partial", "published", "foreign-symlink"} {
		t.Run(kind, func(t *testing.T) {
			eng, p, _, _ := freshFixturePrepared(t, false)
			a, ok := p.plan.Artifact("/etc/onyx-panel/primary-secret")
			if !ok {
				t.Fatal("artifact missing")
			}
			target := filepath.Join(eng.Root, a.Path)
			if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
				t.Fatal(err)
			}
			tempRel := freshTemporaryPath(p.id, a.Path)
			temp := filepath.Join(eng.Root, tempRel)
			uid, gid := os.Geteuid(), os.Getegid()
			j := freshReceipt{Kind: "fresh", Phase: "prepared", ReleaseID: p.id, Target: p.manifest.Version, BinaryHash: p.digest, Files: []freshCreated{{Path: a.Path, Hash: hash(a.Content), Mode: a.Mode, UID: uid, GID: gid, Owner: a.Owner, Group: a.Group, TempPath: tempRel}}}
			if err := validateFreshJournal(p, j); err != nil {
				t.Fatal("legitimate interrupted receipt rejected", err)
			}
			unrelated := filepath.Join(filepath.Dir(target), "unrelated")
			if err := os.WriteFile(unrelated, []byte("keep"), 0600); err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "partial":
				if err := os.WriteFile(temp, []byte("partial secret"), 0600); err != nil {
					t.Fatal(err)
				}
			case "published":
				if err := os.WriteFile(target, a.Content, os.FileMode(a.Mode)); err != nil {
					t.Fatal(err)
				}
			case "foreign-symlink":
				if err := os.Symlink(unrelated, temp); err != nil {
					t.Fatal(err)
				}
			}
			e := eng.rollbackFresh(p, j)
			if kind == "foreign-symlink" {
				if e == nil {
					t.Fatal("foreign temp symlink accepted")
				}
				if _, e = os.Lstat(temp); e != nil {
					t.Fatal("foreign symlink changed", e)
				}
			} else {
				if e != nil {
					t.Fatal(e)
				}
				for _, p := range []string{temp, target} {
					if _, e = os.Lstat(p); !os.IsNotExist(e) {
						t.Fatal("failed artifact remains", p, e)
					}
				}
			}
			got, e := os.ReadFile(unrelated)
			if e != nil || string(got) != "keep" {
				t.Fatal("unrelated file modified", e)
			}
		})
	}
}

func TestFreshRecoveryContractQualificationArchive(t *testing.T) {
	eng, p, _, _ := freshFixturePrepared(t, false)
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	p.qualification, e = Sign(Manifest{Format: 1, Source: SourceFresh, Target: p.manifest.Version, Scope: ScopeProduction, BinarySHA256: p.digest, Passed: RequiredQualifications()}, key)
	if e != nil {
		t.Fatal(e)
	}
	if e = candidateReceipt(p.qualification, pub, SourceFresh, p.manifest.Version, p.digest); e != nil {
		t.Fatal(e)
	}
	archive := filepath.Join(eng.Root, QualificationArchive)
	id := qualificationID(p.manifest.Version, p.digest)
	scoped := filepath.Join(archive, id)
	if e = os.MkdirAll(scoped, 0700); e != nil {
		t.Fatal(e)
	}
	// Pre-existing trusted receipt must never be treated as this transaction's
	// own archive. Normal preflight rejects the installation before journaling.
	for _, f := range []struct {
		name string
		body []byte
	}{{qualificationSidecarJSON, p.qualification.Manifest}, {qualificationSidecarSig, p.qualification.Signature}} {
		if e = os.WriteFile(filepath.Join(scoped, f.name), f.body, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e = eng.preflight(context.Background(), p); e == nil {
		t.Fatal("pre-existing qualification archive accepted")
	}
	if got, e := os.ReadFile(filepath.Join(scoped, qualificationSidecarJSON)); e != nil || hash(got) != hash(p.qualification.Manifest) {
		t.Fatal("pre-existing receipt changed", e)
	}
	// Simulate recovery of a previously absent archive now created by a
	// verified transaction, with exact signed bytes and a durable journal.
	j := freshReceipt{Kind: "fresh", Phase: "prepared", ReleaseID: p.id, Target: p.manifest.Version, BinaryHash: p.digest, QualificationAttempted: true, QualificationHash: hash(p.qualification.Manifest), QualificationSigHash: hash(p.qualification.Signature)}
	if e = validateFreshJournal(p, j); e != nil {
		t.Fatal(e)
	}
	if e = eng.rollbackFresh(p, j); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Lstat(archive); !os.IsNotExist(e) {
		t.Fatal("newly created qualification archive still active", e)
	}
	// The exact receipt is quarantined rather than destroyed.
	matches, e := filepath.Glob(filepath.Join(filepath.Dir(archive), ".onyx-fresh-qualification-*", "state", id, qualificationSidecarJSON))
	if e != nil || len(matches) != 1 {
		t.Fatal("quarantined receipt missing", matches, e)
	}
	got, e := os.ReadFile(matches[0])
	if e != nil || hash(got) != hash(p.qualification.Manifest) {
		t.Fatal("quarantined receipt altered", e)
	}
}
