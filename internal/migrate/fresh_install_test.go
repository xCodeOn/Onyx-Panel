package migrate

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

type freshFixtureRuntime struct {
	accounts        map[string]bool
	active, enabled map[string]bool
	root, work      string
	failFinal       bool
	phases          []string
}

func (r *freshFixtureRuntime) Preflight(context.Context, BootstrapPlan) error { return nil }
func (r *freshFixtureRuntime) InspectAccount(_ context.Context, a BootstrapAccount) (FreshAccountState, error) {
	return FreshAccountState{UserExists: r.accounts[a.Name], GroupExists: r.accounts[a.Name]}, nil
}
func (r *freshFixtureRuntime) EnsureAccount(_ context.Context, a BootstrapAccount, _ FreshAccountState) error {
	r.accounts[a.Name] = true
	return nil
}
func (r *freshFixtureRuntime) UndoAccount(_ context.Context, a BootstrapAccount, s FreshAccountState) error {
	r.accounts[a.Name] = s.UserExists
	return nil
}
func (r *freshFixtureRuntime) Owner(string, string) (int, int, error) {
	return os.Geteuid(), os.Getegid(), nil
}
func (r *freshFixtureRuntime) Validate(context.Context, BootstrapPlan) error {
	if _, e := os.Stat(filepath.Join(r.root, "opt/onyx-next/current/bin/onyx-panel")); e != nil {
		return e
	}
	return nil
}
func (r *freshFixtureRuntime) ReloadUnits(context.Context) error { return nil }
func (r *freshFixtureRuntime) Start(_ context.Context, u string) error {
	if !freshUnitAllowed(u) {
		return errors.New("bad unit")
	}
	r.active[u] = true
	return nil
}
func (r *freshFixtureRuntime) Stop(_ context.Context, u string) error {
	r.active[u] = false
	return nil
}
func (r *freshFixtureRuntime) Enable(_ context.Context, u string) error {
	r.enabled[u] = true
	return nil
}
func (r *freshFixtureRuntime) Disable(_ context.Context, u string) error {
	r.enabled[u] = false
	return nil
}
func (r *freshFixtureRuntime) TLS(context.Context, string) ([]byte, []byte, error) {
	return []byte("fixture cert"), []byte("fixture key"), nil
}
func (r *freshFixtureRuntime) Health(_ context.Context, phase, _, _, _ string) error {
	r.phases = append(r.phases, phase)
	b, e := os.ReadFile(filepath.Join(r.work, "release-migration.json"))
	if e != nil {
		return e
	}
	if phase == "candidate" && !bytes.Contains(b, []byte(`"phase":"switching"`)) {
		return errors.New("wrong candidate marker")
	}
	if phase == "final" {
		if !bytes.Contains(b, []byte(`"phase":"finalizing"`)) {
			return errors.New("wrong final marker")
		}
		for _, u := range freshTimers() {
			if !r.active[u] {
				return errors.New("supervisor timer missing")
			}
		}
		if r.failFinal {
			return errors.New("injected final health")
		}
	}
	return nil
}
func (r *freshFixtureRuntime) RollbackFirewall(context.Context) error { return nil }
func freshFixturePrepared(t *testing.T, fail bool) (FreshInstallEngine, freshPrepared, *freshFixtureRuntime, string) {
	t.Helper()
	root, work, pkg := t.TempDir(), t.TempDir(), t.TempDir()
	for _, d := range []string{root, work, pkg} {
		if e := os.Chmod(d, 0700); e != nil {
			t.Fatal(e)
		}
	}
	input := bootstrapInput()
	pk, sk, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	input.ReleasePublicKey = pk
	p, e := RenderBootstrap(input)
	if e != nil {
		t.Fatal(e)
	}
	m := update.Manifest{Format: 1, Version: "4.0.0-candidate", Sequence: 1}
	for _, name := range []string{"onyx-panel", "onyx-updater", "onyx-helper"} {
		path := "bin/" + name
		body := "synthetic " + name
		putDiscovery(t, pkg, path, body, 0755)
		service := ""
		if name == "onyx-panel" {
			service = "onyx-panel"
		}
		m.Files = append(m.Files, update.Artifact{Path: path, Size: int64(len(body)), SHA256: hash([]byte(body)), Mode: 0755, Service: service})
	}
	s, e := update.Sign(m, sk)
	if e != nil {
		t.Fatal(e)
	}
	_, id, e := s.Verify(pk)
	if e != nil {
		t.Fatal(e)
	}
	stage := filepath.Join(work, "stage")
	if e = os.Mkdir(stage, 0700); e != nil {
		t.Fatal(e)
	}
	r := &freshFixtureRuntime{accounts: map[string]bool{}, active: map[string]bool{}, enabled: map[string]bool{}, root: root, work: work, failFinal: fail}
	eng := FreshInstallEngine{Root: root, WorkDir: work, Runtime: r}
	return eng, freshPrepared{plan: p, manifest: m, id: id, digest: m.Files[0].SHA256, signed: s, source: update.DirectoryFetcher{Directory: pkg}, verified: true}, r, stage
}
func TestFreshInstallStagedTransactionAndRollback(t *testing.T) {
	for _, fail := range []bool{false, true} {
		eng, p, r, stage := freshFixturePrepared(t, fail)
		report, e := eng.applyPrepared(context.Background(), SignedManifest{}, p, stage)
		if !fail {
			if e != nil || !report.Committed || !report.CandidateHealth || !report.RuntimeHealth {
				t.Fatal(report, e)
			}
			if _, e = os.Stat(filepath.Join(eng.Root, "etc/onyx-panel/version")); e != nil {
				t.Fatal(e)
			}
		} else {
			if e == nil || !report.RolledBack || report.Committed {
				t.Fatal(report, e)
			}
			if _, e = os.Lstat(filepath.Join(eng.Root, "opt/onyx-next/current")); !os.IsNotExist(e) {
				t.Fatal("failed fresh release remains active", e)
			}
			for _, v := range r.active {
				if v {
					t.Fatal("failed fresh unit left active")
				}
			}
			for _, v := range r.enabled {
				if v {
					t.Fatal("failed fresh unit left enabled")
				}
			}
			for _, v := range r.accounts {
				if v {
					t.Fatal("failed fresh account retained")
				}
			}
		}
		if strings.Join(r.phases, ",") != "candidate,final" {
			t.Fatal(r.phases)
		}
	}
}
func TestFreshInstallGateBeforeHost(t *testing.T) {
	if _, e := NewQualifiedFreshInstaller(FreshInstallRequest{}); !errors.Is(e, ErrProductionLocked) {
		t.Fatal(e)
	}
	eng := FreshInstallEngine{Root: "/", WorkDir: LiveMigrationWorkDir, Runtime: &freshFixtureRuntime{}}
	if _, e := eng.Apply(context.Background(), FreshInstallRequest{}); !errors.Is(e, ErrProductionLocked) {
		t.Fatal(e)
	}
}
func TestFreshArchiveOnlyFixedMembersAndRejectTraversal(t *testing.T) {
	root, stage := t.TempDir(), t.TempDir()
	pin := CoreAsset{ArchiveMember: "xray", TargetPath: "/opt/onyx-panel/xray/xray", AdditionalMembers: []string{"geoip.dat", "geosite.dat"}, Owner: "root", Group: "root", InstallMode: 0755}
	for _, bad := range []bool{false, true} {
		var b bytes.Buffer
		z := zip.NewWriter(&b)
		names := []string{"xray", "geoip.dat", "geosite.dat"}
		if bad {
			names = append(names, "../unsafe")
		}
		for _, n := range names {
			f, e := z.Create(n)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = f.Write([]byte(n)); e != nil {
				t.Fatal(e)
			}
		}
		if e := z.Close(); e != nil {
			t.Fatal(e)
		}
		pkg := filepath.Join(root, "core.zip")
		if e := os.WriteFile(pkg, b.Bytes(), 0600); e != nil {
			t.Fatal(e)
		}
		dst, e := os.MkdirTemp(stage, "stage-")
		if e != nil {
			t.Fatal(e)
		}
		got, e := stageArchiveMembers(context.Background(), update.DirectoryFetcher{Directory: root}, update.Artifact{Path: "core.zip", Size: int64(b.Len())}, pin, dst)
		if bad {
			if e == nil {
				t.Fatal("unsafe archive accepted")
			}
		} else if e != nil || len(got) != 3 || got[0].Target != pin.TargetPath {
			t.Fatal(got, e)
		}
	}
}
