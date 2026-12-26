package app

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/components"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type componentRuntimeFixture struct {
	preSwitch, rebinds             int
	bound                          string
	root                           string
	restoreFail                    bool
	validated, activated, restored int
	fail                           bool
}

func (r *componentRuntimeFixture) BeforeXraySwitch(_ context.Context, digest string) error {
	pin, e := os.ReadFile(filepath.Join(r.root, strings.TrimPrefix(migrate.XrayDigestPath, "/")))
	if e != nil || strings.TrimSpace(string(pin)) != digest {
		return errors.New("old pin not captured")
	}
	r.preSwitch++
	return nil
}
func (r *componentRuntimeFixture) RebindXrayDigest(_ context.Context, digest string) error {
	pin, e := os.ReadFile(filepath.Join(r.root, strings.TrimPrefix(migrate.XrayDigestPath, "/")))
	if e != nil || strings.TrimSpace(string(pin)) != digest {
		return errors.New("new pin mismatch")
	}
	r.rebinds++
	r.bound = digest
	return nil
}
func (r *componentRuntimeFixture) ValidateCandidate(context.Context, components.Spec, string) error {
	r.validated++
	return nil
}
func (r *componentRuntimeFixture) SnapshotComponent(context.Context, components.Spec) ([]byte, error) {
	return []byte("prior-runtime"), nil
}
func (r *componentRuntimeFixture) ActivateComponent(context.Context, components.Spec) error {
	r.activated++
	if _, e := os.Stat(filepath.Join(r.root, strings.TrimPrefix(componentMaintenancePath, "/"))); e != nil {
		return errors.New("maintenance marker absent")
	}
	if r.fail {
		return errors.New("fixture failure")
	}
	return nil
}
func (r *componentRuntimeFixture) RestoreComponent(_ context.Context, _ components.Spec, b []byte) error {
	if string(b) != "prior-runtime" {
		return errors.New("wrong snapshot")
	}
	r.restored++
	if r.restoreFail {
		return errors.New("fixture restore failure")
	}
	return nil
}

type componentSystemdFixture struct {
	vanish     bool
	starts     int
	phase, job string
}

func (f *componentSystemdFixture) Run(_ context.Context, c platform.Command) (platform.Result, error) {
	if c.Executable != platform.Systemctl {
		return platform.Result{Code: 1}, nil
	}
	if strings.Join(c.Args, " ") == "start --no-block "+migrate.NativeComponentUnitName {
		f.starts++
		if f.vanish {
			return platform.Result{}, nil
		}
		f.phase = "activating"
		f.job = "23"
		return platform.Result{}, nil
	}
	if len(c.Args) != 11 || c.Args[0] != "show" || c.Args[len(c.Args)-1] != migrate.NativeComponentUnitName {
		return platform.Result{Code: 1}, nil
	}
	return platform.Result{Stdout: fmt.Sprintf("LoadState=loaded\nActiveState=%s\nUnitFileState=static\nFragmentPath=/etc/systemd/system/%s\nNeedDaemonReload=no\nDropInPaths=\nExecStart={ path=%s ; argv[]=%s run-component-job --prefix / ; ignore_errors=no ; pid=0 }\nJob=%s\n", f.phase, migrate.NativeComponentUnitName, migrate.NativeUpdaterBinary, migrate.NativeUpdaterBinary, f.job)}, nil
}
func componentELFFixture(payload string) []byte {
	b := make([]byte, 120+len(payload))
	copy(b[:7], []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
	binary.LittleEndian.PutUint16(b[16:18], 2)
	binary.LittleEndian.PutUint16(b[18:20], 62)
	binary.LittleEndian.PutUint32(b[20:24], 1)
	binary.LittleEndian.PutUint64(b[32:40], 64)
	binary.LittleEndian.PutUint16(b[52:54], 64)
	binary.LittleEndian.PutUint16(b[54:56], 56)
	binary.LittleEndian.PutUint16(b[56:58], 1)
	binary.LittleEndian.PutUint32(b[64:68], 1)
	binary.LittleEndian.PutUint32(b[68:72], 5)
	binary.LittleEndian.PutUint64(b[96:104], uint64(len(b)))
	binary.LittleEndian.PutUint64(b[104:112], uint64(len(b)))
	copy(b[120:], payload)
	return b
}
func componentFixture(t *testing.T) (*NativeComponentController, *componentRuntimeFixture, *componentSystemdFixture, components.Spec) {
	t.Helper()
	root := t.TempDir()
	_ = os.Chmod(root, 0700)
	runtime := &componentRuntimeFixture{root: root}
	commands := &componentSystemdFixture{phase: "inactive", job: "0"}
	c := &NativeComponentController{Root: root, Runtime: runtime, Commands: commands}
	spec := components.Specs()["xray"]
	private := ed25519.NewKeyFromSeed([]byte(strings.Repeat("x", 32)))
	pub := private.Public().(ed25519.PublicKey)
	for _, dir := range []string{filepath.Dir(c.path(spec.Binary)), filepath.Dir(c.path(migrate.ReleasePublicKeyPath)), filepath.Dir(c.path("/etc/systemd/system/" + migrate.NativeComponentUnitName)), c.path(componentPackages)} {
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.WriteFile(c.path(migrate.ReleasePublicKeyPath), pub, 0644); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(c.path("/etc/systemd/system/"+migrate.NativeComponentUnitName), []byte(migrate.NativeComponentUnitContent()), 0644); e != nil {
		t.Fatal(e)
	}
	for _, item := range []struct{ tag, blob string }{{"v1.0.0", "old"}, {"v2.0.0", "new"}} {
		dir := filepath.Join(c.path(componentPackages), "xray", item.tag)
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
		b := componentELFFixture(item.blob)
		hash := sha256.Sum256(b)
		m := ComponentManifest{Format: 1, Component: "xray", Tag: item.tag, Version: strings.TrimPrefix(item.tag, "v"), SHA256: hex.EncodeToString(hash[:]), Size: int64(len(b))}
		raw, _ := json.Marshal(m)
		for name, data := range map[string][]byte{"manifest.json": raw, "manifest.sig": ed25519.Sign(private, raw), "binary": b} {
			if e := os.WriteFile(filepath.Join(dir, name), data, 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
	if e := os.WriteFile(c.path(spec.Binary), componentELFFixture("old"), 0755); e != nil {
		t.Fatal(e)
	}
	oldHash := sha256.Sum256(componentELFFixture("old"))
	if e := os.WriteFile(c.path(migrate.XrayDigestPath), []byte(hex.EncodeToString(oldHash[:])+"\n"), 0600); e != nil {
		t.Fatal(e)
	}

	return c, runtime, commands, spec
}
func TestNativeComponentSignedInstall(t *testing.T) {
	c, r, f, spec := componentFixture(t)
	ctx := context.Background()
	tags, e := c.Tags(ctx, spec)
	if e != nil || len(tags) != 2 {
		t.Fatal(tags, e)
	}
	cur, e := c.Current(ctx, spec)
	if e != nil || cur != "1.0.0" {
		t.Fatal(cur, e)
	}
	t1 := components.Target{Component: "xray", Tag: "v2.0.0", Mode: "asset", JobID: strings.Repeat("a", 32)}
	job, e := c.Start(ctx, t1)
	if e != nil || job.Phase != "running" || f.starts != 1 || r.activated != 0 {
		t.Fatal(job, e)
	}
	if job, e = c.Status(ctx, t1); e != nil || job.Phase != "queued" {
		t.Fatal(job, e)
	}
	if e = c.RunComponentJob(ctx); e != nil {
		t.Fatal(e)
	}
	if job, e = c.Status(ctx, t1); e != nil || job.Phase != "done" || r.activated != 1 || r.validated != 1 {
		t.Fatal(job, e)
	}
	if cur, e = c.Current(ctx, spec); e != nil || cur != "2.0.0" {
		t.Fatal(cur, e)
	}
	oldHash := sha256.Sum256(componentELFFixture("old"))
	newHash := sha256.Sum256(componentELFFixture("new"))
	if got, e := c.readQualifiedXrayDigest(hex.EncodeToString(oldHash[:])); e != nil || got != hex.EncodeToString(newHash[:]) || r.preSwitch != 1 || r.rebinds != 1 {
		t.Fatal(got, e, r.preSwitch, r.rebinds)
	}

	if e = c.RunComponentJob(ctx); e != nil || r.activated != 1 {
		t.Fatal("duplicate job changed runtime", e)
	}
	if _, e = os.Stat(c.path(componentJournalPath)); !os.IsNotExist(e) {
		t.Fatal("journal not removed")
	}
	if e = os.WriteFile(c.path(xrayInstalledProofPath), []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = c.readQualifiedXrayDigest(hex.EncodeToString(oldHash[:])); e == nil {
		t.Fatal("unproved changed pin accepted")
	}
	if _, e = c.Status(ctx, t1); e == nil {
		t.Fatal("done reported after proof tamper")
	}

}
func TestNativeComponentRollbackAndTampering(t *testing.T) {
	c, r, f, spec := componentFixture(t)
	ctx := context.Background()
	r.fail = true
	target := components.Target{Component: "xray", Tag: "v2.0.0", Mode: "asset", JobID: strings.Repeat("b", 32)}
	if _, e := c.Start(ctx, target); e != nil {
		t.Fatal(e)
	}
	if e := c.RunComponentJob(ctx); e == nil || r.restored != 1 {
		t.Fatal("rollback absent", e)
	}
	if cur, e := c.Current(ctx, spec); e != nil || cur != "1.0.0" {
		t.Fatal(cur, e)
	}
	oldHash := sha256.Sum256(componentELFFixture("old"))
	if pin, e := os.ReadFile(c.path(migrate.XrayDigestPath)); e != nil || string(pin) != hex.EncodeToString(oldHash[:])+"\n" || r.rebinds != 2 {
		t.Fatal("old pin not restored", e, r.rebinds)
	}

	if job, e := c.Status(ctx, target); e != nil || job.Phase != "failed" {
		t.Fatal(job, e)
	}
	if e := os.WriteFile(filepath.Join(c.path(componentPackages), "xray/v2.0.0/binary"), []byte("tampered"), 0600); e != nil {
		t.Fatal(e)
	}
	if ok, e := c.Verify(ctx, target); ok || e == nil {
		t.Fatal("unsigned modified binary accepted")
	}
	f.phase = "inactive"
	f.job = "0"
	target.JobID = strings.Repeat("c", 32)
	if _, e := c.Start(ctx, target); e == nil || f.starts != 1 {
		t.Fatal("tampered update scheduled")
	}
}
func TestNativeComponentManagerCatalogAndUncertain(t *testing.T) {
	c, _, f, _ := componentFixture(t)
	ctx := context.Background()
	m := components.New(c.path(componentDir+"/status.json"), c)
	cat, e := m.Catalog(ctx, true)
	if e != nil || len(store.Object(cat["catalog"])) != 4 {
		t.Fatal(cat, e)
	}
	// Existing loaded unit is altered; refuse before scheduling.
	if e = os.WriteFile(c.path("/etc/systemd/system/"+migrate.NativeComponentUnitName), []byte("unsafe"), 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Start(ctx, "xray", "v2.0.0"); e == nil || f.starts != 0 {
		t.Fatal("unexpected install")
	}
}
func TestNativeComponentRecoveryKeepsMaintenance(t *testing.T) {
	c, r, _, spec := componentFixture(t)
	ctx := context.Background()
	r.fail = true
	r.restoreFail = true
	target := components.Target{Component: "xray", Tag: "v2.0.0", Mode: "asset", JobID: strings.Repeat("d", 32)}
	if _, e := c.Start(ctx, target); e != nil {
		t.Fatal(e)
	}
	if e := c.RunComponentJob(ctx); e == nil {
		t.Fatal("rollback failure ignored")
	}
	if _, e := os.Stat(c.path(componentMaintenancePath)); e != nil {
		t.Fatal("maintenance lost", e)
	}
	if job, e := c.Status(ctx, target); e != nil || job.Phase != "running" {
		t.Fatal(job, e)
	}
	r.restoreFail = false
	if e := c.RunComponentJob(ctx); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(c.path(componentMaintenancePath)); !os.IsNotExist(e) {
		t.Fatal("maintenance not released")
	}
	if cur, e := c.Current(ctx, spec); e != nil || cur != "1.0.0" {
		t.Fatal(cur, e)
	}
}
func TestNativeComponentUncertainQueueRemainsPending(t *testing.T) {
	c, _, f, _ := componentFixture(t)
	ctx := context.Background()
	f.vanish = true
	m := components.New(c.path(componentDir+"/status.json"), c)
	if _, e := m.Catalog(ctx, true); e != nil {
		t.Fatal(e)
	}
	if _, e := m.Start(ctx, "xray", "v2.0.0"); e == nil {
		t.Fatal("unconfirmed launch reported")
	}
	state, e := store.ReadObject(c.path(componentDir + "/status.json"))
	if e != nil || state["phase"] != "queued" {
		t.Fatal(state, e)
	}
	if _, e := m.Start(ctx, "xray", "v1.0.0"); e == nil || f.starts != 1 {
		t.Fatal("overlap accepted")
	}
}
