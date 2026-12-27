package migrate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
	"golang.org/x/sys/unix"
)

func operatorHostFixture(t *testing.T) (string, update.SignedManifest, ed25519.PublicKey, ed25519.PublicKey, time.Time) {
	t.Helper()
	root, e := os.MkdirTemp("/tmp", "onyx-operator-fixture-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	if e = os.MkdirAll(filepath.Join(root, "etc", "onyx-panel"), 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(root, "etc", "machine-id"), []byte(strings.Repeat("1", 32)+"\n"), 0644); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(root, "etc", "onyx-panel", "version"), []byte(LegacyVersion+"\n"), 0600); e != nil {
		t.Fatal(e)
	}
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	qual, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	m := update.Manifest{Format: 1, Version: "4.0.0", Sequence: 1, Files: []update.Artifact{
		{Path: "bin/onyx-panel", Mode: 0755, Size: 111, SHA256: strings.Repeat("a", 64)},
		{Path: "bin/onyx-updater", Mode: 0755, Size: 222, SHA256: strings.Repeat("b", 64)},
	}}
	release, e := update.Sign(m, key)
	if e != nil {
		t.Fatal(e)
	}
	return root, release, pub, qual, time.Unix(1800000000, 0)
}

func TestLocalOperatorAcceptanceLifecycle(t *testing.T) {
	root, r, pub, qual, now := operatorHostFixture(t)
	ack, e := OperatorMigrationAcknowledgment(r, pub)
	if e != nil {
		t.Fatal(e)
	}
	_, rid, _ := r.Verify(pub)
	path := filepath.Join(root, strings.TrimPrefix(LocalOperatorAcceptancePath, "/"), rid)
	if _, e = PrepareLocalOperatorMigrationAcceptance(root, r, pub, qual, "yes", now); e == nil {
		t.Fatal("unbound acknowledgment accepted")
	}
	if _, e = os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("rejected setup created directory")
	}
	if _, e = PrepareLocalOperatorMigrationAcceptance(root, r, pub, pub, ack, now); e == nil {
		t.Fatal("same key accepted")
	}
	result, e := PrepareLocalOperatorMigrationAcceptance(root, r, pub, qual, ack, now)
	if e != nil {
		t.Fatal(e)
	}
	if result.Version != "4.0.0" || !operatorHash(result.ReleaseID) || !operatorHash(result.MachineBinding) || !operatorHash(result.OperatorPublicKeySHA256) {
		t.Fatal(result)
	}
	if st, e := os.Stat(path); e != nil || st.Mode().Perm() != 0700 {
		t.Fatal(st, e)
	}
	files, e := os.ReadDir(path)
	if e != nil || len(files) != 10 {
		t.Fatal(files, e)
	}
	for _, ent := range files {
		if st, e := ent.Info(); e != nil || st.Mode().Perm() != 0600 || !st.Mode().IsRegular() {
			t.Fatal(ent, e)
		}
	}
	if _, e = PrepareLocalOperatorMigrationAcceptance(root, r, pub, qual, ack, now); e == nil {
		t.Fatal("setup replay accepted")
	}
	if _, e = VerifyLocalOperatorRunAcceptance(root, r, pub, qual, now); e == nil {
		t.Fatal("unconsumed durable run accepted")
	}
	if _, e = ConsumeLocalOperatorMigrationAcceptance(root, r, pub, qual, now.Add(time.Hour)); e == nil {
		t.Fatal("expired activation accepted")
	}
	if _, e = os.Stat(filepath.Join(path, operatorConsumedFile)); !os.IsNotExist(e) {
		t.Fatal("expired activation wrote marker")
	}
	// Concurrent activation attempts: exactly one consumes the receipt.
	var wg sync.WaitGroup
	var success atomic.Int32
	for j := 0; j < 2; j++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, e := ConsumeLocalOperatorMigrationAcceptance(root, r, pub, qual, now)
			if e == nil {
				a, _, ok := v.Identity()
				if !ok || a.Operation != OperatorMigratePanel {
					t.Error("wrong operation")
				}
				success.Add(1)
			}
		}()
	}
	wg.Wait()
	if success.Load() != 1 {
		t.Fatal("expected exactly one consume", success.Load())
	}
	if _, e = ConsumeLocalOperatorMigrationAcceptance(root, r, pub, qual, now); e == nil {
		t.Fatal("activation replay accepted")
	}
	v, e := VerifyLocalOperatorRunAcceptance(root, r, pub, qual, now.Add(365*24*time.Hour))
	if e != nil {
		t.Fatal(e)
	}
	a, _, ok := v.Identity()
	if !ok || a.Operation != OperatorRunInstalled || a.Target.ManifestID != result.ReleaseID {
		t.Fatal(a)
	}
	if ProductionAllowed() {
		t.Fatal("operator acceptance enabled production")
	}
	// Same release bytes are required and distinct trust cannot be swapped.
	bad := r
	bad.Manifest = append(append([]byte{}, r.Manifest...), '\n')
	if _, e = VerifyLocalOperatorRunAcceptance(root, bad, pub, qual, now); e == nil {
		t.Fatal("modified manifest accepted")
	}
	if _, e = VerifyLocalOperatorRunAcceptance(root, r, qual, pub, now); e == nil {
		t.Fatal("trust substitution accepted")
	}
	machine := filepath.Join(root, "etc", "machine-id")
	if e = os.WriteFile(machine, []byte(strings.Repeat("2", 32)+"\n"), 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = VerifyLocalOperatorRunAcceptance(root, r, pub, qual, now); e == nil {
		t.Fatal("changed machine accepted")
	}
	if e = os.WriteFile(machine, []byte(strings.Repeat("1", 32)+"\n"), 0644); e != nil {
		t.Fatal(e)
	}
	nonce := filepath.Join(path, "machine-nonce")
	if e = os.WriteFile(nonce, bytes.Repeat([]byte{9}, 32), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = VerifyLocalOperatorRunAcceptance(root, r, pub, qual, now); e == nil {
		t.Fatal("changed nonce accepted")
	}
}

func TestLocalOperatorAcceptanceRefusesUnsafePaths(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(string) error
	}{
		{"machine symlink", func(root string) error {
			p := filepath.Join(root, "etc", "machine-id")
			os.Remove(p)
			return os.Symlink("/dev/null", p)
		}},
		{"machine writable", func(root string) error { return os.Chmod(filepath.Join(root, "etc", "machine-id"), 0666) }},
		{"machine FIFO", func(root string) error {
			p := filepath.Join(root, "etc", "machine-id")
			os.Remove(p)
			return unix.Mkfifo(p, 0600)
		}},
		{"panel writable", func(root string) error { return os.Chmod(filepath.Join(root, "etc", "onyx-panel"), 0777) }},
		{"wrong legacy version", func(root string) error {
			return os.WriteFile(filepath.Join(root, "etc", "onyx-panel", "version"), []byte("4.0.0\n"), 0600)
		}},
		{"existing acceptance symlink", func(root string) error {
			return os.Symlink("/dev/null", filepath.Join(root, strings.TrimPrefix(LocalOperatorAcceptancePath, "/")))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, r, pub, qual, now := operatorHostFixture(t)
			if e := tc.setup(root); e != nil {
				t.Fatal(e)
			}
			ack, e := OperatorMigrationAcknowledgment(r, pub)
			if e != nil {
				t.Fatal(e)
			}
			if _, e = PrepareLocalOperatorMigrationAcceptance(root, r, pub, qual, ack, now); e == nil {
				t.Fatal("unsafe host accepted")
			}
		})
	}
	for _, tc := range []struct {
		name  string
		setup func(string) error
	}{
		{"public receipt", func(path string) error { return os.Chmod(filepath.Join(path, "migration.json"), 0644) }},
		{"receipt symlink", func(path string) error {
			p := filepath.Join(path, "migration.sig")
			os.Remove(p)
			return os.Symlink("/dev/null", p)
		}},
		{"hardlink receipt", func(path string) error {
			return os.Link(filepath.Join(path, "migration.sig"), filepath.Join(path, "duplicate"))
		}},
		{"bad durable receipt", func(path string) error {
			return os.WriteFile(filepath.Join(path, "run.sig"), bytes.Repeat([]byte{9}, 64), 0600)
		}},
		{"unsafe directory", func(path string) error { return os.Chmod(path, 0777) }},
		{"preexisting consumed marker", func(path string) error {
			return os.WriteFile(filepath.Join(path, operatorConsumedFile), []byte("x"), 0600)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, r, pub, qual, now := operatorHostFixture(t)
			ack, _ := OperatorMigrationAcknowledgment(r, pub)
			if _, e := PrepareLocalOperatorMigrationAcceptance(root, r, pub, qual, ack, now); e != nil {
				t.Fatal(e)
			}
			_, rid, _ := r.Verify(pub)
			path := filepath.Join(root, strings.TrimPrefix(LocalOperatorAcceptancePath, "/"), rid)
			if e := tc.setup(path); e != nil {
				t.Fatal(e)
			}
			if _, e := ConsumeLocalOperatorMigrationAcceptance(root, r, pub, qual, now); e == nil {
				t.Fatal("unsafe receipt consumed")
			}
		})
	}
}

func TestPendingMigrationAcceptanceReadOnly(t *testing.T) {
	root, r, pub, qual, now := operatorHostFixture(t)
	if _, err := VerifyLocalOperatorMigrationAcceptance(root, r, pub, qual, now); err == nil {
		t.Fatal("unprepared accepted")
	}
	ack, _ := OperatorMigrationAcknowledgment(r, pub)
	prepared, err := PrepareLocalOperatorMigrationAcceptance(root, r, pub, qual, ack, now)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, strings.TrimPrefix(LocalOperatorAcceptancePath, "/"), prepared.ReleaseID, operatorConsumedFile)
	for i := 0; i < 2; i++ {
		v, e := VerifyLocalOperatorMigrationAcceptance(root, r, pub, qual, now)
		if e != nil {
			t.Fatal(e)
		}
		a, _, ok := v.Identity()
		if !ok || a.Target.ManifestID != prepared.ReleaseID || a.ExpiresAt != now.Add(time.Hour).Unix() || v.hostProvenance != operatorPureVerification {
			t.Fatal("wrong pending scope")
		}
		if _, e = os.Stat(path); !os.IsNotExist(e) {
			t.Fatal("read check consumed receipt")
		}
		if _, e = NewOperatorRuntimePermit(v); e == nil {
			t.Fatal("pending read granted permit")
		}
	}
	if _, e := VerifyLocalOperatorMigrationAcceptance(root, r, pub, qual, now.Add(time.Hour)); e == nil {
		t.Fatal("expired accepted")
	}
	if _, e := VerifyLocalOperatorMigrationAcceptance(root, r, qual, pub, now); e == nil {
		t.Fatal("swapped trust accepted")
	}
	if _, e := ConsumeLocalOperatorMigrationAcceptance(root, r, pub, qual, now); e != nil {
		t.Fatal(e)
	}
	if _, e := VerifyLocalOperatorMigrationAcceptance(root, r, pub, qual, now); e == nil {
		t.Fatal("consumed accepted")
	}
}
