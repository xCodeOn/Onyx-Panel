package workers

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func certFixture(t *testing.T, now, exp time.Time) []byte {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: []string{"example.test"}, NotBefore: now.Add(-time.Hour), NotAfter: exp}
	raw, e := x509.CreateCertificate(rand.Reader, &template, &template, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
}
func TestCertWatchPEMAndDailyClaim(t *testing.T) {
	now := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	path := filepath.Join(dir, "leaf.crt")
	data := filepath.Join(dir, "data.json")
	raw := certFixture(t, now, now.Add(14*24*time.Hour+time.Hour))
	if e := os.WriteFile(path, raw, 0644); e != nil {
		t.Fatal(e)
	}
	if _, e := ParseLeafExpiry(raw, "wrong.test"); e == nil {
		t.Fatal("domain mismatch accepted")
	}
	if _, e := ParseLeafExpiry([]byte("private secret"), "example.test"); e == nil {
		t.Fatal("invalid PEM accepted")
	}
	if e := store.AtomicJSON(data, store.Document{"unknown": 42}); e != nil {
		t.Fatal(e)
	}
	var calls atomic.Int32
	watcher := CertWatch{DataPath: data, Domain: "example.test", Source: PEMCertificateSource{Path: path}, Bell: func(_ context.Context, kind, id, text string) error {
		if kind != "alert" || id != "cert:2030-01-01" || text != "cert" {
			t.Errorf("unexpected bell %s %s %s", kind, id, text)
		}
		calls.Add(1)
		return nil
	}}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if e := watcher.Task(context.Background(), now); e != nil {
				t.Error(e)
			}
		}()
	}
	wg.Wait()
	state, e := store.ReadObject(data)
	if e != nil || calls.Load() != 1 || store.Integer(store.Object(state["cert_mark"])["days"]) != 14 || store.Integer(state["unknown"]) != 42 {
		t.Fatalf("calls=%d state=%v error=%v", calls.Load(), state, e)
	}
	if e = os.WriteFile(path, certFixture(t, now, now.Add(90*24*time.Hour)), 0644); e != nil {
		t.Fatal(e)
	}
	if e = watcher.Task(context.Background(), now.Add(24*time.Hour)); e != nil {
		t.Fatal(e)
	}
	state, _ = store.ReadObject(data)
	if _, ok := state["cert_mark"]; ok {
		t.Fatal("renewal mark retained")
	}
}
func TestCertificateHookIndependentOfMetrics(t *testing.T) {
	paths := store.Under(t.TempDir())
	n := 0
	dep := Dependencies{Paths: paths, HostJobs: map[string]Task{"cert_watch": func(context.Context, time.Time) error { n++; return nil }}}
	w := WorkerSet{Deps: dep}
	_ = w.Alerts(context.Background(), time.Now())
	if n != 1 {
		t.Fatal("missing metrics skipped cert")
	}
	for _, spec := range Native(dep) {
		if spec.Name == "alerts_worker" {
			if spec.Run == nil {
				t.Fatal("cert-only worker absent")
			}
			if e := spec.Run(context.Background(), time.Now()); e != nil {
				t.Fatal(e)
			}
		}
	}
	if n != 2 {
		t.Fatal("cert-only worker absent")
	}
}
