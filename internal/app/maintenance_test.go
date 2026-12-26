package app

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func TestMaintenanceCandidateFinalizingAndMutationGate(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	rid := strings.Repeat("a", 64)
	old := strings.Repeat("b", 64)
	dir := filepath.Join(root, "opt/onyx-next")
	if e := os.MkdirAll(filepath.Join(dir, "releases", rid), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("releases/"+rid, filepath.Join(dir, "current")); e != nil {
		t.Fatal(e)
	}
	journal := filepath.Join(dir, ".onyx-update-journal.json")
	set := func(phase string) {
		if e := store.AtomicJSON(journal, store.Document{"phase": phase, "previous": old, "next": rid}); e != nil {
			t.Fatal(e)
		}
	}
	m := &MaintenanceHTTP{Reader: MaintenanceReader{Root: root, ReleaseID: rid}, Prefix: "/panel-test", Version: "4.0.0-test", BinarySHA256: strings.Repeat("c", 64)}
	hits := 0
	probe := func(method, path string, want int) {
		w := httptest.NewRecorder()
		m.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		if w.Code != want {
			t.Fatalf("%s %s: %d != %d", method, path, w.Code, want)
		}
	}
	set("switching")
	probe("GET", "/panel-test/__candidate-health", 503)
	m.CandidateValidated()
	probe("GET", "/panel-test/__candidate-health", 200)
	probe("GET", "/panel-test/__health", 503)
	probe("GET", "/onyx-sub/token", 503)
	probe("POST", "/panel-test/login", 503)
	set("finalizing")
	probe("GET", "/panel-test/__health", 503)
	m.RuntimeReady(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { hits++; w.WriteHeader(204) }))
	probe("GET", "/panel-test/__health", 200)
	probe("POST", "/panel-test/add-user", 503)
	if hits != 0 {
		t.Fatal("maintenance reached live app")
	}
	set("rollback-finalizing")
	probe("GET", "/panel-test/__health", 503)
	if e := os.Remove(journal); e != nil {
		t.Fatal(e)
	}
	probe("GET", "/panel-test/__health", 200)
	probe("POST", "/panel-test/add-user", 204)
	if hits != 1 {
		t.Fatal(hits)
	}
}

func TestMaintenanceDrainWaitsForActiveRequests(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	rid := strings.Repeat("d", 64)
	dir := filepath.Join(root, "opt/onyx-next")
	if e := os.MkdirAll(filepath.Join(dir, "releases", rid), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("releases/"+rid, filepath.Join(dir, "current")); e != nil {
		t.Fatal(e)
	}
	m := &MaintenanceHTTP{Reader: MaintenanceReader{Root: root, ReleaseID: rid}, Prefix: "/panel-test", Version: "4.0.0-test", BinarySHA256: strings.Repeat("e", 64)}
	entered, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	m.RuntimeReady(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { close(entered); <-release; w.WriteHeader(204) }))
	go func() {
		m.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/panel-test/add-user", nil))
		close(done)
	}()
	<-entered
	marker := filepath.Join(root, "var/lib/onyx-panel-components/native-maintenance.json")
	if e := os.MkdirAll(filepath.Dir(marker), 0700); e != nil {
		t.Fatal(e)
	}
	if e := store.AtomicJSON(marker, store.Document{"id": "job-unique", "component": "xray", "package_id": strings.Repeat("f", 64), "created": 1}); e != nil {
		t.Fatal(e)
	}
	probe := func(want int) {
		w := httptest.NewRecorder()
		m.ServeHTTP(w, httptest.NewRequest("GET", "/panel-test/__drain-health", nil))
		if w.Code != want {
			t.Fatalf("drain %d != %d", w.Code, want)
		}
		if want == 200 && w.Header().Get("X-Onyx-Maintenance-ID") != "job-unique" {
			t.Fatal("wrong drain identity")
		}
	}
	probe(503)
	close(release)
	<-done
	m.mu.Lock()
	m.workersActive = true
	m.mu.Unlock()
	probe(503)
	m.mu.Lock()
	m.workersActive = false
	m.mu.Unlock()
	probe(200)
}

func TestWorkerAdmissionDeferredRetriesAfterExternalJournal(t *testing.T) {
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	id := strings.Repeat("a", 64)
	d := filepath.Join(root, "opt/onyx-next")
	if e := os.MkdirAll(filepath.Join(d, "releases", id), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("releases/"+id, filepath.Join(d, "current")); e != nil {
		t.Fatal(e)
	}
	marker := filepath.Join(root, "var/lib/onyx-panel-components/native-maintenance.json")
	if e := os.MkdirAll(filepath.Dir(marker), 0700); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	calls := make(chan int, 2)
	done := make(chan error, 1)
	go func() {
		n := 0
		done <- RunWhenClear(ctx, MaintenanceReader{Root: root, ReleaseID: id}, func(inner context.Context) error {
			n++
			if n == 1 {
				e := store.AtomicJSON(marker, store.Document{"id": "job-unique", "component": "xray", "package_id": strings.Repeat("f", 64)})
				if e != nil {
					return e
				}
				calls <- n
				return errWorkerAdmissionDeferred
			}
			calls <- n
			<-inner.Done()
			return inner.Err()
		})
	}()
	select {
	case <-calls:
	case <-ctx.Done():
		t.Fatal("worker never attempted")
	}
	select {
	case e := <-done:
		t.Fatalf("expected maintenance deferred; terminated %v", e)
	case <-time.After(300 * time.Millisecond):
	}
	if e := os.Remove(marker); e != nil {
		t.Fatal(e)
	}
	select {
	case n := <-calls:
		if n != 2 {
			t.Fatal(n)
		}
	case <-ctx.Done():
		t.Fatal("workers did not resume")
	}
	cancel()
	if e := <-done; !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}
