package app

import (
	"context"
	"encoding/base64"
	"errors"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCandidateValidationNeverCreatesKeys(t *testing.T) {
	root := t.TempDir()
	stageFixtureDashboardFonts(t, root)
	p := store.Under(root)
	for _, dir := range []string{p.StateDir, p.ConfigDir} {
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	c := Config{Paths: p, Root: root, Prefix: "/private", Version: "4.0.0-test", Domain: "example.com"}
	if e := store.AtomicJSON(p.Data, store.Document{"admin": store.Document{"user": "admin", "hash": base64.StdEncoding.EncodeToString(make([]byte, 48))}}); e != nil {
		t.Fatal(e)
	}
	if e := store.AtomicJSON(p.Users, store.Document{"users": []any{}, "subscriptions": []any{}}); e != nil {
		t.Fatal(e)
	}
	if e := ValidateCandidate(c); e == nil {
		t.Fatal("missing key accepted")
	}
	if _, e := os.Lstat(p.SessionKey); !os.IsNotExist(e) {
		t.Fatal("validation created key")
	}
	if e := os.WriteFile(p.SessionKey, make([]byte, 32), 0600); e != nil {
		t.Fatal(e)
	}
	if e := ValidateCandidate(c); e != nil {
		t.Fatal(e)
	}
	if e := store.AtomicJSON(p.Users, store.Document{"users": "invalid"}); e != nil {
		t.Fatal(e)
	}
	if e := ValidateCandidate(c); e == nil {
		t.Fatal("invalid registry accepted")
	}
}
func TestCandidateStartupWaitsAndFailsClosedOnConstruction(t *testing.T) {
	r := t.TempDir()
	if e := os.Chmod(r, 0700); e != nil {
		t.Fatal(e)
	}
	id := strings.Repeat("a", 64)
	dir := filepath.Join(r, "opt/onyx-next")
	if e := os.MkdirAll(filepath.Join(dir, "releases", id), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink("releases/"+id, filepath.Join(dir, "current")); e != nil {
		t.Fatal(e)
	}
	j := filepath.Join(dir, ".onyx-update-journal.json")
	set := func(phase string) {
		if e := store.AtomicJSON(j, store.Document{"phase": phase, "previous": strings.Repeat("b", 64), "next": id}); e != nil {
			t.Fatal(e)
		}
	}
	set("switching")
	m := &MaintenanceHTTP{Reader: MaintenanceReader{Root: r, ReleaseID: id}, Prefix: "/private"}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	built := make(chan struct{}, 1)
	done := make(chan error, 1)
	sentinel := errors.New("mock construction failure")
	go func() {
		done <- m.StartCandidate(ctx, func() error { return nil }, func(context.Context) (*NativeFixture, error) { built <- struct{}{}; return nil, sentinel })
	}()
	check := func(path string) int {
		w := httptest.NewRecorder()
		m.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/private/"+path, nil))
		return w.Code
	}
	deadline := time.Now().Add(time.Second)
	for check("__candidate-health") != 200 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if check("__candidate-health") != 200 || check("__health") != 503 {
		t.Fatal("invalid startup probes")
	}
	select {
	case <-built:
		t.Fatal("built during switching")
	case <-time.After(150 * time.Millisecond):
	}
	set("finalizing")
	select {
	case e := <-done:
		if !errors.Is(e, sentinel) {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal("builder not called")
	}
	if check("__health") != 503 {
		t.Fatal("failed build exposed healthy runtime")
	}
}
