package landing

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpaqueSandboxHeaderGate(t *testing.T) {
	for _, x := range []struct{ name, value string }{{"Content-Security-Policy-Report-Only", PublicCSP}, {"Content-Security-Policy", strings.Replace(PublicCSP, "sandbox allow-scripts", "sandbox allow-scripts allow-same-origin", 1)}, {"Content-Security-Policy", strings.Replace(PublicCSP, "sandbox allow-scripts; ", "", 1)}} {
		h := http.Header{}
		h.Set(x.name, x.value)
		if ValidatePublicHeaders(h) == nil {
			t.Errorf("insecure header accepted: %s", x.value)
		}
	}
	if h, e := fixturePublicHeaders(context.Background()); e != nil || ValidatePublicHeaders(h) != nil {
		t.Fatal("valid header rejected")
	}
	state, pub := filepath.Join(t.TempDir(), "state"), filepath.Join(t.TempDir(), "public")
	called := false
	editor, e := New(Config{StateDir: state, PublicDir: pub, Activate: func(context.Context, Publication) error { called = true; return nil }})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = editor.Publish(context.Background(), "<script>window.open('/admin')</script>"); e == nil || called {
		t.Fatal("published without actual-header contract")
	}
	if _, e = os.Lstat(filepath.Join(pub, "index.html")); !os.IsNotExist(e) {
		t.Fatal("candidate written before header preflight")
	}
}
func TestPostActivationHeaderFailureRollsBack(t *testing.T) {
	dir := t.TempDir()
	state, pub := filepath.Join(dir, "state"), filepath.Join(dir, "public")
	current := ""
	editor, e := New(Config{StateDir: state, PublicDir: pub, Activate: func(_ context.Context, p Publication) error { current = p.HTML; return nil }, VerifyPublicHeaders: func(context.Context) (http.Header, error) {
		h := http.Header{}
		if strings.Contains(current, "Unsafe") {
			h.Set("Content-Security-Policy", strings.Replace(PublicCSP, "sandbox allow-scripts; ", "", 1))
		} else {
			h.Set("Content-Security-Policy", PublicCSP)
		}
		return h, nil
	}})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = editor.Publish(context.Background(), "<p>Safe</p>"); e != nil {
		t.Fatal(e)
	}
	if _, e = editor.Publish(context.Background(), "<p>Unsafe</p>"); e == nil {
		t.Fatal("missing sandbox admitted after activation")
	}
	b, e := os.ReadFile(filepath.Join(pub, "index.html"))
	if e != nil || strings.Contains(string(b), "Unsafe") || !strings.Contains(string(b), "Safe") {
		t.Fatalf("rollback failed %v", e)
	}
	if _, e = os.Lstat(filepath.Join(state, "landing-journal.json")); !os.IsNotExist(e) {
		t.Fatal("journal not cleaned after verified rollback")
	}
}
