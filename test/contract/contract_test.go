package contract

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFrozenManifest(t *testing.T) {
	m, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if m.Baseline.Version != "3.1.5" || m.Baseline.GitCommit != "47c476d093623ec70ab6494b3dd66ceacb708399" {
		t.Fatalf("wrong baseline %+v", m.Baseline)
	}
	if len(m.Routes) != 147 || len(m.Workers) != 13 {
		t.Fatalf("routes=%d workers=%d", len(m.Routes), len(m.Workers))
	}
	if len(Missing(m, map[string]bool{})) != len(m.Routes) {
		t.Fatal("empty implementation wasn't detected")
	}
}

func TestGuardProbeHarnessSyntheticOnly(t *testing.T) {
	m, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("probe leaked credentials")
		}
		if strings.HasSuffix(r.URL.Path, "/gdrive-callback") {
			w.Header().Set("Location", "/probe/login")
			w.WriteHeader(303)
			return
		}
		w.WriteHeader(401)
	}))
	defer server.Close()
	results, err := GuardProbes(context.Background(), server.URL, "/probe", m)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 127 {
		t.Fatalf("guard probe records=%d", len(results))
	}
	for _, r := range results {
		if !r.Passed {
			t.Errorf("%+v", r)
		}
	}
	if _, err := GuardProbes(context.Background(), "https://example.com", "/probe", m); err == nil {
		t.Error("accepted public origin")
	}
}
