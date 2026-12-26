package app

import (
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/ui"
)

func TestOperatorTrialRuntimeReadinessAllowsOnlyNamedIndependentGaps(t *testing.T) {
	// The trial never treats the presence of basic controllers as proof of
	// independent release qualification. Only these explicitly unavailable
	// feature groups can be missing. Every normal worker/controller must bind.
	good := CompositionReadiness{Total: 10, Bound: 8, Missing: []string{"component-update", "restore-runtime"}, AllBound: false}
	if !allowOperatorMissing(good) {
		t.Fatal("expected scoped runtime accepted")
	}
	good.Bound--
	good.Missing = append(good.Missing, "signed-update")
	if !allowOperatorMissing(good) {
		t.Fatal("unaccepted per-target update catalog should not prevent panel startup")
	}
	for _, bad := range []CompositionReadiness{
		{Total: 10, Bound: 10, AllBound: true}, // trial must not construct independent components/restore
		{Total: 10, Bound: 7, Missing: []string{"component-update", "restore-runtime", "network-runtime"}},
		{Total: 10, Bound: 7, Missing: []string{"component-update", "restore-runtime", "worker:traffic_collect"}},
		{Total: 10, Bound: 7, Missing: []string{"component-update", "restore-runtime", "component-update"}},
		{Total: 10, Bound: 9, Missing: []string{"component-update", "restore-runtime"}},
		{Total: 10, Bound: 9, Missing: []string{"restore-runtime"}},
	} {
		if allowOperatorMissing(bad) {
			t.Fatalf("unsafe trial runtime readiness accepted: %+v", bad)
		}
	}
}

func TestOperatorTrialCandidateDisplayDoesNotChangeInternalIdentity(t *testing.T) {
	root := t.TempDir()
	stageFixtureDashboardFonts(t, root)
	p := store.Under(root)
	for _, dir := range []string{p.StateDir, p.ConfigDir} {
		if e := os.MkdirAll(dir, 0700); e != nil {
			t.Fatal(e)
		}
	}
	c := Config{Root: root, Paths: p, Prefix: "/private", Version: "4.0.0-operator", Domain: "example.com", OperatorTrial: true}
	if e := store.AtomicJSON(p.Data, store.Document{"admin": store.Document{"user": "admin", "hash": base64.StdEncoding.EncodeToString(make([]byte, 48))}}); e != nil {
		t.Fatal(e)
	}
	if e := store.AtomicJSON(p.Users, store.Document{"users": []any{}, "subscriptions": []any{}}); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(p.SessionKey, make([]byte, 32), 0600); e != nil {
		t.Fatal(e)
	}
	if e := ValidateCandidate(c); e != nil {
		t.Fatal(e)
	}
	r, e := ui.NewForRoot(c.Prefix, c.displayVersion(), root)
	if e != nil {
		t.Fatal(e)
	}
	if c.Version != "4.0.0-operator" || r.Version() != "4.0.0-operator+operator-trial" {
		t.Fatalf("internal/display identity mismatch %q %q", c.Version, r.Version())
	}
	c.OperatorTrial = false
	if c.displayVersion() != c.Version {
		t.Fatal("non-trial label changed")
	}
}

func TestOperatorTrialBannerCannotGrantRuntimeAuthority(t *testing.T) {
	m := MaintenanceHTTP{Reader: MaintenanceReader{Root: "/", ReleaseID: strings.Repeat("a", 64)}, Prefix: "/private", Version: "4.0.0", OperatorTrial: true}
	// The flag labels responses; it is not interpreted as a capability.
	m.CandidateValidated()
	m.RuntimeReady(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/private/__health", nil))
	if w.Code != 503 || w.Header().Get("X-Onyx-Authority") != "operator-trial" {
		t.Fatalf("unverified trial flag admitted: %d", w.Code)
	}
	for _, p := range []*migrate.RuntimePermit{nil, &migrate.RuntimePermit{}} {
		if !errors.Is(runtimeAuthorityAvailable(p), migrate.ErrProductionLocked) || runtimeControllerRoot("/", p) == nil || controllerRoot("/", p) == nil {
			t.Fatal("unverified permit accepted")
		}
		if _, e := readOperatorPinnedCoreDigest(p, "xray", strings.Repeat("b", 64)); !errors.Is(e, migrate.ErrProductionLocked) {
			t.Fatal("unverified pin reader allowed", e)
		}
	}
	// Isolated fixture root semantics stay unchanged.
	root := t.TempDir()
	if e := os.Chmod(root, 0700); e != nil {
		t.Fatal(e)
	}
	if e := runtimeControllerRoot(root, nil); e != nil {
		t.Fatal(e)
	}
	if e := runtimeControllerRoot(os.TempDir(), nil); e == nil {
		t.Fatal("invalid fixture root accepted")
	}
}
