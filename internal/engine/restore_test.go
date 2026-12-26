package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"os"
	"path/filepath"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
)

func restorePreserve(s RestoreRuntimeSnapshot) map[string][]byte {
	p := map[string][]byte{}
	for _, a := range s.Artifacts {
		p[a.Path] = a.Data
	}
	return p
}
func TestTypedRestoreExactRegistryAndRollbackAllProtocols(t *testing.T) {
	for _, proto := range []string{"vless", "hysteria", "tuic", "web", "mtproto", "awg20", "awg31"} {
		t.Run(proto, func(t *testing.T) {
			m, paths, _ := typedFixture(t)
			ctx := context.Background()
			raw, e := os.ReadFile(paths.Users)
			if e != nil {
				t.Fatal(e)
			}
			// Establish a canonical prior native runtime, not a fake legacy core.
			if e = m.ReconcileRestore(ctx, raw, nil); e != nil {
				t.Fatal("seed", e)
			}
			prior, e := m.CaptureRestoreRuntime(ctx)
			if e != nil {
				t.Fatal("capture old", e)
			}
			if _, e = m.Create(ctx, "Restore "+proto, proto, 1); e != nil {
				t.Fatal("create", e)
			}
			candidate, e := m.CaptureRestoreRuntime(ctx)
			if e != nil {
				t.Fatal("capture candidate", e)
			}
			// Reverse the prior successful runtime deployment, as a backup rollback.
			if e = os.WriteFile(paths.Users, prior.Registry, 0600); e != nil {
				t.Fatal(e)
			}
			if e = m.ReconcileRestore(ctx, candidate.Registry, restorePreserve(prior)); e != nil {
				t.Fatal("reverse", e)
			}
			if e = m.VerifyRestoreRuntimeSnapshot(prior); e != nil {
				t.Fatal("old exact restore", e)
			}
			// Archive may preserve formatting it originally had; never canonicalize
			// the backup-owned registry or the Xray config if it is equivalent.
			var formatted bytes.Buffer
			if e = json.Indent(&formatted, candidate.Registry, "", "    "); e != nil {
				t.Fatal(e)
			}
			archiveRegistry := append(formatted.Bytes(), '\n', '\n')
			if e = os.WriteFile(paths.Users, archiveRegistry, 0600); e != nil {
				t.Fatal(e)
			}
			protected := map[string][]byte{}
			for _, a := range candidate.Artifacts {
				if a.Path == host.XrayConfig {
					var b bytes.Buffer
					if e = json.Indent(&b, a.Data, "", "    "); e != nil {
						t.Fatal(e)
					}
					protected[a.Path] = append(b.Bytes(), '\n', '\n')
					if e = os.WriteFile(filepath.Join(m.root, a.Path), protected[a.Path], 0600); e != nil {
						t.Fatal(e)
					}
				}
			}
			if e = m.ReconcileRestore(ctx, prior.Registry, protected); e != nil {
				t.Fatal("archive reconcile", e)
			}
			got, _ := os.ReadFile(paths.Users)
			if !bytes.Equal(got, archiveRegistry) {
				t.Fatal("archive registry rewritten")
			}
			got, _ = os.ReadFile(filepath.Join(m.root, host.XrayConfig))
			if !bytes.Equal(got, protected[host.XrayConfig]) {
				t.Fatal("archived Xray bytes rewritten")
			}
			// Roll back once more after a successful archive reconciliation.
			if e = os.WriteFile(paths.Users, prior.Registry, 0600); e != nil {
				t.Fatal(e)
			}
			if e = m.ReconcileRestore(ctx, archiveRegistry, restorePreserve(prior)); e != nil {
				t.Fatal("archive rollback", e)
			}
			if e = m.VerifyRestoreRuntimeSnapshot(prior); e != nil {
				t.Fatal("rollback exact runtime verification", e)
			}
		})
	}
}
func TestTypedRestoreRejectsUntrustedArchivedCore(t *testing.T) {
	m, paths, r := typedFixture(t)
	ctx := context.Background()
	raw, _ := os.ReadFile(paths.Users)
	if e := m.ReconcileRestore(ctx, raw, nil); e != nil {
		t.Fatal(e)
	}
	n := len(r.steps)
	bad := []byte(`{"inbounds":[{"port":12345}]}`)
	if e := m.ReconcileRestore(ctx, raw, map[string][]byte{host.XrayConfig: bad}); e == nil {
		t.Fatal("untrusted archive activated")
	}
	if len(r.steps) != n {
		t.Fatal("runtime mutated before archive preflight")
	}
}

func TestTypedRestoreReusesPreparedAndPriorPinsWithoutDNS(t *testing.T) {
	m, paths, _ := typedFixture(t)
	ctx := context.Background()
	calls := 0
	unavailable := false
	m.config.PinRuntime = func(_ context.Context, c protocols.XrayRenderConfig, _ []protocols.Object) (protocols.XrayRenderConfig, error) {
		calls++
		if unavailable {
			return c, errors.New("DNS no longer available")
		}
		return c, nil
	}
	raw, _ := os.ReadFile(paths.Users)
	if e := m.ReconcileRestore(ctx, raw, nil); e != nil {
		t.Fatal(e)
	}
	prior, e := m.CaptureRestoreRuntime(ctx)
	if e != nil {
		t.Fatal(e)
	}
	prepared, e := m.PreflightRestore(ctx, raw, raw, nil, nil)
	if e != nil || prepared.Pinned == nil {
		t.Fatal(e)
	}
	n := calls
	unavailable = true
	if e = m.ReconcileRestorePinned(ctx, raw, nil, prepared.Pinned); e != nil {
		t.Fatal("candidate attempted re-pin", e)
	}
	if e = m.ReconcileRestorePinned(ctx, raw, restorePreserve(prior), prior.Pinned); e != nil {
		t.Fatal("rollback attempted re-pin", e)
	}
	if calls != n {
		t.Fatal("external resolver called after authenticated preflight")
	}
}
