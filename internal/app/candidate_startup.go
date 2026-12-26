// Candidate startup is read-only until the verified external maintenance
// supervisor has selected a finalizing phase. Users and workers remain blocked
// while the full native runtime is built.
package app

import (
	"context"
	"errors"
	"github.com/xCodeOn/Onyx-Panel/next/internal/auth"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/ui"
	"path/filepath"
	"strings"
	"time"
)

func ValidateCandidate(c Config) error {
	return validateCandidateWithRenderer(c, func(path, version string) (*ui.Renderer, error) { return ui.NewForRoot(path, version, c.Root) })
}

func validateCandidateWithRenderer(c Config, newRenderer func(string, string) (*ui.Renderer, error)) error {
	if c.Domain == "" || strings.ContainsAny(c.Domain, "/\\:@?#\r\n\x00") {
		return errors.New("invalid candidate domain")
	}
	if _, e := newRenderer(c.Prefix, c.displayVersion()); e != nil {
		return errors.New("candidate UI unavailable")
	}
	state, e := store.ReadObject(c.Paths.Data)
	if e != nil {
		return errors.New("candidate administrator state unavailable")
	}
	admin := store.Object(state["admin"])
	if store.String(admin["user"]) == "" || auth.ValidatePasswordHash(store.String(admin["hash"])) != nil {
		return errors.New("candidate administrator credential invalid")
	}
	if _, e = auth.ReadExistingSessionKey(c.Paths.SessionKey); e != nil {
		return errors.New("existing candidate session key unavailable")
	}
	if c.Root == "/" {
		if _, e = auth.ReadExistingNodeAPIKey(filepath.Join(c.Paths.StateDir, "api.key")); e != nil {
			return errors.New("existing candidate node API key unavailable")
		}
	}
	if _, e = auth.NewLoginLimiter(c.Paths.LoginBans); e != nil {
		return errors.New("candidate login ban state invalid")
	}
	users, e := store.ReadObject(c.Paths.Users)
	if e != nil {
		return errors.New("candidate user registry unavailable")
	}
	if _, ok := users["users"].([]any); !ok {
		return errors.New("candidate user registry shape invalid")
	}
	if _, e = store.ReadOrEmpty(c.Paths.Traffic); e != nil {
		return errors.New("candidate counters invalid")
	}
	return nil
}

// Trial operation admits only deliberate unavailable independent capabilities;
// it must never claim AllBound or hide a missing normal controller/worker.
func allowOperatorMissing(r CompositionReadiness) bool {
	if r.AllBound || r.Total <= 0 || r.Bound < 0 || r.Bound+len(r.Missing) != r.Total {
		return false
	}
	seen := map[string]bool{}
	for _, k := range r.Missing {
		if seen[k] || (k != "restore-runtime" && k != "component-update" && k != "signed-update") {
			return false
		}
		seen[k] = true
	}
	return seen["restore-runtime"] && seen["component-update"]
}
func validateCandidateComposition(n *NativeFixture, operatorTrial bool) error {
	if n == nil || n.App == nil || n.Workers == nil || n.App.cfg.OperatorTrial != operatorTrial {
		return errors.New("native runtime bindings incomplete")
	}
	r := n.App.RuntimeReadiness(n.Workers)
	if operatorTrial {
		if n.App.cfg.Restore != nil || n.App.cfg.Components != nil || !allowOperatorMissing(r) {
			return errors.New("operator trial runtime bindings incomplete or independent controller present")
		}
		return nil
	}
	if !r.AllBound {
		return errors.New("native runtime bindings incomplete")
	}
	return nil
}

// StartCandidate validates state, then waits for the externally selected
// runtime phase. The constructor runs once, and readiness does not mean merely
// that the HTTP server is listening. The caller must bind this guard before
// starting this function; use the application lifetime context.
func (m *MaintenanceHTTP) StartCandidate(ctx context.Context, validate func() error, build func(context.Context) (*NativeFixture, error)) error {
	if validate == nil || build == nil {
		return errors.New("candidate validation or runtime builder unavailable")
	}
	if e := validate(); e != nil {
		return e
	}
	m.CandidateValidated()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		d, e := m.Reader.Decision()
		if e == nil && d.RuntimeAllowed {
			n, e := build(ctx)
			if e != nil {
				return e
			}
			if e := validateCandidateComposition(n, m.OperatorTrial); e != nil {
				return e
			}
			// A maintenance transition during the build is not permission to
			// expose the resulting handler, even if it constructed correctly.
			d2, e := m.Reader.Decision()
			if e != nil || !d2.RuntimeAllowed || d2.Stage != d.Stage || d2.ID != d.ID {
				return errors.New("maintenance changed during runtime initialization")
			}
			m.RuntimeReady(n.App.Handler())
			return m.RunWorkers(ctx, n.Workers.Run)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
