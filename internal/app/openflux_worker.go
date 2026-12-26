package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"

	"github.com/xCodeOn/Onyx-Panel/next/internal/openflux"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/workers"
)

type OpenFluxActiveProbe interface {
	ActiveOpenFlux(context.Context, string) (bool, error)
}
type OpenFluxDocumentChecker interface {
	CheckDocument(context.Context, string, string) (openflux.Check, error)
}

// The worker observes a snapshot, probes outside the write transaction, and
// commits only if the saved profile has not changed. A concurrently rotated
// user key or configured fallback must never be overwritten by a stale check.
type openFluxWorker struct {
	controller OpenFluxController
	active     OpenFluxActiveProbe
	mu         sync.Mutex
	observed   map[string]string
}

var _ workers.OpenFlux = (*openFluxWorker)(nil)

func fluxWorkerID(d store.Document) string {
	id := store.String(d["id"])
	if id == "" {
		id = "main"
	}
	return id
}
func cloneFluxWorker(d store.Document) store.Document {
	v := store.Document{}
	for k, x := range d {
		v[k] = x
	}
	return v
}
func fluxRevision(d store.Document) string {
	b, e := json.Marshal(d)
	if e != nil {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func (w *openFluxWorker) Profiles(ctx context.Context) ([]store.Document, error) {
	if w.controller == nil || w.active == nil {
		return nil, errors.New("OpenFlux observation adapter missing")
	}
	s, e := w.controller.ReadOpenFlux(ctx)
	if e != nil {
		return nil, e
	}
	docs := []store.Document{}
	if openflux.Configured(s.Main) {
		docs = append(docs, s.Main)
	}
	docs = append(docs, s.Profiles...)
	out := []store.Document{}
	rev := map[string]string{}
	for _, d := range docs {
		id := fluxWorkerID(d)
		if !openflux.ProfileID(id) {
			return nil, errors.New("invalid profile ID")
		}
		rev[id] = fluxRevision(d)
		copy := cloneFluxWorker(d)
		active, e := w.active.ActiveOpenFlux(ctx, id)
		if e != nil {
			copy["active"] = false
		} else {
			copy["active"] = active
		}
		out = append(out, copy)
	}
	w.mu.Lock()
	w.observed = rev
	w.mu.Unlock()
	return out, nil
}
func (w *openFluxWorker) Apply(ctx context.Context, id string, next store.Document) error {
	w.mu.Lock()
	revision := w.observed[id]
	w.mu.Unlock()
	if revision == "" || !openflux.ProfileID(id) {
		return openflux.ErrProfileChanged
	}
	var committedRevision string
	err := w.controller.ApplyOpenFlux(ctx, func(s OpenFluxState) (OpenFluxState, error) {
		merge := func(old store.Document) (store.Document, error) {
			if fluxRevision(old) != revision {
				return nil, openflux.ErrProfileChanged
			}
			v := cloneFluxWorker(next)
			if _, exists := old["active"]; !exists {
				delete(v, "active")
			} else {
				v["active"] = old["active"]
			}
			committedRevision = fluxRevision(v)
			return v, nil
		}
		if id == "main" {
			m, e := merge(s.Main)
			if e != nil {
				return s, e
			}
			s.Main = m
			return s, nil
		}
		for i, d := range s.Profiles {
			if fluxWorkerID(d) == id {
				m, e := merge(d)
				if e != nil {
					return s, e
				}
				s.Profiles[i] = m
				return s, nil
			}
		}
		return s, openflux.ErrProfileChanged
	})
	if err == nil && committedRevision != "" {
		w.mu.Lock()
		w.observed[id] = committedRevision
		w.mu.Unlock()
	}
	return err
}

// CurrentObservations rechecks controller state once before health persistence
// and notifications, not a provider request per profile.
func (w *openFluxWorker) CurrentObservations(ctx context.Context) (map[string]bool, error) {
	s, e := w.controller.ReadOpenFlux(ctx)
	if e != nil {
		return nil, e
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	current := map[string]bool{}
	for _, d := range fluxProfiles(s) {
		id := fluxWorkerID(d)
		revision := fluxRevision(d)
		if revision != "" && w.observed[id] == revision {
			current[id] = true
		}
	}
	return current, nil
}
