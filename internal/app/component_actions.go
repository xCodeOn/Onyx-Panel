package app

import (
	"errors"

	"github.com/xCodeOn/Onyx-Panel/next/internal/components"
	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// registerComponents is called once by App.register. Both legacy status
// methods are retained; all component operations are admin-only + POST CSRF.
func (a *App) registerComponents() error {
	for _, route := range []struct {
		method, path string
		limit        int64
	}{{"GET", "/component-status", 0}, {"POST", "/component-status", 8192}, {"POST", "/component-verify", 8192}, {"POST", "/component-check", 8192}, {"POST", "/component-install", 8192}} {
		if e := a.router.Add(route.method, route.path, httpcore.AdminOnly, route.limit, a.componentAction); e != nil {
			return e
		}
	}
	return nil
}
func (a *App) componentAction(q *httpcore.Request) {
	if a.cfg.Components == nil {
		a.writeJSON(q, 503, store.Document{"message": components.Unavailable})
		return
	}
	ctx := q.HTTP.Context()
	component, target := q.Form.Get("component"), q.Form.Get("target")
	var result store.Document
	var e error
	switch q.Path {
	case "/component-status":
		result, e = a.cfg.Components.Status(ctx)
	case "/component-check":
		result, e = a.cfg.Components.Catalog(ctx, true)
	case "/component-verify":
		result, e = a.cfg.Components.Verify(ctx, component, target)
	case "/component-install":
		result, e = a.cfg.Components.Start(ctx, component, target)
	}
	if e != nil {
		var input *components.InputError
		if errors.As(e, &input) {
			a.writeJSON(q, 400, store.Document{"message": input.Message})
		} else {
			a.writeJSON(q, 503, store.Document{"message": components.Unavailable})
		}
		return
	}
	if result == nil {
		a.writeJSON(q, 503, store.Document{"message": components.Unavailable})
		return
	}
	a.writeJSON(q, 200, result)
}
