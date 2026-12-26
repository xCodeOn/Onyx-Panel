package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/ui"
)

func maps(a []any) []map[string]any {
	result := make([]map[string]any, 0, len(a))
	for _, v := range a {
		if m := store.Object(v); m != nil {
			result = append(result, m)
		}
	}
	return result
}
func (a *App) hours(r *http.Request) int {
	n, e := strconv.Atoi(r.URL.Query().Get("hours"))
	if e == nil {
		switch n {
		case 1, 6, 24, 168, 720:
			return n
		}
	}
	return 1
}
func (a *App) body(q *httpcore.Request) (string, error) {
	hours := a.hours(q.HTTP)
	data, e := a.metrics.DashboardData(hours, a.now())
	if e != nil {
		return "", e
	}
	users, e := store.ReadObject(a.state.Users)
	if e != nil {
		return "", e
	}
	tr, e := store.ReadOrEmpty(a.state.Traffic)
	if e != nil {
		return "", e
	}
	profiles := maps(store.Array(users["users"]))
	// Primary proxy contributes to totals as in 3.1.5; its secret is not
	// needed for rendering a dashboard and stays on disk.
	if st, e := os.Lstat(a.state.PrimarySecret); e == nil && st.Mode().IsRegular() && st.Size() > 0 {
		profiles = append([]map[string]any{{"id": "primary", "name": "Основной WEB Proxy", "protocol": "web", "enabled": true, "backend_port": 443}}, profiles...)
	}
	traffic := make(map[string]map[string]any, len(tr))
	for k, v := range tr {
		if m := store.Object(v); m != nil {
			traffic[k] = m
		}
	}
	view, e := a.liveNodes().Read(a.now(), hours)
	if e != nil {
		return "", e
	}
	return a.ui.DashboardBody(ui.DashboardData{Metrics: data, Profiles: profiles, Subscriptions: maps(store.Array(users["subscriptions"])), Traffic: traffic, Nodes: store.Document{"nodes": view.Nodes, "age": view.Age}, NodeSeries: view.Series, NodeSummary: view.Summary, Domain: a.cfg.Domain, Current: a.cfg.Version, Hours: hours, Now: a.now()}), nil
}
func (a *App) updateStatus() store.Document {
	if controller, ok := a.cfg.Updates.(interface {
		Status(context.Context) (store.Document, error)
	}); ok {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		d, e := controller.Status(ctx)
		if e == nil && d != nil {
			return d
		}
		return store.Document{"current": a.cfg.Version, "phase": "unavailable", "message": "Статус подписанных обновлений недоступен.", "available": false, "can_install": false, "releases": []string{}}
	}
	path := filepath.Join(filepath.Dir(a.state.StateDir), "onyx-panel-update", "status.json")
	d, e := store.ReadOrEmpty(path)
	if e != nil {
		return store.Document{"current": a.cfg.Version, "phase": "unavailable", "message": "Статус обновлений недоступен.", "available": false, "can_install": false}
	}
	// In migration preview the old updater must never start from new UI.
	// A preloaded legacy status is not a verified native update.
	d["current"] = a.cfg.Version
	d["can_install"] = false
	d["available"] = false
	return d
}
func (a *App) dashboard(q *httpcore.Request) {
	body, e := a.body(q)
	if e != nil {
		a.replyError(q, 503, "Данные дашборда недоступны.")
		return
	}
	csrf := a.sessions.CSRF(q.Principal.Session)
	a.html(q, 200, a.ui.Layout("Дашборд", a.ui.DashboardPage(body, csrf), "dashboard", a.cfg.Domain, csrf, string(q.Principal.Role)))
}
func (a *App) dashboardData(q *httpcore.Request) {
	b, e := a.body(q)
	if e != nil {
		a.replyError(q, 503, "Данные дашборда недоступны.")
		return
	}
	a.writeJSON(q, 200, store.Document{"html": b, "update": a.updateStatus()})
}

// Watch only actual metadata and render on change or heartbeat. No polling
// subprocesses per browser tab, and no goroutine independent of the request.
func (a *App) streamToken() string {
	var b strings.Builder
	paths := []string{a.state.Metrics, a.state.MetricsError, a.state.Users, a.state.Traffic, a.liveNodes().Registry, filepath.Join(a.state.StateDir, "nodes-live.json"), filepath.Join(a.state.StateDir, "nodes-traffic.json"), filepath.Join(filepath.Dir(a.state.StateDir), "onyx-panel-update", "status.json")}
	if source, ok := a.cfg.Updates.(interface{ StatusFile() string }); ok {
		if p := source.StatusFile(); p != "" {
			paths = append(paths, p)
		}
	}
	for _, p := range paths {
		if st, e := os.Stat(p); e == nil {
			fmt.Fprintf(&b, "%d:%d;", st.ModTime().UnixNano(), st.Size())
		} else {
			b.WriteString("-;")
		}
	}
	return b.String()
}
func (a *App) dashboardStream(q *httpcore.Request) {
	fl, ok := q.Writer.(http.Flusher)
	if !ok {
		a.replyError(q, 503, "Поток недоступен.")
		return
	}
	if !a.takeStream() {
		a.replyError(q, 429, "Слишком много открытых потоков.")
		return
	}
	defer a.dropStream()
	q.Writer.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	q.Writer.Header().Set("Cache-Control", "no-store")
	q.Writer.Header().Set("X-Accel-Buffering", "no")
	q.Writer.WriteHeader(200)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	lastToken := ""
	lastSent := time.Time{}
	for {
		if role, ok := a.sessions.Verify(q.Principal.Session, a.now()); !ok || role != "admin" {
			return
		}
		token := a.streamToken()
		now := a.now()
		if token != lastToken || now.Sub(lastSent) >= 60*time.Second {
			b, e := a.body(q)
			if e != nil {
				return
			}
			payload, e := json.Marshal(ui.TranslateJSON(ui.NegotiateLanguage(q.HTTP.Header.Get("Accept-Language")), store.Document{"html": b, "update": a.updateStatus()}))
			if e != nil {
				return
			}
			_ = http.NewResponseController(q.Writer).SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, e = fmt.Fprintf(q.Writer, "data: %s\n\n", payload); e != nil {
				return
			}
			fl.Flush()
			lastToken = token
			lastSent = now
		}
		select {
		case <-q.HTTP.Context().Done():
			return
		case <-ticker.C:
		}
	}
}
func (a *App) takeStream() bool {
	select {
	case a.streams <- struct{}{}:
		return true
	default:
		return false
	}
}
func (a *App) dropStream() { <-a.streams }
func (a *App) updatesPage(q *httpcore.Request) {
	csrf := a.sessions.CSRF(q.Principal.Session)
	a.html(q, 200, a.ui.Layout("Обновления", a.ui.Updates(csrf, a.cfg.Version), "updates", a.cfg.Domain, csrf, string(q.Principal.Role)))
}
func (a *App) updateStatusHandler(q *httpcore.Request) { a.writeJSON(q, 200, a.updateStatus()) }
func (a *App) logsPage(q *httpcore.Request) {
	csrf := a.sessions.CSRF(q.Principal.Session)
	a.html(q, 200, a.ui.Layout("Журналы", a.ui.Logs(csrf), "logs", a.cfg.Domain, csrf, string(q.Principal.Role)))
}
