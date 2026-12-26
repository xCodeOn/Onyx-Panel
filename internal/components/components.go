// Package components provides the native component catalog and update job
// coordinator. All live probes/downloads/builds/service effects belong to a
// configured Controller. There is no shell fallback and no fabricated result.
package components

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type Spec struct{ Name, Repo, Upstream, Binary, Service, Mode string }

var ordered = []string{"xray", "openflux", "awg", "mtproto"}
var specs = map[string]Spec{
	"xray":     {"Xray", "https://github.com/XTLS/Xray-core.git", "", "/opt/onyx-panel/xray/xray", "onyx-panel-xray.service", "asset"},
	"openflux": {"OpenFlux", "https://github.com/damnurmum/OpenFlux-Android.git", "https://github.com/p1neappleXpress/OpenFlux.git", "/opt/onyx-panel/openflux/openflux", "onyx-panel-openflux.service", "asset"},
	"awg":      {"AmneziaWG", "https://github.com/amnezia-vpn/amneziawg-go.git", "", "/usr/local/bin/amneziawg-go", "", "source"},
	"mtproto":  {"MTProto", "", "", "/opt/MTProxy/objs/bin/mtproto-proxy", "mtproxy.service", "refresh"},
}

const OpenFluxAsset = "openflux-linux-amd64"

func Specs() map[string]Spec {
	out := map[string]Spec{}
	for k, v := range specs {
		out[k] = v
	}
	return out
}

type Release struct {
	Tag        string
	Prerelease bool
	Assets     []string
}
type Target struct{ Component, Tag, Mode, URL, JobID string }
type Job struct{ Phase, Message string }
type Controller interface {
	Current(context.Context, Spec) (string, error)
	Tags(context.Context, Spec) ([]string, error)
	Releases(context.Context, string) ([]Release, error)
	// Verify must check actual availability of this fixed target, not merely
	// syntax. For refresh it checks the local bundled installer/source archive.
	Verify(context.Context, Target) (bool, error)
	// Start must confirm pickup by a real durable component-update worker, or
	// return done only after actual install + validation/rollback.
	Start(context.Context, Target) (Job, error)
	Status(context.Context, Target) (Job, error)
}

// PendingError means durable pickup may have occurred. Retain the queued job rather than permit an overlapping install.
type PendingError struct{ Message string }

func (e *PendingError) Error() string { return e.Message }

type InputError struct{ Message string }

func (e *InputError) Error() string { return e.Message }
func invalid(msg string) error      { return &InputError{msg} }

const NotListed = "Версия не найдена в загруженном списке — нажмите «Проверить обновление» и попробуйте снова."
const Unavailable = "Не удалось связаться с репозиторием или службой обновления."

var stableRE = regexp.MustCompile(`^v[0-9]+(\.[0-9]+){1,3}$`)
var safeTagRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{1,60}$`)

func safeTag(s string) bool { return safeTagRE.MatchString(s) && !strings.Contains(s, "..") }
func repoPath(repo string) string {
	return strings.TrimSuffix(strings.TrimPrefix(repo, "https://github.com/"), ".git")
}
func stableTags(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, tag := range in {
		if stableRE.MatchString(tag) && safeTag(tag) && !seen[tag] {
			seen[tag] = true
			out = append(out, tag)
		}
	}
	sort.Slice(out, func(i, j int) bool { return versionLess(out[j], out[i]) })
	if len(out) > 30 {
		out = out[:30]
	}
	return out
}
func versionLess(a, b string) bool {
	parts := func(s string) []string { return strings.Split(strings.TrimPrefix(s, "v"), ".") }
	x, y := parts(a), parts(b)
	for i := 0; i < len(x) && i < len(y); i++ {
		aa := strings.TrimLeft(x[i], "0")
		bb := strings.TrimLeft(y[i], "0")
		if len(aa) != len(bb) {
			return len(aa) < len(bb)
		}
		if aa != bb {
			return aa < bb
		}
	}
	return len(x) < len(y)
}
func hasAsset(r Release, want string) bool {
	for _, v := range r.Assets {
		if v == want {
			return true
		}
	}
	return false
}

// OpenFluxCatalog mirrors the fork's stable suitable/unsuitable tags and the
// upstream's ten most recent prerelease strings, but rejects unsafe tag paths.
func OpenFluxCatalog(fork, upstream []Release) (suitable, unsuitable []string, pre []store.Document) {
	suitable = []string{}
	unsuitable = []string{}
	pre = []store.Document{}
	seen := map[string]bool{}
	for _, r := range fork {
		if !stableRE.MatchString(r.Tag) || !safeTag(r.Tag) || seen[r.Tag] {
			continue
		}
		seen[r.Tag] = true
		if hasAsset(r, OpenFluxAsset) {
			suitable = append(suitable, r.Tag)
		} else {
			unsuitable = append(unsuitable, r.Tag)
		}
	}
	seen = map[string]bool{}
	for _, r := range upstream {
		if (!r.Prerelease && stableRE.MatchString(r.Tag)) || !safeTag(r.Tag) || !hasAsset(r, OpenFluxAsset) || seen[r.Tag] {
			continue
		}
		seen[r.Tag] = true
		pre = append(pre, store.Document{"tag": r.Tag, "url": openFluxURL(r.Tag, true)})
	}
	sort.Slice(pre, func(i, j int) bool { return store.String(pre[i]["tag"]) > store.String(pre[j]["tag"]) })
	if len(pre) > 10 {
		pre = pre[:10]
	}
	return
}
func openFluxURL(tag string, pre bool) string {
	repo := specs["openflux"].Repo
	if pre {
		repo = specs["openflux"].Upstream
	}
	return "https://github.com/" + repoPath(repo) + "/releases/download/" + tag + "/" + OpenFluxAsset
}
func listStrings(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		o := []string{}
		for _, a := range x {
			if s, ok := a.(string); ok {
				o = append(o, s)
			}
		}
		return o
	}
	return []string{}
}
func docs(v any) []store.Document {
	switch x := v.(type) {
	case []store.Document:
		return x
	case []any:
		o := []store.Document{}
		for _, a := range x {
			if d := store.Object(a); d != nil {
				o = append(o, d)
			}
		}
		return o
	}
	return nil
}
func in(list []string, tag string) bool {
	for _, a := range list {
		if a == tag {
			return true
		}
	}
	return false
}
func prerelease(state store.Document, tag string) bool {
	for _, d := range docs(store.Object(state["prerelease"])["openflux"]) {
		if d["tag"] == tag {
			return true
		}
	}
	return false
}
func validateTarget(state store.Document, component, tag string, requireCatalog bool) (Target, error) {
	spec, ok := specs[component]
	if !ok {
		return Target{}, invalid("Некорректный компонент.")
	}
	if spec.Mode == "refresh" {
		if tag != "refresh" {
			return Target{}, invalid("Для MTProto доступна только пересборка из исходников панели.")
		}
		return Target{Component: component, Tag: tag, Mode: spec.Mode}, nil
	}
	if !safeTag(tag) {
		return Target{}, invalid("Некорректная версия.")
	}
	isPre := component == "openflux" && prerelease(state, tag)
	if !stableRE.MatchString(tag) && !isPre {
		return Target{}, invalid("Некорректная версия.")
	}
	if requireCatalog && !isPre && !in(listStrings(store.Object(state["catalog"])[component]), tag) {
		return Target{}, invalid(NotListed)
	}
	if requireCatalog && in(listStrings(store.Object(state["unsuitable"])[component]), tag) && !isPre {
		return Target{}, invalid("В релизе " + tag + " нет сборки для Linux — установка невозможна. Выберите другую версию.")
	}
	t := Target{Component: component, Tag: tag, Mode: spec.Mode}
	switch component {
	case "xray":
		t.URL = "https://github.com/XTLS/Xray-core/releases/download/" + tag + "/Xray-linux-64.zip"
	case "openflux":
		t.URL = openFluxURL(tag, isPre)
	case "awg":
		t.URL = "https://codeload.github.com/amnezia-vpn/amneziawg-go/archive/" + tag + ".tar.gz"
	}
	return t, nil
}

// State schemas remain compatible with /var/lib/onyx-panel-components/status.json.
type Manager struct {
	Path       string
	Controller Controller
	Clock      func() time.Time
	mu         sync.Mutex
	current    store.Document
	currentAt  time.Time
	verify     map[string]verification
}
type verification struct {
	when    time.Time
	ok      bool
	message string
}

func New(path string, controller Controller) *Manager {
	return &Manager{Path: path, Controller: controller, Clock: time.Now, verify: map[string]verification{}}
}
func (m *Manager) now() time.Time {
	if m.Clock == nil {
		return time.Now()
	}
	return m.Clock()
}
func (m *Manager) ready() error {
	if m == nil || m.Path == "" || m.Controller == nil {
		return errors.New("component controller unavailable")
	}
	return nil
}
func (m *Manager) state() (store.Document, error) { return store.ReadOrEmpty(m.Path) }
func (m *Manager) currentVersions(ctx context.Context) (store.Document, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	if m.current != nil && now.Sub(m.currentAt) < 60*time.Second {
		return copyMap(m.current), nil
	}
	values := store.Document{}
	for _, name := range ordered {
		v, e := m.Controller.Current(ctx, specs[name])
		if e != nil {
			return nil, e
		}
		v = strings.TrimSpace(v)
		if v == "" {
			return nil, errors.New("empty component version result")
		}
		values[name] = clip(v, 120)
	}
	m.current, m.currentAt = values, now
	return copyMap(values), nil
}
func copyMap(d store.Document) store.Document {
	o := store.Document{}
	for k, v := range d {
		o[k] = v
	}
	return o
}
func clip(s string, max int) string {
	r := []rune(s)
	if len(r) > max {
		return string(r[:max])
	}
	return s
}
func running(phase string) bool { return phase == "queued" || phase == "running" }
func (m *Manager) Catalog(ctx context.Context, force bool) (store.Document, error) {
	if e := m.ready(); e != nil {
		return nil, e
	}
	state, e := m.state()
	if e != nil {
		return nil, e
	}
	cached := store.Object(state["catalog"])
	if force || len(cached) == 0 || m.now().Unix()-store.Integer(state["checked"]) > 300 {
		catalog, unsuitable, pre := store.Document{}, store.Document{}, store.Document{}
		for _, name := range ordered {
			spec := specs[name]
			switch name {
			case "mtproto":
				catalog[name] = []string{"refresh"}
			case "openflux":
				fork, e1 := m.Controller.Releases(ctx, spec.Repo)
				upstream, e2 := m.Controller.Releases(ctx, spec.Upstream)
				if e1 == nil || e2 == nil {
					if e1 != nil {
						fork = nil
					}
					if e2 != nil {
						upstream = nil
					}
					s, u, p := OpenFluxCatalog(fork, upstream)
					catalog[name], unsuitable[name], pre[name] = s, u, p
				} else {
					tags, e := m.Controller.Tags(ctx, spec)
					if e != nil {
						return nil, e
					}
					catalog[name] = stableTags(tags)
					pre[name] = []store.Document{}
				}
			default:
				tags, e := m.Controller.Tags(ctx, spec)
				if e != nil {
					return nil, e
				}
				catalog[name] = stableTags(tags)
			}
		}
		// Merge onto fresh state: a refresh must not overwrite running install.
		e = store.UpdateObject(m.Path, func(d store.Document) error {
			d["catalog"] = catalog
			d["unsuitable"] = unsuitable
			d["prerelease"] = pre
			d["checked"] = m.now().Unix()
			if !running(store.String(d["phase"])) {
				d["phase"] = "checked"
				d["message"] = "Версии компонентов загружены."
			}
			state = copyMap(d)
			return nil
		})
		if e != nil {
			return nil, e
		}
	}
	cur, e := m.currentVersions(ctx)
	if e != nil {
		return nil, e
	}
	return store.Document{"current": cur, "catalog": objectOrEmpty(state["catalog"]), "unsuitable": objectOrEmpty(state["unsuitable"]), "prerelease": objectOrEmpty(state["prerelease"]), "phase": fallback(store.String(state["phase"]), "idle"), "message": store.String(state["message"])}, nil
}
func objectOrEmpty(v any) store.Document {
	if d := store.Object(v); d != nil {
		return d
	}
	return store.Document{}
}
func fallback(v, d string) string {
	if v != "" {
		return v
	}
	return d
}
func (m *Manager) Verify(ctx context.Context, component, tag string) (store.Document, error) {
	if e := m.ready(); e != nil {
		return nil, e
	}
	state, e := m.state()
	if e != nil {
		return nil, e
	}
	t, e := validateTarget(state, component, tag, false)
	if e != nil {
		return nil, e
	}
	key := component + "|" + tag + "|" + t.URL
	m.mu.Lock()
	cached, ok := m.verify[key]
	m.mu.Unlock()
	if ok && m.now().Sub(cached.when) < 600*time.Second {
		return store.Document{"ok": cached.ok, "message": cached.message}, nil
	}
	available, e := m.Controller.Verify(ctx, t)
	if e != nil {
		return nil, e
	}
	message := ""
	if available && t.Mode == "refresh" {
		message = "Пересборка из исходников панели."
	} else if !available {
		switch t.Mode {
		case "refresh":
			message = "Локальный пакет панели не найден (/opt/onyx-panel-package)."
		case "source":
			message = "Исходники AmneziaWG недоступны. Выберите другую версию."
		default:
			message = "В релизе " + tag + " нет сборки для Linux — установка невозможна. Выберите другую версию."
		}
	}
	m.mu.Lock()
	if m.verify == nil {
		m.verify = map[string]verification{}
	}
	if len(m.verify) >= 128 {
		m.verify = map[string]verification{}
	}
	m.verify[key] = verification{m.now(), available, message}
	m.mu.Unlock()
	return store.Document{"ok": available, "message": message}, nil
}
func newID() (string, error) {
	b := make([]byte, 16)
	_, e := rand.Read(b)
	return hex.EncodeToString(b), e
}
func (m *Manager) updateJob(t Target, job Job) (store.Document, error) {
	if job.Phase != "running" && job.Phase != "done" && job.Phase != "failed" {
		return nil, errors.New("controller did not confirm component job")
	}
	var state store.Document
	e := store.UpdateObject(m.Path, func(d store.Document) error {
		if d["job_id"] != t.JobID {
			return errors.New("stale component job")
		}
		if !running(store.String(d["phase"])) {
			state = copyMap(d)
			return nil
		}
		d["phase"] = job.Phase
		d["message"] = clip(job.Message, 600)
		if job.Phase == "done" || job.Phase == "failed" {
			d["finished"] = m.now().Unix()
		}
		if job.Phase == "done" {
			installed := objectOrEmpty(d["installed"])
			installed[t.Component] = t.Tag
			d["installed"] = installed
		}
		state = copyMap(d)
		return nil
	})
	if e == nil && job.Phase == "done" {
		m.mu.Lock()
		m.current = nil
		m.verify = map[string]verification{}
		m.mu.Unlock()
	}
	return state, e
}
func (m *Manager) Start(ctx context.Context, component, tag string) (store.Document, error) {
	if e := m.ready(); e != nil {
		return nil, e
	}
	var t Target
	id, e := newID()
	if e != nil {
		return nil, e
	}
	e = store.UpdateObject(m.Path, func(d store.Document) error {
		var err error
		t, err = validateTarget(d, component, tag, true)
		if err != nil {
			return err
		}
		if running(store.String(d["phase"])) {
			return invalid("Другая операция с компонентами уже выполняется.")
		}
		t.JobID = id
		d["phase"] = "queued"
		d["component"] = component
		d["target"] = tag
		d["job_id"] = id
		d["started"] = m.now().Unix()
		delete(d, "finished")
		d["asset_url"] = t.URL
		d["message"] = fmt.Sprintf("Подготовка %s %s…", component, tag)
		return nil
	})
	if e != nil {
		return nil, e
	}
	job, e := m.Controller.Start(ctx, t)
	var pending *PendingError
	if errors.As(e, &pending) {
		return nil, pending
	}
	if e != nil || job.Phase == "queued" || job.Phase == "" {
		failed := "Не удалось запустить обновление компонента."
		_, _ = m.updateJob(t, Job{"failed", failed})
		return nil, invalid(failed)
	}
	state, e := m.updateJob(t, job)
	if e != nil {
		_, _ = m.updateJob(t, Job{"failed", "Служба обновления компонентов не запустилась."})
		return nil, e
	}
	if store.String(state["phase"]) == "failed" {
		return nil, invalid(fallback(store.String(state["message"]), "Не удалось запустить обновление компонента."))
	}
	return state, nil
}
func (m *Manager) Status(ctx context.Context) (store.Document, error) {
	if e := m.ready(); e != nil {
		return nil, e
	}
	state, e := m.state()
	if e != nil {
		return nil, e
	}
	phase := store.String(state["phase"])
	// Start persists queued before calling the external pickup handshake. A
	// concurrent status poll must not misinterpret a not-yet-submitted job as
	// failed. The worker handshake is bounded by the controller contract.
	if running(phase) && !(phase == "queued" && m.now().Unix()-store.Integer(state["started"]) < 20) {
		id := store.String(state["job_id"])
		if id == "" {
			return nil, errors.New("legacy pending job requires external recovery")
		}
		t, e := jobTarget(state)
		if e != nil {
			return nil, e
		}
		t.JobID = id
		job, e := m.Controller.Status(ctx, t)
		if e != nil {
			return nil, e
		}
		if job.Phase != "queued" {
			state, e = m.updateJob(t, job)
			if e != nil {
				return nil, e
			}
		}
	}
	cur, e := m.currentVersions(ctx)
	if e != nil {
		return nil, e
	}
	state["current"] = cur
	return state, nil
}

// A running job remains valid if a later catalog refresh no longer lists its
// prerelease. Rebuild its allowlisted URL; never feed a persisted arbitrary URL
// into the controller.
func jobTarget(state store.Document) (Target, error) {
	component, tag := store.String(state["component"]), store.String(state["target"])
	if component == "openflux" && safeTag(tag) && store.String(state["asset_url"]) == openFluxURL(tag, true) {
		return Target{Component: component, Tag: tag, Mode: "asset", URL: openFluxURL(tag, true)}, nil
	}
	temporary := store.Document{}
	t, e := validateTarget(temporary, component, tag, false)
	if e != nil {
		return Target{}, e
	}
	if t.URL != store.String(state["asset_url"]) {
		return Target{}, errors.New("component job target URL mismatch")
	}
	return t, nil
}
