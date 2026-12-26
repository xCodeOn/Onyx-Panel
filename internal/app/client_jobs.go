package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/openflux"
	"github.com/xCodeOn/Onyx-Panel/next/internal/settings"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/ui"
)

// ClientCheckResult is evidence from the configured real VLESS probe: exit
// IPv4/IPv6, delay in milliseconds, speed in bytes/sec. Never return secrets.
type ClientCheckResult struct {
	IP           string
	Delay, Speed int64
}
type clientDeleteItem struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
}
type deleteStep struct {
	Key    string `json:"key"`
	Label  string `json:"label"`
	Status string `json:"status"`
	Done   int    `json:"done"`
	Total  int    `json:"total"`
	Note   string `json:"note"`
	Failed int    `json:"failed,omitempty"`
}
type deleteFailure struct {
	ID      string `json:"id"`
	Message string `json:"message"`
}
type deleteJob struct {
	Steps   []deleteStep    `json:"steps"`
	Status  string          `json:"status"`
	Done    int             `json:"done"`
	Total   int             `json:"total"`
	Deleted []string        `json:"deleted"`
	Failed  []deleteFailure `json:"failed"`
	Message string          `json:"message"`
	TS      int64           `json:"ts"`
}
type clientJobs struct {
	a                                    *App
	mu                                   sync.Mutex
	jobs                                 map[string]*deleteJob
	checks                               map[string]store.Document
	activeChecks                         map[string]bool
	deleteSlots, checkSlots, remoteSlots chan struct{}
}

func (a *App) registerClientJobs() error {
	j := &clientJobs{a: a, jobs: map[string]*deleteJob{}, checks: map[string]store.Document{}, activeChecks: map[string]bool{}, deleteSlots: make(chan struct{}, 2), checkSlots: make(chan struct{}, 4), remoteSlots: make(chan struct{}, 4)}
	for _, r := range []struct {
		m, path string
		limit   int64
		handler httpcore.Handler
	}{{"POST", "/client-delete-job", 64 << 10, j.startDelete}, {"POST", "/client-delete-status", 8192, j.deleteStatus}, {"POST", "/client-check", 8192, j.startCheck}, {"GET", "/client-check-status", 0, j.checkStatus}} {
		if e := a.router.Add(r.m, r.path, httpcore.AdminOnly, r.limit, r.handler); e != nil {
			return e
		}
	}
	return nil
}

var deleteIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,80}$`)
var checkIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
var nodeTokenRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
var deviceIDRE = regexp.MustCompile(`^[a-f0-9]{16}$`)

func issueJobID() (string, error) {
	b := make([]byte, 8)
	_, e := rand.Read(b)
	return hex.EncodeToString(b), e
}
func (j *clientJobs) life() context.Context { return j.a.cfg.Lifetime }
func (j *clientJobs) usable() bool          { return j.life() != nil && j.life().Err() == nil }
func (j *clientJobs) pruneLocked() {
	now := j.a.now().Unix()
	for id, v := range j.jobs {
		if v.Status != "running" && now-v.TS > 1800 {
			delete(j.jobs, id)
		}
	}
	for id, v := range j.checks {
		if !j.activeChecks[id] && now-store.Integer(v["ts"]) >= 600 {
			delete(j.checks, id)
		}
	}
}
func parseDeleteItems(raw string) ([]clientDeleteItem, error) {
	var entries []any
	if e := json.Unmarshal([]byte(raw), &entries); e != nil || len(entries) == 0 || len(entries) > 100 {
		return nil, errors.New("Некорректный список клиентов.")
	}
	out := []clientDeleteItem{}
	seen := map[string]bool{}
	for _, v := range entries {
		d := store.Object(v)
		if d == nil {
			continue
		}
		kind := store.String(d["kind"])
		if _, exists := d["kind"]; !exists {
			kind = "user"
		}
		id := store.String(d["id"])
		if !deleteIDRE.MatchString(id) || (kind != "openflux" && id == "primary") {
			continue
		}
		if kind != "user" && kind != "subscription" && kind != "openflux" {
			continue
		}
		key := kind + ":" + id
		if !seen[key] {
			out = append(out, clientDeleteItem{kind, id})
			seen[key] = true
		}
	}
	if len(out) == 0 {
		return nil, errors.New("Нет клиентов для удаления.")
	}
	return out, nil
}
func (j *clientJobs) deleteError(q *httpcore.Request, status int, msg string) {
	if q.HTTP.Header.Get("X-Onyx-Async") == "1" {
		j.a.replyError(q, status, msg)
	} else {
		j.a.html(q, status, ui.Escape(msg))
	}
}
func (j *clientJobs) startDelete(q *httpcore.Request) {
	items, e := parseDeleteItems(q.Form.Get("clients"))
	if e != nil {
		j.deleteError(q, 400, e.Error())
		return
	}
	if !j.usable() {
		j.deleteError(q, 503, "Служба удаления клиентов недоступна.")
		return
	}
	// Resolve current subscription and remote node snapshots before scheduling.
	registry, e := store.ReadObject(j.a.state.Users)
	if e != nil {
		j.deleteError(q, 503, "Данные клиентов недоступны.")
		return
	}
	subs := map[string]store.Document{}
	for _, v := range store.Array(registry["subscriptions"]) {
		s := store.Object(v)
		if s != nil {
			subs[store.String(s["id"])] = s
		}
	}
	selected := map[string]store.Document{}
	anyAdapter := false
	for _, item := range items {
		switch item.Kind {
		case "subscription":
			if s := subs[item.ID]; s != nil {
				selected[item.ID] = s
			}
			_, ok := j.a.cfg.Clients.(SubscriptionEditor)
			anyAdapter = anyAdapter || ok
		case "openflux":
			anyAdapter = anyAdapter || j.a.cfg.OpenFlux != nil
		case "user":
			anyAdapter = anyAdapter || j.a.cfg.Clients != nil
		}
	}
	if !anyAdapter {
		j.deleteError(q, 503, "Управление клиентами ещё не подключено к новому ядру.")
		return
	}
	var remotes []nodes.Record
	if len(selected) > 0 {
		all, e := nodes.LoadNodes(filepath.Join(j.a.state.StateDir, "nodes.json"))
		if e != nil {
			j.deleteError(q, 503, "Реестр нод недоступен.")
			return
		}
		for _, n := range all {
			if enabled(n) {
				if _, err := nodes.NormalizeURL(store.String(n["url"])); err != nil || !nodeTokenRE.MatchString(store.String(n["token"])) {
					j.deleteError(q, 503, "Реестр нод повреждён; удаление подписок остановлено.")
					return
				}
				remotes = append(remotes, n)
			}
		}
		if len(remotes) > nodes.MaxNodes {
			j.deleteError(q, 503, "Реестр нод превышает допустимый размер.")
			return
		}
	}
	select {
	case j.deleteSlots <- struct{}{}:
	default:
		j.deleteError(q, 503, "Другая операция удаления клиентов уже выполняется. Повторите позже.")
		return
	}
	id, e := issueJobID()
	if e != nil {
		<-j.deleteSlots
		j.deleteError(q, 503, "Не удалось создать задачу удаления.")
		return
	}
	nodeStep := "skip"
	if len(remotes) > 0 && len(selected) > 0 {
		nodeStep = "active"
	}
	job := &deleteJob{Steps: []deleteStep{{Key: "revoke", Label: "Отзыв ключей доступа", Status: "active", Total: len(items)}, {Key: "nodes", Label: "Очистка профилей на нодах", Status: nodeStep, Total: len(remotes)}}, Status: "running", Total: len(items), Deleted: []string{}, Failed: []deleteFailure{}, TS: j.a.now().Unix()}
	j.mu.Lock()
	j.pruneLocked()
	if len(j.jobs) >= 64 || j.jobs[id] != nil {
		j.mu.Unlock()
		<-j.deleteSlots
		j.deleteError(q, 503, "Слишком много задач удаления. Повторите позже.")
		return
	}
	j.jobs[id] = job
	j.mu.Unlock()
	go j.runDelete(id, items, selected, remotes)
	if q.HTTP.Header.Get("X-Onyx-Async") == "1" {
		j.a.writeJSON(q, 200, store.Document{"ok": true, "job": id})
		return
	}
	httpcore.Redirect(q.Writer, j.a.cfg.Prefix+"/users")
}
func (j *clientJobs) mutateJob(id string, fn func(*deleteJob)) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if v := j.jobs[id]; v != nil {
		fn(v)
	}
}
func (j *clientJobs) deleteStatus(q *httpcore.Request) {
	j.mu.Lock()
	j.pruneLocked()
	job := j.jobs[q.Form.Get("job")]
	var copy store.Document
	if job != nil {
		raw, e := json.Marshal(job)
		if e == nil {
			_ = json.Unmarshal(raw, &copy)
		}
	}
	j.mu.Unlock()
	if copy == nil {
		j.a.replyError(q, 404, "Задача удаления не найдена.")
		return
	}
	j.a.writeJSON(q, 200, store.Document{"ok": true, "job": copy})
}
func (j *clientJobs) deleteLocal(ctx context.Context, item clientDeleteItem, sub store.Document) (removed bool, err error) {
	switch item.Kind {
	case "subscription":
		if sub == nil {
			return false, errors.New("Подписка не найдена.")
		}
		manager, ok := j.a.cfg.Clients.(SubscriptionEditor)
		if !ok {
			return false, errors.New("Управление подписками недоступно.")
		}
		result, e := manager.MutateSubscription(ctx, store.Document{"operation": "delete", "id": item.ID})
		if e != nil || !store.Boolean(result["ok"]) {
			return false, errors.New("Не удалось удалить подписку.")
		}
		j.audit("client-delete", item.ID, "подписка: delete")
		return true, nil
	case "openflux":
		if j.a.cfg.OpenFlux == nil {
			return false, errors.New("Управление OpenFlux недоступно.")
		}
		if !openflux.ProfileID(item.ID) {
			return false, errors.New("Профиль OpenFlux не найден.")
		}
		e := j.a.cfg.OpenFlux.ApplyOpenFlux(ctx, func(input OpenFluxState) (OpenFluxState, error) {
			s, e := cloneFlux(input)
			if e != nil {
				return input, e
			}
			i, d := fluxFind(s, item.ID)
			if d == nil {
				return input, errors.New("Профиль OpenFlux не найден.")
			}
			if i == -1 {
				s.Main = store.Document{}
			} else {
				s.Profiles = append(s.Profiles[:i], s.Profiles[i+1:]...)
			}
			return s, nil
		})
		if e != nil {
			return false, errors.New("Не удалось удалить профиль OpenFlux.")
		}
		return true, nil
	case "user":
		if j.a.cfg.Clients == nil {
			return false, errors.New("Управление клиентами недоступно.")
		}
		if _, e := j.a.findClient(item.ID); e != nil {
			return false, errors.New("Клиент не найден.")
		}
		if e := j.a.cfg.Clients.Delete(ctx, item.ID); e != nil {
			return false, errors.New("Не удалось удалить клиента.")
		}
		if e := store.UpdateObject(j.a.state.Data, func(d store.Document) error {
			delete(objectOrEmpty(d, "expires"), item.ID)
			settings.AppendAudit(d, settings.Audit{Action: "client-delete", Target: item.ID, Details: "удалён через список клиентов"}, j.a.now())
			return nil
		}); e != nil {
			return true, errors.New("Клиент удалён, но срок не удалось удалить из состояния.")
		}
		return true, nil
	}
	return false, errors.New("Недопустимый клиент.")
}
func (j *clientJobs) audit(action, target, details string) {
	_ = store.UpdateObject(j.a.state.Data, func(d store.Document) error {
		settings.AppendAudit(d, settings.Audit{Action: action, Target: target, Details: details}, j.a.now())
		return nil
	})
}
func deviceIDs(sub store.Document) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	value, exists := sub["devices"]
	if !exists || value == nil {
		return out, nil
	}
	rows := store.Array(value)
	if rows == nil {
		return nil, errors.New("Повреждён список устройств подписки.")
	}
	if len(rows) > 256 {
		return nil, errors.New("Список устройств подписки превышает предел.")
	}
	for _, v := range rows {
		id := store.String(store.Object(v)["id"])
		if !deviceIDRE.MatchString(id) {
			return nil, errors.New("Повреждён идентификатор устройства подписки.")
		}
		if !seen[id] {
			out = append(out, id)
			seen[id] = true
		}
	}
	return out, nil
}
func federationDigest(domain, sid, did string) string {
	b := sha256.Sum256([]byte(domain + ":" + sid + ":" + did))
	return hex.EncodeToString(b[:])
}
func (j *clientJobs) runDelete(id string, items []clientDeleteItem, subs map[string]store.Document, remotes []nodes.Record) {
	defer func() {
		<-j.deleteSlots
		if recover() != nil {
			j.mutateJob(id, func(job *deleteJob) {
				job.Status = "error"
				job.Message = "Удаление прервано внутренней ошибкой. Проверьте состояние клиентов и нод."
				job.TS = j.a.now().Unix()
				for i := range job.Steps {
					if job.Steps[i].Status == "active" {
						job.Steps[i].Status = "error"
					}
				}
			})
		}
	}()
	local, cancel := context.WithTimeout(j.life(), 120*time.Second)
	defer cancel()
	release, e := j.a.enterMutation(local)
	if e != nil {
		j.mutateJob(id, func(job *deleteJob) {
			job.Status = "error"
			job.Message = "Изменение заблокировано до завершения другой операции или восстановления."
			job.TS = j.a.now().Unix()
			for i := range job.Steps {
				if job.Steps[i].Status == "active" {
					job.Steps[i].Status = "error"
				}
			}
		})
		return
	}
	defer release()
	deleted := []string{}
	failed := []deleteFailure{}
	remoteIDs := []string{}
	remoteUnavailable := false
	for idx, item := range items {
		var removed bool
		var e error
		sub := subs[item.ID]
		var devices []string
		if local.Err() != nil {
			e = errors.New("Время удаления истекло или служба остановлена.")
		} else if pendingSystem, pendingHost := j.a.pendingRuntime(); pendingSystem || pendingHost {
			e = errRuntimePending
		}
		if e == nil && item.Kind == "subscription" && sub != nil && len(remotes) > 0 {
			devices, e = deviceIDs(sub)
			if e != nil {
				remoteUnavailable = true
			}
		}
		// Do not revoke a subscription locally when known remote credentials
		// cannot be revoked through any configured adapter.
		if e == nil && item.Kind == "subscription" && sub != nil && len(remotes) > 0 && len(devices) > 0 && j.a.cfg.RemoteCleanup == nil {
			remoteUnavailable = true
			e = errors.New("Очистка профилей на нодах не подключена; подписка не удалена.")
		}
		if e == nil {
			removed, e = j.deleteLocal(local, item, sub)
		}
		if removed {
			deleted = append(deleted, item.ID)
			if item.Kind == "subscription" {
				for _, did := range devices {
					remoteIDs = append(remoteIDs, federationDigest(j.a.cfg.Domain, item.ID, did))
				}
			}
		}
		if e != nil {
			failed = append(failed, deleteFailure{item.ID, e.Error()})
		}
		j.mutateJob(id, func(job *deleteJob) {
			job.Done = len(deleted)
			job.Deleted = append([]string{}, deleted...)
			job.Failed = append([]deleteFailure{}, failed...)
			job.Steps[0].Done = idx + 1
			job.Steps[0].Failed = len(failed)
		})
	}
	j.mutateJob(id, func(job *deleteJob) {
		if len(failed) == 0 {
			job.Steps[0].Status = "done"
		} else {
			job.Steps[0].Status = "error"
		}
	})
	remoteFailed := remoteUnavailable
	if remoteUnavailable {
		j.mutateJob(id, func(job *deleteJob) {
			job.Steps[1].Status = "error"
			job.Steps[1].Note = "Очистка профилей на нодах не подключена."
		})
	}
	if len(remoteIDs) > 0 && len(remotes) > 0 {
		remoteFailed = j.cleanRemotes(id, remoteIDs, remotes) || remoteFailed
	} else if !remoteUnavailable {
		j.mutateJob(id, func(job *deleteJob) { job.Steps[1].Status = "skip" })
	}
	j.mutateJob(id, func(job *deleteJob) {
		job.Deleted = deleted
		job.Failed = failed
		job.TS = j.a.now().Unix()
		job.Status = "done"
		switch {
		case len(deleted) == 0:
			job.Status = "error"
			job.Message = "Не удалось удалить ни одного клиента."
		case remoteFailed:
			job.Status = "error"
			job.Message = fmt.Sprintf("Удалено локально: %d. Не удалось подтвердить очистку всех нод.", len(deleted))
		case len(failed) > 0:
			job.Message = fmt.Sprintf("Удалено %d из %d, с ошибками: %d.", len(deleted), len(items), len(failed))
		case len(deleted) > 1:
			job.Message = fmt.Sprintf("Удалено клиентов: %d.", len(deleted))
		default:
			job.Message = "Клиент удалён."
		}
	})
}
func (j *clientJobs) cleanRemotes(id string, ids []string, remotes []nodes.Record) bool {
	if j.a.cfg.RemoteCleanup == nil {
		return true
	}
	ctx, cancel := context.WithTimeout(j.life(), 60*time.Second)
	defer cancel()
	results := make(chan bool, len(remotes))
	tasks := make(chan nodes.Record, len(remotes))
	for _, n := range remotes {
		tasks <- n
	}
	close(tasks)
	for n := 0; n < len(remotes) && n < 4; n++ {
		go func() {
			for node := range tasks {
				select {
				case j.remoteSlots <- struct{}{}:
				case <-ctx.Done():
					results <- false
					continue
				}
				ok := true
				for _, eid := range ids {
					if ctx.Err() != nil || remoteCall(j.a.cfg.RemoteCleanup, ctx, node, eid) != nil {
						ok = false
					}
					if ctx.Err() != nil {
						break
					}
				}
				<-j.remoteSlots
				results <- ok
			}
		}()
	}
	done, failed, completed := 0, 0, 0
	j.mutateJob(id, func(job *deleteJob) { job.Steps[1].Status = "active"; job.Steps[1].Total = len(remotes) })
	for completed < len(remotes) {
		select {
		case ok := <-results:
			completed++
			if ok {
				done++
			} else {
				failed++
			}
			j.mutateJob(id, func(job *deleteJob) { job.Steps[1].Done = done; job.Steps[1].Failed = failed })
		case <-ctx.Done():
			failed += len(remotes) - completed
			completed = len(remotes)
		}
	}
	j.mutateJob(id, func(job *deleteJob) {
		job.Steps[1].Done = done
		job.Steps[1].Failed = failed
		if failed > 0 {
			job.Steps[1].Status = "error"
			job.Steps[1].Note = "Часть нод не ответила или не подтвердила удаление."
		} else {
			job.Steps[1].Status = "done"
		}
	})
	return failed > 0
}

func (j *clientJobs) checkState(uid string) store.Document {
	j.mu.Lock()
	j.pruneLocked()
	if d := j.checks[uid]; d != nil {
		copy := store.Document{}
		for k, v := range d {
			copy[k] = v
		}
		j.mu.Unlock()
		return copy
	}
	j.mu.Unlock()
	d, e := store.ReadOrEmpty(j.a.state.ClientChecks)
	if e != nil {
		return store.Document{"status": "error", "message": "Состояние проверки недоступно."}
	}
	old := store.Object(d[uid])
	if old == nil || j.a.now().Unix()-store.Integer(old["ts"]) >= 600 {
		return store.Document{"status": "idle"}
	}
	// Legacy persisted running records can survive a crash; never claim an
	// active worker that this process does not own.
	if store.String(old["status"]) == "running" {
		return store.Document{"status": "error", "ts": old["ts"], "message": "Предыдущая проверка была прервана."}
	}
	// Strictly select public result fields; no raw link or private data.
	result := store.Document{}
	for _, k := range []string{"status", "ts", "ip", "delay", "speed", "message"} {
		if v, ok := old[k]; ok {
			result[k] = v
		}
	}
	return result
}
func (j *clientJobs) writeCheck(uid string, value store.Document) error {
	return store.UpdateObject(j.a.state.ClientChecks, func(d store.Document) error {
		now := j.a.now().Unix()
		for k, v := range d {
			p := store.Object(v)
			if p == nil || now-store.Integer(p["ts"]) >= 600 {
				delete(d, k)
			}
		}
		if len(d) >= 256 {
			oldest := ""
			min := int64(1<<63 - 1)
			for k, v := range d {
				if k == uid {
					continue
				}
				p := store.Object(v)
				if store.String(p["status"]) == "running" {
					continue
				}
				if ts := store.Integer(p["ts"]); ts < min {
					min = ts
					oldest = k
				}
			}
			if oldest != "" {
				delete(d, oldest)
			} else if _, exists := d[uid]; !exists {
				return errors.New("check state capacity reached")
			}
		}
		d[uid] = value
		return nil
	})
}
func (j *clientJobs) checkStatus(q *httpcore.Request) {
	uid := q.HTTP.URL.Query().Get("id")
	if !checkIDRE.MatchString(uid) {
		j.a.writeJSON(q, 200, store.Document{"ok": true, "check": store.Document{"status": "idle"}})
		return
	}
	j.a.writeJSON(q, 200, store.Document{"ok": true, "check": j.checkState(uid)})
}
func (j *clientJobs) startCheck(q *httpcore.Request) {
	uid := q.Form.Get("id")
	if !checkIDRE.MatchString(uid) {
		j.a.writeJSON(q, 400, store.Document{"message": "Подключение не найдено."})
		return
	}
	rows, e := j.a.readClients()
	if e != nil {
		j.a.writeJSON(q, 503, store.Document{"message": "Данные клиентов недоступны."})
		return
	}
	var profile store.Document
	for _, v := range rows {
		d := store.Object(v)
		if store.String(d["id"]) == uid && protocol(d) == "vless" && enabled(d) {
			profile = d
			break
		}
	}
	if profile == nil {
		j.a.writeJSON(q, 400, store.Document{"message": "Живая проверка доступна для включённых VLESS-подключений."})
		return
	}
	if !j.usable() || j.a.cfg.ClientCheck == nil || j.a.cfg.Links == nil {
		j.a.writeJSON(q, 503, store.Document{"message": "Живая проверка VLESS недоступна."})
		return
	}
	j.mu.Lock()
	if j.activeChecks[uid] {
		d := j.checks[uid]
		j.mu.Unlock()
		j.a.writeJSON(q, 200, store.Document{"ok": true, "check": d})
		return
	}
	j.mu.Unlock()
	panel, e := store.ReadObject(j.a.state.Data)
	if e != nil {
		j.a.writeJSON(q, 503, store.Document{"message": "Данные клиентов недоступны."})
		return
	}
	link, e := j.a.cfg.Links.Link(q.HTTP.Context(), profile, panel, rows)
	if e != nil || !strings.HasPrefix(link, "vless://") {
		j.a.writeJSON(q, 503, store.Document{"message": "Не удалось получить ссылку VLESS."})
		return
	}
	j.mu.Lock()
	j.pruneLocked()
	if j.activeChecks[uid] {
		d := j.checks[uid]
		j.mu.Unlock()
		j.a.writeJSON(q, 200, store.Document{"ok": true, "check": d})
		return
	}
	select {
	case j.checkSlots <- struct{}{}:
	default:
		j.mu.Unlock()
		j.a.writeJSON(q, 503, store.Document{"message": "Слишком много активных проверок. Повторите позже."})
		return
	}
	if len(j.checks) >= 64 {
		oldest := ""
		min := int64(1<<63 - 1)
		for k, v := range j.checks {
			if !j.activeChecks[k] {
				if ts := store.Integer(v["ts"]); ts < min {
					min = ts
					oldest = k
				}
			}
		}
		if oldest != "" {
			delete(j.checks, oldest)
		}
	}
	running := store.Document{"status": "running", "ts": j.a.now().Unix()}
	j.activeChecks[uid] = true
	j.checks[uid] = running
	if e = j.writeCheck(uid, running); e != nil {
		delete(j.activeChecks, uid)
		delete(j.checks, uid)
		<-j.checkSlots
		j.mu.Unlock()
		j.a.writeJSON(q, 503, store.Document{"message": "Не удалось сохранить состояние проверки."})
		return
	}
	j.mu.Unlock()
	go j.runCheck(uid, link)
	j.audit("client-check", uid, "запущена живая проверка")
	j.a.writeJSON(q, 200, store.Document{"ok": true, "check": store.Document{"status": "running"}})
}
func (j *clientJobs) runCheck(uid, link string) {
	defer func() { <-j.checkSlots }()
	ctx, cancel := context.WithTimeout(j.life(), 65*time.Second)
	defer cancel()
	checked, e := checkCall(j.a.cfg.ClientCheck, ctx, link)
	result := store.Document{"ts": j.a.now().Unix()}
	if e != nil || ctx.Err() != nil || !nodes.PublicIP(net.ParseIP(checked.IP)) || checked.Delay < 0 || checked.Speed < 0 {
		result["status"] = "error"
		result["message"] = "Выход через профиль не отвечает или проверка прервана."
	} else {
		result["status"] = "ok"
		result["ip"] = checked.IP
		result["delay"] = checked.Delay
		result["speed"] = checked.Speed
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if e = j.writeCheck(uid, result); e != nil {
		result = store.Document{"status": "error", "ts": j.a.now().Unix(), "message": "Результат проверки не удалось сохранить."}
	}
	j.checks[uid] = result
	delete(j.activeChecks, uid)
}

func remoteCall(fn func(context.Context, nodes.Record, string) error, ctx context.Context, node nodes.Record, id string) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("remote cleanup failed")
		}
	}()
	return fn(ctx, node, id)
}
func checkCall(fn func(context.Context, string) (ClientCheckResult, error), ctx context.Context, link string) (result ClientCheckResult, err error) {
	defer func() {
		if recover() != nil {
			result = ClientCheckResult{}
			err = errors.New("probe failed")
		}
	}()
	return fn(ctx, link)
}
