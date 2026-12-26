package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/backup"
	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/metrics"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const backupJobTTL = 30 * time.Minute
const maxBackupJobs = 2
const oauthTTL = 10 * time.Minute

var cloudTargets = []string{"yandex", "mailru", "gdrive"}
var cloudLabels = map[string]string{"yandex": "Яндекс Диск", "mailru": "Облако Mail.ru", "gdrive": "Google Drive"}

type cloudReceipt struct {
	ok      bool
	message string
	ts      time.Time
}
type manualBackupJob struct {
	id                         string
	owner                      [32]byte
	created, expires, fileTime time.Time
	name                       string
	blob                       []byte
	targets                    []string
	results                    map[string]cloudReceipt
	keep                       int
	saved, busy, expired       bool
	timer                      *time.Timer
	identities                 map[string][32]byte
}
type cloudOAuthState struct {
	key, owner [32]byte
	expires    time.Time
	redirect   string
	timer      *time.Timer
}
type cloudBackupWorkflow struct {
	a     *App
	cloud *backup.Cloud
	mu    sync.Mutex
	jobs  map[string]*manualBackupJob
	oauth *cloudOAuthState
	// Cloud credentials cannot be changed during a route-triggered upload or
	// Google exchange. No state-file lock is held over a network request.
	cloudOps sync.Mutex
}
type workflowError struct {
	status  int
	message string
}

func (e *workflowError) Error() string                  { return e.message }
func workflowErr(status int, msg string) *workflowError { return &workflowError{status, msg} }
func newCloudBackupWorkflow(a *App, cloud *backup.Cloud) *cloudBackupWorkflow {
	return &cloudBackupWorkflow{a: a, cloud: cloud, jobs: map[string]*manualBackupJob{}}
}
func (w *cloudBackupWorkflow) reply(q *httpcore.Request, v store.Document, err error) {
	if err == nil {
		w.a.writeJSON(q, 200, v)
		return
	}
	var e *workflowError
	if errors.As(err, &e) {
		w.a.replyError(q, e.status, e.message)
		return
	}
	w.a.replyError(q, 503, "Операция не выполнена.")
}
func randomHandle(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
func ownerHash(s string) [32]byte { return sha256.Sum256([]byte(s)) }
func sameHash(a, b [32]byte) bool { return subtle.ConstantTimeCompare(a[:], b[:]) == 1 }
func ensureDoc(d store.Document, k string) store.Document {
	m := store.Object(d[k])
	if m == nil {
		m = store.Document{}
		d[k] = m
	}
	return m
}
func (w *cloudBackupWorkflow) removeJobLocked(j *manualBackupJob) {
	if current := w.jobs[j.id]; current == j {
		delete(w.jobs, j.id)
	}
	if j.timer != nil {
		j.timer.Stop()
	}
	// Drop retained archive bytes; no backup contents enter logs or responses.
	j.blob = nil
}
func (w *cloudBackupWorkflow) cleanupLocked(now time.Time) {
	for _, j := range w.jobs {
		if !now.Before(j.expires) || j.expired {
			if j.busy {
				j.expired = true
			} else {
				w.removeJobLocked(j)
			}
		}
	}
}
func (w *cloudBackupWorkflow) reserve(session string) (*manualBackupJob, error) {
	if session == "" {
		return nil, workflowErr(403, "Требуется вход администратора.")
	}
	now := w.a.now()
	id, e := randomHandle(16)
	if e != nil {
		return nil, e
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.cleanupLocked(now)
	if len(w.jobs) >= maxBackupJobs {
		return nil, workflowErr(429, "Уже выполняются резервные копии. Завершите текущую или повторите позже.")
	}
	if _, exists := w.jobs[id]; exists {
		return nil, errors.New("backup handle collision")
	}
	j := &manualBackupJob{id: id, owner: ownerHash(session), created: now, expires: now.Add(backupJobTTL), fileTime: now, name: backupFilename(now), results: map[string]cloudReceipt{}, busy: true}
	w.jobs[id] = j
	j.timer = time.AfterFunc(backupJobTTL, func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.jobs[id] == j {
			if j.busy {
				j.expired = true
			} else {
				w.removeJobLocked(j)
			}
		}
	})
	return j, nil
}
func backupFilename(t time.Time) string {
	return "onyx-backup-" + t.Format("20060102-150405") + ".tar.gz"
}
func (w *cloudBackupWorkflow) finishUse(j *manualBackupJob, remove bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	j.busy = false
	if remove || j.expired || !w.a.now().Before(j.expires) {
		w.removeJobLocked(j)
	}
}
func (w *cloudBackupWorkflow) acquire(session, id string) (*manualBackupJob, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.cleanupLocked(w.a.now())
	j := w.jobs[id]
	// An invalid or foreign handle is indistinguishable from an expired one.
	if j == nil || !sameHash(j.owner, ownerHash(session)) || j.expired || !w.a.now().Before(j.expires) {
		return nil, workflowErr(409, "Сессия копии истекла — начните заново.")
	}
	if j.busy {
		return nil, workflowErr(409, "Этап резервной копии уже выполняется.")
	}
	j.busy = true
	return j, nil
}
func (w *cloudBackupWorkflow) build(session string) (j *manualBackupJob, err error) {
	if w.a.cfg.Root == "" || !filepath.IsAbs(w.a.cfg.Root) {
		return nil, workflowErr(503, "Корень состояния не настроен.")
	}
	expected := store.Under(w.a.cfg.Root)
	if filepath.Clean(expected.Data) != filepath.Clean(w.a.state.Data) || filepath.Clean(expected.Users) != filepath.Clean(w.a.state.Users) {
		return nil, workflowErr(503, "Корень резервной копии не соответствует настроенному состоянию панели.")
	}
	j, err = w.reserve(session)
	if err != nil {
		return nil, err
	}
	reserved := j
	defer func() {
		if err != nil {
			w.finishUse(reserved, true)
		}
	}()
	d, err := store.ReadObject(w.a.state.Data)
	if err != nil {
		return nil, workflowErr(503, "Не удалось прочитать настройки резервной копии.")
	}
	j.keep = backup.Keep(d)
	j.targets = backup.Targets(d)
	// Capture provider credential identity, not credentials, at the beginning
	// so a later account switch cannot send this backup to a different owner.
	w.cloudOps.Lock()
	j.identities = w.cloudIdentities(j.targets)
	w.cloudOps.Unlock()
	// Coordinate with the scheduled worker while reading the source snapshot.
	err = store.WithLock(filepath.Join(w.a.state.StateDir, "backup-worker.lock"), func() error {
		var e error
		j.blob, e = backup.Build(w.a.cfg.Root, w.a.cfg.Domain, w.a.cfg.Version, j.created)
		return e
	})
	if err != nil || len(j.blob) > backup.MaxArchive {
		return j, workflowErr(503, "Не удалось собрать копию.")
	}
	return j, nil
}
func (w *cloudBackupWorkflow) saveLocal(j *manualBackupJob) error {
	if j.saved {
		return nil
	}
	dir := filepath.Join(w.a.state.StateDir, "backups")
	err := store.WithLock(filepath.Join(w.a.state.StateDir, "backup-worker.lock"), func() error {
		// Legacy uses second resolution. Skip any pre-existing name rather than
		// overwriting a scheduled or another administrator's valid archive.
		stamp := j.fileTime
		// Newest-first retention must not prune a newly saved archive merely
		// because an earlier collision name was already removed.
		if entries, e := os.ReadDir(dir); e == nil {
			for _, entry := range entries {
				name := entry.Name()
				if !strings.HasPrefix(name, "onyx-backup-") || !strings.HasSuffix(name, ".tar.gz") {
					continue
				}
				t, err := time.ParseInLocation("20060102-150405", strings.TrimSuffix(strings.TrimPrefix(name, "onyx-backup-"), ".tar.gz"), stamp.Location())
				if err == nil && !t.Before(stamp) {
					stamp = t.Add(time.Second)
				}
			}
		} else if !os.IsNotExist(e) {
			return e
		}
		if stamp.Sub(j.fileTime) > 24*time.Hour {
			return errors.New("backup clock conflict")
		}
		for i := 0; i < 120; i++ {
			name := backupFilename(stamp)
			path := filepath.Join(dir, name)
			if _, e := os.Lstat(path); os.IsNotExist(e) {
				saved, e := backup.SaveLocal(dir, j.blob, stamp, j.keep)
				if e != nil {
					return e
				}
				j.fileTime = stamp
				j.name = filepath.Base(saved)
				return nil
			} else if e != nil {
				return e
			}
			stamp = stamp.Add(time.Second)
		}
		return errors.New("backup filenames exhausted")
	})
	if err != nil {
		return workflowErr(503, "Не удалось сохранить локальную копию.")
	}
	j.saved = true
	return nil
}
func targetSelected(target string, targets []string) bool {
	for _, t := range targets {
		if t == target {
			return true
		}
	}
	return false
}

// A stable fingerprint excludes access-token/expiry refresh and never
// exposes a credential. Caller serializes cloud configuration changes.
func (w *cloudBackupWorkflow) cloudIdentities(targets []string) map[string][32]byte {
	result := map[string][32]byte{}
	if w.cloud == nil {
		return result
	}
	d, err := store.ReadOrEmpty(w.cloud.Path)
	if err != nil {
		return result
	}
	for _, target := range targets {
		cfg := store.Object(d[target])
		if cfg == nil {
			continue
		}
		keys := map[string][]string{
			"yandex": {"token"}, "mailru": {"email", "password"}, "gdrive": {"client_id", "client_secret", "refresh_token"},
		}[target]
		vals := []string{target}
		for _, k := range keys {
			vals = append(vals, store.String(cfg[k]))
		}
		b, _ := json.Marshal(vals)
		result[target] = sha256.Sum256(b)
	}
	return result
}
func (w *cloudBackupWorkflow) upload(ctx context.Context, j *manualBackupJob, target string) (cloudReceipt, error) {
	if !j.saved {
		return cloudReceipt{}, workflowErr(409, "Сначала сохраните локальную копию.")
	}
	if _, ok := cloudLabels[target]; !ok {
		return cloudReceipt{}, workflowErr(400, "Неизвестное хранилище.")
	}
	if !targetSelected(target, j.targets) {
		return cloudReceipt{}, workflowErr(409, "Хранилище не выбрано для этой копии.")
	}
	if receipt, ok := j.results[target]; ok {
		return receipt, nil
	}
	receipt := cloudReceipt{ts: w.a.now(), message: "не удалось выгрузить"}
	w.cloudOps.Lock()
	defer w.cloudOps.Unlock()
	d, e := store.ReadObject(w.a.state.Data)
	switch {
	case e != nil:
		receipt.message = "данные недоступны"
	case !targetSelected(target, backup.Targets(d)):
		receipt.message = "выгрузка отключена"
	case w.cloud == nil:
		receipt.message = "облачная выгрузка недоступна"
	case !sameHash(j.identities[target], w.cloudIdentities([]string{target})[target]):
		receipt.message = "настройки хранилища изменились — создайте новую копию"
	default:
		// Legacy cloud retention is fixed at seven; local retention is separately
		// configurable in backup settings. No secret-bearing provider error escapes.
		uploadCtx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		e := w.cloud.Upload(uploadCtx, target, j.name, j.blob, 7)
		cancel()
		if e == nil {
			receipt.ok = true
			receipt.message = "выгружено"
		} else {
			receipt.message = "ошибка загрузки"
		}
	}
	j.results[target] = receipt
	return receipt, nil
}
func backupHumanBytes(n int) string {
	f := float64(n)
	for _, u := range []string{"Б", "КБ", "МБ", "ГБ", "ТБ"} {
		if f < 1024 || u == "ТБ" {
			if u == "Б" {
				return fmt.Sprintf("%.0f %s", f, u)
			}
			return fmt.Sprintf("%.1f %s", f, u)
		}
		f /= 1024
	}
	return "0 Б"
}
func (w *cloudBackupWorkflow) finalize(j *manualBackupJob) (store.Document, error) {
	if !j.saved {
		return nil, workflowErr(409, "Локальная копия не сохранена — начните заново.")
	}
	now := w.a.now()
	ok := true
	notes := []string{}
	summary := map[string]bool{}
	for _, target := range j.targets {
		result, exists := j.results[target]
		if !exists {
			result = cloudReceipt{ok: false, message: "выгрузка пропущена", ts: now}
			j.results[target] = result
		}
		ok = ok && result.ok
		summary[target] = result.ok
		notes = append(notes, cloudLabels[target]+": "+result.message)
	}
	note := "ручная копия сохранена локально"
	if len(notes) > 0 {
		note += ", облака: " + strings.Join(notes, ", ")
	}
	e := store.UpdateObject(w.a.state.Data, func(d store.Document) error {
		backup.RecordResult(d, now, len(j.blob), ok, note, summary)
		c := ensureDoc(ensureDoc(d, "backups"), "cloud")
		for target, result := range j.results {
			entry := ensureDoc(c, target)
			entry["ts"] = result.ts.Unix()
			entry["ok"] = result.ok
			entry["message"] = result.message
			entry["last"] = store.Document{"ts": result.ts.Unix(), "ok": result.ok, "message": result.message}
		}
		metrics.RecordAudit(d, now, "backup-run", j.name, backupHumanBytes(len(j.blob)), "admin")
		for _, target := range j.targets {
			metrics.RecordAudit(d, now, "backup-run", cloudLabels[target], j.results[target].message, "admin")
		}
		return nil
	})
	if e != nil {
		return nil, workflowErr(503, "Копия сохранена, но не удалось записать результат.")
	}
	message := "Копия сохранена локально (" + backupHumanBytes(len(j.blob)) + ")."
	if len(notes) > 0 {
		message = "Копия сохранена (" + backupHumanBytes(len(j.blob)) + "). Облака: " + strings.Join(notes, ", ") + "."
	}
	return store.Document{"ok": true, "message": message}, nil
}
func (w *cloudBackupWorkflow) handleBackup(q *httpcore.Request) {
	stage := q.Form.Get("stage")
	if stage == "" {
		stage = "all"
	}
	session := q.Principal.Session
	if stage == "build" || stage == "all" {
		j, e := w.build(session)
		if e != nil {
			w.reply(q, nil, e)
			return
		}
		remove := false
		defer func() { w.finishUse(j, remove) }()
		if stage == "build" {
			targets := make([]any, 0, len(j.targets))
			for _, t := range j.targets {
				targets = append(targets, store.Document{"key": t, "label": cloudLabels[t]})
			}
			w.reply(q, store.Document{"ok": true, "job": j.id, "name": j.name, "size": len(j.blob), "targets": targets}, nil)
			return
		}
		// Old clients submit all in one request. Same stage checks, persistence and
		// retention semantics apply without exposing an intermediate handle.
		remove = true
		if e = w.saveLocal(j); e != nil {
			w.reply(q, nil, e)
			return
		}
		for _, target := range j.targets {
			if _, e = w.upload(q.HTTP.Context(), j, target); e != nil {
				w.reply(q, nil, e)
				return
			}
		}
		v, e := w.finalize(j)
		w.reply(q, v, e)
		return
	}
	if stage != "local" && stage != "cloud" && stage != "finish" {
		w.reply(q, nil, workflowErr(400, "Неизвестный этап резервной копии."))
		return
	}
	j, e := w.acquire(session, q.Form.Get("job"))
	if e != nil {
		w.reply(q, nil, e)
		return
	}
	remove := false
	defer func() { w.finishUse(j, remove) }()
	switch stage {
	case "local":
		e = w.saveLocal(j)
		w.reply(q, store.Document{"ok": true, "name": j.name, "size": len(j.blob)}, e)
	case "cloud":
		target := q.Form.Get("target")
		rec, e := w.upload(q.HTTP.Context(), j, target)
		msg := cloudLabels[target] + ": " + rec.message
		if rec.ok {
			msg = cloudLabels[target] + ": копия выгружена"
		}
		w.reply(q, store.Document{"ok": rec.ok, "message": msg}, e)
	case "finish":
		v, e := w.finalize(j)
		if e == nil {
			remove = true
		}
		w.reply(q, v, e)
	}
}
func (w *cloudBackupWorkflow) audit(action, target, message string) error {
	return store.UpdateObject(w.a.state.Data, func(d store.Document) error {
		metrics.RecordAudit(d, w.a.now(), action, target, message, "admin")
		return nil
	})
}
func (w *cloudBackupWorkflow) saveTargets(q *httpcore.Request) {
	enabled := []string{}
	e := store.UpdateObject(w.a.state.Data, func(d store.Document) error {
		c := ensureDoc(ensureDoc(d, "backups"), "cloud")
		for _, target := range cloudTargets {
			on := q.Form.Get("enable_"+target) == "1"
			ensureDoc(c, target)["enabled"] = on
			if on {
				enabled = append(enabled, target)
			}
		}
		metrics.RecordAudit(d, w.a.now(), "backup-cloud-save", strings.Join(enabled, ","), "цели облаков", "admin")
		return nil
	})
	if e != nil {
		w.reply(q, nil, workflowErr(503, "Не удалось сохранить цели облачных копий."))
		return
	}
	w.reply(q, store.Document{"ok": true, "message": "Цели облачных копий сохранены."}, nil)
}
func (w *cloudBackupWorkflow) connect(q *httpcore.Request, target string) {
	if w.cloud == nil {
		w.reply(q, nil, workflowErr(503, "Облачное хранилище недоступно."))
		return
	}
	w.cloudOps.Lock()
	defer w.cloudOps.Unlock()
	var e error
	msg, note := "", ""
	switch target {
	case "yandex":
		token := strings.TrimSpace(q.Form.Get("token"))
		if token == "" || len(token) > 2048 {
			w.reply(q, nil, workflowErr(400, "Вставьте OAuth-токен Яндекс Диска (y0_…)."))
			return
		}
		e = w.cloud.ConnectYandex(q.HTTP.Context(), token)
		msg = "Яндекс Диск подключён: токен проверен живым запросом."
		note = "подключён свой OAuth-токен"
	case "mailru":
		email, password := strings.TrimSpace(q.Form.Get("email")), q.Form.Get("password")
		if len(email) > 320 || len(password) > 2048 || !strings.Contains(email, "@") || password == "" {
			w.reply(q, nil, workflowErr(400, "Укажите почту Mail.ru и пароль для внешних приложений."))
			return
		}
		e = w.cloud.ConnectMail(q.HTTP.Context(), email, password)
		msg = "Облако Mail.ru подключено: вход проверен живым запросом."
		note = "подключён свой аккаунт"
	default:
		w.reply(q, nil, workflowErr(400, "Неизвестное хранилище."))
		return
	}
	if e != nil {
		w.reply(q, nil, workflowErr(400, "Не удалось подключить "+cloudLabels[target]+". Проверьте учётные данные."))
		return
	}
	// Provider credentials are never written to audit messages.
	if w.audit("backup-cloud-save", target, note) != nil {
		w.reply(q, nil, workflowErr(503, "Хранилище подключено, но не удалось записать журнал."))
		return
	}
	w.reply(q, store.Document{"ok": true, "message": msg}, nil)
}
func (w *cloudBackupWorkflow) invalidateOAuthLocked() {
	if w.oauth != nil && w.oauth.timer != nil {
		w.oauth.timer.Stop()
	}
	w.oauth = nil
}
func (w *cloudBackupWorkflow) disconnect(q *httpcore.Request, target string) {
	if w.cloud == nil {
		w.reply(q, nil, workflowErr(503, "Облачное хранилище недоступно."))
		return
	}
	w.cloudOps.Lock()
	defer w.cloudOps.Unlock()
	if target == "gdrive" {
		w.mu.Lock()
		w.invalidateOAuthLocked()
		w.mu.Unlock()
	}
	if w.cloud.Disconnect(target) != nil {
		w.reply(q, nil, workflowErr(503, "Не удалось отключить хранилище."))
		return
	}
	if w.audit("backup-cloud-save", target, "отключён") != nil {
		w.reply(q, nil, workflowErr(503, "Хранилище отключено, но не удалось записать журнал."))
		return
	}
	w.reply(q, store.Document{"ok": true, "message": cloudLabels[target] + " отключён."}, nil)
}
func (w *cloudBackupWorkflow) redirectURI() (string, error) {
	domain := w.a.cfg.Domain
	if domain == "" || strings.ContainsAny(domain, "/@?#\\\x00\r\n\t ") {
		return "", errors.New("invalid OAuth domain")
	}
	u := url.URL{Scheme: "https", Host: domain, Path: w.a.cfg.Prefix + "/gdrive-callback"}
	parsed, e := url.Parse(u.String())
	if e != nil || parsed.Hostname() == "" || parsed.User != nil {
		return "", errors.New("invalid OAuth redirect")
	}
	return u.String(), nil
}
func (w *cloudBackupWorkflow) gdriveStart(q *httpcore.Request) {
	if w.cloud == nil {
		w.reply(q, nil, workflowErr(503, "Облачное хранилище недоступно."))
		return
	}
	id, secret := strings.TrimSpace(q.Form.Get("client_id")), strings.TrimSpace(q.Form.Get("client_secret"))
	if id == "" || secret == "" || len(id) > 1024 || len(secret) > 2048 {
		w.reply(q, nil, workflowErr(400, "Укажите Client ID и Client Secret из Google Cloud Console."))
		return
	}
	redirect, e := w.redirectURI()
	if e != nil {
		w.reply(q, nil, workflowErr(400, "Для OAuth нужен домен панели."))
		return
	}
	state, e := randomHandle(32)
	if e != nil {
		w.reply(q, nil, e)
		return
	}
	w.cloudOps.Lock()
	defer w.cloudOps.Unlock()
	w.mu.Lock()
	w.invalidateOAuthLocked()
	w.mu.Unlock()
	if w.cloud.SaveGoogleClient(id, secret) != nil {
		w.reply(q, nil, workflowErr(400, "Не удалось сохранить OAuth-клиент."))
		return
	}
	target, e := w.cloud.GoogleOAuthURL(redirect, state)
	if e != nil {
		w.reply(q, nil, workflowErr(400, "Не удалось сформировать ссылку Google OAuth."))
		return
	}
	// One pending state per workflow: new credential configuration invalidates
	// earlier state across all sessions. The raw state is returned only in URL.
	pending := &cloudOAuthState{key: ownerHash(state), owner: ownerHash(q.Principal.Session), expires: w.a.now().Add(oauthTTL), redirect: redirect}
	w.mu.Lock()
	w.oauth = pending
	pending.timer = time.AfterFunc(oauthTTL, func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.oauth == pending {
			w.invalidateOAuthLocked()
		}
	})
	w.mu.Unlock()
	if w.audit("backup-cloud-save", "gdrive", "настроен OAuth-клиент") != nil {
		w.mu.Lock()
		if w.oauth == pending {
			w.invalidateOAuthLocked()
		}
		w.mu.Unlock()
		w.reply(q, nil, workflowErr(503, "Не удалось записать настройки OAuth."))
		return
	}
	w.reply(q, store.Document{"ok": true, "redirect": target}, nil)
}
func (w *cloudBackupWorkflow) oauthError(q *httpcore.Request, status int) {
	w.a.html(q, status, `<!doctype html><meta charset=utf-8><p style="font:15px system-ui;padding:24px">Не удалось подключить Google Drive: авторизация недействительна или отменена. Начните заново.</p>`)
}
func (w *cloudBackupWorkflow) gdriveCallback(q *httpcore.Request) {
	if w.cloud == nil {
		w.oauthError(q, 503)
		return
	}
	if len(q.HTTP.URL.RawQuery) > 8192 {
		w.oauthError(q, 400)
		return
	}
	query, e := url.ParseQuery(q.HTTP.URL.RawQuery)
	if e != nil || len(query["state"]) != 1 {
		w.oauthError(q, 400)
		return
	}
	state := query.Get("state")
	if len(state) != 64 {
		w.oauthError(q, 400)
		return
	}
	// Serialize callback versus start/disconnect. Consume validated state before
	// any network exchange to prevent replay and concurrent duplicate callbacks.
	w.cloudOps.Lock()
	defer w.cloudOps.Unlock()
	w.mu.Lock()
	pending := w.oauth
	if pending == nil || !w.a.now().Before(pending.expires) || !sameHash(pending.key, ownerHash(state)) || !sameHash(pending.owner, ownerHash(q.Principal.Session)) {
		if pending != nil && !w.a.now().Before(pending.expires) {
			w.invalidateOAuthLocked()
		}
		w.mu.Unlock()
		w.oauthError(q, 400)
		return
	}
	w.invalidateOAuthLocked()
	w.mu.Unlock()
	code := query.Get("code")
	if query.Get("error") != "" || len(query["code"]) != 1 || code == "" || len(code) > 4096 {
		w.oauthError(q, 400)
		return
	}
	if w.cloud.GoogleExchange(q.HTTP.Context(), pending.redirect, code) != nil {
		w.oauthError(q, 400)
		return
	}
	if w.audit("cloud-connect", "gdrive", "Google Drive подключён по OAuth") != nil {
		w.oauthError(q, 503)
		return
	}
	w.a.html(q, 200, `<!doctype html><meta charset=utf-8><meta http-equiv="refresh" content="2;`+w.a.cfg.Prefix+`/settings"><p style="font:15px system-ui;padding:24px">Google Drive подключён. Открываем настройки…</p>`)
}

// registerCloudBackup is called before sealing the router. Credentials and
// workflow state are local to the App; the provider is explicitly injected.
func (a *App) registerCloudBackup() error {
	w := newCloudBackupWorkflow(a, a.cfg.Cloud)
	routes := []struct {
		method, path string
		limit        int64
		handler      httpcore.Handler
	}{
		{"POST", "/backup-now", 8192, w.handleBackup},
		{"POST", "/backup-cloud-save", 8192, w.saveTargets},
		{"POST", "/yandex-connect", 8192, func(q *httpcore.Request) { w.connect(q, "yandex") }},
		{"POST", "/mailru-connect", 8192, func(q *httpcore.Request) { w.connect(q, "mailru") }},
		{"POST", "/gdrive-start", 8192, w.gdriveStart},
		{"GET", "/gdrive-callback", 0, w.gdriveCallback},
	}
	for _, target := range cloudTargets {
		target := target
		routes = append(routes, struct {
			method, path string
			limit        int64
			handler      httpcore.Handler
		}{"POST", "/" + target + "-disconnect", 8192, func(q *httpcore.Request) { w.disconnect(q, target) }})
	}
	for _, r := range routes {
		if e := a.router.Add(r.method, r.path, httpcore.AdminOnly, r.limit, r.handler); e != nil {
			return e
		}
	}
	return nil
}
