package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

// NativeRelease is a complete signed release and an explicitly configured
// local artifact source. A browser supplies only a version, never these paths.
type NativeRelease struct {
	Signed       update.SignedManifest `json:"signed"`
	ArtifactsDir string                `json:"artifacts_dir"`
}
type NativeUpdateSource interface {
	List(context.Context) ([]NativeRelease, error)
}
type LocalSignedPackage struct{ ManifestFile, SignatureFile, ArtifactsDir string }
type LocalNativeUpdateSource struct{ Packages []LocalSignedPackage }

func readUpdateInput(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errors.New("absolute signed package path required")
	}
	real, e := filepath.EvalSymlinks(path)
	if e != nil || real != path {
		return nil, errors.New("unsafe signed package path")
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, errors.New("invalid signed package metadata")
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(raw)) > limit {
		return nil, errors.New("signed package metadata exceeds limit")
	}
	return raw, nil
}
func (s LocalNativeUpdateSource) List(ctx context.Context) ([]NativeRelease, error) {
	if len(s.Packages) > 32 {
		return nil, errors.New("too many signed packages")
	}
	out := []NativeRelease{}
	for _, p := range s.Packages {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		manifest, e := readUpdateInput(p.ManifestFile, 1<<20)
		if e != nil {
			return nil, e
		}
		sig, e := readUpdateInput(p.SignatureFile, 64)
		if e != nil {
			return nil, e
		}
		if len(sig) != 64 {
			return nil, errors.New("invalid detached signature size")
		}
		if !filepath.IsAbs(p.ArtifactsDir) || filepath.Clean(p.ArtifactsDir) != p.ArtifactsDir {
			return nil, errors.New("absolute artifacts directory required")
		}
		real, e := filepath.EvalSymlinks(p.ArtifactsDir)
		if e != nil || real != p.ArtifactsDir {
			return nil, errors.New("unsafe artifacts directory")
		}
		st, e := os.Stat(real)
		if e != nil || !st.IsDir() {
			return nil, errors.New("artifact directory unavailable")
		}
		out = append(out, NativeRelease{Signed: update.SignedManifest{Manifest: manifest, Signature: sig}, ArtifactsDir: real})
	}
	return out, nil
}

type NativeUpdateJob struct {
	ID         string        `json:"id"`
	Version    string        `json:"version"`
	Sequence   uint64        `json:"sequence"`
	ReleaseID  string        `json:"release_id"`
	EngineRoot string        `json:"engine_root"`
	Release    NativeRelease `json:"release"`
	Plan       update.Plan   `json:"plan"`
	Created    int64         `json:"created"`
}
type NativeUpdateReceipt struct {
	ID      string
	Phase   string
	Message string
	Durable bool
}

// NativeUpdateScheduler represents a separately managed durable worker, e.g.
// a systemd updater outside the panel's cgroup. Queue must acknowledge the
// exact durable job before success, never call Engine.Apply inside the panel.
type NativeUpdateScheduler interface {
	Available(context.Context) error
	Queue(context.Context, string, NativeUpdateJob) (NativeUpdateReceipt, error)
	Poll(context.Context, string) (NativeUpdateReceipt, error)
}

type NativeUpdateCoordinator struct {
	Engine                              update.Engine
	Source                              NativeUpdateSource
	Scheduler                           NativeUpdateScheduler
	StatusPath, JobPath, CurrentVersion string
	Clock                               func() time.Time
	LegacyMigrationStatus               func() (store.Document, error)
}

func (n *NativeUpdateCoordinator) now() time.Time {
	if n.Clock != nil {
		return n.Clock()
	}
	return time.Now()
}
func (n *NativeUpdateCoordinator) StatusFile() string { return n.StatusPath }
func (n *NativeUpdateCoordinator) validate() error {
	if n == nil || n.Source == nil || !filepath.IsAbs(n.StatusPath) || !filepath.IsAbs(n.JobPath) || filepath.Clean(n.StatusPath) != n.StatusPath || filepath.Clean(n.JobPath) != n.JobPath || n.StatusPath == n.JobPath {
		return errors.New("native signed update coordinator not configured")
	}
	return nil
}
func (n *NativeUpdateCoordinator) readState() (store.Document, error) {
	d, e := store.ReadOrEmpty(n.StatusPath)
	if e != nil {
		return nil, e
	}
	if d["native_signed"] != true {
		return store.Document{}, nil
	}
	return d, nil
}
func activeUpdate(d store.Document) bool {
	p := store.String(d["phase"])
	return p == "queued" || p == "running" || (p == "recovery_required" && store.Boolean(d["operator_update_recovery_required"]))
}
func safeVersion(s string) string { return strings.TrimPrefix(s, "v") }
func displayVersion(s string) string {
	if s == "" {
		return ""
	}
	return "v" + safeVersion(s)
}
func copyUpdateDoc(d store.Document) store.Document {
	r := store.Document{}
	for k, v := range d {
		r[k] = v
	}
	return r
}
func (n *NativeUpdateCoordinator) baselineStatus() store.Document {
	return store.Document{"native_signed": true, "current": safeVersion(n.CurrentVersion), "latest": "", "releases": []string{}, "available": false, "can_install": false, "phase": "idle", "message": "Нажмите «Проверить обновление»."}
}

type plannedRelease struct {
	release     NativeRelease
	manifest    update.Manifest
	plan        update.Plan
	installable bool
}

func verifyLocalArtifacts(ctx context.Context, release NativeRelease, plan update.Plan) error {
	fetch := update.DirectoryFetcher{Directory: release.ArtifactsDir}
	for _, a := range plan.Download {
		if e := ctx.Err(); e != nil {
			return e
		}
		f, e := fetch.Open(ctx, a)
		if e != nil {
			return e
		}
		h := sha256.New()
		count, e := io.Copy(h, io.LimitReader(&updateContextReader{ctx: ctx, r: f}, a.Size+1))
		closeErr := f.Close()
		if e != nil {
			return e
		}
		if closeErr != nil {
			return closeErr
		}
		if count != a.Size || hex.EncodeToString(h.Sum(nil)) != a.SHA256 {
			return errors.New("local changed artifact hash mismatch")
		}
	}
	return nil
}

type updateContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *updateContextReader) Read(p []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.r.Read(p)
}

// Plan against the exact currently installed signed metadata to invoke the
// engine's complete active-tree verification. A damaged old tree cannot be
// advertised as rollback-safe/installable merely because changed files exist.
func (n *NativeUpdateCoordinator) verifyCurrentTree(ctx context.Context, current update.Manifest) error {
	target, e := os.Readlink(filepath.Join(n.Engine.Root, "current"))
	if e != nil {
		return e
	}
	id := strings.TrimPrefix(target, "releases/")
	decoded, e := hex.DecodeString(id)
	if e != nil || len(decoded) != 32 || target != "releases/"+id {
		return errors.New("invalid active release link")
	}
	dir := filepath.Join(n.Engine.Root, "releases", id)
	manifest, e := readUpdateInput(filepath.Join(dir, ".onyx-manifest.json"), 1<<20)
	if e != nil {
		return e
	}
	signature, e := readUpdateInput(filepath.Join(dir, ".onyx-manifest.sig"), 64)
	if e != nil {
		return e
	}
	signed := update.SignedManifest{Manifest: manifest, Signature: signature}
	m, actualID, e := signed.Verify(n.Engine.PublicKey)
	if e != nil || actualID != id || m.Version != current.Version || m.Sequence != current.Sequence {
		return errors.New("active release changed during verification")
	}
	p, e := n.Engine.Plan(ctx, signed)
	if e != nil || !p.NoOp || p.ReleaseID != id {
		return errors.New("active release integrity not confirmed")
	}
	return nil
}
func (n *NativeUpdateCoordinator) catalog(ctx context.Context) (store.Document, []plannedRelease, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	status := n.baselineStatus()
	status["phase"] = "checked"
	status["checked"] = n.now().Unix()
	current, installed, e := n.Engine.Current()
	if e != nil {
		return nil, nil, e
	}
	if installed {
		status["current"] = safeVersion(current.Version)
		status["current_sequence"] = current.Sequence
		if e = n.verifyCurrentTree(ctx, current); e != nil {
			return nil, nil, e
		}
	}
	candidates, e := n.Source.List(ctx)
	if e != nil {
		return nil, nil, e
	}
	if len(candidates) > 32 {
		return nil, nil, errors.New("too many release candidates")
	}
	byVersion := map[string]string{}
	bySequence := map[uint64]string{}
	verified := []plannedRelease{}
	for _, r := range candidates {
		if e = ctx.Err(); e != nil {
			return nil, nil, e
		}
		m, id, e := r.Signed.Verify(n.Engine.PublicKey)
		if e != nil {
			return nil, nil, e
		}
		version := safeVersion(m.Version)
		if previous, ok := byVersion[version]; ok {
			if previous != id {
				return nil, nil, errors.New("ambiguous signed release version")
			}
			continue
		}
		if previous, ok := bySequence[m.Sequence]; ok && previous != id {
			return nil, nil, errors.New("conflicting signed release sequence")
		}
		byVersion[version] = id
		bySequence[m.Sequence] = id
		// Never authorize an initial release through the in-place update UI;
		// installation/migration is the separately qualified bootstrap operation.
		if !installed || m.Sequence <= current.Sequence {
			continue
		}
		plan, e := n.Engine.Plan(ctx, r.Signed)
		if e != nil {
			return nil, nil, e
		}
		if plan.NoOp {
			continue
		}
		pr := plannedRelease{release: r, manifest: m, plan: plan}
		if e = verifyLocalArtifacts(ctx, r, plan); e == nil {
			pr.installable = true
		} else if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		verified = append(verified, pr)
	}
	if !installed {
		status["phase"] = "unavailable"
		status["message"] = "Не подтверждена установленная подписанная версия. Обновление поверх текущей установки недоступно."
		return status, nil, nil
	}
	if len(verified) == 0 {
		status["message"] = "В локальном каталоге нет более новой подписанной версии; установлена " + displayVersion(current.Version) + "."
		if len(candidates) == 0 {
			status["message"] = "В локальном каталоге нет подписанных пакетов обновлений."
		}
		return status, nil, nil
	}
	sort.Slice(verified, func(i, j int) bool { return verified[i].manifest.Sequence > verified[j].manifest.Sequence })
	latest := verified[0]
	status["latest"] = displayVersion(latest.manifest.Version)
	status["latest_sequence"] = latest.manifest.Sequence
	status["available"] = true
	status["plan"] = planSummary(latest.plan)
	ready := n.Scheduler != nil && n.Scheduler.Available(ctx) == nil
	releases := []string{}
	for _, r := range verified {
		if ready && r.installable {
			releases = append(releases, displayVersion(r.manifest.Version))
		}
	}
	status["releases"] = releases
	status["can_install"] = len(releases) > 0
	switch {
	case !ready:
		status["message"] = "Подписанное обновление доступно, но внешний установщик не настроен."
	case !latest.installable:
		status["message"] = "Подписанная версия доступна, но необходимые локальные файлы пакета отсутствуют или не прошли проверку."
	default:
		status["message"] = "Доступна новая подписанная версия " + safeVersion(latest.manifest.Version) + "."
	}
	return status, verified, nil
}
func planSummary(p update.Plan) store.Document {
	return store.Document{"from": p.From, "to": p.To, "release_id": p.ReleaseID, "download_bytes": p.DownloadBytes, "changed_files": len(p.Download), "reused_files": len(p.Reuse), "removed_files": len(p.Remove), "affected_services": append([]string{}, p.Services...), "noop": p.NoOp}
}

// A failed refresh must not leave a previously checked package advertised as
// installable. Do not disturb an active external job.
func (n *NativeUpdateCoordinator) invalidateCatalog() {
	_ = store.UpdateObject(n.StatusPath, func(d store.Document) error {
		if d["native_signed"] == true && activeUpdate(d) {
			return nil
		}
		status := n.baselineStatus()
		status["phase"] = "unavailable"
		status["message"] = "Подписанный каталог или целостность установки не подтверждены."
		for k := range d {
			delete(d, k)
		}
		for k, v := range status {
			d[k] = v
		}
		return nil
	})
}
func (n *NativeUpdateCoordinator) Check(ctx context.Context) (store.Document, error) {
	if e := n.validate(); e != nil {
		return nil, e
	}
	bridge, bridgeErr := n.legacyBridgeStatus()
	if bridgeErr != nil {
		return nil, bridgeErr
	}
	if legacyMigrationBlocks(bridge, n.now()) {
		return bridge, nil
	}

	state, e := n.readState()
	if e != nil {
		return nil, e
	}
	if activeUpdate(state) {
		return n.Status(ctx)
	}
	status, _, e := n.catalog(ctx)
	if e != nil {
		n.invalidateCatalog()
		return nil, e
	}
	err := store.UpdateObject(n.StatusPath, func(d store.Document) error {
		if d["native_signed"] == true && activeUpdate(d) {
			status = copyUpdateDoc(d)
			return nil
		}
		for k := range d {
			delete(d, k)
		}
		for k, v := range status {
			d[k] = v
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return status, nil
}
func issueUpdateID() (string, error) {
	b := make([]byte, 16)
	_, e := rand.Read(b)
	return hex.EncodeToString(b), e
}
func (n *NativeUpdateCoordinator) Start(ctx context.Context, target string) (store.Document, error) {
	if e := n.validate(); e != nil {
		return nil, e
	}
	bridge, bridgeErr := n.legacyBridgeStatus()
	if bridgeErr != nil {
		return nil, bridgeErr
	}
	if legacyMigrationBlocks(bridge, n.now()) {
		return nil, errors.New("legacy migration not terminal; native update prohibited")
	}

	if n.Scheduler == nil {
		return nil, errors.New("external updater not configured")
	}
	if target == "" || len(target) > 100 || strings.ContainsAny(target, "/\\\x00\r\n") {
		return nil, errors.New("invalid update target")
	}
	state, e := n.readState()
	if e != nil {
		return nil, e
	}
	if activeUpdate(state) {
		return nil, errors.New("an update is already active")
	}
	status, candidates, e := n.catalog(ctx)
	if e != nil {
		n.invalidateCatalog()
		return nil, e
	}
	if !store.Boolean(status["can_install"]) {
		return nil, errors.New("update not installable")
	}
	var selected *plannedRelease
	for i := range candidates {
		if safeVersion(candidates[i].manifest.Version) == safeVersion(target) && candidates[i].installable {
			selected = &candidates[i]
			break
		}
	}
	if selected == nil {
		return nil, errors.New("version not verified/installable")
	}
	id, e := issueUpdateID()
	if e != nil {
		return nil, e
	}
	job := NativeUpdateJob{ID: id, Version: displayVersion(selected.manifest.Version), Sequence: selected.manifest.Sequence, ReleaseID: selected.plan.ReleaseID, EngineRoot: n.Engine.Root, Release: selected.release, Plan: selected.plan, Created: n.now().Unix()}
	// Reconfirm at lock boundary. Persist signed job before reporting scheduling.
	e = store.UpdateObject(n.StatusPath, func(d store.Document) error {
		if d["native_signed"] == true && activeUpdate(d) {
			return errors.New("an update is already active")
		}
		if e := n.Scheduler.Available(ctx); e != nil {
			return e
		}
		// Native operator admission must still be valid at the exact
		// durable queue boundary, even if the earlier catalog allowed it.
		if validator, ok := n.Scheduler.(interface {
			RevalidateJob(context.Context, NativeUpdateJob) error
		}); ok {
			if e := validator.RevalidateJob(ctx, job); e != nil {
				return e
			}
		}
		if e := store.AtomicJSON(n.JobPath, job); e != nil {
			return e
		}
		for k := range d {
			delete(d, k)
		}
		for k, v := range status {
			d[k] = v
		}
		d["phase"] = "queued"
		d["target"] = job.Version
		d["job_id"] = id
		d["started"] = job.Created
		d["schedule_confirmed"] = false
		d["message"] = "Подготовка подписанного обновления…"
		d["can_install"] = false
		d["releases"] = []string{}
		d["plan"] = planSummary(job.Plan)
		status = copyUpdateDoc(d)
		return nil
	})
	if e != nil {
		return nil, e
	}
	queueCtx, queueCancel := context.WithTimeout(ctx, 10*time.Second)
	receipt, e := n.Scheduler.Queue(queueCtx, n.JobPath, job)
	queueCancel()
	if e != nil || !receipt.Durable || receipt.ID != id || (receipt.Phase != "queued" && receipt.Phase != "running" && receipt.Phase != "done" && receipt.Phase != "failed") {
		// Uncertain scheduling cannot safely allow another install. Retain the job
		// for external worker reconciliation; never claim it was queued.
		_ = store.UpdateObject(n.StatusPath, func(d store.Document) error {
			if d["job_id"] == id && activeUpdate(d) {
				d["message"] = "Не подтверждён запуск внешнего updater; проверьте состояние службы."
				if errors.Is(e, errOperatorDispatchAcknowledged) {
					d["operator_dispatch_acknowledged"] = true
				}
			}
			return nil
		})
		return nil, errors.New("external update queue not confirmed")
	}
	state, e = n.applyReceipt(ctx, job, receipt)
	if e != nil {
		return nil, e
	}
	if state["phase"] == "failed" {
		return nil, errors.New("external update failed")
	}
	return state, nil
}
func (n *NativeUpdateCoordinator) loadJob(id string) (NativeUpdateJob, error) {
	var job NativeUpdateJob
	if e := store.ReadJSON(n.JobPath, &job); e != nil {
		return job, e
	}
	if job.ID != id || job.EngineRoot != n.Engine.Root || job.ReleaseID == "" {
		return job, errors.New("native update job identity mismatch")
	}
	m, releaseID, e := job.Release.Signed.Verify(n.Engine.PublicKey)
	if e != nil || releaseID != job.ReleaseID || m.Sequence != job.Sequence || safeVersion(m.Version) != safeVersion(job.Version) {
		return job, errors.New("native update job signature mismatch")
	}
	return job, nil
}
func (n *NativeUpdateCoordinator) applyReceipt(ctx context.Context, job NativeUpdateJob, r NativeUpdateReceipt) (store.Document, error) {
	if !r.Durable || r.ID != job.ID {
		return nil, errors.New("unconfirmed update receipt")
	}
	switch r.Phase {
	case "queued", "running", "done", "failed", "interrupted":
	default:
		return nil, errors.New("invalid update phase")
	}
	// Do not expose untrusted process/controller diagnostic text in the UI:
	// it can contain package paths, redirects or credentials.
	phase, message := r.Phase, ""
	if phase == "done" {
		plan, e := n.Engine.Plan(ctx, job.Release.Signed)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if e != nil || !plan.NoOp || plan.ReleaseID != job.ReleaseID {
			phase = "failed"
			message = "Служба сообщила завершение, но активная подписанная версия не подтверждена."
		}
	}
	if message == "" {
		switch phase {
		case "queued":
			message = "Подписанное обновление поставлено в очередь."
		case "running":
			message = "Внешний установщик выполняет обновление…"
		case "done":
			message = "Подписанное обновление установлено и подтверждено."
		case "failed", "interrupted":
			message = "Обновление не завершено. Проверьте журнал службы."
		}
	}
	var state store.Document
	e := store.UpdateObject(n.StatusPath, func(d store.Document) error {
		if d["native_signed"] != true || d["job_id"] != job.ID {
			return errors.New("stale update receipt")
		}
		if !activeUpdate(d) {
			state = copyUpdateDoc(d)
			return nil
		}
		d["phase"] = phase
		d["message"] = message
		delete(d, "operator_update_recovery_required")
		delete(d, "operator_dispatch_acknowledged")
		d["schedule_confirmed"] = true
		d["can_install"] = false
		d["releases"] = []string{}
		if phase == "done" || phase == "failed" || phase == "interrupted" {
			d["finished"] = n.now().Unix()
		}
		if phase == "done" {
			d["current"] = safeVersion(job.Version)
			d["current_sequence"] = job.Sequence
			d["available"] = false
			d["latest"] = job.Version
		}
		state = copyUpdateDoc(d)
		return nil
	})
	return state, e
}

// Preserve the exact pending job and block retries while no verified
// receipt exists. This status is a recovery warning, not a worker receipt.
func (n *NativeUpdateCoordinator) markOperatorRecoveryRequired(job NativeUpdateJob) (store.Document, error) {
	var state store.Document
	e := store.UpdateObject(n.StatusPath, func(d store.Document) error {
		if d["native_signed"] != true || d["job_id"] != job.ID {
			return errors.New("stale operator update observation")
		}
		if activeUpdate(d) && (store.Boolean(d["schedule_confirmed"]) || store.Boolean(d["operator_dispatch_acknowledged"])) {
			d["phase"] = "recovery_required"
			d["operator_update_recovery_required"] = true
			d["message"] = "Состояние службы обновления: ошибка; подтверждение результата данного задания отсутствует. Требуется проверка; повторное обновление заблокировано."
			d["can_install"] = false
			d["releases"] = []string{}
		}
		state = copyUpdateDoc(d)
		return nil
	})
	return state, e
}

func (n *NativeUpdateCoordinator) Status(ctx context.Context) (store.Document, error) {
	if e := n.validate(); e != nil {
		return nil, e
	}
	state, e := n.readState()
	if e != nil {
		return nil, e
	}
	bridge, bridgeErr := n.legacyBridgeStatus()
	if bridgeErr != nil {
		return nil, bridgeErr
	}
	// Before the first explicit native catalogue check, retain authoritative
	// bridge success for the old UI polling across the service switch.
	if bridge != nil && (legacyMigrationBlocks(bridge, n.now()) || len(state) == 0) {
		return bridge, nil
	}

	if len(state) == 0 {
		state = n.baselineStatus()
		if current, ok, e := n.Engine.Current(); e == nil && ok {
			state["current"] = safeVersion(current.Version)
		}
		return state, nil
	}
	if activeUpdate(state) {
		if !store.Boolean(state["schedule_confirmed"]) && n.now().Unix()-store.Integer(state["started"]) < 10 {
			return state, nil
		}
		if n.Scheduler == nil {
			state["can_install"] = false
			state["message"] = "Внешний updater недоступен; состояние задания не подтверждено."
			return state, nil
		}
		id := store.String(state["job_id"])
		job, e := n.loadJob(id)
		if e != nil {
			return nil, e
		}
		receipt, e := n.Scheduler.Poll(ctx, id)
		if e != nil || !receipt.Durable || receipt.ID != id {
			// A missing receipt never authorizes a second update. An
			// operator-only observation may expose the failed unit, but
			// without invocation fencing it cannot prove terminal failure.
			if observer, ok := n.Scheduler.(interface {
				OperatorRecoveryRequired(context.Context, NativeUpdateJob) bool
			}); ok && (store.Boolean(state["schedule_confirmed"]) || store.Boolean(state["operator_dispatch_acknowledged"])) && observer.OperatorRecoveryRequired(ctx, job) {
				return n.markOperatorRecoveryRequired(job)
			}
			state["can_install"] = false
			if store.Boolean(state["operator_update_recovery_required"]) {
				return state, nil
			}
			state["message"] = "Ожидается подтверждение состояния внешнего updater."
			return state, nil
		}
		return n.applyReceipt(ctx, job, receipt)
	}
	// Re-read current signed metadata; do not show stale installability if a
	// separate administrative operation switched versions outside this job.
	current, ok, e := n.Engine.Current()
	if e != nil {
		return nil, e
	}
	if ok {
		seq := store.Integer(state["current_sequence"])
		changed := safeVersion(current.Version) != store.String(state["current"]) || (seq > 0 && uint64(seq) != current.Sequence)
		state["current"] = safeVersion(current.Version)
		state["current_sequence"] = current.Sequence
		if changed {
			state["available"] = false
			state["can_install"] = false
			state["releases"] = []string{}
			state["latest"] = ""
			state["phase"] = "checked"
			state["message"] = "Установленная версия изменилась. Проверьте подписанный каталог заново."
		}
	} else {
		state["can_install"] = false
		state["available"] = false
		state["releases"] = []string{}
		state["latest"] = ""
		state["phase"] = "unavailable"
		state["message"] = "Не подтверждена установленная подписанная версия."
	}
	if state["phase"] == "done" && n.now().Unix()-store.Integer(state["finished"]) > 30 {
		state["phase"] = "checked"
		state["message"] = "Обновление подтверждено. Проверьте каталог для поиска новой версии."
	}
	// Cached check result is not authorization: Start independently re-verifies
	// signature, current tree, local artifacts and scheduler availability.
	if n.Scheduler == nil || n.Scheduler.Available(ctx) != nil {
		state["can_install"] = false
		state["releases"] = []string{}
	}
	return state, nil
}

// Assert interface contract at compile time. No production scheduler is
// constructed here, so migration preview remains fail-closed.
var _ UpdateController = (*NativeUpdateCoordinator)(nil)
