package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/auth"
	"github.com/xCodeOn/Onyx-Panel/next/internal/backup"
	"github.com/xCodeOn/Onyx-Panel/next/internal/engine"
	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/landing"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/workers"
)

var restoreWriterTimers = []string{"onyx-panel-sync-tls.timer", "refresh-mtproxy-config.timer"}
var restoreWriterServices = []string{"onyx-panel-sync-tls.service", "refresh-mtproxy-config.service"}

type restoreTimerState struct{ Unit, Load, Active, Enabled string }
type restoreCritical struct {
	Path   string
	Data   []byte
	Mode   uint32
	Exists bool
	Owner  *fileOwner
}
type qualifiedRestoreSnapshot struct {
	Version         int
	ID              string
	Engine          engine.RestoreRuntimeSnapshot
	CandidatePinned *engine.PinnedRestorePolicy
	CandidateInputs map[string]string
	Timers          []restoreTimerState
	Units           []platform.ServiceObservation
	Critical        []restoreCritical
	DataPolicies    store.Document
	SiteSource      []byte
	SitePublic      []restoreCritical
	DNS             *restoreDNSSnapshot
}

// Concrete external restore supervisor uses a shared installer flock and typed
// core manager. It does not expose a process-control interface to HTTP.
type QualifiedRestoreRuntime struct {
	Root, Prefix    string
	Permit          *migrate.RuntimePermit
	Services        platform.ServiceJobs
	Probe           SystemMaintenanceProbe
	Manager         *engine.FixtureManager
	Landing         *landing.Editor
	PublicGID       int
	FailoverReady   bool
	DefenseReady    bool
	DefenseXray     protocols.XrayRenderConfig
	DefensePorts    func(context.Context) ([]int, error)
	deferredDefense bool
	DNS             RestoreDNSRuntime
	Traffic         func(context.Context) error
	id              string
	installerLock   *os.File
}

var _ ExternalRestoreRuntime = (*QualifiedRestoreRuntime)(nil)

func (r *QualifiedRestoreRuntime) check() error {
	if e := controllerRoot(r.Root, r.Permit); e != nil {
		return e
	}
	if r.Services.Root != r.Root || r.Services.Commands == nil || r.Manager == nil || r.Traffic == nil || !panelPathPattern.MatchString(r.Prefix) {
		return errors.New("qualified restore runtime dependencies missing")
	}
	return nil
}
func (r *QualifiedRestoreRuntime) AcquireMaintenance(ctx context.Context, id string) (func() error, error) {
	if e := r.check(); e != nil {
		return nil, e
	}
	if !updateHex(id, 16) {
		return nil, errors.New("invalid restore maintenance identity")
	}
	if r.installerLock != nil {
		r.id = id
		return func() error { r.id = ""; return nil }, nil
	}
	lock, e := migrate.AcquireInstallerLock(ctx, r.Root, r.Permit)
	if e != nil {
		return nil, e
	}
	r.id = id
	return func() error { r.id = ""; return lock.Close() }, nil
}
func (r *QualifiedRestoreRuntime) timer(ctx context.Context, unit string) (restoreTimerState, error) {
	out := restoreTimerState{Unit: unit}
	allowed := false
	for _, u := range append(append([]string{}, restoreWriterTimers...), restoreWriterServices...) {
		if u == unit {
			allowed = true
		}
	}
	if !allowed {
		return out, errors.New("unapproved restore writer unit")
	}
	sub, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	result, e := r.Services.Commands.Run(sub, platform.Command{Executable: platform.Systemctl, Args: []string{"show", "--property=LoadState", "--property=ActiveState", "--property=UnitFileState", unit}})
	if e != nil || result.Code != 0 || len(result.Stdout) > 4096 {
		return out, errors.New("restore writer inventory unavailable")
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(result.Stdout), "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || seen[k] {
			return out, errors.New("ambiguous restore writer inventory")
		}
		seen[k] = true
		switch k {
		case "LoadState":
			out.Load = v
		case "ActiveState":
			out.Active = v
		case "UnitFileState":
			out.Enabled = v
		default:
			return out, errors.New("invalid writer state property")
		}
	}
	if len(seen) != 3 || out.Load != "loaded" && out.Load != "not-found" || out.Active != "active" && out.Active != "inactive" || out.Load == "not-found" && out.Active != "inactive" {
		return out, errors.New("invalid restore writer state")
	}
	return out, nil
}
func (r *QualifiedRestoreRuntime) setTimer(ctx context.Context, want restoreTimerState, resume bool) error {
	got, e := r.timer(ctx, want.Unit)
	if e != nil || got.Load != want.Load || got.Enabled != want.Enabled {
		return errors.New("writer timer ownership/state changed")
	}
	active := resume && want.Active == "active"
	if active == (got.Active == "active") {
		return nil
	}
	verb := "stop"
	if active {
		verb = "start"
	}
	result, e := r.Services.Commands.Run(ctx, platform.Command{Executable: platform.Systemctl, Args: []string{verb, want.Unit}})
	if e != nil || result.Code != 0 {
		return errors.New("writer timer transition failed")
	}
	got, e = r.timer(ctx, want.Unit)
	if e != nil || got.Enabled != want.Enabled || got.Load != want.Load || active != (got.Active == "active") {
		return errors.New("writer timer state not confirmed")
	}
	return nil
}
func (r *QualifiedRestoreRuntime) readCritical(path string) (restoreCritical, error) {
	b, m, ex, o, e := readAppOwned(r.Root, filepath.Join(r.Root, strings.TrimPrefix(path, "/")), backup.MaxFile, 0022)
	return restoreCritical{path, b, m, ex, o}, e
}
func (r *QualifiedRestoreRuntime) policies() (store.Document, error) {
	d, e := store.ReadObject(store.Under(r.Root).Data)
	if e != nil {
		return nil, e
	}
	// These require a separate landing/primary/honeypot/adblock lifecycle
	// transaction beyond the typed per-client graph. Refuse changes rather
	// than silently apply UI state that disagrees with active runtime.
	return restorePolicyProjection(d), nil
}
func restorePolicyProjection(d store.Document) store.Document {
	return store.Document{"site": d["site"], "adblock": d["adblock"], "failover": d["failover"], "honeypot": store.Object(d["bypass"])["honeypot"], "defense": d["defense"]}
}

// Validate installation-bound settings and unsupported runtime lifecycle
// changes before backup writes anything, so recovery metadata remains valid.
func (r *QualifiedRestoreRuntime) ValidateRestoreArchive(ctx context.Context, a *backup.Archive, raw []byte) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	s, e := r.snapshot(raw)
	if e != nil || a == nil {
		return errors.New("invalid restore archive snapshot")
	}
	current, e := store.ReadObject(store.Under(r.Root).Data)
	if e != nil {
		return e
	}
	plan, e := backup.Plan(a, r.Probe.Domain, current)
	if e != nil {
		return e
	}
	by := map[string]restoreCritical{}
	for _, x := range s.Critical {
		by[x.Path] = x
	}
	for _, name := range []string{"onyx-panel/mtproxy-secrets", "onyx-panel/mtproto-host", "onyx-panel/manifest", "onyx-panel/xray-path"} {
		if b, ok := plan.Files[name]; ok {
			x, ok := by["/etc/"+name]
			if !ok || !x.Exists || string(x.Data) != string(b) {
				return errors.New("archive changes installation-specific runtime identity")
			}
		}
	}
	var next store.Document
	if json.Unmarshal(plan.Files["panel/data.json"], &next) != nil || next == nil || r.validateRestorePolicies(ctx, next, plan, s) != nil {
		return errors.New("archive changes dedicated runtime policy")
	}
	if b, ok := plan.Files["onyx-panel/users.json"]; ok {
		var d store.Document
		if json.Unmarshal(b, &d) != nil || d == nil {
			return errors.New("invalid imported registry")
		}
		for _, field := range []string{"users", "subscriptions"} {
			rows, ok := d[field].([]any)
			if !ok {
				return errors.New("invalid registry collection")
			}
			for _, row := range rows {
				if store.Object(row) == nil {
					return errors.New("malformed registry record")
				}
			}
		}
		for _, row := range store.Array(d["users"]) {
			u := store.Object(row)
			switch store.String(u["protocol"]) {
			case "vless", "hysteria", "awg20", "awg31", "tuic", "web", "mtproto":
			default:
				return errors.New("unsupported imported protocol")
			}
		}
	}
	if s.DNS != nil {
		registry, e := store.ReadObject(store.Under(r.Root).Users)
		if e != nil {
			return e
		}
		if b, ok := plan.Files["onyx-panel/users.json"]; ok {
			if json.Unmarshal(b, &registry) != nil {
				return errors.New("invalid archived DNS registry")
			}
		}
		candidate, e := r.desiredDNS(*s.DNS, next, registry)
		if e != nil {
			return e
		}
		if candidate.Fragment.Exists {
			if e = r.DNS.ValidateCandidate(ctx, candidate.Fragment.Data); e != nil {
				return e
			}
		}
	}
	return nil
}

// PrepareRestoreArchive is invoked before any backup target write. Render
// the entire candidate in memory against actual prior runtime inventory and
// pin external endpoints once; the resulting pin is persisted in the job.
func (r *QualifiedRestoreRuntime) PrepareRestoreArchive(ctx context.Context, a *backup.Archive, raw []byte) ([]byte, error) {
	if e := r.ValidateRestoreArchive(ctx, a, raw); e != nil {
		return nil, e
	}
	s, e := r.snapshot(raw)
	if e != nil {
		return nil, e
	}
	current, e := store.ReadObject(store.Under(r.Root).Data)
	if e != nil {
		return nil, e
	}
	plan, e := backup.Plan(a, r.Probe.Domain, current)
	if e != nil {
		return nil, e
	}
	registry := s.Engine.Registry
	if b, ok := plan.Files["onyx-panel/users.json"]; ok {
		registry = b
	}
	overlay := map[string][]byte{}
	for name, path := range map[string]string{"panel/data.json": host.PanelData, "panel/reality.json": host.Reality, "panel/routing.json": host.Routing, "panel/warp.json": host.Warp, "panel/cascades.json": host.Cascades} {
		if b, ok := plan.Files[name]; ok {
			overlay[path] = b
		}
	}
	preserve := map[string][]byte{}
	if b, ok := plan.Files["onyx-xray/config.json"]; ok {
		preserve[host.XrayConfig] = b
	}
	for name, b := range plan.Files {
		if strings.HasPrefix(name, "onyx-panel/awg/") {
			preserve["/etc/"+name] = b
		}
	}
	prepared, e := r.Manager.PreflightRestore(ctx, s.Engine.Registry, registry, overlay, preserve)
	if e != nil {
		return nil, e
	}
	if prepared.Pinned == nil {
		return nil, errors.New("candidate policy pin missing")
	}
	s.CandidatePinned = prepared.Pinned
	s.CandidateInputs = prepared.Inputs
	b, e := json.Marshal(s)
	if e != nil || len(b) > restoreRuntimeMax {
		return nil, errors.New("prepared restore snapshot too large")
	}
	return b, nil
}
func (r *QualifiedRestoreRuntime) UsesDeferredDerived() bool { return true }

func (r *QualifiedRestoreRuntime) Capture(ctx context.Context) ([]byte, error) {
	if e := r.check(); e != nil {
		return nil, e
	}
	if !updateHex(r.id, 16) {
		return nil, errors.New("restore shared lock not acquired")
	}
	if e := r.Probe.verify(ctx, r.id, r.Prefix, "/__drain-health", false); e != nil {
		return nil, e
	}
	if e := r.Traffic(ctx); e != nil {
		return nil, errors.New("pre-restore traffic capture unavailable")
	}
	s := qualifiedRestoreSnapshot{Version: 1, ID: r.id}
	var e error
	s.Engine, e = r.Manager.CaptureRestoreRuntime(ctx)
	if e != nil {
		return nil, e
	}
	s.DataPolicies, e = r.policies()
	if e != nil {
		return nil, e
	}
	data, e := store.ReadObject(store.Under(r.Root).Data)
	if e != nil {
		return nil, e
	}
	registry, e := store.ReadObject(store.Under(r.Root).Users)
	if e != nil {
		return nil, e
	}
	s.DNS, e = r.captureDNS(ctx, data, registry)
	if e != nil {
		return nil, e
	}
	if e = r.captureSite(&s); e != nil {
		return nil, e
	}
	// Preserve installation-bound runtime values. Archive may contain these
	// historically, but cannot change them during a generic restore.
	criticalPaths := []string{"/etc/onyx-panel/mtproxy-secrets", "/etc/onyx-panel/mtproto-host", "/etc/onyx-panel/manifest", "/etc/onyx-panel/xray-path"}
	if s.DNS == nil {
		criticalPaths = append(criticalPaths, systemAdblockConf)
	}
	for _, p := range criticalPaths {
		x, e := r.readCritical(p)
		if e != nil {
			return nil, e
		}
		s.Critical = append(s.Critical, x)
	}
	for _, u := range restoreWriterTimers {
		x, e := r.timer(ctx, u)
		if e != nil {
			return nil, e
		}
		s.Timers = append(s.Timers, x)
	}
	for _, u := range restoreWriterServices {
		x, e := r.timer(ctx, u)
		if e != nil || x.Active != "inactive" {
			return nil, errors.New("independent writer has not exited")
		}
	}
	units := []string{platform.PanelService, platform.CaddyService, platform.PrimaryService, host.XrayUnit, host.RelayUnit, host.TUICUnit}
	units = append(units, s.Engine.ManagedUnits...)
	for _, file := range s.Engine.ManagedAWG {
		if strings.HasSuffix(file, ".conf") {
			units = append(units, "onyx-panel-awg@"+strings.TrimSuffix(file, ".conf")+".service")
		}
	}
	s.Units, e = r.Services.Snapshot(ctx, units)
	if e != nil {
		return nil, e
	}
	// The engine already compared these installed artifacts to the trusted
	// renderer and registry. Both core adapters disable empty inbound
	// configurations instead of starting an unused process.
	for _, u := range s.Units {
		if u.Unit == host.XrayUnit || u.Unit == host.TUICUnit {
			path := host.XrayConfig
			if u.Unit == host.TUICUnit {
				path = host.TUICConfig
			}
			var inbounds []readyInbound
			found := false
			for _, a := range s.Engine.Artifacts {
				if a.Path != path {
					continue
				}
				inbounds, e = parseReadyInbounds(a.Data)
				if e != nil {
					return nil, errors.New("old core configuration invalid")
				}
				found = true
			}
			if !found || u.Load != "loaded" ||
				(len(inbounds) > 0 && (u.Active != "active" || u.Enabled != "enabled")) ||
				(len(inbounds) == 0 && (u.Active != "inactive" || u.Enabled != "disabled")) {
				return nil, errors.New("old core service state differs from rendered inbound policy")
			}
			continue
		}
		if u.Load != "loaded" || u.Active != "active" {
			return nil, errors.New("required original profile/service is not active")
		}
	}
	b, e := json.Marshal(s)
	if e != nil || len(b) > restoreRuntimeMax {
		return nil, errors.New("restore runtime snapshot exceeds bound")
	}
	return b, nil
}
func (r *QualifiedRestoreRuntime) snapshot(raw []byte) (qualifiedRestoreSnapshot, error) {
	var s qualifiedRestoreSnapshot
	if e := r.check(); e != nil {
		return s, e
	}
	if len(raw) == 0 || len(raw) > restoreRuntimeMax || json.Unmarshal(raw, &s) != nil || s.Version != 1 || s.ID != r.id || len(s.Timers) != len(restoreWriterTimers) || (s.DNS == nil && len(s.Critical) != 5 || s.DNS != nil && len(s.Critical) != 4) || len(s.Units) < 6 {
		return s, errors.New("invalid restore runtime snapshot")
	}
	for i, x := range s.Timers {
		if x.Unit != restoreWriterTimers[i] {
			return s, errors.New("invalid restore timer snapshot")
		}
	}
	return s, nil
}
func (r *QualifiedRestoreRuntime) Quiesce(ctx context.Context, raw []byte) error {
	s, e := r.snapshot(raw)
	if e != nil {
		return e
	}
	for _, t := range s.Timers {
		if e = r.setTimer(ctx, t, false); e != nil {
			return e
		}
	}
	for _, u := range restoreWriterServices {
		x, e := r.timer(ctx, u)
		if e != nil || x.Active != "inactive" {
			return errors.New("restore writer not quiescent")
		}
	}
	return (LinuxPanelMaintenance{Services: r.Services}).StopPanel(ctx)
}
func sameCritical(a, b restoreCritical) bool {
	return a.Path == b.Path && a.Exists == b.Exists && (!a.Exists || a.Mode == b.Mode && sameFileOwner(a.Owner, b.Owner) && string(a.Data) == string(b.Data))
}
func (r *QualifiedRestoreRuntime) Reconcile(ctx context.Context, p backup.RestorePlan, raw []byte) error {
	s, e := r.snapshot(raw)
	if e != nil {
		return e
	}
	// Xray raw archive bytes are never trusted as executable config. The
	// engine compares semantic equality to a new pinned native render.
	for _, x := range s.Critical {
		if x.Path == systemAdblockConf {
			continue
		}
		current, e := r.readCritical(x.Path)
		if e != nil || !sameCritical(x, current) {
			return errors.New("archive changes installation-specific runtime identity")
		}
	}
	data, e := store.ReadObject(store.Under(r.Root).Data)
	if e != nil || r.validateRestorePolicies(ctx, data, p, s) != nil {
		return errors.New("archive changes runtime policy requiring dedicated service transaction")
	}
	preserve := map[string][]byte{}
	if b, ok := p.Files["onyx-xray/config.json"]; ok {
		preserve[host.XrayConfig] = b
	}
	for name, b := range p.Files {
		if strings.HasPrefix(name, "onyx-panel/awg/") {
			preserve["/etc/"+name] = b
		}
	}
	if e = r.Manager.VerifyRestorePreflightInputs(s.CandidateInputs, s.Engine); e != nil {
		return e
	}
	registry, e := store.ReadObject(store.Under(r.Root).Users)
	if e != nil {
		return e
	}
	if e = r.reconcileDNS(ctx, s.DNS, data, registry); e != nil {
		return e
	}
	if s.CandidatePinned == nil {
		return errors.New("restore pure candidate proof absent")
	}
	if e = r.Manager.ReconcileRestorePinned(ctx, s.Engine.Registry, preserve, s.CandidatePinned); e != nil {
		return e
	}
	if source, ok := p.Files["panel/site-source.html"]; ok {
		if r.Landing == nil || len(s.SiteSource) == 0 {
			return errors.New("published site restore adapter unavailable")
		}
		if _, e = r.Landing.Publish(ctx, string(source)); e != nil {
			return errors.New("published site restore activation failed")
		}
		if e = r.verifyPublishedSite(source, nil); e != nil {
			return e
		}
	}
	return nil
}
func (r *QualifiedRestoreRuntime) InvalidateSessions(ctx context.Context) error {
	if e := r.check(); e != nil {
		return e
	}
	state, e := r.Services.Inspect(ctx, platform.PanelService)
	if e != nil || state.Active != "inactive" {
		return errors.New("old panel remains active")
	}
	path := store.Under(r.Root).SessionKey
	key, e := auth.ReadExistingSessionKey(path)
	if e != nil {
		return e
	}
	sessions, e := auth.NewSessions(key)
	if e != nil {
		return e
	}
	return sessions.Rotate(path)
}
func (r *QualifiedRestoreRuntime) RestoreRuntime(ctx context.Context, raw []byte) error {
	s, e := r.snapshot(raw)
	if e != nil {
		return e
	}
	if e = r.rollbackDNS(ctx, s.DNS); e != nil {
		return e
	}
	preserve := map[string][]byte{}
	for _, a := range s.Engine.Artifacts {
		preserve[a.Path] = a.Data
	}
	// Backup journal has already restored original registry/data. Force a
	// reverse deployment from actual inventory, restoring old config bytes.
	if s.Engine.Pinned == nil {
		return errors.New("prior authenticated runtime pin missing")
	}
	if e = r.Manager.ReconcileRestorePinned(ctx, s.Engine.Registry, preserve, s.Engine.Pinned); e != nil {
		return e
	}
	if e = r.Manager.VerifyRestoreRuntimeSnapshot(s.Engine); e != nil {
		return e
	}
	if len(s.SiteSource) > 0 {
		if r.Landing == nil {
			return errors.New("published site rollback adapter unavailable")
		}
		if r.verifyPublishedSite(s.SiteSource, s.SitePublic) != nil {
			if _, e = r.Landing.Publish(ctx, string(s.SiteSource)); e != nil {
				return errors.New("original site rollback failed")
			}
			if e = r.verifyPublishedSite(s.SiteSource, s.SitePublic); e != nil {
				return e
			}
		}
	}
	for _, x := range s.Critical {
		cur, e := r.readCritical(x.Path)
		if e != nil || !sameCritical(x, cur) {
			return errors.New("old restore-derived policy artifact mismatch")
		}
	}
	for _, u := range s.Units {
		if u.Unit == platform.PanelService {
			continue
		}
		cur, e := r.Services.Inspect(ctx, u.Unit)
		if e != nil || cur.Load != u.Load || cur.Active != u.Active || cur.Enabled != u.Enabled {
			return errors.New("original service runtime state mismatch")
		}
	}
	return nil
}
func (r *QualifiedRestoreRuntime) StartPanel(ctx context.Context, raw []byte, _ bool) error {
	if _, e := r.snapshot(raw); e != nil {
		return e
	}
	return r.Services.RestartVerified(ctx, platform.PanelService)
}
func (r *QualifiedRestoreRuntime) VerifyCandidate(ctx context.Context, raw []byte, _ bool) error {
	if _, e := r.snapshot(raw); e != nil {
		return e
	}
	return r.Probe.verify(ctx, r.id, r.Prefix, "/__candidate-health", true)
}
func (r *QualifiedRestoreRuntime) VerifyPanel(ctx context.Context, raw []byte, _ bool) error {
	if _, e := r.snapshot(raw); e != nil {
		return e
	}
	return r.Probe.verify(ctx, r.id, r.Prefix, "/__health", true)
}
func (r *QualifiedRestoreRuntime) Resume(ctx context.Context, raw []byte) error {
	s, e := r.snapshot(raw)
	if e != nil {
		return e
	}
	if e = r.finishDNS(ctx, s.DNS); e != nil {
		return e
	}
	for _, t := range s.Timers {
		if e = r.setTimer(ctx, t, true); e != nil {
			return e
		}
	}
	return nil
}

func (r *QualifiedRestoreRuntime) validateRestorePolicies(ctx context.Context, data store.Document, p backup.RestorePlan, s qualifiedRestoreSnapshot) error {
	next := restorePolicyProjection(data)
	if e := r.validateDefenseRestore(ctx, data, p, s); e != nil {
		return e
	}
	if s.DNS == nil && !jsonEqual(next["adblock"], s.DataPolicies["adblock"]) {
		return errors.New("archive changes unqualified DNS settings")
	}
	if source, ok := p.Files["panel/site-source.html"]; ok {
		if r.Landing == nil || len(s.SiteSource) == 0 {
			return errors.New("no canonical original published site to roll back")
		}
		if _, e := landing.Externalize(string(source)); e != nil {
			return errors.New("invalid archived site source")
		}
	} else if !jsonEqual(next["site"], s.DataPolicies["site"]) {
		return errors.New("legacy archive missing published site source")
	}
	if !jsonEqual(next["failover"], s.DataPolicies["failover"]) {
		if !r.FailoverReady {
			return errors.New("failover worker qualification unavailable")
		}
		if next["failover"] != nil {
			d := store.Object(next["failover"])
			if d == nil {
				return errors.New("invalid failover document")
			}
			if v, ok := d["enabled"]; ok {
				if _, ok = v.(bool); !ok {
					return errors.New("invalid failover toggle")
				}
			}
		}
		var cascades []store.Document
		if b, ok := p.Files["panel/cascades.json"]; ok {
			if json.Unmarshal(b, &cascades) != nil {
				return errors.New("invalid restored cascade inventory")
			}
		} else if e := store.ReadJSON(filepath.Join(store.Under(r.Root).StateDir, "cascades.json"), &cascades); e != nil && !os.IsNotExist(e) {
			return e
		}
		if _, e := workers.FailoverRevision(workers.FailoverSnapshot{Enabled: store.Boolean(store.Object(next["failover"])["enabled"]), Cascades: cascades}); e != nil {
			return e
		}
	}
	return nil
}
func (r *QualifiedRestoreRuntime) captureSite(s *qualifiedRestoreSnapshot) error {
	if r.Landing == nil {
		return nil
	}
	actual, e := r.readCritical("/var/lib/onyx-panel/site-source.html")
	if e != nil {
		return e
	}
	if !actual.Exists {
		return nil
	} // legacy draft-only backup remains restorable
	source, e := r.Landing.Read()
	if e != nil {
		return e
	}
	if strings.TrimSpace(source) == "" || string(actual.Data) != source {
		return errors.New("original site source missing or not canonical")
	}
	s.SiteSource = actual.Data
	if e = r.verifyPublishedSite(s.SiteSource, nil); e != nil {
		return e
	}
	pub, e := landing.Externalize(source)
	if e != nil {
		return e
	}
	for _, name := range []string{"index.html", pub.CSSName, pub.JSName} {
		if name == "" {
			continue
		}
		a, e := r.readCritical("/srv/tproxy-site/" + name)
		if e != nil || !a.Exists || a.Mode != 0640 || a.Owner.UID != os.Geteuid() || a.Owner.GID != r.PublicGID {
			return errors.New("site publication ownership differs from installer policy")
		}
		s.SitePublic = append(s.SitePublic, a)
	}
	return nil
}
func (r *QualifiedRestoreRuntime) verifyPublishedSite(source []byte, exact []restoreCritical) error {
	pub, e := landing.Externalize(string(source))
	if e != nil {
		return e
	}
	src, e := r.readCritical("/var/lib/onyx-panel/site-source.html")
	if e != nil || !src.Exists || string(src.Data) != string(source) {
		return errors.New("published source bytes differ")
	}
	for name, body := range map[string]string{"index.html": pub.HTML, pub.CSSName: pub.CSS, pub.JSName: pub.JS} {
		if name == "" {
			continue
		}
		a, e := r.readCritical("/srv/tproxy-site/" + name)
		if e != nil || !a.Exists || string(a.Data) != body {
			return errors.New("published site bytes differ from trusted renderer")
		}
	}
	for _, x := range exact {
		a, e := r.readCritical(x.Path)
		if e != nil || !sameCritical(a, x) {
			return errors.New("old published site metadata mismatch")
		}
	}
	return nil
}
