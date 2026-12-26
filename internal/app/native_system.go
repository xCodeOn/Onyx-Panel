package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/securitypolicy"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const (
	systemUnbound      = "/etc/onyx-panel/unbound.enabled"
	systemAdblock      = "/etc/onyx-panel/adblock.enabled"
	systemAdblockConf  = "/etc/unbound/unbound.conf.d/onyx-adblock.conf"
	systemAdblockCache = "/var/lib/onyx-panel/adblock-list.txt"
	systemPanelData    = "/var/lib/onyx-panel/data.json"
	systemManual       = "/etc/onyx-panel/ufw-extra.json"
	systemOwned        = "/etc/onyx-panel/ufw-owned.json"
	systemCaddy        = "/etc/caddy/Caddyfile"
	systemUnit         = "/etc/systemd/system/onyx-panel.service"
	systemMaxFile      = 16 << 20
	systemMaxJournal   = 60 << 20
)

type SystemCandidate struct {
	Path   string
	Data   []byte
	Exists bool
	Mode   uint32
}
type SystemPlan struct {
	Request       SystemRequest
	Before, After SystemState
	Files         []SystemCandidate
	Security      *SecurityPolicyPlan `json:",omitempty"`
}

// FixtureSystemRuntime executes only the named verified service operation.
// It must validate and confirm actual Xray/Unbound or Caddy/systemd state,
// and may not alter controller-owned candidate files behind its lock.
type FixtureSystemRuntime interface {
	ValidateSystem(context.Context, SystemPlan) error
	SnapshotSystem(context.Context, SystemPlan) ([]byte, error)
	ApplySystemRuntime(context.Context, SystemPlan) (bool, error)
	RestoreSystemRuntime(context.Context, SystemPlan, []byte) error
}
type FixtureManualFirewall interface {
	InspectManualFirewall(context.Context) (securitypolicy.FirewallState, securitypolicy.FirewallState, error)
	ApplyManualPort(context.Context, string, bool) error
	RestoreManualPort(context.Context, string, bool) error
}
type FixtureBlocklistSource interface {
	FetchBlocklist(context.Context) ([]byte, error)
}
type FixtureSystem struct {
	Permit                *migrate.RuntimePermit
	Root, Prefix          string
	Runtime               FixtureSystemRuntime
	Firewall              FixtureManualFirewall
	Blocklist             FixtureBlocklistSource
	Clock                 func() time.Time
	JobWorkerReady        bool
	PanelMaintenanceReady bool
	Ownership             TrustedFilePolicy
	mu                    sync.Mutex
}

var _ SystemController = (*FixtureSystem)(nil)

type systemFile struct {
	Path                      string
	Before, After             []byte
	BeforeMode, AfterMode     uint32
	BeforeExists, AfterExists bool
	BeforeOwner, AfterOwner   *fileOwner
}
type systemJournal struct {
	Version  int
	Phase    string
	JobID    string
	Plan     SystemPlan
	Files    []systemFile
	Snapshot []byte
}
type SystemJob struct {
	Version            int
	ID, Phase          string
	Created, NotBefore int64
	Plan               SystemPlan
	Files              []systemFile
	FlushedAtMS        int64
}

func (f *FixtureSystem) now() time.Time {
	if f.Clock != nil {
		return f.Clock()
	}
	return time.Now()
}
func (f *FixtureSystem) stateDir() string { return store.Under(f.Root).StateDir }
func (f *FixtureSystem) journal() string {
	return filepath.Join(f.stateDir(), "system-transaction.json")
}
func (f *FixtureSystem) jobPath() string {
	return filepath.Join(f.stateDir(), "system-restart-job.json")
}
func (f *FixtureSystem) statusPath() string {
	return filepath.Join(f.stateDir(), "restart-status.json")
}
func (f *FixtureSystem) path(p string) string {
	return filepath.Join(f.Root, strings.TrimPrefix(p, "/"))
}
func validSystemFile(p string) bool {
	switch p {
	case systemUnbound, systemAdblock, systemAdblockConf, systemAdblockCache, systemPanelData, systemManual, systemCaddy, systemUnit:
		return true
	}
	return false
}
func readSystemFile(root, p string) ([]byte, uint32, bool, error) {
	b, m, ex, _, e := readSystemOwned(root, p)
	return b, m, ex, e
}
func systemForbidden(p string) uint32 {
	if p == systemPanelData || p == systemManual || p == systemOwned {
		return 0077
	}
	return 0022
}
func readSystemOwned(root, p string) ([]byte, uint32, bool, *fileOwner, error) {
	if !validSystemFile(p) && p != systemOwned {
		return nil, 0, false, nil, errors.New("invalid policy path")
	}
	return readAppOwned(root, filepath.Join(root, strings.TrimPrefix(p, "/")), systemMaxFile, os.FileMode(systemForbidden(p)))
}
func (f *FixtureSystem) load(ctx context.Context, r SystemRequest) (SystemState, store.Document, error) {
	var s SystemState
	for _, p := range []string{systemPanelData, "/etc/onyx-panel/users.json", systemManual, systemOwned, systemUnit} {
		if e := fixturePath(f.Root, p); e != nil {
			return s, nil, e
		}
	}
	data, e := store.ReadObject(f.path(systemPanelData))
	if e != nil {
		return s, nil, e
	}
	if ad := store.Object(data["adblock"]); ad != nil {
		raw, e := json.Marshal(ad)
		if e != nil || json.Unmarshal(raw, &s.Adblock) != nil {
			return s, nil, errors.New("invalid adblock state")
		}
	}
	s.Adblock = securitypolicy.NormalizeAdblock(s.Adblock)
	_, _, s.Unbound, e = readSystemFile(f.Root, systemUnbound)
	if e != nil {
		return s, nil, e
	}
	_, _, marker, e := readSystemFile(f.Root, systemAdblock)
	if e != nil {
		return s, nil, e
	}
	s.Adblock.Enabled = marker
	if marker && !s.Unbound {
		return s, nil, errors.New("adblock marker requires Unbound")
	}
	if b, _, exists, e := readSystemFile(f.Root, systemOwned); e != nil {
		return s, nil, e
	} else if exists {
		if s.ManagedFirewall, e = securitypolicy.DecodeFirewall(b); e != nil {
			return s, nil, e
		}
	}
	if b, _, exists, e := readSystemFile(f.Root, systemManual); e != nil {
		return s, nil, e
	} else if exists {
		m, e := securitypolicy.DecodeFirewall(b)
		if e != nil || len(m.Routes) > 0 {
			return s, nil, errors.New("invalid manual firewall state")
		}
		s.ManualPorts = m.Rules
	}
	if r.Kind == "firewall-port" {
		if f.Firewall == nil {
			return s, nil, unavailableSystem()
		}
		s.ExistingFirewall, s.VerifiedManualFirewall, e = f.Firewall.InspectManualFirewall(ctx)
		if e != nil {
			return s, nil, errors.New("firewall inspection failed")
		}
	}
	unit, _, exists, e := readSystemFile(f.Root, systemUnit)
	if e != nil {
		return s, nil, e
	}
	s.Prefix = f.Prefix
	if exists {
		re := regexp.MustCompile(`(?m)^Environment=ONYX_PANEL_PATH=(/[^\r\n]+)$`)
		m := re.FindAllStringSubmatch(string(unit), -1)
		if len(m) != 1 || !panelPathPattern.MatchString(m[0][1]) {
			return s, nil, errors.New("invalid panel unit prefix")
		}
		s.Prefix = m[0][1]
	}
	if r.Kind == "panel-path" && (!exists || s.Prefix != r.OldPath) {
		return s, nil, invalidSystem("Текущий адрес панели уже изменился.")
	}
	return s, data, nil
}
func knownSystemRequest(r SystemRequest) bool {
	switch r.Kind {
	case "caddy-heal":
		return healDomain.MatchString(r.Target) && strings.Contains(r.Target, ".") && panelPathPattern.MatchString(r.OldPath) && r.NewPath == "" && r.Port == 0 && r.Protocol == "" && !r.Enabled && !r.Refresh
	case "unbound-toggle", "adblock-save", "adblock-update", "security-save":
		return r.Target == "" && r.Port == 0 && r.Protocol == "" && r.OldPath == "" && r.NewPath == ""
	case "firewall-port":
		return r.Port > 0 && r.Port <= 65535 && (r.Protocol == "tcp" || r.Protocol == "udp") && r.Target == "" && r.OldPath == "" && r.NewPath == ""
	case "service-restart":
		return (r.Target == "panel" || r.Target == "modules") && r.Port == 0 && r.Protocol == "" && r.OldPath == "" && r.NewPath == ""
	case "panel-path":
		_, e := normalizedPanelPath(r.OldPath, r.NewPath)
		return panelPathPattern.MatchString(r.OldPath) && e == nil && r.Port == 0 && r.Protocol == "" && r.Target == ""
	}
	return false
}
func systemEqual(a, b any) bool {
	a1, e := json.Marshal(a)
	if e != nil {
		return false
	}
	b1, e := json.Marshal(b)
	return e == nil && string(a1) == string(b1)
}
func deepSystem(s SystemState) SystemState {
	b, _ := json.Marshal(s)
	var out SystemState
	_ = json.Unmarshal(b, &out)
	return out
}
func validateSystemTransition(before, after SystemState, r SystemRequest) error {
	// A callback may only alter fields authorized by this operation.
	a, b := before, after
	switch r.Kind {
	case "unbound-toggle", "security-save":
		a.Unbound = b.Unbound
		if after.Unbound != r.Enabled || !after.Unbound && after.Adblock.Enabled {
			return invalidSystem("Некорректное состояние резолвера.")
		}
	case "adblock-save", "adblock-update":
		a.Adblock = b.Adblock
		a.Unbound = b.Unbound
		if after.Adblock.Enabled && !after.Unbound {
			return invalidSystem("Антиреклама требует активный резолвер.")
		}
		if r.Kind == "adblock-save" && after.Adblock.Enabled != r.Enabled || r.Kind == "adblock-update" && !after.Adblock.Enabled {
			return invalidSystem("Некорректное состояние антирекламы.")
		}
	case "firewall-port":
		a.ManualPorts = b.ManualPorts
		want, e := systemTransition(cloneSystem(before), r, "", "")
		if e != nil {
			return e
		}
		if !systemEqual(want.ManualPorts, after.ManualPorts) {
			return invalidSystem("Некорректная операция firewall.")
		}
	case "service-restart": // no policy change
	case "panel-path":
		a.Prefix = b.Prefix
		if after.Prefix != r.NewPath {
			return invalidSystem("Некорректный новый путь.")
		}
	default:
		return errors.New("unknown system operation")
	}
	if !systemEqual(a, b) {
		return errors.New("unexpected system state mutation")
	}
	return nil
}
func (f *FixtureSystem) build(ctx context.Context, r SystemRequest, before, next SystemState, data store.Document) (SystemPlan, []systemFile, error) {
	plan := SystemPlan{Request: r, Before: before, After: next}
	files := []systemFile{}
	add := func(path string, data []byte, exists bool, mode uint32) error {
		if !validSystemFile(path) || len(data) > systemMaxFile {
			return errors.New("invalid system candidate")
		}
		old, oldMode, oldExists, oldOwner, e := readSystemOwned(f.Root, path)
		if e != nil {
			return e
		}
		mode, newOwner, e := f.Ownership.selectFile(path, oldMode, mode, oldOwner, exists, systemForbidden(path))
		if e != nil {
			return e
		}
		if !exists {
			mode = 0
			data = nil
		}
		if oldExists == exists && (!exists || oldMode == mode && string(old) == string(data)) {
			return nil
		}
		files = append(files, systemFile{path, old, data, oldMode, mode, oldExists, exists, oldOwner, newOwner})
		plan.Files = append(plan.Files, SystemCandidate{path, data, exists, mode})
		return nil
	}
	marker := func(path string, enabled bool) error { return add(path, []byte("1\n"), enabled, 0600) }
	switch r.Kind {
	case "unbound-toggle":
		if e := marker(systemUnbound, next.Unbound); e != nil {
			return plan, nil, e
		}
	case "adblock-save", "adblock-update":
		if next.Adblock.Enabled {
			var raw []byte
			old, _, exists, e := readSystemFile(f.Root, systemAdblockCache)
			if e != nil {
				return plan, nil, e
			}
			if r.Refresh || !before.Adblock.Enabled || !exists {
				if f.Blocklist == nil {
					return plan, nil, errors.New("blocklist source unavailable")
				}
				raw, e = f.Blocklist.FetchBlocklist(ctx)
				if e != nil || len(raw) == 0 || len(raw) > systemMaxFile {
					return plan, nil, errors.New("blocklist download failed")
				}
			} else {
				raw = old
			}
			list, e := securitypolicy.ParseList(strings.NewReader(string(raw)))
			if e != nil || len(list.Deny) == 0 {
				return plan, nil, errors.New("invalid blocklist")
			}
			reg, e := store.ReadObject(f.path("/etc/onyx-panel/users.json"))
			if e != nil {
				return plan, nil, e
			}
			gateways := []securitypolicy.GatewayUser{}
			for _, u := range store.Array(reg["users"]) {
				d := store.Object(u)
				if d == nil {
					return plan, nil, errors.New("invalid client registry")
				}
				enabled := enabledProfile(d)
				gateways = append(gateways, securitypolicy.GatewayUser{Protocol: store.String(d["protocol"]), Enabled: &enabled, ServerAddress: store.String(d["server_address"])})
			}
			conf, count, e := securitypolicy.MergeAdblock(list, next.Adblock, securitypolicy.GatewayIPs(gateways))
			if e != nil {
				return plan, nil, e
			}
			next.Adblock.Domains = count
			next.Adblock.Error = ""
			if r.Refresh || !before.Adblock.Enabled || !exists {
				next.Adblock.UpdatedTS = f.now().Unix()
			}
			if e = add(systemAdblockCache, raw, true, 0600); e != nil {
				return plan, nil, e
			}
			if e = add(systemAdblockConf, []byte(conf), true, 0644); e != nil {
				return plan, nil, e
			}
		} else if e := add(systemAdblockConf, nil, false, 0); e != nil {
			return plan, nil, e
		}
		if e := marker(systemAdblock, next.Adblock.Enabled); e != nil {
			return plan, nil, e
		}
		if e := marker(systemUnbound, next.Unbound); e != nil {
			return plan, nil, e
		}
		old := store.Object(data["adblock"])
		b, _ := json.Marshal(next.Adblock)
		var newAd store.Document
		_ = json.Unmarshal(b, &newAd)
		data["adblock"] = mergeUnknown(old, newAd, "enabled", "updated_ts", "domains", "error", "allow", "deny")
		b, e := json.MarshalIndent(data, "", "  ")
		if e != nil {
			return plan, nil, e
		}
		if e = add(systemPanelData, append(b, '\n'), true, 0600); e != nil {
			return plan, nil, e
		}
	case "firewall-port":
		old, e := store.ReadOrEmpty(f.path(systemManual))
		if e != nil {
			return plan, nil, e
		}
		old["rules"] = next.ManualPorts
		b, e := json.MarshalIndent(old, "", "  ")
		if e != nil {
			return plan, nil, e
		}
		if e = add(systemManual, append(b, '\n'), true, 0600); e != nil {
			return plan, nil, e
		}
	case "panel-path":
		c, _, ce, e := readSystemFile(f.Root, systemCaddy)
		if e != nil || !ce {
			return plan, nil, errors.New("Caddy configuration unavailable")
		}
		u, _, ue, e := readSystemFile(f.Root, systemUnit)
		if e != nil || !ue {
			return plan, nil, errors.New("panel service unavailable")
		}
		nc, nu, e := RenderPanelPath(r.OldPath, r.NewPath, string(c), string(u))
		if e != nil {
			return plan, nil, e
		}
		if e = add(systemCaddy, []byte(nc), true, 0640); e != nil {
			return plan, nil, e
		}
		if e = add(systemUnit, []byte(nu), true, 0644); e != nil {
			return plan, nil, e
		}
	}
	plan.After = next
	return plan, files, nil
}
func (f *FixtureSystem) locks(fn func() error) error {
	if e := runtimeControllerRoot(f.Root, f.Permit); e != nil {
		return e
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	p := store.Under(f.Root)
	return store.WithLock(p.Data+".lock", func() error {
		return store.WithLock(p.Users+".lock", func() error { return store.WithLock(filepath.Join(p.StateDir, "system-controller.lock"), fn) })
	})
}
func (f *FixtureSystem) writeCandidate(x systemFile, after bool) error {
	data, mode, exists, owner := x.Before, x.BeforeMode, x.BeforeExists, x.BeforeOwner
	if after {
		data, mode, exists, owner = x.After, x.AfterMode, x.AfterExists, x.AfterOwner
	}
	if !validSystemFile(x.Path) {
		return errors.New("invalid system file")
	}
	return fluxWriteOwned(f.Root, f.path(x.Path), data, mode, exists, owner)
}
func (f *FixtureSystem) matches(x systemFile, after bool) bool {
	b, m, exists, o, e := readSystemOwned(f.Root, x.Path)
	if e != nil {
		return false
	}
	want, wm, we, wo := x.Before, x.BeforeMode, x.BeforeExists, x.BeforeOwner
	if after {
		want, wm, we, wo = x.After, x.AfterMode, x.AfterExists, x.AfterOwner
	}
	return exists == we && (!exists || m == wm && sameFileOwner(o, wo) && string(b) == string(want))
}
func boundedSystemJSON(v any) ([]byte, error) {
	b, e := json.Marshal(v)
	if e != nil || len(b) > systemMaxJournal {
		return nil, errors.New("system transaction too large")
	}
	return b, nil
}
func (f *FixtureSystem) saveJournal(j systemJournal) error {
	b, e := boundedSystemJSON(j)
	if e != nil {
		return e
	}
	return writeOwnedJournal(f.Root, f.journal(), json.RawMessage(b), systemMaxJournal)
}
func (f *FixtureSystem) clearJournal() error {
	if e := os.Remove(f.journal()); e != nil && !os.IsNotExist(e) {
		return e
	}
	return syncFluxDir(f.stateDir())
}
func validateSystemRecords(plan SystemPlan, files []systemFile) error {
	if !knownSystemRequest(plan.Request) || len(files) != len(plan.Files) || len(files) > 8 {
		return errors.New("invalid system journal")
	}
	allow := map[string]bool{}
	switch plan.Request.Kind {
	case "security-save":
		allow[systemUnbound] = true
		allow[systemPanelData] = true
	case "unbound-toggle":
		allow[systemUnbound] = true
	case "adblock-save", "adblock-update":
		for _, p := range []string{systemUnbound, systemAdblock, systemAdblockConf, systemAdblockCache, systemPanelData} {
			allow[p] = true
		}
	case "firewall-port":
		allow[systemManual] = true
	case "caddy-heal":
		if len(files) != 1 || plan.Before.Prefix != plan.Request.OldPath || plan.After.Prefix != plan.Before.Prefix {
			return errors.New("invalid Caddy heal journal")
		}
		allow[systemCaddy] = true
	case "panel-path":
		allow[systemCaddy] = true
		allow[systemUnit] = true
	}
	for i, x := range files {
		c := plan.Files[i]
		if !allow[x.Path] || x.Path != c.Path || x.AfterExists != c.Exists || x.AfterMode != c.Mode || string(x.After) != string(c.Data) || len(x.Before) > systemMaxFile || len(x.After) > systemMaxFile || x.BeforeMode > 0777 || x.AfterMode > 0777 || !validMetadataPair(x.BeforeOwner, x.AfterOwner, x.BeforeExists, x.AfterExists, x.BeforeMode, x.AfterMode, systemForbidden(x.Path)) {
			return errors.New("invalid system journal file")
		}
		delete(allow, x.Path)
	}
	if plan.Request.Kind == "security-save" {
		return validateSecurityPolicyPlan(plan, files)
	}
	if plan.Security != nil {
		return errors.New("unexpected security policy journal")
	}
	return nil
}
func (f *FixtureSystem) recoverLocked(ctx context.Context) error {
	var j systemJournal
	if e := readOwnedJournal(f.Root, f.journal(), systemMaxJournal, &j); os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return e
	}
	if j.Version != 2 || (j.Phase != "prepared" && j.Phase != "committed") || len(j.Snapshot) > 1<<20 {
		return errors.New("invalid system transaction")
	}
	if e := validateSystemRecords(j.Plan, j.Files); e != nil {
		return e
	}
	if j.Phase == "committed" {
		for _, x := range j.Files {
			if !f.matches(x, true) {
				return errors.New("committed system artifact changed; receipt retained")
			}
		}
		if e := f.finalizeSecurity(ctx, j.Plan); e != nil {
			return e
		}
		return f.clearJournal()
	}
	for _, x := range j.Files {
		if !f.matches(x, false) && !f.matches(x, true) {
			return errors.New("system rollback conflict")
		}
	}
	for _, x := range j.Files {
		if f.matches(x, false) {
			continue
		}
		if !f.matches(x, true) {
			return errors.New("system rollback conflict")
		}
		if e := f.writeCandidate(x, false); e != nil {
			return e
		}
	}
	if j.Plan.Request.Kind == "firewall-port" {
		if f.Firewall == nil {
			return errors.New("firewall rollback adapter unavailable")
		}
		spec := fmt.Sprintf("%d/%s", j.Plan.Request.Port, j.Plan.Request.Protocol)
		old := hasRule(j.Plan.Before.ExistingFirewall.Rules, spec)
		if e := f.Firewall.RestoreManualPort(ctx, spec, old); e != nil {
			return errors.New("firewall rollback pending")
		}
	} else {
		if f.Runtime == nil {
			return errors.New("system recovery adapter unavailable")
		}
		if e := f.Runtime.RestoreSystemRuntime(ctx, j.Plan, j.Snapshot); e != nil {
			return errors.New("system rollback pending")
		}
	}
	return f.clearJournal()
}
func (f *FixtureSystem) RecoverSystem(ctx context.Context) error {
	return f.locks(func() error { return f.recoverLocked(ctx) })
}
func (f *FixtureSystem) applyLocked(ctx context.Context, plan SystemPlan, files []systemFile, jobID string) error {
	if e := validateSystemRecords(plan, files); e != nil {
		return e
	}
	if plan.Request.Kind == "security-save" {
		if _, ok := f.Runtime.(SecurityRuntimeFinalizer); !ok {
			return errors.New("security coordinator finalizer unavailable")
		}
	}
	for _, x := range files {
		if !f.matches(x, false) {
			return errors.New("system state changed during preparation")
		}
	}
	var snap []byte
	var e error
	if plan.Request.Kind != "firewall-port" {
		if f.Runtime == nil {
			return unavailableSystem()
		}
		if e = f.Runtime.ValidateSystem(ctx, plan); e != nil {
			return errors.New("system validation failed")
		}
		snap, e = f.Runtime.SnapshotSystem(ctx, plan)
		if e != nil || len(snap) > 1<<20 {
			return errors.New("system runtime snapshot failed")
		}
	} else if f.Firewall == nil {
		return unavailableSystem()
	} else {
		spec := fmt.Sprintf("%d/%s", plan.Request.Port, plan.Request.Protocol)
		existing, verified, e := f.Firewall.InspectManualFirewall(ctx)
		if e != nil || hasRule(existing.Rules, spec) != hasRule(plan.Before.ExistingFirewall.Rules, spec) || hasRule(verified.Rules, spec) != hasRule(plan.Before.VerifiedManualFirewall.Rules, spec) {
			return errors.New("firewall inventory changed before transaction")
		}
	}
	j := systemJournal{2, "prepared", jobID, plan, files, snap}
	if e = f.saveJournal(j); e != nil {
		return e
	}
	rollback := func() error {
		rb, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if e := f.recoverLocked(rb); e != nil {
			return errors.New("system apply failed; recovery pending")
		}
		return errors.New("system apply failed; rolled back")
	}
	// Firewall effects first: ownership receipt must not be published before verified rule.
	if plan.Request.Kind == "firewall-port" {
		spec := fmt.Sprintf("%d/%s", plan.Request.Port, plan.Request.Protocol)
		existing, verified, e := f.Firewall.InspectManualFirewall(ctx)
		if e != nil || hasRule(existing.Rules, spec) != hasRule(plan.Before.ExistingFirewall.Rules, spec) || hasRule(verified.Rules, spec) != hasRule(plan.Before.VerifiedManualFirewall.Rules, spec) {
			if e = f.clearJournal(); e != nil {
				return errors.New("firewall state conflict; journal pending")
			}
			return errors.New("firewall inventory changed")
		}
		if e = f.Firewall.ApplyManualPort(ctx, spec, plan.Request.Enabled); e != nil {
			return rollback()
		}
		existing, verified, e = f.Firewall.InspectManualFirewall(ctx)
		if e != nil || hasRule(existing.Rules, spec) != plan.Request.Enabled || plan.Request.Enabled && !hasRule(verified.Rules, spec) {
			return rollback()
		}
	}
	for _, x := range files {
		if ctx.Err() != nil || !f.matches(x, false) {
			return rollback()
		}
		if e = f.writeCandidate(x, true); e != nil {
			return rollback()
		}
	}
	if plan.Request.Kind != "firewall-port" {
		ok, e := f.Runtime.ApplySystemRuntime(ctx, plan)
		if e != nil || !ok {
			return rollback()
		}
	}
	for _, x := range files {
		if !f.matches(x, true) {
			return rollback()
		}
	}
	j.Phase = "committed"
	if e = f.saveJournal(j); e != nil {
		return errors.New("system commit receipt uncertain")
	}
	if e = f.finalizeSecurity(ctx, plan); e != nil {
		return e
	}
	return f.clearJournal()
}
func (f *FixtureSystem) loadJob() (SystemJob, error) {
	var j SystemJob
	e := readOwnedJournal(f.Root, f.jobPath(), systemMaxJournal, &j)
	if e != nil {
		return j, e
	}
	if j.Version != 3 || len(j.ID) != 32 || j.Created <= 0 || j.NotBefore < j.Created || !(j.Phase == "pending" || j.Phase == "running" || j.Phase == "done" || j.Phase == "failed") {
		return j, errors.New("invalid system job")
	}
	if j.FlushedAtMS < 0 || j.FlushedAtMS > 0 && j.FlushedAtMS/1000 < j.Created {
		return j, errors.New("invalid restart flush receipt")
	}
	if _, e = hex.DecodeString(j.ID); e != nil {
		return j, e
	}
	if j.Plan.Request.Kind != "panel-path" && j.Plan.Request.Kind != "service-restart" {
		return j, errors.New("invalid system job kind")
	}
	if j.Plan.Request.Kind == "panel-path" && (j.Phase == "pending" || j.Phase == "running") && len(j.Files) != 2 {
		return j, errors.New("incomplete panel path job")
	}
	return j, validateSystemRecords(j.Plan, j.Files)
}
func (f *FixtureSystem) saveJob(j SystemJob) error {
	b, e := boundedSystemJSON(j)
	if e != nil {
		return e
	}
	return writeOwnedJournal(f.Root, f.jobPath(), json.RawMessage(b), systemMaxJournal)
}
func (f *FixtureSystem) jobStatus(j SystemJob, message string) {
	target := j.Plan.Request.Target
	if target == "" {
		target = "panel"
	}
	phase := j.Phase
	if phase == "pending" {
		phase = "running"
	}
	_ = store.AtomicJSON(f.statusPath(), store.Document{"phase": phase, "target": target, "message": message, "ts": f.now().Unix(), "job_id": j.ID})
}
func (f *FixtureSystem) ApplySystem(ctx context.Context, r SystemRequest, transition func(SystemState) (SystemState, error)) (SystemReceipt, error) {
	var receipt SystemReceipt
	if !knownSystemRequest(r) || (r.Kind == "caddy-heal" || r.Kind == "security-save") || transition == nil {
		return receipt, invalidSystem("Некорректная системная операция.")
	}
	e := f.locks(func() error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if e := f.recoverLocked(ctx); e != nil {
			return e
		}
		if j, e := f.loadJob(); e == nil && (j.Phase == "pending" || j.Phase == "running") {
			return errors.New("system restart already pending")
		} else if e != nil && !os.IsNotExist(e) {
			return e
		}
		before, data, e := f.load(ctx, r)
		if e != nil {
			return e
		}
		next, e := transition(deepSystem(before))
		if e != nil {
			return e
		}
		if e = validateSystemTransition(before, next, r); e != nil {
			return e
		}
		plan, files, e := f.build(ctx, r, before, next, data)
		if e != nil {
			return e
		}
		if r.Kind == "service-restart" || r.Kind == "panel-path" {
			// Live panel/path restart requires separately qualified startup maintenance
			// guard and signed external supervisor, not merely a timer.
			if f.Root == "/" && (r.Kind == "panel-path" || r.Target == "panel") && !f.PanelMaintenanceReady {
				return unavailableSystem()
			}
			if f.Runtime == nil || !f.JobWorkerReady {
				return unavailableSystem()
			}
			if e = f.Runtime.ValidateSystem(ctx, plan); e != nil {
				return errors.New("system job validation failed")
			}
			id := make([]byte, 16)
			if _, e = rand.Read(id); e != nil {
				return e
			}
			now := f.now()
			j := SystemJob{Version: 3, ID: hex.EncodeToString(id), Phase: "pending", Created: now.Unix(), NotBefore: now.Add(2 * time.Second).Unix(), Plan: plan, Files: files}
			if e = f.saveJob(j); e != nil {
				return e
			}
			f.jobStatus(j, "Перезапуск запланирован.")
			receipt.Scheduled = true
			receipt.JobID = j.ID
			return nil
		}
		if e = f.applyLocked(ctx, plan, files, ""); e != nil {
			return e
		}
		receipt.Applied = true
		receipt.Domains = plan.After.Adblock.Domains
		return nil
	})
	return receipt, e
}

// RunPendingSystemJob must be called by an independently supervised worker
// only after the HTTP response has been flushed; the controller never
// restarts its own process or starts a detached goroutine.
func (f *FixtureSystem) RunPendingSystemJob(ctx context.Context, responseFlushed bool) (bool, error) {
	ran := false
	e := f.locks(func() error {
		if !responseFlushed || !f.JobWorkerReady {
			return errors.New("HTTP response flush not confirmed")
		}
		if f.Root == "/" {
			candidate, e := f.loadJob()
			if os.IsNotExist(e) {
				return nil
			}
			if e != nil {
				return e
			}
			if candidate.FlushedAtMS == 0 || candidate.Plan.Request.Kind != "service-restart" || candidate.Plan.Request.Target != "modules" {
				return errors.New("live restart supervisor qualification incomplete")
			}
			var journal systemJournal
			if e = readOwnedJournal(f.Root, f.journal(), systemMaxJournal, &journal); e == nil {
				if journal.JobID != candidate.ID {
					return errors.New("unrelated transaction pending")
				}
			} else if !os.IsNotExist(e) {
				return e
			}
		}
		if e := f.recoverLocked(ctx); e != nil {
			return e
		}
		j, e := f.loadJob()
		if os.IsNotExist(e) {
			return nil
		}
		if e != nil {
			return e
		}
		if j.Phase == "done" || j.Phase == "failed" || f.now().Unix() < j.NotBefore || (f.Root == "/" || j.FlushedAtMS != 0) && (j.FlushedAtMS == 0 || f.now().UnixMilli() < j.FlushedAtMS+2000) {
			return nil
		}
		// A crash after commit but before the done receipt can leave candidates
		// applied. Fail closed instead of restarting repeatedly on uncertain state.
		if j.Phase == "running" {
			j.Phase = "failed"
			j.Files = nil
			j.Plan.Files = nil
			if e = f.saveJob(j); e != nil {
				return e
			}
			f.jobStatus(j, "Нужно проверить состояние после прерванного запуска.")
			return errors.New("interrupted restart requires verification")
		}
		j.Phase = "running"
		if e = f.saveJob(j); e != nil {
			return e
		}
		f.jobStatus(j, "Службы перезапускаются.")
		ran = true
		if e = f.applyLocked(ctx, j.Plan, j.Files, j.ID); e != nil {
			j.Phase = "failed"
			j.Files = nil
			j.Plan.Files = nil
			_ = f.saveJob(j)
			f.jobStatus(j, "Перезапуск не подтверждён.")
			return e
		}
		j.Phase = "done"
		j.Files = nil
		j.Plan.Files = nil
		if e = f.saveJob(j); e != nil {
			return e
		}
		f.jobStatus(j, "Перезапуск подтверждён.")
		return nil
	})
	return ran, e
}

// SystemCandidateDigest helps a runtime adapter verify staged exact bytes.
func SystemCandidateDigest(c SystemCandidate) string {
	h := sha256.Sum256(c.Data)
	return hex.EncodeToString(h[:])
}
