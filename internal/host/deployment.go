package host

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

const deploymentName = "deployment"
const deployMaxRecords = 256
const deployMaxSteps = 1024
const runtimeMax = 4 << 20

// RuntimeStep contains a validated, typed operation, never an executable
// shell command or artifact payload. Runtime restoration is runner-owned.
type RuntimeStep struct {
	Action    protocols.DeploymentAction `json:"action"`
	Unit      string                     `json:"unit,omitempty"`
	Interface string                     `json:"interface,omitempty"`
	Port      int                        `json:"port,omitempty"`
	MTU       int                        `json:"mtu,omitempty"`
	TCP       []int                      `json:"tcp,omitempty"`
	UDP       []int                      `json:"udp,omitempty"`
	Routes    []protocols.InterfaceRoute `json:"routes,omitempty"`
}
type DeploymentRunner interface {
	Validate(context.Context, []StagedConfig) error
	Snapshot(context.Context, []RuntimeStep) ([]byte, error)
	Execute(context.Context, RuntimeStep) error
	Restore(context.Context, []byte, []RuntimeStep) error
}
type DeploymentEngine struct {
	Root      string
	Runner    DeploymentRunner
	Ownership OwnershipPolicy
	Permit    *migrate.RuntimePermit
}
type deploymentRecord struct {
	Path      string   `json:"path"`
	OldExists bool     `json:"old_exists"`
	OldMode   uint32   `json:"old_mode"`
	OldOwner  *ownerID `json:"old_owner,omitempty"`
	NewOwner  *ownerID `json:"new_owner,omitempty"`
	OldHash   string   `json:"old_hash,omitempty"`
	NewExists bool     `json:"new_exists"`
	NewMode   uint32   `json:"new_mode"`
	NewHash   string   `json:"new_hash,omitempty"`
	Changed   bool     `json:"changed"`
}
type deploymentJournal struct {
	Format          int                `json:"format"`
	Phase           string             `json:"phase"`
	Records         []deploymentRecord `json:"records"`
	Runtime         []RuntimeStep      `json:"runtime"`
	RuntimeHash     string             `json:"runtime_hash"`
	Coordinator     string             `json:"coordinator,omitempty"`
	CoordinatorHash string             `json:"coordinator_hash,omitempty"`
}
type fileIntent struct {
	path   string
	data   []byte
	mode   uint32
	remove bool
}
type deployOp struct {
	index   int
	runtime *RuntimeStep
}
type runnerBridge struct{ DeploymentRunner }

func (r runnerBridge) Restart(context.Context, string) error {
	return errors.New("deployment runner requires typed operations")
}
func (r runnerBridge) Health(context.Context, string) error {
	return errors.New("deployment runner requires typed operations")
}
func (d DeploymentEngine) base() Engine {
	return Engine{Root: d.Root, Runner: runnerBridge{d.Runner}, Ownership: d.Ownership, Permit: d.Permit}
}
func (d DeploymentEngine) dir() string { return filepath.Join(d.base().stateDir(), deploymentName) }
func (d DeploymentEngine) lock() (func(), error) {
	if d.Runner == nil {
		return nil, errors.New("explicit deployment fixture runner required")
	}
	unlock, err := d.base().lock()
	if err != nil {
		return nil, err
	}
	if _, err = os.Lstat(d.base().txDir()); !errors.Is(err, os.ErrNotExist) {
		unlock()
		return nil, errors.New("existing configuration transaction must be recovered first")
	}
	return unlock, nil
}
func safeDeployDir(path string) error {
	fi, e := os.Lstat(path)
	if e != nil {
		return e
	}
	if !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
		return errors.New("unsafe deployment directory")
	}
	return nil
}
func (d DeploymentEngine) clear() error {
	if err := checkPrivateTransactionPath(d.dir()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if e := os.RemoveAll(d.dir()); e != nil {
		return e
	}
	return syncDir(d.base().stateDir())
}
func (d DeploymentEngine) save(j deploymentJournal) error {
	b, e := json.Marshal(j)
	if e != nil {
		return e
	}
	return atomicWrite(filepath.Join(d.dir(), "journal.json"), b, 0600)
}
func validUnit(u string) bool {
	return directUnitRE.MatchString(u) || awgUnitRE.MatchString(u) || u == RelayUnit
}
func validPorts(a []int) bool {
	if len(a) > 65535 {
		return false
	}
	last := 0
	for _, p := range a {
		if p <= last || p > 65535 {
			return false
		}
		last = p
	}
	return true
}
func validRuntime(s RuntimeStep) bool {
	emptyUnit := s.Unit == ""
	emptyIF := s.Interface == ""
	emptyNums := s.Port == 0 && s.MTU == 0
	emptyFW := len(s.TCP) == 0 && len(s.UDP) == 0 && len(s.Routes) == 0
	switch s.Action {
	case protocols.DeployDisable, protocols.DeployEnable, protocols.DeployStart, protocols.DeployCheckActive:
		return (directUnitRE.MatchString(s.Unit) || awgUnitRE.MatchString(s.Unit)) && emptyIF && emptyNums && emptyFW
	case protocols.DeployRestart:
		return validUnit(s.Unit) && emptyIF && emptyNums && emptyFW
	case protocols.DeployReload, protocols.DeployRelay, protocols.DeployXray, protocols.DeployTUIC, protocols.DeployAdblock:
		return emptyUnit && emptyIF && emptyNums && emptyFW
	case protocols.DeployFirewall:
		if !emptyUnit || !emptyIF || !emptyNums || !validPorts(s.TCP) || !validPorts(s.UDP) || len(s.Routes) > 64 {
			return false
		}
		seen := map[protocols.InterfaceRoute]bool{}
		for _, r := range s.Routes {
			if !awgIfaceRE.MatchString(r.Input) || !ifaceRE.MatchString(r.Output) || seen[r] {
				return false
			}
			seen[r] = true
		}
		return true
	case protocols.DeployCheckPort:
		return emptyUnit && emptyIF && s.Port > 0 && s.Port <= 65535 && s.MTU == 0 && emptyFW
	case protocols.DeployCheckAWG:
		return emptyUnit && awgIfaceRE.MatchString(s.Interface) && emptyNums && emptyFW
	case protocols.DeployCheckMTU:
		return emptyUnit && awgIfaceRE.MatchString(s.Interface) && s.Port == 0 && (s.MTU == protocols.AWG20MTU || s.MTU == protocols.AWG31MTU) && emptyFW
	}
	return false
}
func cloneRuntime(s RuntimeStep) RuntimeStep {
	s.TCP = append([]int(nil), s.TCP...)
	s.UDP = append([]int(nil), s.UDP...)
	s.Routes = append([]protocols.InterfaceRoute(nil), s.Routes...)
	return s
}
func cloneRuntimeList(s []RuntimeStep) []RuntimeStep {
	o := make([]RuntimeStep, len(s))
	for i, v := range s {
		o[i] = cloneRuntime(v)
	}
	return o
}
func validArtifactMode(p string, m uint32) bool {
	if corePath(p) {
		return coreMode(os.FileMode(m))
	}
	if directPathRE.MatchString(p) {
		return m == 0644
	}
	if p == firewallPath {
		return m == 0750
	}
	return m == 0600
}
func managedUnit(p string) string {
	if directPathRE.MatchString(p) {
		return filepath.Base(p)
	}
	if m := awgPathRE.FindStringSubmatch(p); len(m) == 3 {
		return "onyx-panel-awg@" + m[1] + ".service"
	}
	return ""
}

// compile turns the pure protocol-rendered plan into bounded file and
// runtime operations, preserving its exact order. Registry writes come last.
func compile(plan protocols.DeploymentPlan, configs []Config) ([]fileIntent, []deployOp, []RuntimeStep, error) {
	if len(plan.Steps) > deployMaxSteps || len(configs) > len(whitelist) {
		return nil, nil, nil, errors.New("deployment exceeds operation limit")
	}
	files := []fileIntent{}
	ops := []deployOp{}
	runtime := []RuntimeStep{}
	byPath := map[string]bool{}
	add := func(f fileIntent) error {
		if byPath[f.path] || len(files) >= deployMaxRecords {
			return errors.New("duplicate or excessive deployment artifact")
		}
		byPath[f.path] = true
		files = append(files, f)
		ops = append(ops, deployOp{index: len(files) - 1})
		return nil
	}
	cfg := map[string]Config{}
	for _, c := range configs {
		if _, allowed := whitelist[c.Path]; !allowed || !safeJSON(c.Data) || cfg[c.Path].Path != "" {
			return nil, nil, nil, errors.New("invalid or duplicate rendered config")
		}
		cfg[c.Path] = c
	}
	disabled := map[string]bool{}
	activated := map[string]bool{}
	checked := map[string]bool{}
	needsReload := false
	lastActive := ""
	syncRelay, syncXray, syncFirewall, syncTUIC := 0, 0, 0, 0
	for _, s := range plan.Steps {
		if s.Action == protocols.DeployWrite || s.Action == protocols.DeployRemove {
			if s.Unit != "" || s.Interface != "" || s.Port != 0 || s.MTU != 0 || managedUnit(s.Path) == "" {
				return nil, nil, nil, errors.New("invalid managed file step")
			}
			if s.Action == protocols.DeployWrite {
				if s.Artifact == nil || s.Path != s.Artifact.Path || !validDeploymentArtifact(*s.Artifact) {
					return nil, nil, nil, errors.New("invalid or untrusted rendered artifact")
				}
				if err := add(fileIntent{path: s.Path, data: []byte(s.Artifact.Content), mode: s.Artifact.Mode}); err != nil {
					return nil, nil, nil, err
				}
			} else {
				if s.Artifact != nil || !disabled[managedUnit(s.Path)] {
					return nil, nil, nil, errors.New("managed file removal must follow unit disable")
				}
				if err := add(fileIntent{path: s.Path, remove: true}); err != nil {
					return nil, nil, nil, err
				}
			}
			needsReload = true
			lastActive = ""
			continue
		}
		if s.Artifact != nil || s.Path != "" {
			return nil, nil, nil, errors.New("runtime operation contains file payload")
		}
		r := RuntimeStep{Action: s.Action, Unit: s.Unit, Interface: s.Interface, Port: s.Port, MTU: s.MTU}
		switch s.Action {
		case protocols.DeployRelay:
			syncRelay++
			c, ok := cfg[RelayProfiles]
			if !ok {
				return nil, nil, nil, errors.New("relay sync missing rendered config")
			}
			if err := add(fileIntent{path: c.Path, data: append([]byte(nil), c.Data...), mode: 0600}); err != nil {
				return nil, nil, nil, err
			}
			delete(cfg, RelayProfiles)
		case protocols.DeployXray:
			syncXray++
			c, ok := cfg[XrayConfig]
			if !ok {
				return nil, nil, nil, errors.New("xray sync missing rendered config")
			}
			if err := add(fileIntent{path: c.Path, data: append([]byte(nil), c.Data...), mode: 0600}); err != nil {
				return nil, nil, nil, err
			}
			delete(cfg, XrayConfig)
		case protocols.DeployTUIC:
			syncTUIC++
			c, ok := cfg[TUICConfig]
			if !ok {
				return nil, nil, nil, errors.New("TUIC sync missing rendered config")
			}
			if err := add(fileIntent{path: c.Path, data: append([]byte(nil), c.Data...), mode: 0600}); err != nil {
				return nil, nil, nil, err
			}
			delete(cfg, TUICConfig)
		case protocols.DeployFirewall:
			syncFirewall++
			if !firewallArtifact(plan.Firewall.Script) {
				return nil, nil, nil, errors.New("invalid firewall artifact")
			}
			if err := add(fileIntent{path: firewallPath, data: []byte(plan.Firewall.Script.Content), mode: 0750}); err != nil {
				return nil, nil, nil, err
			}
			r.TCP = append([]int(nil), plan.Firewall.TCP...)
			r.UDP = append([]int(nil), plan.Firewall.UDP...)
			r.Routes = append([]protocols.InterfaceRoute(nil), plan.Firewall.Routes...)
		case protocols.DeployReload:
			needsReload = false
		case protocols.DeployDisable:
			disabled[s.Unit] = true
		case protocols.DeployEnable, protocols.DeployStart, protocols.DeployRestart:
			if s.Unit != RelayUnit && needsReload {
				return nil, nil, nil, errors.New("unit activation before daemon reload")
			}
			if s.Unit == RelayUnit && syncRelay == 0 {
				return nil, nil, nil, errors.New("relay restart before config sync")
			}
			if s.Action != protocols.DeployEnable {
				activated[s.Unit] = true
				lastActive = s.Unit
			}
		case protocols.DeployCheckActive:
			if !activated[s.Unit] {
				return nil, nil, nil, errors.New("unit health check before activation")
			}
			checked[s.Unit] = true
			lastActive = s.Unit
		case protocols.DeployCheckPort:
			if !directUnitRE.MatchString(lastActive) || !checked[lastActive] {
				return nil, nil, nil, errors.New("TCP health check before direct unit activation")
			}
		case protocols.DeployCheckAWG, protocols.DeployCheckMTU:
			m := awgUnitRE.FindStringSubmatch(lastActive)
			if len(m) != 2 || !checked[lastActive] {
				return nil, nil, nil, errors.New("AWG check before interface activation")
			}
			iface, _ := protocols.AWGInterface(m[1])
			if iface != s.Interface {
				return nil, nil, nil, errors.New("AWG health check targets different interface")
			}
		}
		if !validRuntime(r) {
			return nil, nil, nil, errors.New("unsafe or unsupported deployment runtime step")
		}
		runtime = append(runtime, r)
		copy := cloneRuntime(r)
		ops = append(ops, deployOp{index: -1, runtime: &copy})
	}
	if needsReload || syncRelay > 1 || syncXray > 1 || syncFirewall > 1 || syncTUIC > 1 || plan.SyncTUIC != (syncTUIC == 1) || plan.SyncRelay != (syncRelay == 1) || plan.SyncXray != (syncXray == 1) || plan.SyncFirewall != (syncFirewall == 1) {
		return nil, nil, nil, errors.New("inconsistent deployment sync/reload steps")
	}
	for u := range activated {
		if u != RelayUnit && !checked[u] {
			return nil, nil, nil, errors.New("activated managed unit is missing health check")
		}
	}
	// A supplied Relay/Xray candidate that the planner marked unchanged is
	// validated but never silently published; prepare will reject changed bytes.
	keys := make([]string, 0, len(cfg))
	for p := range cfg {
		keys = append(keys, p)
	}
	sort.Strings(keys)
	for _, p := range keys {
		c := cfg[p]
		if err := add(fileIntent{path: p, data: append([]byte(nil), c.Data...), mode: 0600}); err != nil {
			return nil, nil, nil, err
		}
	}
	return files, ops, runtime, nil
}
func (d DeploymentEngine) prepare(files []fileIntent, rt []RuntimeStep, plan protocols.DeploymentPlan) (deploymentJournal, []StagedConfig, error) {
	j := deploymentJournal{Format: 2, Phase: "prepared", Runtime: cloneRuntimeList(rt)}
	if err := os.Mkdir(d.dir(), 0700); err != nil {
		return j, nil, err
	}
	if err := checkPrivateTransactionPath(d.dir()); err != nil {
		return j, nil, err
	}
	if err := syncDir(d.base().stateDir()); err != nil {
		return j, nil, err
	}
	staged := []StagedConfig{}
	for i, f := range files {
		p, err := d.path(f.path)
		if err != nil {
			return j, nil, err
		}
		old, m, owner, err := readOwned(p, MaxConfigBytes)
		exists := err == nil
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return j, nil, err
		}
		r := deploymentRecord{Path: f.path, OldExists: exists, OldMode: uint32(m), OldOwner: owner, NewExists: !f.remove}
		if !f.remove {
			nm, no, err := d.Ownership.choose(f.path, m, owner, os.FileMode(f.mode))
			if err != nil {
				return j, nil, err
			}
			r.NewMode = uint32(nm)
			r.NewOwner = no
		}
		if exists {
			r.OldHash = digest(old)
		}
		if !f.remove {
			r.NewHash = digest(f.data)
		}
		r.Changed = exists != r.NewExists || (exists && r.NewExists && (r.OldHash != r.NewHash || r.OldMode != r.NewMode || !equalOwner(r.OldOwner, r.NewOwner)))
		if r.Changed && ((f.path == RelayProfiles && !plan.SyncRelay) || (f.path == XrayConfig && !plan.SyncXray) || (f.path == TUICConfig && !plan.SyncTUIC)) {
			return j, nil, errors.New("rendered core config changed without matching sync step")
		}
		if r.Changed && exists {
			if err = atomicWrite(stagedName(d.dir(), i, "old"), old, 0600); err != nil {
				return j, nil, err
			}
		}
		if !f.remove {
			stage := stagedName(d.dir(), i, "new")
			if err = atomicWrite(stage, f.data, 0600); err != nil {
				return j, nil, err
			}
			staged = append(staged, StagedConfig{Path: f.path, File: stage})
		}
		j.Records = append(j.Records, r)
	}
	return j, staged, nil
}
func (d DeploymentEngine) stageCheck(i int, r deploymentRecord, kind string) ([]byte, error) {
	want := r.NewHash
	if kind == "old" {
		want = r.OldHash
	}
	b, m, err := readStage(stagedName(d.dir(), i, kind), MaxConfigBytes)
	if err != nil || m != 0600 || digest(b) != want {
		return nil, errors.New("deployment stage/snapshot integrity failure")
	}
	return b, nil
}
func (d DeploymentEngine) verify(j deploymentJournal) error {
	for i, r := range j.Records {
		p, err := d.path(r.Path)
		if err != nil {
			return err
		}
		if !matchOwned(p, r.OldExists, r.OldHash, r.OldMode, r.OldOwner) {
			return errors.New("original artifact changed during validation")
		}
		if r.NewExists {
			if _, err = d.stageCheck(i, r, "new"); err != nil {
				return err
			}
		}
		if r.Changed && r.OldExists {
			if _, err = d.stageCheck(i, r, "old"); err != nil {
				return err
			}
		}
	}
	return nil
}
func reportDeploy(j deploymentJournal) Report {
	r := Report{Changed: []string{}, Units: []string{}}
	for _, f := range j.Records {
		if f.Changed {
			r.Changed = append(r.Changed, f.Path)
		}
	}
	u := map[string]bool{}
	for _, s := range j.Runtime {
		if s.Unit != "" {
			u[s.Unit] = true
		}
		if s.Action == protocols.DeployXray {
			u[XrayUnit] = true
		}
		if s.Action == protocols.DeployTUIC {
			u[TUICUnit] = true
		}
		if s.Action == protocols.DeployRelay {
			u[RelayUnit] = true
		}
	}
	for s := range u {
		r.Units = append(r.Units, s)
	}
	sort.Strings(r.Changed)
	sort.Strings(r.Units)
	r.NoOp = len(r.Changed) == 0 && len(j.Runtime) == 0
	return r
}
func (d DeploymentEngine) commit(ctx context.Context, j deploymentJournal, ops []deployOp) error {
	for _, op := range ops {
		if err := ctx.Err(); err != nil {
			return err
		}
		if op.runtime != nil {
			if d.Runner.Execute(ctx, cloneRuntime(*op.runtime)) != nil {
				return fmt.Errorf("deployment runtime step failed: %s", op.runtime.Action)
			}
			continue
		}
		r := j.Records[op.index]
		if !r.Changed {
			continue
		}
		p, err := d.path(r.Path)
		if err != nil {
			return err
		}
		if !matchOwned(p, r.OldExists, r.OldHash, r.OldMode, r.OldOwner) {
			return errors.New("artifact changed before publication")
		}
		if r.NewExists {
			b, err := d.stageCheck(op.index, r, "new")
			if err != nil {
				return err
			}
			if err = atomicWriteOwned(p, b, os.FileMode(r.NewMode), r.NewOwner); err != nil {
				return err
			}
		} else {
			if err = os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err = syncDir(filepath.Dir(p)); err != nil {
				return err
			}
		}
	}
	for _, r := range j.Records {
		p, err := d.path(r.Path)
		if err != nil {
			return err
		}
		if !matchOwned(p, r.NewExists, r.NewHash, r.NewMode, r.NewOwner) {
			return errors.New("published artifact changed during activation")
		}
	}
	return ctx.Err()
}
func (d DeploymentEngine) rollback(j deploymentJournal) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	runtime, m, err := readStage(filepath.Join(d.dir(), "runtime.snapshot"), runtimeMax)
	if err != nil || m != 0600 || digest(runtime) != j.RuntimeHash {
		return errors.New("runtime snapshot invalid; journal preserved")
	}
	// Verify all original data and check external conflicts before writing.
	for i, r := range j.Records {
		if !r.Changed {
			continue
		}
		p, err := d.path(r.Path)
		if err != nil {
			return err
		}
		if !matchOwned(p, r.OldExists, r.OldHash, r.OldMode, r.OldOwner) && !matchOwned(p, r.NewExists, r.NewHash, r.NewMode, r.NewOwner) {
			return errors.New("external artifact edit conflicts with rollback")
		}
		if r.OldExists {
			if _, err = d.stageCheck(i, r, "old"); err != nil {
				return err
			}
		}
	}
	for i, r := range j.Records {
		if !r.Changed {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		p, err := d.path(r.Path)
		if err != nil {
			return err
		}
		if !matchOwned(p, r.OldExists, r.OldHash, r.OldMode, r.OldOwner) && !matchOwned(p, r.NewExists, r.NewHash, r.NewMode, r.NewOwner) {
			return errors.New("external artifact edit conflicts with rollback")
		}
		if matchOwned(p, r.OldExists, r.OldHash, r.OldMode, r.OldOwner) {
			continue
		}
		if r.OldExists {
			b, err := d.stageCheck(i, r, "old")
			if err != nil {
				return err
			}
			if err = atomicWriteOwned(p, b, os.FileMode(r.OldMode), r.OldOwner); err != nil {
				return err
			}
		} else {
			if err = os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if err = syncDir(filepath.Dir(p)); err != nil {
				return err
			}
		}
	}
	if len(j.Runtime) > 0 && d.Runner.Restore(ctx, runtime, cloneRuntimeList(j.Runtime)) != nil {
		return errors.New("deployment runtime restore failed; journal preserved")
	}
	j.Phase = "rolledback"
	if err = d.save(j); err != nil {
		return err
	}
	return d.clear()
}
func (d DeploymentEngine) recoverLocked() error {
	fi, err := os.Lstat(d.dir())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if err = privateTransactionPath(d.dir(), fi); err != nil {
		return err
	}
	raw, m, err := readStage(filepath.Join(d.dir(), "journal.json"), 4<<20)
	if errors.Is(err, os.ErrNotExist) {
		return d.clear()
	}
	if err != nil || m != 0600 {
		return errors.New("invalid private deployment journal")
	}
	var j deploymentJournal
	if json.Unmarshal(raw, &j) != nil {
		return errors.New("invalid deployment journal")
	}
	canon, err := json.Marshal(j)
	if err != nil || !bytes.Equal(canon, raw) || j.Format != 2 || len(j.Records) > deployMaxRecords || len(j.Runtime) > deployMaxSteps || !validHash(j.RuntimeHash) || (j.Phase != "prepared" && j.Phase != "committed" && j.Phase != "rolledback" && j.Phase != "awaiting-coordinator") {
		return errors.New("invalid deployment receipt")
	}
	seen := map[string]bool{}
	for _, r := range j.Records {
		if !isDeployPath(r.Path) || seen[r.Path] || r.OldMode > 0777 || (r.OldExists != validOwner(r.OldOwner)) || (!r.OldExists && r.OldOwner != nil) || (r.NewExists != validOwner(r.NewOwner)) || (!r.NewExists && r.NewOwner != nil) || (r.OldExists && !validHash(r.OldHash)) || (!r.OldExists && (r.OldHash != "" || r.OldMode != 0)) || (r.NewExists && (!validHash(r.NewHash) || !validArtifactMode(r.Path, r.NewMode))) || (!r.NewExists && (r.NewHash != "" || r.NewMode != 0)) {
			return errors.New("invalid deployment journal record")
		}
		if r.OldExists && r.NewExists && (!equalOwner(r.OldOwner, r.NewOwner) || (corePath(r.Path) && r.OldMode != r.NewMode)) {
			return errors.New("inconsistent old/new ownership journal")
		}
		seen[r.Path] = true
	}
	for _, s := range j.Runtime {
		if !validRuntime(s) {
			return errors.New("invalid runtime journal step")
		}
	}
	if j.Coordinator == "" {
		if j.CoordinatorHash != "" || j.Phase == "awaiting-coordinator" {
			return errors.New("invalid deployment coordinator")
		}
		if j.Phase != "prepared" {
			return d.clear()
		}
		return d.rollback(j)
	}
	if !coordinatorID(j.Coordinator) || !validHash(j.CoordinatorHash) {
		return errors.New("invalid deployment coordinator identity")
	}
	if j.Phase == "committed" || j.Phase == "rolledback" {
		return d.clear()
	}
	phase, hash, e := d.securityCoordinator(j.Coordinator)
	if e != nil || hash != j.CoordinatorHash {
		return errors.New("security coordinator receipt unavailable; deployment journal retained")
	}
	if phase == "prepared" {
		return d.rollback(j)
	}
	if phase != "committed" || j.Phase != "awaiting-coordinator" {
		return errors.New("security coordinator phases conflict; deployment journal retained")
	}
	// Outer receipt was committed only after all runtime effects succeeded.
	// Verify that exact inner candidate is still installed before finalizing.
	for _, r := range j.Records {
		p, e := d.path(r.Path)
		if e != nil || !matchOwned(p, r.NewExists, r.NewHash, r.NewMode, r.NewOwner) {
			return errors.New("coordinated artifact changed")
		}
	}
	j.Phase = "committed"
	if e = d.save(j); e != nil {
		return e
	}
	return d.clear()
}
func (d DeploymentEngine) Recover(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	unlock, err := d.lock()
	if err != nil {
		return err
	}
	defer unlock()
	return d.recoverLocked()
}
func (d DeploymentEngine) Apply(ctx context.Context, plan protocols.DeploymentPlan, configs []Config) (Report, error) {
	return d.apply(ctx, plan, configs, "")
}

// ApplyCoordinated retains exact old files and runtime snapshot until the
// existing private security-save coordinator commits. Caller owns the panel
// Data/Users locks and has already persisted the outer prepared receipt.
func (d DeploymentEngine) ApplyCoordinated(ctx context.Context, plan protocols.DeploymentPlan, configs []Config, id string) (Report, error) {
	if !coordinatorID(id) {
		return Report{}, errors.New("invalid security coordinator")
	}
	if e := validateCoordinatedPlan(plan, configs); e != nil {
		return Report{}, e
	}
	return d.apply(ctx, plan, configs, id)
}
func (d DeploymentEngine) apply(ctx context.Context, plan protocols.DeploymentPlan, configs []Config, id string) (Report, error) {
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	unlock, err := d.lock()
	if err != nil {
		return Report{}, err
	}
	defer unlock()
	if err = d.recoverLocked(); err != nil {
		return Report{}, err
	}
	var coordHash string
	if id != "" {
		phase, hash, e := d.securityCoordinator(id)
		if e != nil || phase != "prepared" {
			return Report{}, errors.New("security coordinator not prepared")
		}
		coordHash = hash
	}
	files, ops, rt, err := compile(plan, configs)
	if err != nil {
		return Report{RolledBack: true}, err
	}
	j, staged, err := d.prepare(files, rt, plan)
	if err != nil {
		_ = d.clear()
		return Report{RolledBack: true}, err
	}
	j.Coordinator = id
	j.CoordinatorHash = coordHash
	r := reportDeploy(j)
	fail := func(err error) (Report, error) { _ = d.clear(); r.RolledBack = true; return r, err }
	if d.Runner.Validate(ctx, staged) != nil {
		return fail(errors.New("deployment validation failed"))
	}
	if err = d.verify(j); err != nil {
		return fail(err)
	}
	if err = ctx.Err(); err != nil {
		return fail(err)
	}
	if r.NoOp {
		return r, d.clear()
	}
	var snapshot []byte
	if len(rt) > 0 {
		snapshot, err = d.Runner.Snapshot(ctx, cloneRuntimeList(rt))
		if err != nil || len(snapshot) > runtimeMax {
			return fail(errors.New("deployment runtime snapshot failed"))
		}
	}
	if err = atomicWrite(filepath.Join(d.dir(), "runtime.snapshot"), snapshot, 0600); err != nil {
		return fail(err)
	}
	j.RuntimeHash = digest(snapshot)
	if err = d.verify(j); err != nil {
		return fail(err)
	}
	if err = d.save(j); err != nil {
		return r, err
	}
	if err = d.commit(ctx, j, ops); err != nil {
		if rb := d.rollback(j); rb != nil {
			return r, fmt.Errorf("deployment failed; rollback pending: %w", rb)
		}
		r.RolledBack = true
		return r, err
	}
	if id != "" {
		j.Phase = "awaiting-coordinator"
		if err = d.save(j); err != nil {
			j.Phase = "prepared"
			if d.save(j) != nil {
				return r, errors.New("coordinated deployment receipt uncertain")
			}
			if rb := d.rollback(j); rb != nil {
				return r, errors.New("coordinated deployment rollback pending")
			}
			r.RolledBack = true
			return r, err
		}
		r.AwaitingCoordinator = true
		return r, nil
	}
	j.Phase = "committed"
	if err = d.save(j); err != nil {
		j.Phase = "prepared"
		if d.save(j) != nil {
			return r, errors.New("deployment receipt uncertain; journal preserved")
		}
		if rb := d.rollback(j); rb != nil {
			return r, fmt.Errorf("deployment receipt failed; rollback pending: %w", rb)
		}
		r.RolledBack = true
		return r, err
	}
	r.Committed = true
	return r, d.clear()
}
