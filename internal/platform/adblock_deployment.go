package platform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/securitypolicy"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const adblockFragmentPath = "/etc/unbound/unbound.conf.d/onyx-adblock.conf"
const adblockMarkerPath = "/etc/onyx-panel/adblock.enabled"
const unboundMarkerPath = "/etc/onyx-panel/unbound.enabled"
const adblockCachePath = "/var/lib/onyx-panel/adblock-list.txt"

type AdblockResolver interface {
	Active(context.Context) (bool, error)
	Healthy(context.Context) error
	ValidateCandidate(context.Context, []byte) error
	Reload(context.Context) error
	VerifyBlocked(context.Context, []byte) error
}
type AdblockDeploymentAdapter struct {
	Root        string
	Permit      *migrate.RuntimePermit
	Resolver    AdblockResolver
	mu          sync.Mutex
	staged      []string
	stagedValid bool
	prepared    *adblockDeploymentSnapshot
}
type adblockDeploymentSnapshot struct {
	Enabled, Active            bool
	PolicySHA, OldSHA, NextSHA string
	OldGateways, NextGateways  []string
	Mode, UID, GID             uint32
}
type adblockPolicy struct {
	enabled bool
	list    securitypolicy.BlockList
	state   securitypolicy.AdblockState
	digest  string
}

var _ Adapter = (*AdblockDeploymentAdapter)(nil)

func (a *AdblockDeploymentAdapter) path(rel string) string {
	return filepath.Join(a.Root, strings.TrimPrefix(rel, "/"))
}
func (a *AdblockDeploymentAdapter) guard() error {
	if a.Resolver == nil {
		return errors.New("Unbound deployment runtime unavailable")
	}
	if a.Root == "/" {
		if _, ok := a.Permit.ReceiptIdentity(); !ok || !migrate.ProductionAllowed() || os.Geteuid() != 0 {
			return errors.New("Unbound deployment permit unavailable")
		}
		return nil
	}
	if a.Permit != nil || !cleanRoot(a.Root) {
		return errors.New("Unbound fixture root invalid")
	}
	tmp, e := filepath.EvalSymlinks(os.TempDir())
	if e != nil {
		return e
	}
	rel, e := filepath.Rel(tmp, a.Root)
	if e != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return errors.New("Unbound fixture root outside temporary directory")
	}
	real, e := filepath.EvalSymlinks(a.Root)
	if e != nil || real != a.Root {
		return errors.New("unsafe Unbound fixture root")
	}
	st, e := os.Lstat(a.Root)
	if e != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return errors.New("Unbound fixture root not private")
	}
	return nil
}
func (a *AdblockDeploymentAdapter) secureParent(path string) error {
	if e := a.guard(); e != nil {
		return e
	}
	for p := filepath.Dir(path); p != a.Root; p = filepath.Dir(p) {
		if p == "/" || p == "." {
			return errors.New("adblock file outside root")
		}
		st, e := os.Lstat(p)
		if e != nil {
			return e
		}
		if !st.IsDir() || st.Mode().Perm()&0022 != 0 {
			return errors.New("adblock directory unsafe")
		}
		if x, ok := st.Sys().(*syscall.Stat_t); !ok || x.Uid != uint32(os.Geteuid()) {
			return errors.New("adblock directory owner rejected")
		}
	}
	return nil
}
func (a *AdblockDeploymentAdapter) readPath(path string, cap int64, private bool) ([]byte, os.FileInfo, error) {
	if e := a.secureParent(path); e != nil {
		return nil, nil, e
	}
	fd, e := syscall.Open(path, syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_RDONLY, 0)
	if e != nil {
		return nil, nil, e
	}
	f := os.NewFile(uintptr(fd), "adblock file")
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > cap || st.Mode().Perm()&0022 != 0 || private && st.Mode().Perm()&0077 != 0 {
		return nil, nil, errors.New("adblock file unsafe")
	}
	if x, ok := st.Sys().(*syscall.Stat_t); !ok || x.Uid != uint32(os.Geteuid()) || x.Nlink != 1 {
		return nil, nil, errors.New("adblock file ownership rejected")
	}
	b, e := io.ReadAll(io.LimitReader(f, cap+1))
	if e != nil || int64(len(b)) > cap {
		return nil, nil, errors.New("adblock file read failed")
	}
	return b, st, nil
}
func adblockDigest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func adblockHex(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && strings.ToLower(s) == s
}
func (a *AdblockDeploymentAdapter) policy() (adblockPolicy, error) {
	var p adblockPolicy
	_, _, e := a.readPath(a.path(adblockMarkerPath), 4096, false)
	if os.IsNotExist(e) {
		return p, nil
	}
	if e != nil {
		return p, e
	}
	p.enabled = true
	if _, _, e = a.readPath(a.path(unboundMarkerPath), 4096, false); e != nil {
		return p, errors.New("adblock requires active Unbound marker")
	}
	cache, _, e := a.readPath(a.path(adblockCachePath), MaxOISDBytes, false)
	if e != nil {
		return p, e
	}
	p.list, e = securitypolicy.ParseList(bytes.NewReader(cache))
	if e != nil || len(p.list.Deny) == 0 {
		return p, errors.New("trusted blocklist invalid")
	}
	raw, _, e := a.readPath(a.path(host.PanelData), host.MaxConfigBytes, true)
	if e != nil {
		return p, e
	}
	var d store.Document
	if json.Unmarshal(raw, &d) != nil {
		return p, errors.New("adblock state invalid")
	}
	x := store.Object(d["adblock"])
	if x != nil {
		b, e := json.Marshal(x)
		if e != nil || json.Unmarshal(b, &p.state) != nil {
			return p, errors.New("adblock custom rules invalid")
		}
	}
	p.state = securitypolicy.NormalizeAdblock(p.state)
	p.state.Enabled = true
	// Only fields actually controlling render participate; unrelated metadata
	// or notification state may change without changing the policy.
	source, _ := json.Marshal(struct {
		Cache       string
		Allow, Deny []string
	}{adblockDigest(cache), p.state.Allow, p.state.Deny})
	p.digest = adblockDigest(source)
	return p, nil
}
func adblockGateways(raw []byte) ([]string, error) {
	var d store.Document
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&d) != nil || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("adblock registry invalid")
	}
	users, ok := d["users"].([]any)
	if !ok || len(users) > 4096 {
		return nil, errors.New("adblock registry users invalid")
	}
	list := []securitypolicy.GatewayUser{}
	for _, v := range users {
		u := store.Object(v)
		if u == nil {
			return nil, errors.New("invalid adblock registry profile")
		}
		protocol := store.String(u["protocol"])
		if protocol != "awg20" && protocol != "awg31" {
			continue
		}
		enabled := true
		if x, exists := u["enabled"]; exists {
			enabled = store.Boolean(x)
		}
		if !enabled {
			continue
		}
		ip, _, _ := strings.Cut(store.String(u["server_address"]), "/")
		addr, e := netip.ParseAddr(ip)
		if e != nil || !addr.IsPrivate() || addr.Zone() != "" || addr.IsUnspecified() {
			return nil, errors.New("invalid active AWG gateway")
		}
		list = append(list, securitypolicy.GatewayUser{Protocol: protocol, ServerAddress: addr.String(), Enabled: &enabled})
	}
	return securitypolicy.GatewayIPs(list), nil
}
func (a *AdblockDeploymentAdapter) currentGateways() ([]string, error) {
	b, _, e := a.readPath(a.path(host.Users), host.MaxConfigBytes, true)
	if e != nil {
		return nil, e
	}
	return adblockGateways(b)
}
func renderAdblock(p adblockPolicy, g []string) ([]byte, error) {
	text, _, e := securitypolicy.MergeAdblock(p.list, p.state, g)
	if e != nil {
		return nil, e
	}
	b := []byte(text)
	if _, e = ValidateAdblockFragment(b); e != nil {
		return nil, e
	}
	return b, nil
}
func onlyAdblockSteps(s []host.RuntimeStep) bool {
	return len(s) == 1 && s[0].Action == protocols.DeployAdblock && validStep(s[0])
}
func (a *AdblockDeploymentAdapter) Validate(ctx context.Context, configs []host.StagedConfig) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.staged = nil
	a.stagedValid = false
	a.prepared = nil
	if e := a.guard(); e != nil {
		return e
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	for _, f := range configs {
		if f.Path != host.Users {
			continue
		}
		if a.stagedValid {
			return errors.New("duplicate staged adblock registry")
		}
		if e := safeStaged(a.Root, f.File); e != nil {
			return e
		}
		b, _, e := a.readPath(f.File, host.MaxConfigBytes, true)
		if e != nil {
			return e
		}
		g, e := adblockGateways(b)
		if e != nil {
			return e
		}
		a.staged = g
		a.stagedValid = true
	}
	return nil
}
func (a *AdblockDeploymentAdapter) Snapshot(ctx context.Context, steps []host.RuntimeStep) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.prepared = nil
	if !onlyAdblockSteps(steps) || !a.stagedValid {
		return nil, errors.New("adblock deployment not prepared")
	}
	p, e := a.policy()
	if e != nil {
		return nil, e
	}
	s := adblockDeploymentSnapshot{Enabled: p.enabled}
	if p.enabled {
		s.Active, e = a.Resolver.Active(ctx)
		if e != nil || !s.Active {
			return nil, errors.New("configured resolver is not active")
		}
		if e = a.Resolver.Healthy(ctx); e != nil {
			return nil, e
		}
		s.OldGateways, e = a.currentGateways()
		if e != nil {
			return nil, e
		}
		s.NextGateways = append([]string{}, a.staged...)
		s.PolicySHA = p.digest
		old, e := renderAdblock(p, s.OldGateways)
		if e != nil {
			return nil, e
		}
		next, e := renderAdblock(p, s.NextGateways)
		if e != nil {
			return nil, e
		}
		raw, st, e := a.readPath(a.path(adblockFragmentPath), 16<<20, false)
		if e != nil || !bytes.Equal(raw, old) {
			return nil, errors.New("owned adblock fragment drift; reconcile before AWG update")
		}
		if e = a.Resolver.VerifyBlocked(ctx, old); e != nil {
			return nil, e
		}
		if e = a.Resolver.ValidateCandidate(ctx, next); e != nil {
			return nil, e
		}
		owner := st.Sys().(*syscall.Stat_t)
		s.Mode = uint32(st.Mode().Perm())
		s.UID = owner.Uid
		s.GID = owner.Gid
		s.OldSHA = adblockDigest(old)
		s.NextSHA = adblockDigest(next)
	}
	a.prepared = &s
	return json.Marshal(s)
}
func (a *AdblockDeploymentAdapter) write(raw []byte, s adblockDeploymentSnapshot) error {
	path := a.path(adblockFragmentPath)
	if e := a.secureParent(path); e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".onyx-adblock-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if e = f.Chown(int(s.UID), int(s.GID)); e != nil {
		return e
	}
	if e = f.Chmod(os.FileMode(s.Mode)); e != nil {
		return e
	}
	if _, e = f.Write(raw); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func (a *AdblockDeploymentAdapter) verifyFile(s adblockDeploymentSnapshot) (string, error) {
	b, st, e := a.readPath(a.path(adblockFragmentPath), 16<<20, false)
	if e != nil {
		return "", e
	}
	owner := st.Sys().(*syscall.Stat_t)
	if uint32(st.Mode().Perm()) != s.Mode || owner.Uid != s.UID || owner.Gid != s.GID {
		return "", errors.New("adblock fragment ownership changed")
	}
	return adblockDigest(b), nil
}
func (a *AdblockDeploymentAdapter) Apply(ctx context.Context, step host.RuntimeStep) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !onlyAdblockSteps([]host.RuntimeStep{step}) || a.prepared == nil {
		return errors.New("adblock deployment snapshot missing")
	}
	s := *a.prepared
	p, e := a.policy()
	if e != nil || p.enabled != s.Enabled {
		return errors.New("adblock policy changed during deployment")
	}
	if !s.Enabled {
		return nil
	}
	if p.digest != s.PolicySHA {
		return errors.New("adblock policy changed during deployment")
	}
	h, e := a.verifyFile(s)
	if e != nil || h != s.OldSHA {
		return errors.New("adblock original fragment changed")
	}
	candidate, e := renderAdblock(p, s.NextGateways)
	if e != nil || adblockDigest(candidate) != s.NextSHA {
		return errors.New("adblock candidate differs from snapshot")
	}
	if s.OldSHA != s.NextSHA {
		if e = a.write(candidate, s); e != nil {
			return e
		}
		if e = a.Resolver.Reload(ctx); e != nil {
			return e
		}
	} else if e = a.Resolver.Healthy(ctx); e != nil {
		return e
	}
	if e = a.Resolver.VerifyBlocked(ctx, candidate); e != nil {
		return e
	}
	h, e = a.verifyFile(s)
	if e != nil || h != s.NextSHA {
		return errors.New("adblock deployed fragment unverified")
	}
	return nil
}
func (a *AdblockDeploymentAdapter) Restore(ctx context.Context, raw []byte, steps []host.RuntimeStep) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.prepared = nil
	a.stagedValid = false
	if !onlyAdblockSteps(steps) || len(raw) > 1<<20 {
		return errors.New("adblock rollback invalid")
	}
	var s adblockDeploymentSnapshot
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&s) != nil || d.Decode(new(any)) != io.EOF {
		return errors.New("adblock rollback snapshot invalid")
	}
	p, e := a.policy()
	if e != nil || p.enabled != s.Enabled {
		return errors.New("adblock rollback policy changed")
	}
	if !s.Enabled {
		return nil
	}
	if !s.Active || !adblockHex(s.PolicySHA) || !adblockHex(s.OldSHA) || !adblockHex(s.NextSHA) || p.digest != s.PolicySHA || s.UID != uint32(os.Geteuid()) || s.Mode > 0777 || s.Mode&0022 != 0 {
		return errors.New("adblock rollback snapshot invalid")
	}
	old, e := renderAdblock(p, s.OldGateways)
	if e != nil || adblockDigest(old) != s.OldSHA {
		return errors.New("adblock rollback rendering differs")
	}
	// Deployment engine has restored the old registry before invoking Restore.
	gateways, e := a.currentGateways()
	if e != nil || strings.Join(gateways, "\n") != strings.Join(s.OldGateways, "\n") {
		return errors.New("adblock rollback registry mismatch")
	}
	h, e := a.verifyFile(s)
	if e != nil || h != s.OldSHA && h != s.NextSHA {
		return errors.New("adblock rollback conflict")
	}
	if h != s.OldSHA {
		if e = a.Resolver.ValidateCandidate(ctx, old); e != nil {
			return e
		}
		if e = a.write(old, s); e != nil {
			return e
		}
	}
	if e = a.Resolver.Reload(ctx); e != nil {
		return e
	}
	if e = a.Resolver.VerifyBlocked(ctx, old); e != nil {
		return e
	}
	h, e = a.verifyFile(s)
	if e != nil || h != s.OldSHA {
		return errors.New("adblock rollback unverified")
	}
	return nil
}

// NewQualifiedAdblockDeployment constructs the typed host resolver only after
// the production permit gate, with no arbitrary request-selected paths.
func NewQualifiedAdblockDeployment(permit *migrate.RuntimePermit, tempDir string) (*AdblockDeploymentAdapter, error) {
	if _, ok := permit.ReceiptIdentity(); !ok || !migrate.ProductionAllowed() {
		return nil, errors.New("Unbound deployment qualification unavailable")
	}
	resolver, e := NewQualifiedUnbound(tempDir, true, permit)
	if e != nil {
		return nil, e
	}
	return &AdblockDeploymentAdapter{Root: "/", Permit: permit, Resolver: resolver}, nil
}
