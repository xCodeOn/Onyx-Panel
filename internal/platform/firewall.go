package platform

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"sync"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/securitypolicy"
)

// OwnedFirewallAdapter incrementally reconciles rules from the validated
// generated artifact. Existing table/chain/ban-set bootstrap is an explicit
// prerequisite; this adapter NEVER executes the legacy destructive script.
type OwnedFirewallAdapter struct {
	Root          string
	Commands      CommandExecutor
	mu            sync.Mutex
	candidate     []nftRule
	candidateHash string
	pending       *firewallSnapshot
}

var _ Adapter = (*OwnedFirewallAdapter)(nil)

type firewallSnapshot struct {
	Version                       int
	Previous, Desired, Live       []nftRule
	UFW                           ufwSnapshot
	ArtifactBefore, ArtifactAfter string
}

func (f *OwnedFirewallAdapter) command(ctx context.Context, exe string, args ...string) (Result, error) {
	r := Runner{Root: f.Root, Commands: f.Commands}
	v, e := r.call(ctx, exe, args...)
	if e != nil || v.Code != 0 {
		return Result{}, errors.New("firewall command failed")
	}
	return v, nil
}
func (f *OwnedFirewallAdapter) artifact() string {
	return filepath.Join(f.Root, strings.TrimPrefix(firewallArtifactPath, "/"))
}
func (f *OwnedFirewallAdapter) Validate(_ context.Context, configs []host.StagedConfig) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.candidate = nil
	f.pending = nil
	f.candidateHash = ""
	if len(configs) != 1 || configs[0].Path != firewallArtifactPath || safeStaged(f.Root, configs[0].File) != nil {
		return errors.New("invalid staged firewall artifact")
	}
	raw, e := privateFile(configs[0].File, 1<<20)
	if e != nil {
		return e
	}
	f.candidate, e = parseFirewallArtifact(raw)
	if e != nil {
		return e
	}
	f.candidateHash, e = digestFile(configs[0].File)
	return e
}
func (f *OwnedFirewallAdapter) liveNFT(ctx context.Context) ([]nftRule, error) {
	list := []nftRule{}
	for _, p := range [][2]string{{"inet", "onyx_panel"}, {"ip", "onyx_awg"}} {
		v, e := f.command(ctx, NFT, "-a", "-n", "list", "table", p[0], p[1])
		if e != nil {
			return nil, e
		}
		r, e := parseLiveNFT(v.Stdout, p[0], p[1])
		if e != nil {
			return nil, e
		}
		list = append(list, r...)
	}
	return list, nil
}
func ruleIndex(rules []nftRule) map[string][]nftRule {
	out := map[string][]nftRule{}
	for _, r := range rules {
		out[r.key()] = append(out[r.key()], r)
	}
	return out
}
func desiredUFW(s host.RuntimeStep) (securitypolicy.FirewallState, error) {
	routes := []securitypolicy.Route{}
	for _, r := range s.Routes {
		routes = append(routes, securitypolicy.Route{r.Input, r.Output})
	}
	return securitypolicy.DesiredFirewall(s.TCP, s.UDP, routes)
}
func (f *OwnedFirewallAdapter) Snapshot(ctx context.Context, steps []host.RuntimeStep) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(steps) != 1 || steps[0].Action != protocols.DeployFirewall || !validStep(steps[0]) || len(f.candidate) == 0 {
		return nil, errors.New("firewall candidate unavailable")
	}
	raw, e := privateFile(f.artifact(), 1<<20)
	if e != nil {
		return nil, errors.New("existing firewall ownership artifact required")
	}
	old, e := parseFirewallArtifact(raw)
	if e != nil {
		return nil, e
	}
	before, e := digestFile(f.artifact())
	if e != nil {
		return nil, e
	}
	live, e := f.liveNFT(ctx)
	if e != nil {
		return nil, e
	}
	l := ruleIndex(live)
	for _, r := range append(append([]nftRule{}, old...), f.candidate...) {
		if len(l[r.key()]) > 1 {
			return nil, errors.New("ambiguous nft ownership")
		}
	}
	desired, e := desiredUFW(steps[0])
	if e != nil {
		return nil, e
	}
	ufw, e := f.ufwCapture(ctx, desired)
	if e != nil {
		return nil, e
	}
	snap := firewallSnapshot{1, old, append([]nftRule(nil), f.candidate...), live, ufw, before, f.candidateHash}
	f.pending = &snap
	b, e := json.Marshal(snap)
	if e != nil || len(b) > 1<<20 {
		return nil, errors.New("firewall snapshot too large")
	}
	return b, nil
}
func baseBan(r nftRule) bool {
	return r.Expr == "ip saddr @ban4 counter drop" || r.Expr == "ip6 saddr @ban6 counter drop"
}
func (f *OwnedFirewallAdapter) ensureNFT(ctx context.Context, s firewallSnapshot) error {
	before, need, was := ruleIndex(s.Previous), ruleIndex(s.Desired), ruleIndex(s.Live)
	current, e := f.liveNFT(ctx)
	if e != nil {
		return e
	}
	now := ruleIndex(current)
	// Reject affected-rule concurrent edits. Counters naturally change and are
	// deliberately ignored, but handle identity and multiplicity must agree.
	for k := range before {
		if len(now[k]) != len(was[k]) || len(now[k]) > 1 || len(now[k]) == 1 && now[k][0].Handle != was[k][0].Handle {
			return errors.New("managed nft rule changed during preparation")
		}
	}
	for k := range need {
		if len(now[k]) != len(was[k]) || len(now[k]) > 1 || len(now[k]) == 1 && now[k][0].Handle != was[k][0].Handle {
			return errors.New("nft rule changed during preparation")
		}
	}
	// Add before delete. Existing rule matches retain handles, counters and
	// comments; unrelated rules are never touched. Ban rules are immutable.
	for _, r := range s.Desired {
		if len(now[r.key()]) == 0 {
			if baseBan(r) {
				return errors.New("ban rules unavailable")
			}
			if _, e = f.command(ctx, NFT, nftAddArgs(r, false)...); e != nil {
				return e
			}
		}
	}
	for _, r := range s.Previous {
		if len(need[r.key()]) == 0 && len(now[r.key()]) == 1 && !baseBan(r) {
			live := now[r.key()][0]
			if _, e = f.command(ctx, NFT, nftDeleteArgs(live)...); e != nil {
				return e
			}
		}
	}
	after, e := f.liveNFT(ctx)
	if e != nil {
		return e
	}
	idx := ruleIndex(after)
	for _, r := range s.Desired {
		if len(idx[r.key()]) != 1 {
			return errors.New("nft rule not verified")
		}
		if len(was[r.key()]) == 1 && idx[r.key()][0].Handle != was[r.key()][0].Handle {
			return errors.New("existing nft rule handle changed")
		}
	}
	for _, r := range s.Previous {
		if len(need[r.key()]) == 0 && len(was[r.key()]) == 1 && len(idx[r.key()]) != 0 {
			return errors.New("obsolete nft rule remains")
		}
	}
	return nil
}
func (f *OwnedFirewallAdapter) Apply(ctx context.Context, step host.RuntimeStep) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if step.Action != protocols.DeployFirewall || f.pending == nil || !validStep(step) {
		return errors.New("firewall snapshot absent")
	}
	h, e := digestFile(f.artifact())
	if e != nil || h != f.pending.ArtifactAfter {
		return errors.New("published firewall artifact mismatch")
	}
	want, e := desiredUFW(step)
	if e != nil {
		return e
	}
	a, _ := json.Marshal(want)
	b, _ := json.Marshal(f.pending.UFW.Desired)
	if string(a) != string(b) {
		return errors.New("firewall step mismatch")
	}
	if e = f.ensureNFT(ctx, *f.pending); e != nil {
		return e
	}
	if e = f.ufwApply(ctx, f.pending.UFW); e != nil {
		return e
	}
	f.pending = nil
	return nil
}
func (f *OwnedFirewallAdapter) restoreNFT(ctx context.Context, s firewallSnapshot) error {
	previous, desired, was := ruleIndex(s.Previous), ruleIndex(s.Desired), ruleIndex(s.Live)
	live, e := f.liveNFT(ctx)
	if e != nil {
		return e
	}
	now := ruleIndex(live)
	for _, r := range s.Desired {
		// Never delete a rule that was present before the transaction. Only our
		// marked, newly added rule qualifies for compensation.
		if len(was[r.key()]) != 0 || len(now[r.key()]) == 0 {
			continue
		}
		if len(now[r.key()]) != 1 || !now[r.key()][0].Tagged || baseBan(r) {
			return errors.New("nft rollback ownership ambiguous")
		}
		if _, e = f.command(ctx, NFT, nftDeleteArgs(now[r.key()][0])...); e != nil {
			return e
		}
	}
	for _, r := range s.Previous {
		old := was[r.key()]
		if len(old) != 1 || len(desired[r.key()]) != 0 || len(now[r.key()]) != 0 {
			continue
		}
		if baseBan(r) {
			return errors.New("ban rule missing")
		}
		if _, e = f.command(ctx, NFT, nftAddArgs(old[0], true)...); e != nil {
			return e
		}
	}
	// Reinspect previous owned rules and unchanged handles, preserve live
	// ban sets; never remove a third-party state to make the snapshot match.
	after, e := f.liveNFT(ctx)
	if e != nil {
		return e
	}
	idx := ruleIndex(after)
	for k := range previous {
		if len(was[k]) == 1 && len(idx[k]) != 1 {
			return errors.New("nft rollback verification failed")
		}
	}
	for k := range desired {
		if len(was[k]) == 0 && len(idx[k]) != 0 {
			return errors.New("nft rollback verification failed")
		}
	}
	for k, old := range was {
		if len(old) == 1 && len(desired[k]) != 0 && len(idx[k]) == 1 && idx[k][0].Handle != old[0].Handle {
			return errors.New("nft unchanged handle changed")
		}
	}
	return nil
}
func (f *OwnedFirewallAdapter) Restore(ctx context.Context, raw []byte, steps []host.RuntimeStep) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(steps) != 1 || steps[0].Action != protocols.DeployFirewall || !validStep(steps[0]) || len(raw) > 1<<20 {
		return errors.New("invalid firewall rollback steps")
	}
	var s firewallSnapshot
	if json.Unmarshal(raw, &s) != nil || s.Version != 1 || len(s.ArtifactBefore) != 64 || len(s.ArtifactAfter) != 64 {
		return errors.New("invalid firewall snapshot")
	}
	for _, list := range [][]nftRule{s.Previous, s.Desired, s.Live} {
		for _, r := range list {
			if !validRule(r) {
				return errors.New("invalid firewall snapshot rule")
			}
		}
	}
	want, e := desiredUFW(steps[0])
	if e != nil {
		return e
	}
	a, _ := json.Marshal(want)
	b, _ := json.Marshal(s.UFW.Desired)
	if string(a) != string(b) {
		return errors.New("firewall rollback mismatch")
	}
	h, e := digestFile(f.artifact())
	if e != nil || h != s.ArtifactBefore {
		return errors.New("old firewall artifact not restored")
	}
	// Attempt both independently so a UFW failure cannot prevent nft recovery.
	ue := f.ufwRestore(ctx, s.UFW)
	ne := f.restoreNFT(ctx, s)
	if ue != nil || ne != nil {
		return errors.New("firewall rollback pending")
	}
	f.pending = nil
	return nil
}
