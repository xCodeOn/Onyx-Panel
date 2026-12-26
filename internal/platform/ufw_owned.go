package platform

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"github.com/xCodeOn/Onyx-Panel/next/internal/securitypolicy"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

var ufwRuleRE = regexp.MustCompile(`^ufw allow (?:in )?([0-9]{1,5}/(?:tcp|udp))(?: comment ['"]([^'"]*)['"])?$`)
var ufwRouteRE = regexp.MustCompile(`^ufw route allow in on ([A-Za-z0-9_.-]{1,15}) out on ([A-Za-z0-9_.-]{1,15})(?: comment ['"]([^'"]*)['"])?$`)
var ufwSpecRE = regexp.MustCompile(`^[0-9]{1,5}/(?:tcp|udp)$`)
var ufwIfaceRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)

func validUFWSpec(s string) bool {
	if !ufwSpecRE.MatchString(s) {
		return false
	}
	n, e := strconv.Atoi(strings.Split(s, "/")[0])
	return e == nil && n > 0 && n <= 65535
}
func allowedUFW(a []string) bool {
	if equal(a, []string{"show", "added"}) {
		return true
	}
	if len(a) == 4 && a[0] == "allow" && validUFWSpec(a[1]) && a[2] == "comment" && a[3] == "Onyx Panel" {
		return true
	}
	if len(a) == 4 && equal(a[:3], []string{"--force", "delete", "allow"}) && validUFWSpec(a[3]) {
		return true
	}
	if len(a) == 10 && equal(a[:4], []string{"route", "allow", "in", "on"}) && ufwIfaceRE.MatchString(a[4]) && equal(a[5:7], []string{"out", "on"}) && ufwIfaceRE.MatchString(a[7]) && a[4] != a[7] && a[8] == "comment" && a[9] == "Onyx Panel AWG" {
		return true
	}
	if len(a) == 10 && equal(a[:6], []string{"--force", "route", "delete", "allow", "in", "on"}) && ufwIfaceRE.MatchString(a[6]) && equal(a[7:9], []string{"out", "on"}) && ufwIfaceRE.MatchString(a[9]) && a[6] != a[9] {
		return true
	}
	return false
}

type ufwInventory struct{ Existing, Verified securitypolicy.FirewallState }

func parseUFW(text string) ufwInventory {
	out := ufwInventory{}
	rc := map[string]int{}
	owned := map[string]bool{}
	routes := map[securitypolicy.Route]int{}
	ownedRoutes := map[securitypolicy.Route]bool{}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if m := ufwRuleRE.FindStringSubmatch(line); len(m) > 0 && validUFWSpec(m[1]) {
			rc[m[1]]++
			owned[m[1]] = m[2] == "Onyx Panel"
			continue
		}
		if m := ufwRouteRE.FindStringSubmatch(line); len(m) > 0 && m[1] != m[2] {
			r := securitypolicy.Route{m[1], m[2]}
			routes[r]++
			ownedRoutes[r] = m[3] == "Onyx Panel AWG"
		}
	}
	for r, n := range rc {
		out.Existing.Rules = append(out.Existing.Rules, r)
		if n == 1 && owned[r] {
			out.Verified.Rules = append(out.Verified.Rules, r)
		}
	}
	for r, n := range routes {
		out.Existing.Routes = append(out.Existing.Routes, r)
		if n == 1 && ownedRoutes[r] {
			out.Verified.Routes = append(out.Verified.Routes, r)
		}
	}
	out.Existing, _ = securitypolicy.NormalizeFirewall(out.Existing)
	out.Verified, _ = securitypolicy.NormalizeFirewall(out.Verified)
	return out
}

type ufwSnapshot struct {
	Enabled            bool
	Previous, Desired  securitypolicy.FirewallState
	Existing, Verified securitypolicy.FirewallState
	PreviousExists     bool
	PreviousBytes      []byte
}

func (f *OwnedFirewallAdapter) ufwStateFile() string {
	return filepath.Join(f.Root, "etc/onyx-panel/ufw-owned.json")
}
func readFirewallConfig(path string, max int) ([]byte, error) {
	real, e := filepath.EvalSymlinks(path)
	if e != nil || real != path {
		return nil, errors.New("invalid firewall config path")
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() || i.Mode().Perm()&0022 != 0 || i.Size() > int64(max) {
		return nil, errors.New("unsafe firewall config")
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if e != nil || len(b) > max {
		return nil, errors.New("invalid firewall config")
	}
	return b, nil
}
func (f *OwnedFirewallAdapter) ufwEnabled() (bool, error) {
	p := filepath.Join(f.Root, "etc/ufw/ufw.conf")
	b, e := readFirewallConfig(p, 64<<10)
	if e != nil {
		if _, stat := os.Lstat(p); os.IsNotExist(stat) {
			return false, nil
		}
		return false, e
	}
	return securitypolicy.UFWEnabled(true, string(b)), nil
}
func (f *OwnedFirewallAdapter) ufwInventory(ctx context.Context) (ufwInventory, error) {
	v, e := f.command(ctx, UFW, "show", "added")
	if e != nil {
		return ufwInventory{}, e
	}
	return parseUFW(v.Stdout), nil
}
func (f *OwnedFirewallAdapter) ufwCapture(ctx context.Context, desired securitypolicy.FirewallState) (ufwSnapshot, error) {
	var s ufwSnapshot
	var e error
	s.Enabled, e = f.ufwEnabled()
	if e != nil {
		return s, e
	}
	s.Desired = desired
	p := f.ufwStateFile()
	s.PreviousBytes, e = privateFile(p, 1<<20)
	if e == nil {
		s.PreviousExists = true
		s.Previous, e = securitypolicy.DecodeFirewall(s.PreviousBytes)
		if e != nil {
			return s, e
		}
	} else if _, stat := os.Lstat(p); !os.IsNotExist(stat) {
		return s, e
	}
	// Old ownership records can be imported, but deletion still requires exact
	// live Onyx comment and unambiguous rule, never the record alone.
	if !s.PreviousExists {
		files := []string{"mtproto-ufw-owned", "hysteria-ufw-owned", "awg-ufw-owned", "awg-route-ufw-owned"}
		text := []string{"", "", "", ""}
		for i, name := range files {
			p := filepath.Join(f.Root, "etc/onyx-panel", name)
			b, e := readFirewallConfig(p, 1<<20)
			if e == nil {
				text[i] = string(b)
			} else if _, stat := os.Lstat(p); !os.IsNotExist(stat) {
				return s, e
			}
		}
		s.Previous, e = securitypolicy.ImportLegacyFirewall(text[0], text[1], text[2], text[3])
		if e != nil {
			return s, e
		}
	}
	if s.Enabled {
		inv, e := f.ufwInventory(ctx)
		if e != nil {
			return s, e
		}
		s.Existing = inv.Existing
		s.Verified = inv.Verified
	}
	return s, nil
}
func hasRule(s securitypolicy.FirewallState, r string) bool {
	for _, v := range s.Rules {
		if v == r {
			return true
		}
	}
	return false
}
func hasRoute(s securitypolicy.FirewallState, r securitypolicy.Route) bool {
	for _, v := range s.Routes {
		if v == r {
			return true
		}
	}
	return false
}
func (f *OwnedFirewallAdapter) ufwRule(ctx context.Context, rule string, add bool) error {
	var args []string
	if add {
		args = []string{"allow", rule, "comment", "Onyx Panel"}
	} else {
		args = []string{"--force", "delete", "allow", rule}
	}
	_, e := f.command(ctx, UFW, args...)
	return e
}
func (f *OwnedFirewallAdapter) ufwRoute(ctx context.Context, r securitypolicy.Route, add bool) error {
	var args []string
	if add {
		args = []string{"route", "allow", "in", "on", r[0], "out", "on", r[1], "comment", "Onyx Panel AWG"}
	} else {
		args = []string{"--force", "route", "delete", "allow", "in", "on", r[0], "out", "on", r[1]}
	}
	_, e := f.command(ctx, UFW, args...)
	return e
}
func (f *OwnedFirewallAdapter) ufwApply(ctx context.Context, s ufwSnapshot) error {
	enabled, e := f.ufwEnabled()
	if e != nil || enabled != s.Enabled {
		return errors.New("UFW state changed")
	}
	inv := ufwInventory{}
	if enabled {
		inv, e = f.ufwInventory(ctx)
		if e != nil {
			return e
		}
	}
	if enabled {
		before, _ := json.Marshal(ufwInventory{s.Existing, s.Verified})
		after, _ := json.Marshal(inv)
		if string(before) != string(after) {
			return errors.New("UFW changed during preparation")
		}
	}
	plan, e := securitypolicy.PlanFirewall(enabled, s.Previous, s.Desired, inv.Existing, inv.Verified)
	if e != nil {
		return e
	}
	// Do additions before removal to avoid interrupting existing traffic.
	for _, rule := range plan.AddRules {
		if e = f.ufwRule(ctx, rule, true); e != nil {
			return e
		}
	}
	for _, route := range plan.AddRoutes {
		if e = f.ufwRoute(ctx, route, true); e != nil {
			return e
		}
	}
	for _, rule := range plan.RemoveRules {
		fresh, e := f.ufwInventory(ctx)
		if e != nil || !hasRule(fresh.Verified, rule) {
			return errors.New("UFW ownership changed")
		}
		if e = f.ufwRule(ctx, rule, false); e != nil {
			return e
		}
	}
	for _, route := range plan.RemoveRoutes {
		fresh, e := f.ufwInventory(ctx)
		if e != nil || !hasRoute(fresh.Verified, route) {
			return errors.New("UFW route ownership changed")
		}
		if e = f.ufwRoute(ctx, route, false); e != nil {
			return e
		}
	}
	if enabled {
		fresh, e := f.ufwInventory(ctx)
		if e != nil {
			return e
		}
		for _, rule := range s.Desired.Rules {
			if !hasRule(fresh.Existing, rule) {
				return errors.New("UFW rule not applied")
			}
		}
		for _, route := range s.Desired.Routes {
			if !hasRoute(fresh.Existing, route) {
				return errors.New("UFW route not applied")
			}
		}
		for _, rule := range plan.Next.Rules {
			if !hasRule(fresh.Verified, rule) {
				return errors.New("UFW ownership not verified")
			}
		}
		for _, route := range plan.Next.Routes {
			if !hasRoute(fresh.Verified, route) {
				return errors.New("UFW ownership not verified")
			}
		}
	}
	return store.AtomicJSON(f.ufwStateFile(), plan.Next)
}
func (f *OwnedFirewallAdapter) ufwRestore(ctx context.Context, s ufwSnapshot) error {
	enabled, e := f.ufwEnabled()
	if e != nil || enabled != s.Enabled {
		return errors.New("UFW rollback state changed")
	}
	if enabled {
		inv, e := f.ufwInventory(ctx)
		if e != nil {
			return e
		}
		// Remove only a newly added, verified Onyx rule that was absent before.
		for _, rule := range s.Desired.Rules {
			if !hasRule(s.Existing, rule) && hasRule(inv.Verified, rule) {
				if e = f.ufwRule(ctx, rule, false); e != nil {
					return e
				}
			}
		}
		for _, route := range s.Desired.Routes {
			if !hasRoute(s.Existing, route) && hasRoute(inv.Verified, route) {
				if e = f.ufwRoute(ctx, route, false); e != nil {
					return e
				}
			}
		}
		for _, rule := range s.Previous.Rules {
			if hasRule(s.Verified, rule) && !hasRule(inv.Existing, rule) {
				if e = f.ufwRule(ctx, rule, true); e != nil {
					return e
				}
			}
		}
		for _, route := range s.Previous.Routes {
			if hasRoute(s.Verified, route) && !hasRoute(inv.Existing, route) {
				if e = f.ufwRoute(ctx, route, true); e != nil {
					return e
				}
			}
		}
		fresh, e := f.ufwInventory(ctx)
		if e != nil {
			return e
		}
		for _, rule := range s.Previous.Rules {
			if hasRule(s.Verified, rule) && !hasRule(fresh.Verified, rule) {
				return errors.New("UFW rollback verification failed")
			}
		}
		for _, route := range s.Previous.Routes {
			if hasRoute(s.Verified, route) && !hasRoute(fresh.Verified, route) {
				return errors.New("UFW rollback verification failed")
			}
		}
	}
	// Restore ownership semantics exactly; no rule table is globally flushed.
	if s.PreviousExists {
		var raw json.RawMessage = s.PreviousBytes
		if !json.Valid(raw) {
			return errors.New("invalid old ownership receipt")
		}
		return store.AtomicJSON(f.ufwStateFile(), raw)
	}
	if e = os.Remove(f.ufwStateFile()); e != nil && !os.IsNotExist(e) {
		return e
	}
	return nil
}

// ManualFirewallAdapter is the narrow controller adapter for user-created
// extra ports. The caller owns the ufw-extra.json transaction and shared
// state lock. This adapter does not publish ownership metadata.
type ManualFirewallAdapter struct {
	Root     string
	Commands CommandExecutor
}

func (m *ManualFirewallAdapter) owned() *OwnedFirewallAdapter {
	return &OwnedFirewallAdapter{Root: m.Root, Commands: m.Commands}
}
func (m *ManualFirewallAdapter) InspectManualFirewall(ctx context.Context) (securitypolicy.FirewallState, securitypolicy.FirewallState, error) {
	f := m.owned()
	enabled, e := f.ufwEnabled()
	if e != nil || !enabled {
		return securitypolicy.FirewallState{}, securitypolicy.FirewallState{}, errors.New("active UFW required")
	}
	inv, e := f.ufwInventory(ctx)
	return inv.Existing, inv.Verified, e
}
func (m *ManualFirewallAdapter) ApplyManualPort(ctx context.Context, spec string, open bool) error {
	if !validUFWSpec(spec) {
		return errors.New("invalid manual firewall port")
	}
	existing, verified, e := m.InspectManualFirewall(ctx)
	if e != nil {
		return e
	}
	if open && hasRule(existing, spec) || !open && (!hasRule(existing, spec) || !hasRule(verified, spec)) {
		return errors.New("manual firewall ownership not verified")
	}
	if e = m.owned().ufwRule(ctx, spec, open); e != nil {
		return e
	}
	ex, ver, e := m.InspectManualFirewall(ctx)
	if e != nil || hasRule(ex, spec) != open || open && !hasRule(ver, spec) {
		return errors.New("manual firewall effect not verified")
	}
	return nil
}
func (m *ManualFirewallAdapter) RestoreManualPort(ctx context.Context, spec string, wasPresent bool) error {
	if !validUFWSpec(spec) {
		return errors.New("invalid manual firewall port")
	}
	ex, ver, e := m.InspectManualFirewall(ctx)
	if e != nil {
		return e
	}
	present := hasRule(ex, spec)
	if present == wasPresent {
		if present && !hasRule(ver, spec) {
			return errors.New("manual firewall rollback ownership conflict")
		}
		return nil
	}
	if present && !hasRule(ver, spec) {
		return errors.New("manual firewall rollback ownership conflict")
	}
	return m.ApplyManualPort(ctx, spec, wasPresent)
}
