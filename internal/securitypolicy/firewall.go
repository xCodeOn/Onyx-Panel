// Package securitypolicy maps policy, inventories and configuration without executing host commands.
package securitypolicy

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var portSpecRE = regexp.MustCompile(`^([0-9]{1,5})/(tcp|udp)$`)
var interfaceRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)
var enabledRE = regexp.MustCompile(`(?im)^\s*ENABLED\s*=\s*yes\s*$`)
var legacyPortRE = regexp.MustCompile(`\b[0-9]{1,5}\b`)

type Route [2]string
type FirewallState struct {
	Rules  []string `json:"rules"`
	Routes []Route  `json:"routes"`
}
type FirewallPlan struct {
	Enabled                 bool
	Rules, Routes           int
	AddRules, RemoveRules   []string
	AddRoutes, RemoveRoutes []Route
	Next                    FirewallState
}

func UFWEnabled(installed bool, config string) bool {
	return installed && enabledRE.MatchString(config)
}
func normalizeRule(spec string) (string, error) {
	m := portSpecRE.FindStringSubmatch(spec)
	if m == nil {
		return "", errors.New("invalid firewall rule")
	}
	n, e := strconv.Atoi(m[1])
	if e != nil || n < 1 || n > 65535 {
		return "", errors.New("invalid firewall port")
	}
	return fmt.Sprintf("%d/%s", n, m[2]), nil
}
func validRoute(r Route) bool {
	return interfaceRE.MatchString(r[0]) && interfaceRE.MatchString(r[1]) && r[0] != r[1]
}
func NormalizeFirewall(s FirewallState) (FirewallState, error) {
	out := FirewallState{Rules: []string{}, Routes: []Route{}}
	rm := map[string]bool{}
	routes := map[Route]bool{}
	for _, r := range s.Rules {
		spec, e := normalizeRule(r)
		if e != nil {
			return out, e
		}
		rm[spec] = true
	}
	for _, r := range s.Routes {
		if !validRoute(r) {
			return out, errors.New("invalid firewall route")
		}
		routes[r] = true
	}
	out.Rules = sortedStrings(rm)
	out.Routes = sortedRoutes(routes)
	return out, nil
}
func DecodeFirewall(raw []byte) (FirewallState, error) {
	var s FirewallState
	if len(raw) > 1<<20 {
		return s, errors.New("firewall ownership file too large")
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, err
	}
	if strings.TrimSpace(string(raw)) == "null" {
		return s, errors.New("missing ownership state")
	}
	return NormalizeFirewall(s)
}
func ImportLegacyFirewall(mtproto, hysteria, awg, routeText string) (FirewallState, error) {
	s := FirewallState{}
	for _, item := range []struct{ raw, proto string }{{mtproto, "tcp"}, {hysteria, "udp"}, {awg, "udp"}} {
		for _, v := range legacyPortRE.FindAllString(item.raw, -1) {
			n, _ := strconv.Atoi(v)
			if n >= 1 && n <= 65535 {
				s.Rules = append(s.Rules, fmt.Sprintf("%d/%s", n, item.proto))
			}
		}
	}
	for _, ln := range strings.Split(routeText, "\n") {
		p := strings.Fields(ln)
		if len(p) == 0 {
			continue
		}
		if len(p) != 2 {
			return s, errors.New("invalid legacy route")
		}
		s.Routes = append(s.Routes, Route{p[0], p[1]})
	}
	return NormalizeFirewall(s)
}
func DesiredFirewall(tcp, udp []int, routes []Route) (FirewallState, error) {
	s := FirewallState{Routes: routes}
	for _, p := range []struct {
		ports []int
		proto string
	}{{tcp, "tcp"}, {udp, "udp"}} {
		for _, n := range p.ports {
			if n < 1 || n > 65535 {
				return s, errors.New("invalid firewall port")
			}
			s.Rules = append(s.Rules, fmt.Sprintf("%d/%s", n, p.proto))
		}
	}
	return NormalizeFirewall(s)
}
func sortedStrings(m map[string]bool) []string {
	a := make([]string, 0, len(m))
	for k := range m {
		a = append(a, k)
	}
	sort.Strings(a)
	return a
}
func sortedRoutes(m map[Route]bool) []Route {
	a := make([]Route, 0, len(m))
	for k := range m {
		a = append(a, k)
	}
	sort.Slice(a, func(i, j int) bool {
		if a[i][0] == a[j][0] {
			return a[i][1] < a[j][1]
		}
		return a[i][0] < a[j][0]
	})
	return a
}
func ruleSet(a []string) map[string]bool {
	m := map[string]bool{}
	for _, v := range a {
		m[v] = true
	}
	return m
}
func routeSet(a []Route) map[Route]bool {
	m := map[Route]bool{}
	for _, v := range a {
		m[v] = true
	}
	return m
}

// PlanFirewall builds a non-executing reconciliation. Existing rules owned by
// an administrator are never adopted. Obsolete records are only deleted when
// both the previous state and a separately verified ownership inventory agree.
// A caller must commit Next only after successful application and reinspection.
func PlanFirewall(enabled bool, previous, desired, existing, verifiedOwned FirewallState) (FirewallPlan, error) {
	p := FirewallPlan{Enabled: enabled}
	var e error
	for _, s := range []*FirewallState{&previous, &desired, &existing, &verifiedOwned} {
		*s, e = NormalizeFirewall(*s)
		if e != nil {
			return p, e
		}
	}
	p.Rules = len(desired.Rules)
	p.Routes = len(desired.Routes)
	old, need, have, verified := ruleSet(previous.Rules), ruleSet(desired.Rules), ruleSet(existing.Rules), ruleSet(verifiedOwned.Rules)
	oldR, needR, haveR, verifiedR := routeSet(previous.Routes), routeSet(desired.Routes), routeSet(existing.Routes), routeSet(verifiedOwned.Routes)
	next, nextR := map[string]bool{}, map[Route]bool{}
	for _, r := range previous.Rules {
		if need[r] && (!enabled || have[r] && verified[r]) {
			next[r] = true
		} else if enabled && !need[r] && have[r] && verified[r] {
			p.RemoveRules = append(p.RemoveRules, r)
		}
	}
	for _, r := range previous.Routes {
		if needR[r] && (!enabled || haveR[r] && verifiedR[r]) {
			nextR[r] = true
		} else if enabled && !needR[r] && haveR[r] && verifiedR[r] {
			p.RemoveRoutes = append(p.RemoveRoutes, r)
		}
	}
	if enabled {
		for _, r := range desired.Rules {
			if !have[r] {
				p.AddRules = append(p.AddRules, r)
				next[r] = true
			} else if old[r] && verified[r] {
				next[r] = true
			}
		}
		for _, r := range desired.Routes {
			if !haveR[r] {
				p.AddRoutes = append(p.AddRoutes, r)
				nextR[r] = true
			} else if oldR[r] && verifiedR[r] {
				nextR[r] = true
			}
		}
	}
	p.Next = FirewallState{sortedStrings(next), sortedRoutes(nextR)}
	return p, nil
}
