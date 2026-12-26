package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/openflux"
	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

type requiredRuntime struct {
	Units    []string
	TCP, UDP []int
	AWG      []host.RuntimeStep
	Unbound  bool
}
type readyInbound struct {
	Tag, Protocol, Type string
	Port                int
	ListenPort          int `json:"listen_port"`
}

func parseReadyInbounds(raw []byte) ([]readyInbound, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var c struct {
		Inbounds []readyInbound `json:"inbounds"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	if dec.Decode(&c) != nil || c.Inbounds == nil || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid rendered inbound configuration")
	}
	if len(c.Inbounds) > 4096 {
		return nil, errors.New("rendered inbound count exceeded")
	}
	return c.Inbounds, nil
}
func requiredRuntimeFrom(users store.Document, flux OpenFluxState, xrayRaw, tuicRaw []byte, unbound bool) (requiredRuntime, error) {
	out := requiredRuntime{Unbound: unbound}
	units := map[string]bool{platform.CaddyService: true, host.RelayUnit: true, platform.PrimaryService: true}
	tcp, udp := map[int]bool{443: true, 8080: true, 8081: true, 2398: true, 8888: true}, map[int]bool{}
	expectedVLESS, expectedHysteria, expectedTUIC := false, false, false
	rows, ok := users["users"].([]any)
	if !ok || len(rows) > 4096 {
		return out, errors.New("invalid readiness user registry")
	}
	ids := map[string]bool{}
	for _, v := range rows {
		u := store.Object(v)
		if u == nil {
			return out, errors.New("invalid readiness profile")
		}
		id := store.String(u["id"])
		if !updateHex(id, 8) || ids[id] {
			return out, errors.New("invalid readiness profile identity")
		}
		ids[id] = true
		if !enabledProfile(u) {
			continue
		}
		kind := store.String(u["protocol"])
		if kind == "" {
			kind = "web"
		}
		switch kind {
		case "web", "mtproto":
			units["onyx-user-"+id+".service"] = true
			p := store.Integer(u["backend_port"])
			if p < 1 || p > 65535 {
				return out, errors.New("invalid enabled direct backend port")
			}
			tcp[int(p)] = true
			if p = store.Integer(u["stats_port"]); p < 1 || p > 65535 {
				return out, errors.New("invalid direct stats port")
			}
			tcp[int(p)] = true
		case "awg20", "awg31":
			unit := protocols.AWGServiceFor(u)
			iface, e := protocols.AWGInterface(id)
			if e != nil || unit == "" || store.String(u["awg_interface"]) != iface {
				return out, errors.New("invalid enabled AWG interface")
			}
			units[unit] = true
			port := store.Integer(u["backend_port"])
			if port < 1 || port > 65535 {
				return out, errors.New("invalid enabled AWG backend port")
			}
			udp[int(port)] = true
			out.AWG = append(out.AWG, host.RuntimeStep{Action: protocols.DeployCheckAWG, Interface: iface}, host.RuntimeStep{Action: protocols.DeployCheckMTU, Interface: iface, MTU: protocols.AWGMTU(u)})
		case "vless":
			expectedVLESS = true
		case "hysteria":
			expectedHysteria = true
		case "tuic":
			expectedTUIC = true
		default:
			return out, errors.New("unsupported enabled runtime protocol")
		}
	}
	x, e := parseReadyInbounds(xrayRaw)
	if e != nil {
		return out, e
	}
	t, e := parseReadyInbounds(tuicRaw)
	if e != nil {
		return out, e
	}
	haveVLESS, haveHysteria, haveTUIC := false, false, false
	if len(x) > 0 {
		units[host.XrayUnit] = true
		tcp[10085] = true
	}
	for _, i := range x {
		if i.Port < 1 || i.Port > 65535 || i.Tag == "" || i.Protocol == "" {
			return out, errors.New("invalid Xray listener configuration")
		}
		switch i.Protocol {
		case "hysteria", "hysteria2":
			udp[i.Port] = true
			haveHysteria = true
		case "vless":
			tcp[i.Port] = true
			if i.Tag == "vless-xhttp" || strings.HasPrefix(i.Tag, "vless-reality") {
				haveVLESS = true
			}
		default:
			tcp[i.Port] = true
		}
	}
	if expectedVLESS && !haveVLESS || expectedHysteria && !haveHysteria {
		return out, errors.New("enabled Xray profile has no matching inbound")
	}
	if len(t) > 0 {
		units[host.TUICUnit] = true
		tcp[10086] = true
	}
	for _, i := range t {
		if i.ListenPort < 1 || i.ListenPort > 65535 || i.Type != "tuic" || i.Tag == "" {
			return out, errors.New("invalid TUIC listener configuration")
		}
		udp[i.ListenPort] = true
		haveTUIC = true
	}
	if expectedTUIC && !haveTUIC {
		return out, errors.New("enabled TUIC profile has no matching inbound")
	}
	profiles, e := fluxMap(flux)
	if e != nil {
		return out, e
	}
	for id, p := range profiles {
		if openflux.Enabled(p) {
			paths, e := openflux.ProfilePaths("/", id)
			if e != nil {
				return out, e
			}
			units[paths.Service] = true
		}
	}
	for u := range units {
		out.Units = append(out.Units, u)
	}
	sort.Strings(out.Units)
	for p := range tcp {
		out.TCP = append(out.TCP, p)
	}
	sort.Ints(out.TCP)
	for p := range udp {
		out.UDP = append(out.UDP, p)
	}
	sort.Ints(out.UDP)
	return out, nil
}

type runtimeReadinessEffects struct {
	Services platform.ServiceJobs
	Ports    func(context.Context) ([]int, []int, error)
	Relay    func(context.Context) error
	CheckAWG func(context.Context, host.RuntimeStep) error
	Resolver interface{ Healthy(context.Context) error }
}

func verifyRequiredRuntime(ctx context.Context, want requiredRuntime, d runtimeReadinessEffects) error {
	if d.Services.Commands == nil || d.Ports == nil || d.Relay == nil {
		return errors.New("required service readiness adapters unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	// Parallel bounded verification avoids O(profile count) serial delays while
	// still using real process generation and active-state checks.
	jobs := make(chan string)
	errs := make(chan error, len(want.Units))
	var wg sync.WaitGroup
	n := min(12, len(want.Units))
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for unit := range jobs {
				before, e := d.Services.Inspect(ctx, unit)
				if e != nil || before.Load != "loaded" || before.Active != "active" || before.Invocation == "" {
					errs <- fmt.Errorf("required service inactive or unverified: %s", unit)
					continue
				}
				if e = d.Services.Stable(ctx, unit); e != nil {
					errs <- fmt.Errorf("required service unstable: %s", unit)
					continue
				}
				after, e := d.Services.Inspect(ctx, unit)
				if e != nil || after.Load != before.Load || after.Active != "active" || after.Invocation != before.Invocation {
					errs <- fmt.Errorf("required service generation changed: %s", unit)
				}
			}
		}()
	}
	for _, unit := range want.Units {
		select {
		case jobs <- unit:
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			return ctx.Err()
		}
	}
	close(jobs)
	wg.Wait()
	close(errs)
	var failures []error
	for e := range errs {
		failures = append(failures, e)
	}
	if len(failures) > 0 {
		return errors.Join(failures...)
	}
	tcp, udp, e := d.Ports(ctx)
	if e != nil {
		return errors.New("local listener inventory unavailable")
	}
	seen := func(list []int) map[int]bool {
		m := map[int]bool{}
		for _, p := range list {
			m[p] = true
		}
		return m
	}
	for _, pair := range []struct {
		want []int
		got  map[int]bool
		kind string
	}{{want.TCP, seen(tcp), "TCP"}, {want.UDP, seen(udp), "UDP"}} {
		for _, p := range pair.want {
			if !pair.got[p] {
				return fmt.Errorf("required local %s listener not bound: %d", pair.kind, p)
			}
		}
	}
	if e = d.Relay(ctx); e != nil {
		return errors.New("local relay listeners not verified")
	}
	if len(want.AWG) > 0 && d.CheckAWG == nil {
		return errors.New("AWG interface readiness unavailable")
	}
	for _, s := range want.AWG {
		if e = d.CheckAWG(ctx, s); e != nil {
			return errors.New("enabled AWG interface readiness failed")
		}
	}
	if want.Unbound {
		if d.Resolver == nil {
			return errors.New("required local DNS resolver unavailable")
		}
		if e = d.Resolver.Healthy(ctx); e != nil {
			return errors.New("required local DNS resolver unhealthy")
		}
	}
	return nil
}

// VerifyQualifiedServiceReadiness runs only after native controllers have
// recovered. No external network or service mutations are performed.
func VerifyQualifiedServiceReadiness(ctx context.Context, permit *migrate.RuntimePermit, core *platform.QualifiedCore, bundle *NativeFixture, resolver interface{ Healthy(context.Context) error }) error {
	if e := runtimeAuthorityAvailable(permit); e != nil {
		return e
	}
	if core == nil || bundle == nil || bundle.OpenFlux == nil || bundle.App == nil || core.Engine.Root != "/" || core.Deployment == nil {
		return errors.New("qualified runtime readiness identity unavailable")
	}
	users, e := store.ReadObject(bundle.App.cfg.Paths.Users)
	if e != nil {
		return e
	}
	flux, e := bundle.OpenFlux.ReadOpenFlux(ctx)
	if e != nil {
		return e
	}
	read := func(p string) ([]byte, error) {
		raw, mode, exists, owner, e := readAppOwned("/", p, 64<<20, 0037)
		if e != nil {
			return nil, e
		}
		if !exists {
			return nil, nil
		}
		spec, known := core.Engine.Ownership[p]
		if !known || owner == nil || owner.UID != spec.UID || (owner.GID != spec.GID && owner.GID != 0) || (mode != 0400 && mode != 0440 && mode != 0600 && mode != 0640) {
			return nil, errors.New("untrusted rendered core configuration owner or mode")
		}
		return raw, nil
	}
	xray, e := read(host.XrayConfig)
	if e != nil {
		return e
	}
	tuic, e := read(host.TUICConfig)
	if e != nil {
		return e
	}
	_, _, unbound, owner, e := readSystemOwned("/", systemUnbound)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	if unbound && (owner == nil || owner.UID != 0) {
		return errors.New("untrusted local DNS enablement marker")
	}
	want, e := requiredRuntimeFrom(users, flux, xray, tuic, unbound)
	if e != nil {
		return e
	}
	relay, ok := core.Deployment.Relay.(interface{ VerifyRelay(context.Context) error })
	if !ok {
		return errors.New("qualified relay readiness unavailable")
	}
	return verifyRequiredRuntime(ctx, want, runtimeReadinessEffects{Services: core.Services, Ports: core.Engine.PortInventory, Relay: relay.VerifyRelay, CheckAWG: func(ctx context.Context, s host.RuntimeStep) error {
		if s.Action != protocols.DeployCheckAWG && s.Action != protocols.DeployCheckMTU {
			return errors.New("unsafe readiness operation")
		}
		return core.Deployment.Execute(ctx, s)
	}, Resolver: resolver})
}
