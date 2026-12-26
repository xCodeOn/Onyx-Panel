package app

import (
	"github.com/xCodeOn/Onyx-Panel/next/internal/workers"
	"sort"
)

// CompositionReadiness checks presence of native runtime capabilities only.
// A positive result is NOT production qualification, nor proof that methods
// work. Signed exact binary receipts and independent real-host tests remain
// separate installer gates. Keep this inventory redacted; no configuration
// values, keys, nodes or secrets appear in the report.
type CompositionReadiness struct {
	Missing  []string `json:"missing"`
	Bound    int      `json:"bound"`
	Total    int      `json:"total"`
	AllBound bool     `json:"all_bound"`
}

func (a *App) RuntimeReadiness(w *workers.Runner) CompositionReadiness {
	c := a.cfg
	_, edit := c.Clients.(ClientEditor)
	_, sub := c.Clients.(SubscriptionEditor)
	_, issue := c.Clients.(SubscriptionIssuer)
	_, claim := c.Clients.(InviteClaimer)
	_, accounts := c.Clients.(AccountCreator)
	var federation, registry, routing, port bool
	if c.NodeActions != nil {
		federation = c.NodeActions.Federation != nil && (c.Root != "/" || a.nodeKey != "")
		registry = c.NodeActions.Registry != nil && c.NodeActions.Registry.Client != nil
		routing = c.NodeActions.Routing != nil
		port = c.NodeActions.PortProfiles != nil
	}
	_, prober := c.Network.(NetworkProber)
	if n, ok := c.Network.(*FixtureNetwork); ok {
		prober = n != nil && n.Prober != nil
	}
	required := map[string]bool{"client-runtime": c.Clients != nil, "client-rename": edit, "client-account": accounts, "subscriptions-edit": sub, "subscriptions-issue": issue, "invite-claim": c.Claim != nil || claim, "native-links": c.Links != nil, "network-runtime": c.Network != nil, "network-probe": prober, "node-registry": registry, "node-federation": federation, "node-routing": routing, "node-custom-port": port, "remote-links": c.RemoteLinks != nil, "remote-cleanup": c.RemoteCleanup != nil, "client-live-check": c.ClientCheck != nil, "system-runtime": c.System != nil, "openflux-runtime": c.OpenFlux != nil, "openflux-provider": c.OpenFluxProvider != nil, "landing-publish": c.Landing != nil, "restore-runtime": c.Restore != nil, "signed-update": c.Updates != nil, "component-update": c.Components != nil, "cloud": c.Cloud != nil, "telegram": c.Telegram != nil, "diagnostics": c.Diagnostics != nil, "logs": c.Logs != nil, "lifetime": c.Lifetime != nil}
	var statuses map[string]workers.Status
	if w != nil {
		statuses = w.Snapshot()
	}
	for _, name := range []string{"heal_caddy_route", "expiry_sweep", "notifications_worker", "backup_worker", "failover_worker", "openflux_watchdog", "limits_worker", "alerts_worker", "traffic_sampler", "censor_worker", "defense_worker", "unbound_worker", "adblock_worker", "metrics_sampler", "traffic_collect", "federation_cleanup", "nodes_live"} {
		v, ok := statuses[name]
		required["worker:"+name] = ok && v.State != "unavailable"
	}
	r := CompositionReadiness{Total: len(required)}
	for k, ok := range required {
		if ok {
			r.Bound++
		} else {
			r.Missing = append(r.Missing, k)
		}
	}
	sort.Strings(r.Missing)
	r.AllBound = r.Bound == r.Total
	return r
}
