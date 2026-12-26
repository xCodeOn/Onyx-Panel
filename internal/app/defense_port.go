package app

import (
	"context"
	"errors"
	"net"
	"strconv"

	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/securitypolicy"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func configuredDefensePort(d store.Document) int {
	return securitypolicy.NormalizeDefense(securitypolicy.DefenseState{Port: int(store.Integer(store.Object(d["defense"])["port"]))}).Port
}

// The default legacy decoy 8081 conflicts with the relay admin endpoint,
// and the base firewall protects private service ports. Never silently move
// the decoy or claim it is listening on a different address.
func defensePortReserved(p int) bool {
	switch p {
	case 2398, 8080, 8081, 8090, 8443, 8888, 9443, 10000, 10085, 10086:
		return true
	}
	return p < 1024 || p > 65535 || protocols.TUICBridgeReserved(p)
}

func addressPort(s string) int {
	_, p, e := net.SplitHostPort(s)
	if e != nil {
		return 0
	}
	n, _ := strconv.Atoi(p)
	return n
}

// Reject configured conflicts conservatively, including disabled profile
// addresses, because those clients may be re-enabled later. SocketListener
// additionally requires an exclusive real bind; this inventory is not proof
// that another administrator-owned service is not occupying the port.
func defensePortCollision(port int, state NetworkState, c protocols.XrayRenderConfig) bool {
	if defensePortReserved(port) {
		return true
	}
	for _, p := range []int{c.VLESSPort, c.HysteriaPort, c.TUICPort, c.TUICBridgePort, addressPort(c.APIAddress), addressPort(c.TUICStatsAddress)} {
		if p == port {
			return true
		}
	}
	if int(store.Integer(state.Reality["port"])) == port {
		return true
	}
	for _, p := range protocols.NormalizeBypass(state.Bypass)["hopping_ports"].([]int) {
		if p == port {
			return true
		}
	}
	for _, u := range state.Users {
		for _, k := range []string{"backend_port", "stats_port"} {
			if int(store.Integer(u[k])) == port {
				return true
			}
		}
	}
	return false
}

func checkDefenseTransition(approved int, before, next NetworkState, data store.Document, c protocols.XrayRenderConfig) error {
	was, want := store.Boolean(before.Bypass["honeypot"]), store.Boolean(next.Bypass["honeypot"])
	if was == want {
		// Reject introducing a fresh collision into an enabled, qualified decoy,
		// but do not prevent unrelated operations on an already-conflicting legacy
		// setting. Its listener remains fail-closed and can be disabled.
		if want && approved > 0 && !defensePortCollision(approved, before, c) && defensePortCollision(approved, next, c) {
			return invalidNetwork("Настройка конфликтует с портом защиты периметра.")
		}
		return nil
	}
	if approved == 0 {
		return errors.New("honeypot runtime worker unavailable")
	}
	if !want {
		return nil
	} // always allow shutting down a bound worker, even after drift
	port := configuredDefensePort(data)
	if port != approved {
		return invalidNetwork("Порт защиты изменён; требуется повторная квалификация.")
	}
	if defensePortCollision(port, next, c) {
		return invalidNetwork("Порт защиты занят или зарезервирован; требуется свободный утверждённый порт.")
	}
	return nil
}

func recordDefensePending(data store.Document, want bool) {
	d := store.Object(data["defense"])
	if d == nil {
		d = store.Document{}
	}
	rt := store.Object(d["runtime"])
	if rt == nil {
		rt = store.Document{}
	}
	rt["running_known"] = false
	rt["status"] = "pending"
	d["enabled"] = want
	d["runtime"] = rt
	data["defense"] = d
}

// The worker calls this before binding and during subsequent reconciliations.
// It uses the same lock order as ApplyNetwork and checks actual current
// policy, not only the startup snapshot. OS bind still confirms occupancy.
func (f *FixtureNetwork) validateDefenseListener(ctx context.Context, port int) error {
	if e := runtimeControllerRoot(f.Root, f.Permit); e != nil {
		return e
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	p := store.Under(f.Root)
	return store.WithLock(p.Data+".lock", func() error {
		return store.WithLock(p.Users+".lock", func() error {
			s, d, e := f.load()
			if e != nil {
				return e
			}
			if !store.Boolean(s.Bypass["honeypot"]) || f.DefensePort != port || configuredDefensePort(d) != port || defensePortCollision(port, s, f.Xray) {
				return errors.New("defense listener configuration conflict")
			}
			return ctx.Err()
		})
	})
}
