package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

var federationRE = regexp.MustCompile(`^[a-f0-9]{32,64}$`)
var profileIDRE = regexp.MustCompile(`^[a-f0-9]{16}$`)
var federationUUIDRE = regexp.MustCompile(`^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$`)

const maxFederationProfiles = protocols.MaxProfiles

type federationDraft struct {
	next     store.Document
	profiles []store.Document
	deleted  int
	changed  bool
}

func cloneRegistry(d store.Document) (store.Document, error) {
	b, e := json.Marshal(d)
	if e != nil {
		return nil, e
	}
	var next store.Document
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if e = dec.Decode(&next); e != nil || next == nil {
		return nil, errors.New("invalid federation registry")
	}
	return next, nil
}
func newFederationCredentials() (string, string, error) {
	id := make([]byte, 8)
	uuid := make([]byte, 16)
	if _, e := rand.Read(id); e != nil {
		return "", "", e
	}
	if _, e := rand.Read(uuid); e != nil {
		return "", "", e
	}
	uuid[6] = (uuid[6] & 15) | 64
	uuid[8] = (uuid[8] & 63) | 128
	s := hex.EncodeToString(uuid)
	return hex.EncodeToString(id), s[:8] + "-" + s[8:12] + "-" + s[12:16] + "-" + s[16:20] + "-" + s[20:], nil
}
func federationProtocol(p string) bool { return p == "vless" || p == "hysteria" }
func federationName(name, p string) string {
	if p == "vless" {
		return name + " · VLESS"
	}
	return name + " · Hysteria2"
}
func federationPort(p string) int {
	if p == "vless" {
		return 443
	}
	return 8443
}
func draftFederation(input store.Document, operation, externalID, name string, wanted []string, now time.Time) (federationDraft, error) {
	var d federationDraft
	switch operation {
	case "sync", "delete":
		if !federationRE.MatchString(externalID) {
			return d, errors.New("invalid federation id")
		}
	case "purge":
	default:
		return d, errors.New("invalid federation operation")
	}
	need := map[string]bool{}
	protocolOrder := []string{}
	if operation == "sync" {
		var e error
		name, e = nodes.CleanText(name, "Name", 80)
		if e != nil || len(wanted) == 0 || len(wanted) > 64 {
			return d, errors.New("invalid federation request")
		}
		for _, p := range wanted {
			if !federationProtocol(p) {
				return d, errors.New("invalid federation protocol")
			}
			if !need[p] {
				need[p] = true
				protocolOrder = append(protocolOrder, p)
			}
		}
	}
	next, e := cloneRegistry(input)
	if e != nil {
		return d, e
	}
	rows, ok := next["users"].([]any)
	if !ok {
		return d, errors.New("invalid federation user registry")
	}
	out := make([]any, 0, len(rows)+2)
	profiles := []store.Document{}
	seenID, seenSecret, seenProtocol := map[string]bool{}, map[string]bool{}, map[string]bool{}
	count := 0
	priorCount := 0
	for _, raw := range rows {
		u := store.Object(raw)
		if u == nil {
			return d, errors.New("invalid profile record")
		}
		id := store.String(u["id"])
		if id != "" {
			if seenID[id] {
				return d, errors.New("duplicate profile identity")
			}
			seenID[id] = true
		}
		secret := store.String(u["secret"])
		if secret != "" {
			seenSecret[secret] = true
		}
		fed := store.String(u["federation_id"])
		if fed == "" {
			if u["federation_id"] != nil && u["federation_id"] != "" {
				return d, errors.New("invalid federation marker")
			}
			out = append(out, u)
			continue
		}
		priorCount++
		if !federationRE.MatchString(fed) || store.String(u["subscription_id"]) != "" || !profileIDRE.MatchString(id) || !federationProtocol(store.String(u["protocol"])) || !federationUUIDRE.MatchString(secret) {
			return d, errors.New("invalid federated profile record")
		}
		key := fed + ":" + store.String(u["protocol"])
		if seenProtocol[key] {
			return d, errors.New("duplicate federation profile")
		}
		seenProtocol[key] = true
		if operation == "purge" || operation == "delete" && fed == externalID {
			d.deleted++
			continue
		}
		if operation == "sync" && fed == externalID {
			p := store.String(u["protocol"])
			if !need[p] {
				d.deleted++
				continue
			}
			u["name"] = federationName(name, p)
			u["enabled"] = true
			u["backend_port"] = federationPort(p)
			profiles = append(profiles, u)
		}
		count++
		out = append(out, u)
	}
	if operation == "sync" {
		for _, p := range protocolOrder {
			if seenProtocol[externalID+":"+p] {
				continue
			}
			if count >= maxFederationProfiles && count >= priorCount {
				return d, errors.New("federation capacity reached")
			}
			id, secret, e := newFederationCredentials()
			if e != nil {
				return d, e
			}
			if seenID[id] || seenSecret[secret] {
				return d, errors.New("federation credential collision")
			}
			seenID[id] = true
			seenSecret[secret] = true
			u := store.Document{"id": id, "name": federationName(name, p), "protocol": p, "enabled": true, "secret": secret, "backend_port": federationPort(p), "federation_id": externalID, "created_at": now.Unix()}
			out = append(out, u)
			profiles = append(profiles, u)
			count++
		}
	}
	next["users"] = out
	before, e := json.Marshal(input)
	if e != nil {
		return d, e
	}
	after, e := json.Marshal(next)
	if e != nil {
		return d, e
	}
	d.next = next
	d.profiles = profiles
	d.changed = !bytes.Equal(before, after)
	return d, nil
}

// Federation operations use the same private state locks and native runtime
// journal as ordinary clients. The fixture manager never returns a profile
// until the entire registry + generated runtime configuration has committed.
func (f *FixtureManager) federationTx(ctx context.Context, operation, id, name string, wanted []string) (federationDraft, error) {
	var result federationDraft
	if f == nil {
		return result, errors.New("federation manager unavailable")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return result, e
	}
	p := store.Under(f.root)
	e := store.WithLock(p.Data+".lock", func() error {
		return store.WithLock(p.Users+".lock", func() error {
			if e := ctx.Err(); e != nil {
				return e
			}
			before, e := store.ReadObject(p.Users)
			if e != nil {
				return e
			}
			now := time.Now()
			if f.config.Clock != nil {
				now = f.config.Clock()
			}
			draft, e := draftFederation(before, operation, id, name, wanted, now)
			if e != nil {
				return e
			}
			if operation == "sync" && !f.config.TLSReady && f.config.DeploymentRunner == nil {
				for _, u := range draft.profiles {
					if store.String(u["protocol"]) == "hysteria" {
						return errors.New("Hysteria TLS certificate not ready")
					}
				}
			}
			if draft.changed {
				report, e := f.apply(ctx, draft.next, before)
				if e != nil {
					if !report.RolledBack {
						return errors.New("federation deployment pending recovery")
					}
					return fmt.Errorf("federation runtime transaction rejected")
				}
			}
			result = draft
			return nil
		})
	})
	return result, e
}
func (f *FixtureManager) SyncFederation(ctx context.Context, id, name string, wanted []string) ([]store.Document, error) {
	d, e := f.federationTx(ctx, "sync", id, strings.TrimSpace(name), wanted)
	if e != nil {
		return nil, e
	}
	return d.profiles, nil
}
func (f *FixtureManager) DeleteFederation(ctx context.Context, id string) (bool, error) {
	d, e := f.federationTx(ctx, "delete", id, "", nil)
	return d.deleted > 0, e
}
func (f *FixtureManager) PurgeFederation(ctx context.Context) (int, error) {
	d, e := f.federationTx(ctx, "purge", "", "", nil)
	return d.deleted, e
}

// MutateSubscriptionGuarded supplies the exact pre-mutation subscription under
// the same lock as issuance and mutations. The guard may persist a cleanup
// intent but must not call the network or reacquire the panel/registry locks.
func (f *FixtureManager) MutateSubscriptionGuarded(ctx context.Context, request store.Document, guard func(store.Document) error) (store.Document, error) {
	if guard == nil {
		return nil, errors.New("subscription mutation guard required")
	}
	return f.run(ctx, func(m *protocols.ClientManager) (protocols.Object, error) {
		reg, e := m.Load()
		if e != nil {
			return nil, e
		}
		id := store.String(request["id"])
		var prior store.Document
		for _, row := range store.Array(reg["subscriptions"]) {
			s := store.Object(row)
			if store.String(s["id"]) == id {
				if prior != nil {
					return nil, errors.New("duplicate subscription identity")
				}
				prior = s
			}
		}
		if prior == nil {
			return nil, errors.New("subscription not found")
		}
		if e = guard(prior); e != nil {
			return nil, e
		}
		return m.MutateSubscription(request)
	})
}
