package engine

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/publicsub"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// RemoteFederation is a credential-free adapter to the safe Node API client.
// Registry is the authoritative current local node registry. No remote request
// is made without a current ID, matching complete-record revision and enabled
// state; the API bearer remains exclusively in the private record.
type RemoteFederation struct {
	Registry          *nodes.Registry
	UsersPath, Domain string
}

// A sync and cleanup of the same identity cannot cross. Bounded striped
// gates avoid an unbounded per-device lock map; cancellation remains honored.
var federationGates = func() [64]chan struct{} {
	var a [64]chan struct{}
	for i := range a {
		a[i] = make(chan struct{}, 1)
	}
	return a
}()

func federationGate(ctx context.Context, id string) (func(), error) {
	sum := sha256.Sum256([]byte(id))
	gate := federationGates[int(sum[0])%len(federationGates)]
	select {
	case gate <- struct{}{}:
		return func() { <-gate }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (r RemoteFederation) authorized(id string, wanted []string) bool {
	if r.UsersPath == "" || r.Domain == "" {
		return false
	}
	reg, e := store.ReadObject(r.UsersPath)
	if e != nil {
		return false
	}
	subs := store.Array(reg["subscriptions"])
	if len(subs) > 64 {
		return false
	}
	for _, raw := range subs {
		s := store.Object(raw)
		if s["enabled"] != true {
			continue
		}
		sid := store.String(s["id"])
		if sid == "" {
			continue
		}
		needed := map[string]bool{}
		for _, p := range store.Array(s["protocols"]) {
			kind := store.String(p)
			if federationProtocol(kind) {
				needed[kind] = true
			}
		}
		if len(needed) != len(wanted) {
			continue
		}
		match := true
		for _, kind := range wanted {
			if !needed[kind] {
				match = false
			}
		}
		if !match {
			continue
		}
		devices := store.Array(s["devices"])
		if len(devices) > 100 {
			return false
		}
		for _, v := range devices {
			dev := store.Object(v)
			did := store.String(dev["id"])
			if did == "" || dev["revoked"] == true || FederationIdentity(r.Domain, sid, did) != id {
				continue
			}
			have := map[string]bool{}
			for _, rawUser := range store.Array(reg["users"]) {
				u := store.Object(rawUser)
				if store.String(u["subscription_id"]) == sid && store.String(u["device_id"]) == did && u["enabled"] == true && store.String(u["secret"]) != "" {
					have[store.String(u["protocol"])] = true
				}
			}
			for _, kind := range wanted {
				if !have[kind] {
					return false
				}
			}
			return true
		}
	}
	return false
}
func NodeRevision(n nodes.Record) (string, error) {
	raw, e := json.Marshal(n)
	if e != nil {
		return "", errors.New("invalid node record")
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}
func FederationIdentity(domain, subscriptionID, deviceID string) string {
	b := sha256.Sum256([]byte(domain + ":" + subscriptionID + ":" + deviceID))
	return hex.EncodeToString(b[:])
}
func (r RemoteFederation) current(id, revision string) (nodes.Record, error) {
	if r.Registry == nil || r.Registry.Client == nil || !profileIDRE.MatchString(id) || len(revision) != 64 {
		return nil, errors.New("remote node unavailable")
	}
	a, e := r.Registry.Load()
	if e != nil {
		return nil, errors.New("remote registry unavailable")
	}
	var found nodes.Record
	for _, n := range a {
		if store.String(n["id"]) != id {
			continue
		}
		if found != nil {
			return nil, errors.New("duplicate remote identity")
		}
		found = n
	}
	if found == nil {
		return nil, errors.New("remote node unavailable")
	}
	if v, ok := found["enabled"]; ok && v != true {
		return nil, errors.New("remote node unavailable")
	}
	rev, e := NodeRevision(found)
	if e != nil || subtle.ConstantTimeCompare([]byte(rev), []byte(revision)) != 1 {
		return nil, errors.New("remote node changed")
	}
	return found, nil
}
func remoteProtocolList(wanted []string) ([]string, error) {
	if len(wanted) == 0 || len(wanted) > 2 {
		return nil, errors.New("invalid federation protocols")
	}
	out := []string{}
	seen := map[string]bool{}
	for _, p := range wanted {
		if !federationProtocol(p) || seen[p] {
			return nil, errors.New("invalid federation protocols")
		}
		seen[p] = true
		out = append(out, p)
	}
	return out, nil
}
func remoteLinkOK(link, p string) bool {
	if len(link) < 8 || len(link) > 8192 || strings.ContainsAny(link, "\r\n\x00\t ") {
		return false
	}
	u, e := url.Parse(link)
	if e != nil || u.Hostname() == "" || u.User == nil || u.User.Username() == "" {
		return false
	}
	return p == "vless" && u.Scheme == "vless" || p == "hysteria" && (u.Scheme == "hysteria2" || u.Scheme == "hy2")
}
func (r RemoteFederation) Links(ctx context.Context, node publicsub.Node, id string, wanted []string) ([]string, error) {
	if !federationRE.MatchString(id) {
		return nil, errors.New("invalid federation identity")
	}
	ps, e := remoteProtocolList(wanted)
	if e != nil {
		return nil, e
	}
	release, e := federationGate(ctx, id)
	if e != nil {
		return nil, e
	}
	defer release()
	if !r.authorized(id, ps) {
		return nil, errors.New("federation device no longer authorized")
	}
	n, e := r.current(node.ID, node.Revision)
	if e != nil {
		return nil, e
	}
	label, e := nodes.LocationPrefix(n)
	if e != nil {
		return nil, errors.New("invalid node location")
	}
	chars := []rune(label)
	if len(chars) > 80 {
		label = string(chars[:80])
	}
	receipt, e := r.Registry.Client.SyncProfile(ctx, n, id, label, ps)
	if e != nil {
		return nil, errors.New("remote federation sync unavailable")
	}
	if _, e = r.current(node.ID, node.Revision); e != nil {
		return nil, e
	}
	if !r.authorized(id, ps) {
		return nil, errors.New("federation device no longer authorized")
	}
	rows := store.Array(receipt["profiles"])
	if len(rows) != len(ps) {
		return nil, errors.New("incomplete federation receipt")
	}
	wantedSet := map[string]bool{}
	for _, p := range ps {
		wantedSet[p] = true
	}
	seen, seenID := map[string]bool{}, map[string]bool{}
	out := []string{}
	for _, row := range rows {
		p := store.Object(row)
		kind, uid, link := store.String(p["protocol"]), store.String(p["id"]), store.String(p["link"])
		if !wantedSet[kind] || seen[kind] || !profileIDRE.MatchString(uid) || seenID[uid] || !remoteLinkOK(link, kind) {
			return nil, errors.New("invalid federation receipt")
		}
		seen[kind] = true
		seenID[uid] = true
		out = append(out, link)
	}
	return out, nil
}

// Cleanup never sends credentials from the captured job's stale record. Read
// the authoritative node again and require an identical revision. Idempotent
// deleted:false is valid if the API confirms that no profile remains.
func (r RemoteFederation) Cleanup(ctx context.Context, captured nodes.Record, id string) error {
	if !federationRE.MatchString(id) {
		return errors.New("invalid federation identity")
	}
	release, e := federationGate(ctx, id)
	if e != nil {
		return e
	}
	defer release()
	rev, e := NodeRevision(captured)
	if e != nil {
		return e
	}
	n, e := r.current(store.String(captured["id"]), rev)
	if e != nil {
		return e
	}
	result, e := r.Registry.Client.DeleteProfile(ctx, n, id)
	if e != nil {
		return errors.New("remote federation cleanup unavailable")
	}
	if _, ok := result["deleted"].(bool); !ok {
		return errors.New("invalid federation cleanup receipt")
	}
	if _, e = r.current(store.String(captured["id"]), rev); e != nil {
		return e
	}
	return nil
}
