package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/xCodeOn/Onyx-Panel/next/internal/platform"
	"github.com/xCodeOn/Onyx-Panel/next/internal/securitypolicy"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

const restoreDNSJournalFile = "var/lib/onyx-panel/restore-dns-journal.json"

type restoreDNSSnapshot struct {
	Marker, Fragment, Unbound restoreCritical
	CacheSHA                  string
}
type restoreDNSJournal struct {
	Version       int
	ID            string
	Before, After restoreDNSSnapshot
}
type RestoreDNSRuntime interface {
	Active(context.Context) (bool, error)
	Healthy(context.Context) error
	ValidateCandidate(context.Context, []byte) error
	Reload(context.Context) error
	VerifyBlocked(context.Context, []byte) error
}

func (r *QualifiedRestoreRuntime) cacheForDNS(s restoreDNSSnapshot) (securitypolicy.BlockList, error) {
	b, _, exists, owner, e := readAppOwned(r.Root, filepath.Join(r.Root, strings.TrimPrefix(systemAdblockCache, "/")), platform.MaxOISDBytes, 0022)
	if e != nil || !exists || owner.UID != os.Geteuid() || restoreJobDigest(b) != s.CacheSHA {
		return securitypolicy.BlockList{}, errors.New("trusted local adblock cache unavailable or changed")
	}
	return securitypolicy.ParseList(bytes.NewReader(b))
}
func (r *QualifiedRestoreRuntime) captureDNS(ctx context.Context, data, registry store.Document) (*restoreDNSSnapshot, error) {
	if r.DNS == nil {
		return nil, nil
	}
	var s restoreDNSSnapshot
	var e error
	s.Marker, e = r.readCritical(systemAdblock)
	if e != nil {
		return nil, e
	}
	s.Fragment, e = r.readCritical(systemAdblockConf)
	if e != nil {
		return nil, e
	}
	s.Unbound, e = r.readCritical(systemUnbound)
	if e != nil {
		return nil, e
	}
	if s.Marker.Exists != s.Fragment.Exists || s.Marker.Exists && !s.Unbound.Exists {
		return nil, errors.New("original DNS policy inconsistent")
	}
	b, _, exists, o, e := readAppOwned(r.Root, filepath.Join(r.Root, strings.TrimPrefix(systemAdblockCache, "/")), platform.MaxOISDBytes, 0022)
	if e != nil {
		return nil, e
	}
	if exists {
		if o.UID != os.Geteuid() {
			return nil, errors.New("untrusted cache owner")
		}
		s.CacheSHA = restoreJobDigest(b)
	}
	if s.Unbound.Exists {
		active, e := r.DNS.Active(ctx)
		if e != nil || !active || r.DNS.Healthy(ctx) != nil {
			return nil, errors.New("original resolver is not healthy")
		}
	}
	candidate, e := r.desiredDNS(s, data, registry)
	if e != nil {
		return nil, e
	}
	if !sameCritical(s.Marker, candidate.Marker) || !sameCritical(s.Fragment, candidate.Fragment) {
		return nil, errors.New("original DNS fragment differs from trusted policy")
	}
	if s.Marker.Exists {
		if e = r.DNS.VerifyBlocked(ctx, s.Fragment.Data); e != nil {
			return nil, e
		}
	}
	return &s, nil
}
func activeGatewayIPs(registry store.Document) ([]string, error) {
	rows, ok := registry["users"].([]any)
	if !ok || len(rows) > 4096 {
		return nil, errors.New("invalid adblock registry")
	}
	list := []securitypolicy.GatewayUser{}
	for _, v := range rows {
		u := store.Object(v)
		if u == nil {
			return nil, errors.New("invalid adblock registry profile")
		}
		proto := store.String(u["protocol"])
		if proto != "awg20" && proto != "awg31" {
			continue
		}
		enabled := true
		if x, ok := u["enabled"]; ok {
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
		list = append(list, securitypolicy.GatewayUser{Protocol: proto, ServerAddress: addr.String(), Enabled: &enabled})
	}
	return securitypolicy.GatewayIPs(list), nil
}
func (r *QualifiedRestoreRuntime) desiredDNS(s restoreDNSSnapshot, data, registry store.Document) (restoreDNSSnapshot, error) {
	out := s
	doc := store.Object(data["adblock"])
	if data["adblock"] != nil && doc == nil {
		return out, errors.New("invalid adblock document")
	}
	enabled := s.Marker.Exists
	if v, ok := doc["enabled"]; ok {
		var ok bool
		enabled, ok = v.(bool)
		if !ok {
			return out, errors.New("invalid archived adblock toggle")
		}
	}
	if !enabled {
		out.Marker = restoreCritical{Path: systemAdblock}
		out.Fragment = restoreCritical{Path: systemAdblockConf}
		return out, nil
	}
	if !s.Unbound.Exists {
		return out, errors.New("adblock restore requires preconfigured active local resolver")
	}
	var state securitypolicy.AdblockState
	b, e := json.Marshal(doc)
	if e != nil || json.Unmarshal(b, &state) != nil {
		return out, errors.New("invalid archived adblock rules")
	}
	normalized := securitypolicy.NormalizeAdblock(state)
	// Compare normalized custom list sets, not incidental legacy list ordering.
	for _, items := range [][]string{state.Allow, state.Deny} {
		for _, item := range items {
			test := securitypolicy.NormalizeAdblock(securitypolicy.AdblockState{Allow: []string{item}})
			if len(test.Allow) != 1 {
				return out, errors.New("invalid archived adblock domain")
			}
		}
	}
	g, e := activeGatewayIPs(registry)
	if e != nil {
		return out, e
	}
	list, e := r.cacheForDNS(s)
	if e != nil {
		return out, e
	}
	text, count, e := securitypolicy.MergeAdblock(list, normalized, g)
	if e != nil {
		return out, e
	}
	if v, ok := doc["domains"]; !ok || int(store.Integer(v)) != count {
		return out, errors.New("archived adblock count does not match local cached rules")
	}
	if _, e = platform.ValidateAdblockFragment([]byte(text)); e != nil {
		return out, e
	}
	if len(text) > backupDNSFragmentMax {
		return out, errors.New("derived DNS restore snapshot too large")
	}
	if !out.Marker.Exists {
		out.Marker = restoreCritical{Path: systemAdblock, Data: []byte("1\n"), Mode: 0600, Exists: true, Owner: &fileOwner{os.Geteuid(), os.Getegid()}}
	}
	if !out.Fragment.Exists {
		out.Fragment = restoreCritical{Path: systemAdblockConf, Mode: 0644, Exists: true, Owner: &fileOwner{os.Geteuid(), os.Getegid()}}
	}
	out.Fragment.Data = []byte(text)
	return out, nil
}

const backupDNSFragmentMax = 4 << 20

func (r *QualifiedRestoreRuntime) verifyDNSFiles(s restoreDNSSnapshot) error {
	for _, x := range []restoreCritical{s.Marker, s.Fragment, s.Unbound} {
		cur, e := r.readCritical(x.Path)
		if e != nil || !sameCritical(x, cur) {
			return errors.New("DNS artifact metadata or content mismatch")
		}
	}
	return nil
}
func (r *QualifiedRestoreRuntime) activateDNS(ctx context.Context, old, next restoreDNSSnapshot) error {
	if !sameCritical(old.Unbound, next.Unbound) {
		return errors.New("restore cannot replace Unbound installation state")
	}
	cur, e := r.readCritical(systemUnbound)
	if e != nil || !sameCritical(cur, old.Unbound) {
		return errors.New("local resolver marker changed")
	}
	if next.Fragment.Exists {
		if e = r.DNS.ValidateCandidate(ctx, next.Fragment.Data); e != nil {
			return e
		}
	}
	// Every artifact must be old or journaled candidate before any mutation.
	for _, pair := range [][2]restoreCritical{{old.Marker, next.Marker}, {old.Fragment, next.Fragment}} {
		cur, e := r.readCritical(pair[0].Path)
		if e != nil || !sameCritical(cur, pair[0]) && !sameCritical(cur, pair[1]) {
			return errors.New("external DNS artifact edit conflict")
		}
	}
	for _, pair := range [][2]restoreCritical{{old.Fragment, next.Fragment}, {old.Marker, next.Marker}} {
		cur, e := r.readCritical(pair[0].Path)
		if e != nil {
			return e
		}
		if sameCritical(cur, pair[1]) {
			continue
		}
		if !sameCritical(cur, pair[0]) {
			return errors.New("DNS artifact changed before publication")
		}
		x := pair[1]
		if e = fluxWriteOwned(r.Root, filepath.Join(r.Root, strings.TrimPrefix(x.Path, "/")), x.Data, x.Mode, x.Exists, x.Owner); e != nil {
			return e
		}
	}
	if next.Unbound.Exists {
		if e = r.DNS.Reload(ctx); e != nil {
			return e
		}
		if next.Fragment.Exists {
			if e = r.DNS.VerifyBlocked(ctx, next.Fragment.Data); e != nil {
				return e
			}
		}
	}
	return r.verifyDNSFiles(next)
}
func (r *QualifiedRestoreRuntime) reconcileDNS(ctx context.Context, s *restoreDNSSnapshot, data, registry store.Document) error {
	if s == nil {
		return nil
	}
	if e := r.verifyDNSFiles(*s); e != nil {
		return e
	}
	next, e := r.desiredDNS(*s, data, registry)
	if e != nil {
		return e
	}
	if sameCritical(s.Marker, next.Marker) && sameCritical(s.Fragment, next.Fragment) {
		return nil
	}
	path := filepath.Join(r.Root, restoreDNSJournalFile)
	if _, e = os.Lstat(path); !os.IsNotExist(e) {
		return errors.New("unresolved DNS restore journal")
	}
	j := restoreDNSJournal{1, r.id, *s, next}
	if e = writeOwnedJournal(r.Root, path, j, 16<<20); e != nil {
		return e
	}
	return r.activateDNS(ctx, *s, next)
}
func (r *QualifiedRestoreRuntime) rollbackDNS(ctx context.Context, s *restoreDNSSnapshot) error {
	if s == nil {
		return nil
	}
	var j restoreDNSJournal
	e := readOwnedJournal(r.Root, filepath.Join(r.Root, restoreDNSJournalFile), 16<<20, &j)
	if os.IsNotExist(e) {
		return r.verifyDNSFiles(*s)
	}
	if e != nil || j.Version != 1 || j.ID != r.id || !jsonEqual(j.Before, *s) || j.After.Marker.Path != systemAdblock || j.After.Fragment.Path != systemAdblockConf || !sameCritical(j.After.Unbound, s.Unbound) {
		return errors.New("invalid DNS rollback receipt")
	}
	return r.activateDNS(ctx, j.After, j.Before)
}
func (r *QualifiedRestoreRuntime) finishDNS(ctx context.Context, s *restoreDNSSnapshot) error {
	if s == nil {
		return nil
	}
	data, e := store.ReadObject(store.Under(r.Root).Data)
	if e != nil {
		return e
	}
	registry, e := store.ReadObject(store.Under(r.Root).Users)
	if e != nil {
		return e
	}
	next, e := r.desiredDNS(*s, data, registry)
	if e != nil || r.verifyDNSFiles(next) != nil {
		return errors.New("final DNS runtime state mismatch")
	}
	if next.Unbound.Exists {
		if e = r.DNS.Healthy(ctx); e != nil {
			return e
		}
		if next.Fragment.Exists {
			if e = r.DNS.VerifyBlocked(ctx, next.Fragment.Data); e != nil {
				return e
			}
		}
	}
	path := filepath.Join(r.Root, restoreDNSJournalFile)
	var j restoreDNSJournal
	if e = readOwnedJournal(r.Root, path, 16<<20, &j); os.IsNotExist(e) {
		return nil
	}
	if e != nil || j.ID != r.id || !jsonEqual(j.Before, *s) {
		return errors.New("DNS restore receipt changed")
	}
	return fluxWriteOwned(r.Root, path, nil, 0, false, nil)
}
