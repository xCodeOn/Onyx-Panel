package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func TestRestoreDNSDerivedEnableAndRollback(t *testing.T) {
	f, _, _ := fixtureSystem(t)
	if e := os.WriteFile(f.path(systemUnbound), []byte("1\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(f.path(systemAdblockCache), []byte("||ads.example.org^\n||tracker.example.org^\n"), 0600); e != nil {
		t.Fatal(e)
	}
	resolver := &dnsFixtureResolver{root: f.Root, active: true}
	r := QualifiedRestoreRuntime{Root: f.Root, DNS: resolver, id: strings.Repeat("a", 32)}
	data := store.Document{"adblock": store.Document{"enabled": false}}
	registry := store.Document{"users": []any{}, "subscriptions": []any{}}
	old, e := r.captureDNS(context.Background(), data, registry)
	if e != nil {
		t.Fatal(e)
	}
	newData := store.Document{"adblock": store.Document{"enabled": true, "domains": 2, "allow": []string{}, "deny": []string{}}}
	if e = r.reconcileDNS(context.Background(), old, newData, registry); e != nil {
		t.Fatal(e)
	}
	var receipt restoreDNSJournal
	if e = readOwnedJournal(f.Root, filepath.Join(f.Root, restoreDNSJournalFile), 16<<20, &receipt); e != nil {
		t.Fatal("missing durable derived receipt", e)
	}
	if !receipt.After.Marker.Exists || !receipt.After.Fragment.Exists {
		t.Fatal("adblock marker/fragment not reconciled")
	}
	if e = r.rollbackDNS(context.Background(), old); e != nil {
		t.Fatal(e)
	}
	if e = r.verifyDNSFiles(*old); e != nil {
		t.Fatal("old DNS state not exact", e)
	}
	// Backup archive rollback has restored old data before DNS resume.
	if e = store.AtomicJSON(store.Under(f.Root).Data, data); e != nil {
		t.Fatal(e)
	}
	if e = store.AtomicJSON(store.Under(f.Root).Users, registry); e != nil {
		t.Fatal(e)
	}
	if e = r.finishDNS(context.Background(), old); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(filepath.Join(f.Root, restoreDNSJournalFile)); !os.IsNotExist(e) {
		t.Fatal("derived receipt retained after confirmed old runtime")
	}
	if _, e = os.Stat(f.path(systemAdblock)); !os.IsNotExist(e) {
		t.Fatal("old inactive marker not restored")
	}
}
func TestRestoreDNSPolicyDriftAndBlockedProofRollback(t *testing.T) {
	f, _, _ := fixtureSystem(t)
	os.WriteFile(f.path(systemUnbound), []byte("1\n"), 0600)
	os.WriteFile(f.path(systemAdblockCache), []byte("||ads.example.org^\n"), 0600)
	resolver := &dnsFixtureResolver{root: f.Root, active: true}
	r := QualifiedRestoreRuntime{Root: f.Root, DNS: resolver, id: strings.Repeat("b", 32)}
	registry := store.Document{"users": []any{}, "subscriptions": []any{}}
	oldData := store.Document{"adblock": store.Document{"enabled": false}}
	old, e := r.captureDNS(context.Background(), oldData, registry)
	if e != nil {
		t.Fatal(e)
	}
	wrong := store.Document{"adblock": store.Document{"enabled": true, "domains": 7}}
	if e = r.reconcileDNS(context.Background(), old, wrong, registry); e == nil {
		t.Fatal("archive count mismatching local list accepted")
	}
	good := store.Document{"adblock": store.Document{"enabled": true, "domains": 1}}
	resolver.blockedFail = true
	if e = r.reconcileDNS(context.Background(), old, good, registry); e == nil {
		t.Fatal("failed actual blocked proof accepted")
	}
	resolver.blockedFail = false
	if e = r.rollbackDNS(context.Background(), old); e != nil {
		t.Fatal("DNS rollback pending", e)
	}
	if e = r.verifyDNSFiles(*old); e != nil {
		t.Fatal(e)
	}
}
