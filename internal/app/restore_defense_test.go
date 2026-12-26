package app

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/backup"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func TestRestoreDefensePendingPolicyAndBanAuthority(t *testing.T) {
	f, _, _ := fixtureSystem(t)
	r := QualifiedRestoreRuntime{Root: f.Root, DefenseReady: true, DefensePorts: func(context.Context) ([]int, error) { return []int{443}, nil }}
	oldData := store.Document{"bypass": store.Document{"honeypot": false}, "defense": store.Document{"port": 18081, "enabled": false, "runtime": store.Document{"status": "disabled", "running": false, "running_known": true, "pending": store.Document{}, "banned_until": store.Document{}}}}
	s := qualifiedRestoreSnapshot{DataPolicies: restorePolicyProjection(oldData)}
	registry := store.Document{"users": []any{}, "subscriptions": []any{}}
	raw, _ := json.Marshal(registry)
	plan := backup.RestorePlan{Files: map[string][]byte{"onyx-panel/users.json": raw}}
	candidate := store.Document{"bypass": store.Document{"honeypot": true}, "defense": store.Document{"port": 18081, "enabled": true, "runtime": store.Document{"status": "pending", "running": false, "running_known": false, "pending": store.Document{}, "banned_until": store.Document{}, "cursor": 0}}}
	ctx := context.Background()
	if e := r.validateDefenseRestore(ctx, candidate, plan, s); e != nil || !r.RestoreDeferredDefense() {
		t.Fatal("safe requested pending policy rejected", e)
	}
	rt := store.Object(store.Object(candidate["defense"])["runtime"])
	rt["pending"] = store.Document{"198.51.100.1": 12345}
	if e := r.validateDefenseRestore(ctx, candidate, plan, s); e == nil {
		t.Fatal("archive ban intent accepted")
	}
	rt["pending"] = store.Document{}
	rt["banned_until"] = store.Document{"198.51.100.2": 999999}
	if e := r.validateDefenseRestore(ctx, candidate, plan, s); e == nil {
		t.Fatal("foreign ban ownership accepted")
	}
	rt["banned_until"] = store.Document{}
	rt["running"] = true
	rt["running_known"] = true
	rt["status"] = "running"
	if e := r.validateDefenseRestore(ctx, candidate, plan, s); e == nil {
		t.Fatal("unverified active receipt accepted")
	}
	rt["running"] = false
	rt["running_known"] = false
	rt["status"] = "pending"
	r.DefensePorts = func(context.Context) ([]int, error) { return []int{18081}, nil }
	if e := r.validateDefenseRestore(ctx, candidate, plan, s); e == nil {
		t.Fatal("occupied port accepted")
	}
}
