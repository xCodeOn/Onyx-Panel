package engine

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func TestAtomicInviteClaimConcurrent(t *testing.T) {
	f, p, r := fixture(t)
	token := strings.Repeat("a", 32)
	d := store.Document{"invites": []any{store.Document{"id": "test-invite", "token": token, "enabled": true, "name": "Guest", "uses": 0, "max_uses": 1, "max_devices": 1, "protocols": []string{"vless"}}}}
	if e := store.AtomicJSON(p.Data, d); e != nil {
		t.Fatal(e)
	}
	successes := make(chan bool, 8)
	var wg sync.WaitGroup
	now := time.Unix(1798160400, 0)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, e := f.ClaimInvite(context.Background(), token, now)
			successes <- e == nil
		}()
	}
	wg.Wait()
	close(successes)
	n := 0
	for ok := range successes {
		if ok {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("expected one successful claim, got %d", n)
	}
	state, e := store.ReadObject(p.Data)
	if e != nil {
		t.Fatal(e)
	}
	inv := store.Object(store.Array(state["invites"])[0])
	reg, e := store.ReadObject(p.Users)
	if e != nil {
		t.Fatal(e)
	}
	if store.Integer(inv["uses"]) != 1 || len(store.Array(reg["subscriptions"])) != 1 || len(r.restarts) != 0 {
		t.Fatal("wrong paired state or unexpected runtime change")
	}
}
