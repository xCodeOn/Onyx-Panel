package app

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func TestNativeBellVisibleInLegacyEndpoint(t *testing.T) {
	a, _, _, pw := fixture(t)
	bell := a.NotificationBell()
	ctx := context.Background()
	if e := bell(ctx, "alert", "cert:today", "cert"); e != nil {
		t.Fatal(e)
	}
	if e := bell(ctx, "alert", "cert:today", "cert"); e != nil {
		t.Fatal(e)
	}
	if e := bell(ctx, "alerts", "server", "high cpu"); e != nil {
		t.Fatal(e)
	}
	if e := bell(ctx, "alerts", "server", "high ram"); e != nil {
		t.Fatal(e)
	}
	assertCode(t, req(a, "GET", "/panel-test/notifications", "", "", "", ""), 401)
	cookie := signin(t, a, "admin", pw)
	w := req(a, "GET", "/panel-test/notifications", "", cookie, "", "")
	assertCode(t, w, 200)
	var d store.Document
	if e := json.Unmarshal(w.Body.Bytes(), &d); e != nil {
		t.Fatal(e)
	}
	if store.Integer(d["unread"]) != 3 || len(store.Array(d["items"])) != 3 {
		t.Fatal(d)
	}
}
