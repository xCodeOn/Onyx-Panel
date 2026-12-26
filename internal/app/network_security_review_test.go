package app

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/nodes"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func TestNetworkLiteralAddressPolicy(t *testing.T) {
	for _, h := range []string{"64:ff9b::a9fe:a9fe", "::127.0.0.1", "0.1.2.3", "fec0::1", "fe80::1%eth0"} {
		if networkPublicHost(h, "panel.example") {
			t.Errorf("accepted private/special %s", h)
		}
	}
	if !networkPublicHost("8.8.8.8", "panel.example") {
		t.Fatal("valid IP rejected")
	}
}

type canceledCreate struct {
	cancel                                                 context.CancelFunc
	deleteCalled, deleteCanceled, hasDeadline, deleteFails bool
}

func (c *canceledCreate) Create(_ context.Context, name, kind string, _ int) (store.Document, error) {
	c.cancel()
	return store.Document{"id": "fedcba9876543210", "protocol": kind, "name": name}, nil
}
func (c *canceledCreate) Toggle(context.Context, string, bool) error { return nil }
func (c *canceledCreate) Delete(ctx context.Context, id string) error {
	c.deleteCalled = id == "fedcba9876543210"
	c.deleteCanceled = ctx.Err() != nil
	_, c.hasDeadline = ctx.Deadline()
	if c.deleteFails {
		return errors.New("private error")
	}
	return nil
}

type canceledLink struct{}

func (canceledLink) Link(ctx context.Context, _ store.Document, _ store.Document, _ []any) (string, error) {
	return "", ctx.Err()
}
func TestNodeCreateRollbackSurvivesClientDisconnect(t *testing.T) {
	a, _, _, _ := fixture(t)
	a.nodeKey = strings.Repeat("a", 43)
	a.cfg.Links = canceledLink{}
	for _, fail := range []bool{false, true} {
		ctx, cancel := context.WithCancel(context.Background())
		c := &canceledCreate{cancel: cancel, deleteFails: fail}
		a.cfg.Clients = c
		r := httptest.NewRequest("POST", nodes.APIPrefix+"/profiles/create", strings.NewReader(`{"protocol":"vless","name":"Fixture"}`)).WithContext(ctx)
		r.Header.Set("Authorization", "Bearer "+a.nodeKey)
		w := httptest.NewRecorder()
		a.Handler().ServeHTTP(w, r)
		if w.Code != 503 || !c.deleteCalled || c.deleteCanceled || !c.hasDeadline {
			t.Fatalf("cleanup canceled or missing: %d %+v", w.Code, c)
		}
		expected := "\"rollback_complete\":true"
		if fail {
			expected = "\"rollback_complete\":false"
		}
		if !strings.Contains(w.Body.String(), expected) || strings.Contains(w.Body.String(), "private error") {
			t.Fatalf("incorrect rollback receipt %s", w.Body.String())
		}
	}
}
