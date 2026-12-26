package app

import (
	"context"
	"errors"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

func TestMutationAdmissionConcurrentPendingAndRecovery(t *testing.T) {
	q := securityFixture(t)
	cookie := signin(t, q.a, "admin", "test-admin-password")
	csrf := q.a.sessions.CSRF(strings.TrimPrefix(cookie, "sid="))
	old, _ := os.ReadFile(q.p.Data)
	release, e := q.a.acquireMutation(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	started := make(chan struct{})
	result := make(chan int, 1)
	go func() {
		close(started)
		w := req(q.a, "POST", "/panel-test/alerts-save", url.Values{"csrf": {csrf}, "cpu": {"90"}}.Encode(), cookie, "", "application/x-www-form-urlencoded")
		result <- w.Code
	}()
	<-started
	select {
	case code := <-result:
		t.Fatal("mutation did not await admission", code)
	case <-time.After(30 * time.Millisecond):
	}
	// While another mutation holds admission, read-only status does not queue.
	assertCode(t, req(q.a, "GET", "/panel-test/restart-status", "", cookie, "", ""), 200)
	r := &interruptedSecurityRuntime{DNSSystemRuntime: q.dns, afterApply: true}
	q.s.Runtime = r
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected interruption")
			}
		}()
		_ = q.s.ApplySecuritySave(context.Background(), q.n, testSecurityTransition)
	}()
	release()
	select {
	case code := <-result:
		if code != 503 {
			t.Fatal("pending journal mutation status", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("admission stalled")
	}
	// Pending journal must also block worker effects and API touch-last-used.
	called := false
	e = q.a.runAdmittedWorker(context.Background(), time.Now(), func(context.Context, time.Time) error { called = true; return nil })
	if !errors.Is(e, errRuntimePending) || called {
		t.Fatal("pending worker allowed", e)
	}
	assertCode(t, req(q.a, "GET", "/panel-test/api/v1/ping", "", "", "Bearer invalid", ""), 503)
	assertCode(t, req(q.a, "GET", "/panel-test/restart-status", "", cookie, "", ""), 200)
	// Explicit admin retry must recover old policy without applying new values.
	q.s.Runtime = &SystemRuntimeMux{DNS: q.dns}
	w := req(q.a, "POST", "/panel-test/security-save", url.Values{"csrf": {csrf}, "unbound": {"1"}}.Encode(), cookie, "", "application/x-www-form-urlencoded")
	assertCode(t, w, 409)
	assertSecurityOld(t, q, old)
	assertCode(t, req(q.a, "POST", "/panel-test/alerts-save", url.Values{"csrf": {csrf}}.Encode(), cookie, "", "application/x-www-form-urlencoded"), 200)
	d, _ := store.ReadObject(q.p.Data)
	if store.Boolean(store.Object(d["bypass"])["honeypot"]) {
		t.Fatal("new security request was applied on recovery")
	}
}

func TestMutationAdmissionWorkerCancellationAndStandaloneJournal(t *testing.T) {
	q := securityFixture(t)
	release, e := q.a.acquireMutation(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		close(started)
		done <- q.a.runAdmittedWorker(ctx, time.Now(), func(context.Context, time.Time) error { t.Error("canceled worker executed"); return nil })
	}()
	<-started
	cancel()
	select {
	case e := <-done:
		if !errors.Is(e, context.Canceled) {
			t.Fatal(e)
		}
	case <-time.After(time.Second):
		t.Fatal("worker didn't drain")
	}
	release()
	// A standalone deployment staging directory is fail-closed, even if
	// interrupted before journal write; verified startup recovery owns it.
	dir := q.n.Root + "/.onyx-host/deployment"
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if _, e := q.a.enterMutation(context.Background()); !errors.Is(e, errRuntimePending) {
		t.Fatal("standalone staging allowed", e)
	}
}
