package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/app"
	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
)

// Only the immutable signed native installation may enter this path. The
// preview's hard gate rejects before a state file or listener is touched.
func runQualifiedPanel(listen, prefix, domain string) error {
	if !migrate.ProductionAllowed() && !migrate.OperatorTrialBuild() {
		return migrate.ErrProductionLocked
	}
	if listen != "127.0.0.1:8090" {
		if !migrate.ProductionAllowed() {
			return migrate.ErrProductionLocked
		}
		return errors.New("live panel requires its fixed loopback listener")
	}
	var version, digest, release string
	var permit *migrate.RuntimePermit
	var e error
	if migrate.ProductionAllowed() {
		version, digest, release, e = migrate.VerifyRunningReleaseArtifact("bin/onyx-panel")
		if e == nil {
			permit, e = migrate.LoadRuntimePermit(version, migrate.NativePanelBinary)
		}
	} else if migrate.OperatorTrialBuild() {
		version, digest, release, permit, e = migrate.LoadOperatorPanelRuntimePermit()
	} else {
		return migrate.ErrProductionLocked
	}
	if e != nil {
		return e
	}
	if permit == nil || !permit.AllowsLive(version, digest) || (permit.OperatorTrial() && !permit.OperatorInstalledRuntime()) {
		return errors.New("live panel authorization unavailable")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	base := app.Config{Paths: store.LegacyPaths(), Root: "/", Prefix: prefix, Domain: domain, Version: version, Lifetime: ctx, OperatorTrial: permit.OperatorTrial()}
	m := &app.MaintenanceHTTP{Reader: app.MaintenanceReader{Root: "/", ReleaseID: release, Permit: permit}, Prefix: prefix, Version: version, BinarySHA256: digest, OperatorTrial: permit.OperatorTrial()}
	srv, e := httpcore.LocalHTTP(listen, m)
	if e != nil {
		return e
	}
	serve := make(chan error, 1)
	build := make(chan error, 1)
	go func() { serve <- srv.ListenAndServe() }()
	go func() {
		build <- m.StartCandidate(ctx, func() error { return app.ValidateCandidate(base) }, func(c context.Context) (*app.NativeFixture, error) {
			return app.BuildQualifiedApplication(c, base, permit, release, digest)
		})
	}()
	var result error
	select {
	case e := <-serve:
		if !errors.Is(e, http.ErrServerClosed) {
			result = e
		}
	case e := <-build:
		if !errors.Is(e, context.Canceled) {
			result = e
		}
	case <-ctx.Done():
	}
	m.RuntimeReady(nil)
	stop()
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if e := httpcore.Shutdown(shutdown, srv); e != nil && result == nil {
		result = e
	}
	return result
}
