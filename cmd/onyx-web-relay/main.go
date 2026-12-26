// SPDX-License-Identifier: MIT
// onyx-web-relay is an independently implemented local WEB relay. It is not
// affiliated with or built from upstream relay source.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/webrelay"
)

func run(ctx context.Context, args []string, out, diagnostic io.Writer) error {
	fs := flag.NewFlagSet("onyx-web-relay", flag.ContinueOnError)
	fs.SetOutput(diagnostic)
	path := fs.String("config", "/etc/tproxy-server/config.json", "private relay configuration file")
	profiles := fs.String("profiles-file", "", "explicit private profile catalogue override")
	check := fs.Bool("check", false, "validate configuration and catalogue without starting or creating files")
	if e := fs.Parse(args); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return nil
		}
		return errors.New("invalid relay command options")
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected relay command arguments")
	}
	cfg, e := webrelay.LoadConfigWithProfiles(*path, *profiles)
	if e != nil {
		return e
	}
	if *check {
		fmt.Fprintln(out, "Configuration OK")
		return nil
	}

	// Reserve both endpoints before creating runtime state. One failed bind
	// never leaves a half-started service or a public admin handler.
	pub, e := net.Listen("tcp", cfg.Listen)
	if e != nil {
		return errors.New("could not bind relay public listener")
	}
	defer pub.Close()
	adm, e := net.Listen("tcp", cfg.AdminListen)
	if e != nil {
		return errors.New("could not bind relay admin listener")
	}
	defer adm.Close()
	h, e := webrelay.NewHandler(cfg)
	if e != nil {
		return errors.New("could not initialize relay transport")
	}
	defer h.Close()
	var ready atomic.Bool
	probe := webrelay.NewBackendReadiness(cfg)
	admin := webrelay.AdminHandler(cfg, func() bool { return ready.Load() && probe() }, func() webrelay.AdminStats {
		v := h.Stats()
		return webrelay.AdminStats{Bootstraps: uint64(v.Bootstraps), Sessions: uint64(v.Sessions), Streams: v.Streams, Requests: v.Requests, Rejected: v.Rejected, BackendTxBytes: v.BackendTxBytes, BackendRxBytes: v.BackendRxBytes}
	})
	newServer := func(handler http.Handler, admin bool) *http.Server {
		// Body size is enforced inside authenticated carrier handling; all
		// connections additionally have finite outer HTTP read/header limits.
		timeout := 90 * time.Second
		if admin {
			timeout = 15 * time.Second
		}
		return &http.Server{Handler: handler, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: timeout, WriteTimeout: timeout, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	}
	pserver := newServer(h, false)
	aserver := newServer(admin, true)
	errch := make(chan error, 2)
	ready.Store(true)
	go func() { errch <- pserver.Serve(pub) }()
	go func() { errch <- aserver.Serve(adm) }()
	// Never print credentials, profile names, request data, or sensitive paths.
	fmt.Fprintln(out, "Onyx WEB relay started")
	var result error
	select {
	case <-ctx.Done():
	case e := <-errch:
		if e != nil && !errors.Is(e, http.ErrServerClosed) {
			result = errors.New("relay listener failed")
		}
	}
	ready.Store(false)
	// Hijacked websocket connections are owned by the runtime, not net/http.
	// Abort them before waiting for a bounded graceful HTTP shutdown.
	h.Close()
	shutdown, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	pdone := make(chan error, 1)
	go func() { pdone <- pserver.Shutdown(shutdown) }()
	ae := aserver.Shutdown(shutdown)
	pe := <-pdone
	if ae != nil {
		_ = aserver.Close()
	}
	if pe != nil {
		_ = pserver.Close()
	}
	if result == nil && (ae != nil || pe != nil) {
		result = errors.New("relay shutdown timeout")
	}
	return result
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if e := run(ctx, os.Args[1:], os.Stdout, os.Stderr); e != nil {
		fmt.Fprintln(os.Stderr, "onyx-web-relay:", e)
		os.Exit(1)
	}
}
