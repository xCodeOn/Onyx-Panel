// MIT — Onyx Panel Next native Go development entry point.
//
// The release gate intentionally refuses real installations until all legacy
// contracts have been qualified. Isolated roots are required for testing.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/app"
	"github.com/xCodeOn/Onyx-Panel/next/internal/auth"
	"github.com/xCodeOn/Onyx-Panel/next/internal/httpcore"
	"github.com/xCodeOn/Onyx-Panel/next/internal/store"
	"github.com/xCodeOn/Onyx-Panel/next/internal/workers"
)

const version = "4.0.0-go-dev"

func isolated(root string) error {
	if !filepath.IsAbs(root) || filepath.Clean(root) == "/" {
		return errors.New("development requires an explicit, absolute isolated root")
	}
	path, err := filepath.EvalSymlinks(root)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		parent := filepath.Dir(root)
		if v, e := filepath.EvalSymlinks(parent); e != nil || v != parent {
			return errors.New("root parent must exist and not contain symlinks")
		}
		path = root
	}
	path = filepath.Clean(path)
	if path != filepath.Clean(root) || path == "/" || path == "/var" || path == "/etc" || path == "/opt" || strings.HasPrefix(path, "/etc/") || strings.HasPrefix(path, "/var/lib/onyx-panel") || strings.HasPrefix(path, "/opt/onyx-panel") {
		return errors.New("refusing live installation path")
	}
	return nil
}
func initLocal(p store.Paths, user string, in io.Reader) error {
	if user == "" || strings.ContainsAny(user, "\r\n\x00") || len(user) > 64 {
		return errors.New("invalid administrator name")
	}
	if _, err := os.Lstat(p.Data); !os.IsNotExist(err) {
		return errors.New("state already exists; initialization refused")
	}
	reader := bufio.NewReader(io.LimitReader(in, 4097))
	password, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return errors.New("could not read password")
	}
	password = strings.TrimRight(password, "\r\n")
	if len(password) < 8 || len(password) > 1024 {
		return errors.New("password must be 8–1024 bytes")
	}
	h, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(p.StateDir, 0700); err != nil {
		return err
	}
	if err = os.MkdirAll(p.ConfigDir, 0700); err != nil {
		return err
	}
	// New state exclusively: do not overwrite any partial or previous fixture.
	for _, file := range []string{p.Data, p.Users, p.Traffic, p.SessionKey} {
		if _, e := os.Lstat(file); !os.IsNotExist(e) {
			return errors.New("existing state files; refusing partial initialization")
		}
	}
	for _, item := range []struct {
		path string
		data store.Document
	}{
		{p.Users, store.Document{"users": []any{}, "subscriptions": []any{}}},
		{p.Traffic, store.Document{}},
		{p.Data, store.Document{"admin": store.Document{"user": user, "hash": h}, "expires": store.Document{}, "logins": []any{}, "seen_devices": []any{}, "api_keys": []any{}, "totp": store.Document{}}},
	} {
		if err = store.AtomicJSON(item.path, item.data); err != nil {
			return err
		}
	}
	_, err = auth.LoadOrCreateSessionKey(p.SessionKey)
	return err
}
func run() error {
	root := flag.String("root", "", "absolute isolated development state root (required)")
	listen := flag.String("listen", "127.0.0.1:8090", "loopback HTTP address")
	prefix := flag.String("panel-path", "/panel-test", "panel URL path")
	domain := flag.String("domain", "localhost", "configured domain for links")
	init := flag.Bool("init-local", false, "initialize an empty isolated root; password is read from stdin")
	username := flag.String("username", "admin", "administrator name for isolated initialization")
	showVersion := flag.Bool("version", false, "display version")
	check := flag.Bool("check-config", false, "verify isolated configuration and print redacted runtime binding readiness without listening")
	flag.Parse()
	if *showVersion {
		fmt.Println(version)
		return nil
	}
	if *root == "" {
		return errors.New("development preview: --root is required; production deployment is not qualified")
	}
	if filepath.Clean(*root) == "/" {
		if *root != "/" || *init || *check {
			return errors.New("invalid live panel invocation")
		}
		return runQualifiedPanel(*listen, *prefix, *domain)
	}
	if err := isolated(*root); err != nil {
		return err
	}
	paths := store.Under(*root)
	if *init && *check {
		return errors.New("--init-local and --check-config are mutually exclusive")
	}
	if *init {
		return initLocal(paths, *username, os.Stdin)
	}
	a, e := app.New(app.Config{Paths: paths, Root: *root, Prefix: *prefix, Domain: *domain, Version: version, Links: app.NativeLinks{Paths: paths, Domain: *domain}})
	if e != nil {
		return e
	}
	if *check {
		r, err := a.NativeWorkers(workers.Dependencies{})
		if err != nil {
			return err
		}
		out := struct {
			Version       string                   `json:"version"`
			Mode          string                   `json:"mode"`
			Runtime       app.CompositionReadiness `json:"runtime"`
			LiveQualified bool                     `json:"live_qualified"`
		}{version, "isolated-preview", a.RuntimeReadiness(r), false}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}
	srv, e := httpcore.LocalHTTP(*listen, a.Handler())
	if e != nil {
		return e
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ch := make(chan error, 1)
	go func() { ch <- srv.ListenAndServe() }()
	log.Printf("Onyx Next development preview is listening on %s; live mutations are disabled", *listen)
	select {
	case err := <-ch:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return httpcore.Shutdown(shutdown, srv)
	}
}
func main() {
	if e := run(); e != nil {
		log.Print(e)
		os.Exit(1)
	}
}
