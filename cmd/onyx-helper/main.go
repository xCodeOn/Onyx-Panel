// onyx-helper owns typed host helper entry points; production qualification
// is mandatory and unavailable in this source-only preview.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/xCodeOn/Onyx-Panel/next/internal/app"
	"github.com/xCodeOn/Onyx-Panel/next/internal/hosthelpers"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
)

func run(ctx context.Context, args []string) error {
	if len(args) == 0 || ((args[0] != "system-job" && args[0] != "restore-job") || len(args) != 1) && !hosthelpers.ValidInvocation(args[0], args[1:]) {
		return errors.New("invalid host helper invocation")
	}
	// The shared fixed-path verification gate rejects before any host access.
	version, expected, err := migrate.VerifyInstalledReleaseArtifact("bin/onyx-helper")
	if err != nil {
		return err
	}
	permit, err := migrate.LoadRuntimePermit(version, migrate.NativePanelBinary)
	if err != nil {
		return err
	}
	// Bind the running executable, not merely a potentially substituted path,
	// to the current signed release manifest.
	f, err := os.Open("/proc/self/exe")
	if err != nil {
		return errors.New("running helper identity unavailable")
	}
	defer f.Close()
	h := sha256.New()
	const bound = 128 << 20
	n, err := io.Copy(h, io.LimitReader(f, bound+1))
	if err != nil || n == 0 || n > bound || hex.EncodeToString(h.Sum(nil)) != expected {
		return errors.New("running helper digest mismatch")
	}
	if args[0] == "restore-job" {
		return app.RunQualifiedRestoreJob(ctx, permit)
	}
	if args[0] == "system-job" {
		return app.RunQualifiedSystemJob(ctx, permit)
	}
	return hosthelpers.RunQualified(ctx, permit, args[0], args[1:])
}
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
