package hosthelpers

import (
	"bytes"
	"context"
	"errors"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

type FirewallRuntime interface {
	OwnedTableExists(context.Context) (bool, error)
	// Adapter must apply typed owned rules, never execute a script.
	ApplyInitialOwnedTable(context.Context) error
}

// FirewallInit applies only the empty initial owned table. Existing tables
// are left unchanged; ongoing reconciles use the separate platform adapter.
func FirewallInit(ctx context.Context, root string, r FirewallRuntime) (bool, error) {
	return firewallInit(ctx, root, r, nil)
}
func firewallInit(ctx context.Context, root string, r FirewallRuntime, permit *migrate.RuntimePermit) (bool, error) {
	if e := helperRoot(root, permit); e != nil {
		return false, e
	}
	if r == nil {
		return false, errors.New("firewall runtime required")
	}
	exists, e := r.OwnedTableExists(ctx)
	if e != nil || exists {
		return false, e
	}
	p, e := rooted(root, "usr/local/sbin/onyx-panel-user-firewall")
	if e != nil {
		return false, e
	}
	b, _, e := readRegular(p, 1<<20, false)
	if e != nil {
		return false, e
	}
	fw, e := protocols.RenderFirewall(protocols.DeploymentState{}, nil)
	if e != nil {
		return false, e
	}
	if !bytes.Equal(b, []byte(fw.Script.Content)) {
		return false, errors.New("initial firewall candidate differs from renderer")
	}
	if e = r.ApplyInitialOwnedTable(ctx); e != nil {
		return false, e
	}
	exists, e = r.OwnedTableExists(ctx)
	if e != nil || !exists {
		return false, errors.New("initial firewall not confirmed")
	}
	return true, nil
}
