package main

import (
	"context"
	"errors"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"testing"
)

func TestHelperRejectsBeforeHostAccess(t *testing.T) {
	for _, args := range [][]string{{"awg-run", "0123456789abcdef"}, {"awg-up", "0123456789abcdef"}, {"awg-down", "0123456789abcdef"}, {"tls-sync", "--maintain"}, {"refresh-mtproxy"}, {"firewall-init"}} {
		if e := run(context.Background(), args); !errors.Is(e, migrate.ErrProductionLocked) {
			t.Fatal(args, e)
		}
	}
	for _, args := range [][]string{{}, {"awg-run", "../../root"}, {"tls-sync", "--other"}, {"firewall-init", "evil"}} {
		if e := run(context.Background(), args); e == nil {
			t.Fatal(args)
		}
	}
}
