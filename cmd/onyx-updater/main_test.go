package main

import (
	"context"
	"errors"
	"testing"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
)

func TestComponentWorkerFixedInvocationGate(t *testing.T) {
	if e := runComponentJob(context.Background(), []string{"--prefix", "/"}); !errors.Is(e, migrate.ErrProductionLocked) {
		t.Fatal(e)
	}
	for _, args := range [][]string{{}, {"--prefix", "/tmp"}, {"--prefix", "/", "--force"}, {"--package", "/evil"}} {
		if e := runComponentJob(context.Background(), args); e == nil {
			t.Fatal(args)
		}
	}
}
