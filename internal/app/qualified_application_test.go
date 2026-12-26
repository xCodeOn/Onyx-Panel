package app

import (
	"context"
	"errors"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"testing"
)

func TestQualifiedApplicationGatePrecedesAllProviderIO(t *testing.T) {
	n, e := BuildQualifiedApplication(context.Background(), Config{}, nil, "", "")
	if n != nil || !errors.Is(e, migrate.ErrProductionLocked) {
		t.Fatalf("invalid result: %v", e)
	}
}
