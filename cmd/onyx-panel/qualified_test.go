package main

import (
	"errors"
	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"testing"
)

func TestQualifiedPanelGatePrecedesHostAccess(t *testing.T) {
	if e := runQualifiedPanel("0.0.0.0:80", "/bad", "bad"); !errors.Is(e, migrate.ErrProductionLocked) {
		t.Fatal(e)
	}
}
