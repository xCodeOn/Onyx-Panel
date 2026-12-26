package migrate

import (
	"context"
	"errors"
	"testing"
)

func TestRemoteCatalogProductionRefusesBeforeIO(t *testing.T) {
	for _, seed := range []bool{false, true} {
		if _, e := RunQualifiedRemoteUpdatePrepare(context.Background(), seed); !errors.Is(e, ErrProductionLocked) {
			t.Fatal("unqualified remote access not refused", e)
		}
	}
}
