package migrate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

func TestOperatorMigrationExactJournalBinding(t *testing.T) {
	op, opKey, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	qual, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	m := update.Manifest{Format: 1, Version: "4.0.0", Sequence: 1, Files: []update.Artifact{
		{Path: "bin/onyx-panel", Mode: 0755, Size: 100, SHA256: strings.Repeat("a", 64), Service: "onyx-panel"},
		{Path: "bin/onyx-updater", Mode: 0755, Size: 100, SHA256: strings.Repeat("b", 64)},
	}}
	signed, e := update.Sign(m, key)
	if e != nil {
		t.Fatal(e)
	}
	_, id, e := signed.Verify(pub)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Unix(1800000000, 0)
	auth := OperatorDeploymentAuthorization{
		Format: 1, Scope: ScopeOperatorAccepted, Operation: OperatorMigratePanel,
		MachineBinding: strings.Repeat("c", 64), Source: update.ReleaseIdentity{Version: LegacyVersion},
		Target:      update.ReleaseIdentity{Version: m.Version, Sequence: m.Sequence, ManifestID: id},
		PanelSHA256: m.Files[0].SHA256, UpdaterSHA256: m.Files[1].SHA256, IssuedAt: now.Unix() - 10, ExpiresAt: now.Unix() + 600,
	}
	s, e := SignOperatorDeploymentAuthorization(auth, opKey)
	if e != nil {
		t.Fatal(e)
	}
	v, e := s.Verify(OperatorDeploymentContext{Operation: auth.Operation, MachineBinding: auth.MachineBinding, Source: auth.Source, Release: signed, OperatorKey: op, ReleaseKey: pub, QualificationKey: qual, Now: now})
	if e != nil {
		t.Fatal(e)
	}
	operatorID, e := verifyOperatorMigrationIdentity(v, m, id, auth.PanelSHA256)
	if e != nil {
		t.Fatal(e)
	}
	j := releaseReceipt{Format: 1, Phase: "prepared", ReleaseID: id, Target: m.Version, BinaryHash: auth.PanelSHA256, OperatorAuthorizationID: operatorID}
	if e = verifyOperatorMigrationJournal(j, v); e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*releaseReceipt)
	}{
		{"absent acceptance", func(j *releaseReceipt) { j.OperatorAuthorizationID = "" }},
		{"other acceptance", func(j *releaseReceipt) { j.OperatorAuthorizationID = strings.Repeat("d", 64) }},
		{"other release ID", func(j *releaseReceipt) { j.ReleaseID = strings.Repeat("e", 64) }},
		{"other panel", func(j *releaseReceipt) { j.BinaryHash = strings.Repeat("f", 64) }},
		{"other version", func(j *releaseReceipt) { j.Target = "4.0.1" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := j
			tc.mutate(&bad)
			if verifyOperatorMigrationJournal(bad, v) == nil {
				t.Fatal("mismatched operator journal accepted")
			}
		})
	}
	wrong := m
	wrong.Sequence++
	if _, e = verifyOperatorMigrationIdentity(v, wrong, id, auth.PanelSHA256); e == nil {
		t.Fatal("wrong manifest sequence accepted")
	}
	if _, e = verifyOperatorMigrationIdentity(VerifiedOperatorDeploymentAuthorization{}, m, id, auth.PanelSHA256); e == nil {
		t.Fatal("zero authorization accepted")
	}
	if _, e = NewOperatorRuntimePermit(v); e == nil {
		t.Fatal("pure signed fixture minted real operator permit")
	}
	request := ReleaseMigrationRequest{Release: signed, Operator: &v}
	if _, e = NewQualifiedReleaseMigration(request, pub, qual); !errors.Is(e, ErrProductionLocked) {
		t.Fatalf("unverified local host authorization not refused: %v", e)
	}
	engine := ReleaseMigrationEngine{Root: t.TempDir(), WorkDir: t.TempDir(), ReleaseKey: pub, QualificationKey: qual, operator: &v}
	if _, e = engine.Apply(context.Background(), request); e == nil {
		t.Fatal("operator accepted by fixture engine")
	}
}
