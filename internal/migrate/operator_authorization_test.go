package migrate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
)

func TestOperatorDeploymentAuthorization(t *testing.T) {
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
	panel, updater := strings.Repeat("a", 64), strings.Repeat("b", 64)
	m := update.Manifest{Format: 1, Version: "4.0.1", Sequence: 2, Files: []update.Artifact{
		{Path: "bin/onyx-panel", SHA256: panel, Size: 111, Mode: 0755},
		{Path: "bin/onyx-updater", SHA256: updater, Size: 222, Mode: 0755},
		{Path: "bin/onyx-helper", SHA256: strings.Repeat("c", 64), Size: 333, Mode: 0755},
	}}
	release, e := update.Sign(m, key)
	if e != nil {
		t.Fatal(e)
	}
	_, id, e := release.Verify(pub)
	if e != nil {
		t.Fatal(e)
	}
	nonce := bytes.Repeat([]byte{7}, 32)
	machine, e := ComputeOperatorMachineBinding(strings.Repeat("1", 32), nonce)
	if e != nil {
		t.Fatal(e)
	}
	otherMachine, e := ComputeOperatorMachineBinding(strings.Repeat("2", 32), nonce)
	if e != nil || otherMachine == machine {
		t.Fatal("different machine not bound", e)
	}
	otherNonce, e := ComputeOperatorMachineBinding(strings.Repeat("1", 32), bytes.Repeat([]byte{8}, 32))
	if e != nil || otherNonce == machine {
		t.Fatal("different nonce not bound", e)
	}
	now := time.Unix(1800000000, 0)
	source := update.ReleaseIdentity{Version: "4.0.0", Sequence: 1, ManifestID: strings.Repeat("d", 64)}
	target := update.ReleaseIdentity{Version: m.Version, Sequence: m.Sequence, ManifestID: id}
	a := OperatorDeploymentAuthorization{Format: 1, Scope: ScopeOperatorAccepted, Operation: OperatorUpdatePanel, MachineBinding: machine, Source: source, Target: target, PanelSHA256: panel, UpdaterSHA256: updater, IssuedAt: now.Unix() - 10, ExpiresAt: now.Unix() + 600}
	c := OperatorDeploymentContext{Operation: a.Operation, MachineBinding: machine, Source: source, Release: release, OperatorKey: op, ReleaseKey: pub, QualificationKey: qual, Now: now}
	sign := func(t *testing.T, a OperatorDeploymentAuthorization) SignedOperatorDeploymentAuthorization {
		t.Helper()
		s, e := SignOperatorDeploymentAuthorization(a, opKey)
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	s := sign(t, a)
	v, e := s.Verify(c)
	if e != nil {
		t.Fatal(e)
	}
	got, digest, ok := v.Identity()
	if !ok || got != a || !operatorHash(digest) {
		t.Fatal(got, digest, ok)
	}
	if _, _, ok = (VerifiedOperatorDeploymentAuthorization{}).Identity(); ok {
		t.Fatal("zero authorization verified")
	}
	// The independent gate and qualification parser cannot interpret operator
	// acceptance as a production receipt.
	if ProductionAllowed() {
		t.Fatal("production gate changed")
	}
	if _, e = (SignedManifest{s.Authorization, s.Signature}).Verify(op); e == nil {
		t.Fatal("operator acceptance passed independent qualification")
	}
	if _, e = NewRuntimePermit(RuntimeQualification{Receipt: SignedManifest{s.Authorization, s.Signature}, TrustedKey: op, Source: source.Version, Target: target.Version, Binary: []byte("fixture")}); e == nil {
		t.Fatal("operator acceptance minted runtime permit")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*OperatorDeploymentContext)
	}{
		{"wrong machine", func(c *OperatorDeploymentContext) { c.MachineBinding = otherMachine }},
		{"wrong nonce", func(c *OperatorDeploymentContext) { c.MachineBinding = otherNonce }},
		{"wrong action", func(c *OperatorDeploymentContext) { c.Operation = OperatorMigratePanel }},
		{"wrong source", func(c *OperatorDeploymentContext) { c.Source.ManifestID = strings.Repeat("a", 64) }},
		{"wrong source sequence", func(c *OperatorDeploymentContext) { c.Source.Sequence++ }},
		{"expired", func(c *OperatorDeploymentContext) { c.Now = now.Add(10 * time.Minute) }},
		{"future", func(c *OperatorDeploymentContext) { c.Now = now.Add(-time.Hour) }},
		{"invalid clock", func(c *OperatorDeploymentContext) { c.Now = time.Time{} }},
		{"wrong operator key", func(c *OperatorDeploymentContext) { c.OperatorKey = bytes.Repeat([]byte{3}, 32) }},
		{"key reused release", func(c *OperatorDeploymentContext) { c.OperatorKey = pub }},
		{"key reused qualification", func(c *OperatorDeploymentContext) { c.OperatorKey = qual }},
		{"key reused between release and qualification", func(c *OperatorDeploymentContext) { c.QualificationKey = pub }},
		{"wrong qualification key size", func(c *OperatorDeploymentContext) { c.QualificationKey = nil }},
		{"wrong release key", func(c *OperatorDeploymentContext) { c.ReleaseKey = bytes.Repeat([]byte{3}, 32) }},
		{"changed release bytes", func(c *OperatorDeploymentContext) {
			c.Release.Manifest = append(append([]byte{}, release.Manifest...), '\n')
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := c
			tc.mutate(&bad)
			if _, e := s.Verify(bad); e == nil {
				t.Fatal("untrusted context accepted")
			}
		})
	}
	for _, tc := range []struct {
		name   string
		mutate func(*OperatorDeploymentAuthorization)
	}{
		{"production scope", func(a *OperatorDeploymentAuthorization) { a.Scope = ScopeProduction }},
		{"fixture scope", func(a *OperatorDeploymentAuthorization) { a.Scope = ScopeFixture }},
		{"wildcard operation", func(a *OperatorDeploymentAuthorization) { a.Operation = "*" }},
		{"unknown recovery action", func(a *OperatorDeploymentAuthorization) { a.Operation = "recover-pending" }},
		{"wrong target id", func(a *OperatorDeploymentAuthorization) { a.Target.ManifestID = strings.Repeat("e", 64) }},
		{"wrong target seq", func(a *OperatorDeploymentAuthorization) { a.Target.Sequence++ }},
		{"wrong target version", func(a *OperatorDeploymentAuthorization) { a.Target.Version = "4.0.2" }},
		{"wrong panel digest", func(a *OperatorDeploymentAuthorization) { a.PanelSHA256 = strings.Repeat("e", 64) }},
		{"wrong updater digest", func(a *OperatorDeploymentAuthorization) { a.UpdaterSHA256 = strings.Repeat("e", 64) }},
		{"stale update seq", func(a *OperatorDeploymentAuthorization) { a.Target.Sequence = a.Source.Sequence }},
		{"same update version", func(a *OperatorDeploymentAuthorization) { a.Target.Version = a.Source.Version }},
		{"lifetime activation", func(a *OperatorDeploymentAuthorization) { a.ExpiresAt = 0 }},
		{"overlong activation", func(a *OperatorDeploymentAuthorization) { a.ExpiresAt = a.IssuedAt + 86401 }},
		{"noncanonical machine hash", func(a *OperatorDeploymentAuthorization) { a.MachineBinding = strings.ToUpper(a.MachineBinding) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := a
			tc.mutate(&bad)
			raw, _ := json.Marshal(bad)
			wrong := SignedOperatorDeploymentAuthorization{raw, ed25519.Sign(opKey, operatorSignedBytes(raw))}
			if _, e := wrong.Verify(c); e == nil {
				t.Fatal("signed invalid authorization accepted")
			}
		})
	}
	for _, raw := range [][]byte{
		append(append([]byte{}, s.Authorization...), '\n'),
		[]byte(strings.Replace(string(s.Authorization), `"format":1`, `"FORMAT":1`, 1)),
		[]byte(strings.Replace(string(s.Authorization), `"format":1`, `"format":1,"FORMAT":1`, 1)),
		[]byte(strings.Replace(string(s.Authorization), `"format":1`, `"format":1,"passed":["api-parity"]`, 1)),
	} {
		if _, e := (SignedOperatorDeploymentAuthorization{raw, ed25519.Sign(opKey, operatorSignedBytes(raw))}).Verify(c); e == nil {
			t.Fatal("noncanonical or qualification data accepted")
		}
	}
	if _, e = (SignedOperatorDeploymentAuthorization{s.Authorization, ed25519.Sign(opKey, s.Authorization)}).Verify(c); e == nil {
		t.Fatal("signature lacking operator domain accepted")
	}
	// Modifying any other signed artifact changes full manifest ID, even
	// when the panel/updater digests and release version stay unchanged.
	changed := m
	changed.Files = append([]update.Artifact{}, m.Files...)
	changed.Files[2].SHA256 = strings.Repeat("e", 64)
	changedRelease, e := update.Sign(changed, key)
	if e != nil {
		t.Fatal(e)
	}
	cc := c
	cc.Release = changedRelease
	if _, e = s.Verify(cc); e == nil {
		t.Fatal("changed auxiliary artifact accepted")
	}
	for _, action := range []string{OperatorFreshInstall, OperatorMigratePanel, OperatorRunInstalled} {
		t.Run(action, func(t *testing.T) {
			a2, c2 := a, c
			a2.Operation, c2.Operation = action, action
			switch action {
			case OperatorFreshInstall:
				a2.Source = update.ReleaseIdentity{Version: SourceFresh}
			case OperatorMigratePanel:
				a2.Source = update.ReleaseIdentity{Version: LegacyVersion}
			case OperatorRunInstalled:
				a2.Source = target
				a2.ExpiresAt = 0
				c2.Now = now.Add(365 * 24 * time.Hour)
			}
			c2.Source = a2.Source
			if _, e := sign(t, a2).Verify(c2); e != nil {
				t.Fatal(e)
			}
			c2.Operation = OperatorUpdatePanel
			if _, e := sign(t, a2).Verify(c2); e == nil {
				t.Fatal("operation substitution accepted")
			}
		})
	}
}

func TestOperatorMachineBindingInvalid(t *testing.T) {
	for _, tc := range []struct {
		id    string
		nonce []byte
	}{
		{"", bytes.Repeat([]byte{1}, 32)},
		{strings.Repeat("0", 32), bytes.Repeat([]byte{1}, 32)},
		{strings.Repeat("A", 32), bytes.Repeat([]byte{1}, 32)},
		{strings.Repeat("1", 32) + "\n", bytes.Repeat([]byte{1}, 32)},
		{strings.Repeat("1", 32), nil},
		{strings.Repeat("1", 32), make([]byte, 32)},
		{strings.Repeat("1", 32), bytes.Repeat([]byte{1}, 33)},
	} {
		if _, e := ComputeOperatorMachineBinding(tc.id, tc.nonce); e == nil {
			t.Fatal("invalid machine binding accepted")
		}
	}
}
