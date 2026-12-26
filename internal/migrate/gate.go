// Package migrate models a crash-recoverable 3.1.5 panel-only migration in
// private fixture roots. It never authorizes or invokes production services.
package migrate

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"sort"
)

const LegacyVersion = "3.1.5"
const SourceFresh = "fresh"
const ScopeFixture = "fixture"
const ScopeProduction = "production"

// These qualification categories must each be established independently
// before a future production manifest can be approved.
var required = []string{
	"api-parity", "ui-parity", "client-and-subscription-roundtrip", "domain-and-private-route",
	"protocols-and-live-connections", "backup-and-restore", "auth-and-roles",
	"installer-and-rollback", "linux-service-health", "security-and-performance",
}

func RequiredQualifications() []string {
	r := append([]string(nil), required...)
	sort.Strings(r)
	return r
}

// Manifest is a separately signed qualification receipt for one exact binary.
// Fixture receipts are synthetic and can never authorize a real migration.
type Manifest struct {
	Format       int      `json:"format"`
	Source       string   `json:"source"`
	Target       string   `json:"target"`
	Scope        string   `json:"scope"`
	BinarySHA256 string   `json:"binary_sha256"`
	Passed       []string `json:"passed"`
}
type SignedManifest struct{ Manifest, Signature []byte }

var versionPattern = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.-]+)?$`)

func validate(m Manifest) error {
	h, err := hex.DecodeString(m.BinarySHA256)
	if err != nil || len(h) != 32 || m.Format != 1 || (m.Source != SourceFresh && !versionPattern.MatchString(m.Source)) || !versionPattern.MatchString(m.Target) || m.Target == m.Source || (m.Scope != ScopeFixture && m.Scope != ScopeProduction) {
		return errors.New("invalid migration qualification manifest")
	}
	if len(m.Passed) != len(required) {
		return errors.New("incomplete qualification manifest")
	}
	seen := map[string]bool{}
	for _, v := range m.Passed {
		if seen[v] {
			return errors.New("duplicate qualification")
		}
		seen[v] = true
	}
	for _, v := range required {
		if !seen[v] {
			return errors.New("missing qualification")
		}
	}
	return nil
}
func Sign(m Manifest, key ed25519.PrivateKey) (SignedManifest, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedManifest{}, errors.New("invalid migration signing key")
	}
	if err := validate(m); err != nil {
		return SignedManifest{}, err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return SignedManifest{}, err
	}
	return SignedManifest{Manifest: raw, Signature: ed25519.Sign(key, raw)}, nil
}
func (s SignedManifest) Verify(key ed25519.PublicKey) (Manifest, error) {
	var m Manifest
	if len(s.Manifest) == 0 || len(s.Manifest) > 64<<10 || len(key) != ed25519.PublicKeySize || len(s.Signature) != ed25519.SignatureSize || !ed25519.Verify(key, s.Manifest, s.Signature) {
		return m, errors.New("migration qualification signature not verified")
	}
	d := json.NewDecoder(bytes.NewReader(s.Manifest))
	d.DisallowUnknownFields()
	if err := d.Decode(&m); err != nil {
		return m, errors.New("invalid qualification JSON")
	}
	if _, err := d.Token(); err != io.EOF {
		return m, errors.New("trailing qualification JSON")
	}
	// Canonical representation prevents duplicate JSON keys/ambiguous fields.
	raw, err := json.Marshal(m)
	if err != nil || !bytes.Equal(raw, s.Manifest) {
		return m, errors.New("qualification manifest is not canonical")
	}
	return m, validate(m)
}

// ProductionAllowed is deliberately hard false even for otherwise valid
// signed production receipts: the current Go binary refuses live state roots.
func ProductionAllowed() bool { return false }
