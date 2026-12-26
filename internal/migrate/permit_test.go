package migrate

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
)

func TestRuntimePermitNeverUnlocksPreview(t *testing.T) {
	b := []byte("qualified test binary")
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	m := Manifest{Format: 1, Source: LegacyVersion, Target: "4.0.0", Scope: ScopeProduction, BinarySHA256: hash(b), Passed: RequiredQualifications()}
	s, e := Sign(m, key)
	if e != nil {
		t.Fatal(e)
	}
	q := RuntimeQualification{Receipt: s, TrustedKey: pub, Source: LegacyVersion, Target: m.Target, Binary: b}
	// Pure verification checks the contract; it's not an issued permit.
	candidate, e := verifyRuntimeQualification(q)
	if e != nil || candidate.Allows(m.Target, hash(b)) {
		t.Fatal("pure check produced authority", e)
	}
	if p, e := NewRuntimePermit(q); p != nil || !errors.Is(e, ErrProductionLocked) {
		t.Fatal("valid signed receipt bypassed closed gate")
	}
	if p := new(RuntimePermit); p.Allows(m.Target, hash(b)) {
		t.Fatal("zero permit accepted")
	}
	if identity, ok := candidate.ReceiptIdentity(); ok || identity != "" {
		t.Fatal("unissued permit identity disclosed")
	}
	m.Scope = ScopeFixture
	s, e = Sign(m, key)
	if e != nil {
		t.Fatal(e)
	}
	q.Receipt = s
	if _, e = verifyRuntimeQualification(q); e == nil {
		t.Fatal("fixture receipt granted production scope")
	}
	if p, e := NewRuntimePermit(q); p != nil || !errors.Is(e, ErrProductionLocked) {
		t.Fatal("fixture permit accepted")
	}
	m.Scope = ScopeProduction
	s, e = Sign(m, key)
	if e != nil {
		t.Fatal(e)
	}
	q.Receipt = s
	q.Binary = []byte("tampered")
	if _, e = verifyRuntimeQualification(q); e == nil {
		t.Fatal("binary digest mismatch accepted")
	}
	q.Binary = b
	q.Receipt.Signature[0] ^= 1
	if _, e = verifyRuntimeQualification(q); e == nil {
		t.Fatal("forged signature accepted")
	}
}
