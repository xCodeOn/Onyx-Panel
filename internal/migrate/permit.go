package migrate

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// RuntimeQualification is a pure, explicit receipt input. Binary bytes must
// have come from the independently verified staged artifact; no path or host
// IO is accepted by the permit constructor.
type RuntimeQualification struct {
	Receipt        SignedManifest
	TrustedKey     ed25519.PublicKey
	Source, Target string
	Binary         []byte
}

// RuntimePermit is intentionally opaque. A zero value, copied JSON or a
// fixture qualification is not authority. The hard source-preview production
// gate also invalidates every possible value until independently qualified.
type RuntimePermit struct {
	receiptDigest     [sha256.Size]byte
	binaryDigest      [sha256.Size]byte
	source            string
	target            string
	approved          bool
	operatorTrial     bool
	operatorOperation string
}

func verifyRuntimeQualification(q RuntimeQualification) (RuntimePermit, error) {
	var p RuntimePermit
	if len(q.Binary) == 0 || len(q.Binary) > maxBinary {
		return p, errors.New("qualified binary bytes required")
	}
	manifest, e := q.Receipt.Verify(q.TrustedKey)
	if e != nil {
		return p, e
	}
	digest := sha256.Sum256(q.Binary)
	if manifest.Scope != ScopeProduction || manifest.Source != q.Source || manifest.Target != q.Target || manifest.BinarySHA256 != hex.EncodeToString(digest[:]) {
		return p, errors.New("runtime qualification does not match exact production binary")
	}
	p.receiptDigest = sha256.Sum256(q.Receipt.Manifest)
	p.binaryDigest = digest
	p.source = manifest.Source
	p.target = manifest.Target
	p.approved = true
	return p, nil
}

// NewRuntimePermit refuses before any host access when the release gate is
// closed. It does not read a binary path, contact a service, trust environment
// configuration or grant a capability from a test receipt.
func NewRuntimePermit(q RuntimeQualification) (*RuntimePermit, error) {
	if !ProductionAllowed() {
		return nil, ErrProductionLocked
	}
	p, e := verifyRuntimeQualification(q)
	if e != nil {
		return nil, e
	}
	return &p, nil
}

// Allows checks the exact qualified target and binary digest at an eventual
// backend boundary. It can never return true in this preview.
func (p *RuntimePermit) Allows(target, binarySHA256 string) bool {
	if !ProductionAllowed() || p == nil || !p.approved {
		return false
	}
	return target == p.target && binarySHA256 == hex.EncodeToString(p.binaryDigest[:])
}

// ReceiptIdentity supports future trusted audit correlation only after the
// capability is valid; no user-supplied receipt path or key is exposed.
func (p *RuntimePermit) ReceiptIdentity() (string, bool) {
	if !ProductionAllowed() || p == nil || !p.approved {
		return "", false
	}
	return hex.EncodeToString(p.receiptDigest[:]), true
}
