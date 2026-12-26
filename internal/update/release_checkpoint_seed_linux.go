package update

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"golang.org/x/sys/unix"
)

// SeedReleaseIndexForInstalled is an explicit one-time onboarding operation
// for a verified native stable installation. The independently signed
// public index must name the exact installed signed manifest, not merely
// the same version. Caller must hold the installer lock and establish
// installed from Engine.CurrentReleaseIdentity. Existing checkpoint is
// never replaced, and this builds no release or production permit.
func SeedReleaseIndexForInstalled(ctx context.Context, directory string, s SignedReleaseIndex, key ed25519.PublicKey, now time.Time, installed ReleaseIdentity) (VerifiedReleaseIndex, error) {
	var zero VerifiedReleaseIndex
	if !validIdentity(installed) {
		return zero, errors.New("exact installed stable identity required for index seeding")
	}
	v, e := s.Verify(key, now, IndexCheckpoint{Installed: installed})
	if e != nil {
		return zero, e
	}
	identity, generation, indexID := v.IndexCheckpointCandidate()
	if identity != installed {
		return zero, errors.New("bootstrap index does not match installed release")
	}
	dir, e := trustedCheckpointDir(directory)
	if e != nil {
		return zero, e
	}
	defer unix.Close(dir)
	lock, e := lockCheckpoint(ctx, dir)
	if e != nil {
		return zero, e
	}
	defer unix.Close(lock)
	previous, exists, e := readCheckpoint(dir)
	if e != nil {
		return zero, e
	}
	if exists {
		return zero, errors.New("index checkpoint already provisioned")
	}
	next := diskCheckpoint{Format: 1, Installed: installed, Seen: identity, SeenGeneration: generation, SeenIndexID: indexID}
	if e = ctx.Err(); e != nil {
		return zero, e
	}
	if e = writeCheckpoint(dir, directory, lock, previous, false, next); e != nil {
		return zero, e
	}
	return v, nil
}
