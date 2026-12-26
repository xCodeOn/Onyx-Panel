package update

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// readinessJournal accepts only the exact engine-owned finalizing transaction
// for the active immutable release. It never grants permission to mutate.
func (e Engine) readinessJournal(expectedID string, candidateStartup bool) ([]byte, error) {
	path := filepath.Join(e.Root, journalName)
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("active release readiness journal unavailable")
	}
	f := os.NewFile(uintptr(fd), "update readiness journal")
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > maxManifestBytes {
		return nil, errors.New("unsafe release readiness journal")
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || owner.Nlink != 1 {
		return nil, errors.New("release readiness journal owner rejected")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxManifestBytes+1))
	if err != nil || int64(len(raw)) != st.Size() || len(raw) > maxManifestBytes {
		return nil, errors.New("release readiness journal changed")
	}
	var t transaction
	if err = decodeStrict(raw, &t); err != nil {
		return nil, errors.New("invalid release readiness journal")
	}
	canonical, err := json.Marshal(t)
	if err != nil || !bytes.Equal(raw, canonical) || !validHash(t.Previous) || !validHash(t.Next) || t.Previous == t.Next || len(t.Services) != 1 || (t.Services[0] != "onyx-panel" && t.Services[0] != "onyx-panel.service") {
		return nil, errors.New("invalid qualified readiness transaction")
	}
	switch t.Phase {
	case "switching":
		if !candidateStartup || t.Next != expectedID {
			return nil, errors.New("switching candidate identity not allowed")
		}
	case "rollback":
		if !candidateStartup || t.Previous != expectedID {
			return nil, errors.New("rollback candidate identity not allowed")
		}
	case "finalizing":
		if t.Next != expectedID {
			return nil, errors.New("finalizing release identity mismatch")
		}
	case "rollback-finalizing":
		if t.Previous != expectedID {
			return nil, errors.New("rollback finalizing release identity mismatch")
		}
	default:
		return nil, errors.New("release not in read-only finalizing phase")
	}
	return raw, nil
}

// VerifyActiveForReadiness verifies the complete signed selected tree while a
// matching externally supervised panel update is FINALIZING (or no update is
// pending). Unlike Plan, this read-only API is deliberately usable before the
// worker can delete its journal after the application's full health response.
// It grants no controller/scheduler authority and performs no recovery or IO
// other than reading trusted metadata and artifact bytes.
func (e Engine) VerifyActiveForReadiness(ctx context.Context, expectedID string) (Manifest, error) {
	return e.verifyActiveReadOnly(ctx, expectedID, false)
}

// VerifyActiveForCandidateStartup verifies the exact signed active tree when
// the supervised worker has selected its switching or rollback candidate,
// before candidate health has allowed the journal to reach finalizing. It
// never grants mutation or full runtime authority; panel startup must keep
// ordinary requests/workers disabled under the maintenance journal.
func (e Engine) VerifyActiveForCandidateStartup(ctx context.Context, expectedID string) (Manifest, error) {
	return e.verifyActiveReadOnly(ctx, expectedID, true)
}

func (e Engine) verifyActiveReadOnly(ctx context.Context, expectedID string, candidateStartup bool) (Manifest, error) {
	if !validHash(expectedID) {
		return Manifest{}, errors.New("invalid expected active release")
	}
	if err := e.rootCheck(false); err != nil {
		return Manifest{}, err
	}
	before, err := e.readinessJournal(expectedID, candidateStartup)
	if err != nil {
		return Manifest{}, err
	}
	active, err := e.currentID()
	if err != nil || active != expectedID {
		return Manifest{}, errors.New("active release identity differs")
	}
	verified, err := e.verifiedTree(ctx, expectedID)
	if err != nil {
		return Manifest{}, err
	}
	active, err = e.currentID()
	if err != nil || active != expectedID {
		return Manifest{}, errors.New("active release changed during verification")
	}
	after, err := e.readinessJournal(expectedID, candidateStartup)
	if err != nil || !bytes.Equal(before, after) {
		return Manifest{}, errors.New("release readiness journal changed during verification")
	}
	return verified.manifest, nil
}
