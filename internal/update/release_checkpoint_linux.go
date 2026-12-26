package update

// A private durable monotonic index checkpoint. The caller must pass the
// signature-verified installed identity and create the private directory
// during authenticated fresh provisioning; this helper does not create it or
// alter any installed release. No production authorization is implied.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const checkpointName = "release-index-checkpoint.json"
const checkpointLockName = ".release-index-checkpoint.lock"
const checkpointMax = 4096

type diskCheckpoint struct {
	Format         int             `json:"format"`
	Installed      ReleaseIdentity `json:"installed"`
	Seen           ReleaseIdentity `json:"seen"`
	SeenGeneration uint64          `json:"seen_generation"`
	SeenIndexID    string          `json:"seen_index_id"`
}

func trustedCheckpointDir(path string) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return -1, errors.New("invalid checkpoint directory")
	}
	fd, e := unix.Open("/", unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return -1, e
	}
	uid := uint32(os.Geteuid())
	parts := strings.Split(strings.TrimPrefix(path, "/"), "/")
	for n, p := range parts {
		next, e := unix.Openat(fd, p, unix.O_DIRECTORY|unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e != nil {
			return -1, errors.New("unsafe checkpoint ancestor")
		}
		fd = next
		var st unix.Stat_t
		e = unix.Fstat(fd, &st)
		stickyBoundary := (n == 0 && p == "tmp") || (n == 1 && parts[0] == "var" && p == "tmp")
		if e != nil || (st.Uid != 0 && st.Uid != uid) || (st.Mode&0022 != 0 && (!stickyBoundary || st.Uid != 0 || st.Mode&unix.S_ISVTX == 0)) ||
			(n == len(parts)-1 && (st.Uid != uid || st.Mode&07777 != 0700)) {
			unix.Close(fd)
			return -1, errors.New("unsafe checkpoint directory permissions")
		}
	}
	return fd, nil
}

func checkpointStat(dir int, name string, fd int) (unix.Stat_t, error) {
	var st, named unix.Stat_t
	if e := unix.Fstat(fd, &st); e != nil {
		return st, e
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return st, errors.New("unsafe checkpoint file")
	}
	if e := unix.Fstatat(dir, name, &named, unix.AT_SYMLINK_NOFOLLOW); e != nil || named.Ino != st.Ino || named.Dev != st.Dev || named.Mode != st.Mode || named.Uid != st.Uid || named.Nlink != st.Nlink {
		return st, errors.New("checkpoint file changed")
	}
	return st, nil
}

func lockCheckpoint(ctx context.Context, dir int) (int, error) {
	return openCheckpointLock(ctx, dir, true)
}

func openCheckpointLock(ctx context.Context, dir int, write bool) (int, error) {
	var fd int
	var e error
	lockMode := unix.LOCK_SH
	if write {
		lockMode = unix.LOCK_EX
		fd, e = unix.Openat(dir, checkpointLockName, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
		if e == nil {
			if er := unix.Fsync(dir); er != nil {
				unix.Close(fd)
				return -1, er
			}
		} else if errors.Is(e, unix.EEXIST) {
			fd, e = unix.Openat(dir, checkpointLockName, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		}
	} else {
		fd, e = unix.Openat(dir, checkpointLockName, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	}
	if e != nil {
		return -1, errors.New("checkpoint lock unavailable")
	}
	for {
		if e = ctx.Err(); e != nil {
			unix.Close(fd)
			return -1, e
		}
		if st, e := checkpointStat(dir, checkpointLockName, fd); e != nil || st.Size != 0 {
			unix.Close(fd)
			return -1, errors.New("unsafe checkpoint lock")
		}
		e = unix.Flock(fd, lockMode|unix.LOCK_NB)
		if e == nil {
			break
		}
		if !errors.Is(e, unix.EWOULDBLOCK) && !errors.Is(e, unix.EINTR) {
			unix.Close(fd)
			return -1, e
		}
		select {
		case <-ctx.Done():
			unix.Close(fd)
			return -1, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
	if st, e := checkpointStat(dir, checkpointLockName, fd); e != nil || st.Size != 0 {
		unix.Close(fd)
		return -1, errors.New("checkpoint lock changed")
	}
	return fd, nil
}

func readCheckpoint(dir int) (diskCheckpoint, bool, error) {
	var out diskCheckpoint
	fd, e := unix.Openat(dir, checkpointName, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(e, unix.ENOENT) {
		return out, false, nil
	}
	if e != nil {
		return out, false, errors.New("checkpoint unavailable")
	}
	f := os.NewFile(uintptr(fd), checkpointName)
	defer f.Close()
	before, e := checkpointStat(dir, checkpointName, fd)
	if e != nil || before.Size <= 0 || before.Size > checkpointMax {
		return out, false, errors.New("checkpoint size or type rejected")
	}
	raw, e := io.ReadAll(io.LimitReader(f, checkpointMax+1))
	after, se := checkpointStat(dir, checkpointName, fd)
	if e != nil || se != nil || int64(len(raw)) != before.Size || before.Size != after.Size || before.Mtim != after.Mtim || before.Ctim != after.Ctim {
		return out, false, errors.New("checkpoint read changed")
	}
	if e = decodeStrict(raw, &out); e != nil {
		return out, false, errors.New("invalid checkpoint JSON")
	}
	canonical, e := json.Marshal(out)
	if e != nil || string(canonical) != string(raw) || out.Format != 1 || !validIdentity(out.Seen) || out.SeenGeneration == 0 || !validHash(out.SeenIndexID) || !validInstalled(out.Installed) {
		return out, false, errors.New("invalid checkpoint identity")
	}
	return out, true, nil
}

func validInstalled(i ReleaseIdentity) bool {
	if i == (ReleaseIdentity{}) {
		return true
	}
	_, ok := installedStableBase(i.Version)
	return ok && i.Sequence > 0 && validHash(i.ManifestID)
}

func verifyInstalledTransition(next, previous ReleaseIdentity) error {
	if !validInstalled(next) || !validInstalled(previous) {
		return errors.New("invalid installed identity")
	}
	if next == previous || previous == (ReleaseIdentity{}) {
		return nil
	}
	if next == (ReleaseIdentity{}) || next.Sequence <= previous.Sequence {
		return errors.New("installed release rollback or conflict")
	}
	// After initializing a historical RC/preview, all targets are stable.
	if !validIdentity(next) {
		return errors.New("unexpected installed preview transition")
	}
	return checkIndexIdentity(next, previous)
}

func checkpointDirUnchanged(path string, fd int) bool {
	now, e := trustedCheckpointDir(path)
	if e != nil {
		return false
	}
	defer unix.Close(now)
	var a, b unix.Stat_t
	return unix.Fstat(fd, &a) == nil && unix.Fstat(now, &b) == nil && a.Dev == b.Dev && a.Ino == b.Ino
}

func writeCheckpoint(dir int, path string, lock int, previous diskCheckpoint, exists bool, next diskCheckpoint) error {
	raw, e := json.Marshal(next)
	if e != nil || len(raw) > checkpointMax {
		return errors.New("invalid checkpoint write")
	}
	var random [16]byte
	if _, e = rand.Read(random[:]); e != nil {
		return e
	}
	name := ".index-" + hex.EncodeToString(random[:])
	fd, e := unix.Openat(dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), name)
	defer func() { f.Close(); unix.Unlinkat(dir, name, 0) }()
	if n, e := f.Write(raw); e != nil || n != len(raw) {
		return errors.New("checkpoint write incomplete")
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if _, e = checkpointStat(dir, name, fd); e != nil {
		return e
	}
	if _, e = checkpointStat(dir, checkpointLockName, lock); e != nil || !checkpointDirUnchanged(path, dir) {
		return errors.New("checkpoint directory or lock changed")
	}
	current, found, e := readCheckpoint(dir)
	if e != nil || found != exists || (exists && current != previous) {
		return errors.New("checkpoint changed during update")
	}
	if exists {
		e = unix.Renameat(dir, name, dir, checkpointName)
	} else {
		e = unix.Renameat2(dir, name, dir, checkpointName, unix.RENAME_NOREPLACE)
	}
	if e != nil {
		return e
	}
	if e = unix.Fsync(dir); e != nil {
		return e
	}
	after, found, e := readCheckpoint(dir)
	if e != nil || !found || after != next || !checkpointDirUnchanged(path, dir) {
		return errors.New("checkpoint publication not confirmed")
	}
	return nil
}

// AcceptReleaseIndex atomically verifies and persists a monotonic checkpoint.
// A missing checkpoint is allowed only with explicit initializeFresh and zero
// installed identity (verified by caller); existing systems must migrate with
// a separately provisioned checkpoint. Same-generation retry is permitted;
// the caller must check independent qualification before any installation.
func AcceptReleaseIndex(ctx context.Context, directory string, s SignedReleaseIndex, key ed25519.PublicKey, now time.Time, installed ReleaseIdentity, initializeFresh bool) (VerifiedReleaseIndex, error) {
	var zero VerifiedReleaseIndex
	if !validInstalled(installed) || (initializeFresh && installed != (ReleaseIdentity{})) {
		return zero, errors.New("checkpoint initialization forbidden for existing installation")
	}
	dir, e := trustedCheckpointDir(directory)
	if e != nil {
		return zero, e
	}
	defer unix.Close(dir)
	if !initializeFresh {
		// Avoid creating even a lock file on an uninitialized existing
		// system. Re-read under lock below; this is only an early refusal.
		var st unix.Stat_t
		if e = unix.Fstatat(dir, checkpointName, &st, unix.AT_SYMLINK_NOFOLLOW); e != nil {
			return zero, errors.New("required index checkpoint missing or unavailable")
		}
	}
	lock, e := lockCheckpoint(ctx, dir)
	if e != nil {
		return zero, e
	}
	defer unix.Close(lock)
	previous, exists, e := readCheckpoint(dir)
	if e != nil {
		return zero, e
	}
	if !exists && !initializeFresh {
		return zero, errors.New("required index checkpoint missing")
	}
	if exists && initializeFresh {
		return zero, errors.New("checkpoint already initialized")
	}
	if e = verifyInstalledTransition(installed, previous.Installed); e != nil {
		return zero, e
	}
	c := IndexCheckpoint{Installed: installed, Seen: previous.Seen, SeenGeneration: previous.SeenGeneration, SeenIndexID: previous.SeenIndexID}
	v, e := s.Verify(key, now, c)
	if e != nil {
		return zero, e
	}
	id, generation, indexID := v.IndexCheckpointCandidate()
	next := diskCheckpoint{Format: 1, Installed: installed, Seen: id, SeenGeneration: generation, SeenIndexID: indexID}
	if e = ctx.Err(); e != nil {
		return zero, e
	}
	if !exists || next != previous {
		if e = writeCheckpoint(dir, directory, lock, previous, exists, next); e != nil {
			return zero, e
		}
	} else if !checkpointDirUnchanged(directory, dir) {
		return zero, errors.New("checkpoint directory changed")
	}
	return v, nil
}

// VerifyAcceptedReleaseIndex is a read-only, locked check of the exact
// highest accepted signed index. It does not create missing state/lock files,
// advance generation, authorize installation or change the installed identity.
// Use this for catalog visibility; activation must recheck while also holding
// the qualified installer's serialization lock.
func VerifyAcceptedReleaseIndex(ctx context.Context, directory string, s SignedReleaseIndex, key ed25519.PublicKey, now time.Time, installed ReleaseIdentity) (VerifiedReleaseIndex, error) {
	var zero VerifiedReleaseIndex
	if !validInstalled(installed) {
		return zero, errors.New("invalid installed identity")
	}
	dir, e := trustedCheckpointDir(directory)
	if e != nil {
		return zero, e
	}
	defer unix.Close(dir)
	lock, e := openCheckpointLock(ctx, dir, false)
	if e != nil {
		return zero, e
	}
	defer unix.Close(lock)
	previous, exists, e := readCheckpoint(dir)
	if e != nil || !exists {
		return zero, errors.New("required index checkpoint missing or invalid")
	}
	if e = verifyInstalledTransition(installed, previous.Installed); e != nil {
		return zero, e
	}
	c := IndexCheckpoint{Installed: installed, Seen: previous.Seen, SeenGeneration: previous.SeenGeneration, SeenIndexID: previous.SeenIndexID}
	v, e := s.Verify(key, now, c)
	if e != nil {
		return zero, e
	}
	id, generation, indexID := v.IndexCheckpointCandidate()
	if id != previous.Seen || generation != previous.SeenGeneration || indexID != previous.SeenIndexID {
		return zero, errors.New("index is not the current accepted checkpoint")
	}
	if _, e = checkpointStat(dir, checkpointLockName, lock); e != nil || !checkpointDirUnchanged(directory, dir) {
		return zero, errors.New("checkpoint changed")
	}
	if e = ctx.Err(); e != nil {
		return zero, e
	}
	return v, nil
}
