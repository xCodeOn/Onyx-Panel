// Package hosthelpers ports the legacy host-side helper algorithms. All
// adapters in this preview are explicit fixtures; no production executor.
package hosthelpers

import (
	"context"
	"errors"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
)

func fixtureRoot(root string) error {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return errors.New("private temporary root required")
	}
	tmp, e := filepath.EvalSymlinks(os.TempDir())
	if e != nil {
		return e
	}
	real, e := filepath.EvalSymlinks(root)
	if e != nil || real != root {
		return errors.New("unsafe fixture root")
	}
	rel, e := filepath.Rel(tmp, root)
	if e != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return errors.New("helper root must be private temporary fixture")
	}
	fi, e := os.Lstat(root)
	if e != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return errors.New("fixture root not private")
	}
	return nil
}
func helperRoot(root string, permit *migrate.RuntimePermit) error {
	if root != "/" {
		return fixtureRoot(root)
	}
	if _, ok := permit.AuthorityIdentity(); !ok || !migrate.LiveExecutionAllowed() || os.Geteuid() != 0 {
		return migrate.ErrProductionLocked
	}
	return nil
}

// externalHelperRoot preserves production-only admission for certificate
// renewal and unrelated external routing refresh. Operator trial allows
// approved existing local runtime operations, not provider acquisitions.
func externalHelperRoot(root string, permit *migrate.RuntimePermit) error {
	if root != "/" {
		return fixtureRoot(root)
	}
	if _, ok := permit.ReceiptIdentity(); !ok || !migrate.ProductionAllowed() || os.Geteuid() != 0 {
		return migrate.ErrProductionLocked
	}
	return nil
}
func managedGroup(path string, group string, permit *migrate.RuntimePermit) (int, error) {
	if permit == nil {
		return -1, nil
	}
	if err := helperRoot("/", permit); err != nil {
		return -1, err
	}
	g, err := user.LookupGroup(group)
	if err != nil {
		return -1, errors.New("managed helper group unavailable")
	}
	gid, err := strconv.Atoi(g.Gid)
	if err != nil || gid < 0 {
		return -1, errors.New("invalid helper group")
	}
	if old, e := os.Lstat(path); e == nil {
		st, ok := old.Sys().(*syscall.Stat_t)
		if !ok || !old.Mode().IsRegular() || st.Uid != 0 || int(st.Gid) != gid || st.Nlink != 1 || old.Mode().Perm()&0027 != 0 {
			return -1, errors.New("unsafe managed helper destination ownership")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return -1, e
	}
	return gid, nil
}
func managedWriter(path string, contents []byte, mode os.FileMode, group string, permit *migrate.RuntimePermit) error {
	gid, e := managedGroup(path, group, permit)
	if e != nil {
		return e
	}
	return writeAtomicWithOwner(path, contents, mode, gid)
}
func rooted(root, rel string) (string, error) {
	if filepath.IsAbs(rel) || filepath.Clean(rel) != rel || rel == "." || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", errors.New("invalid helper path")
	}
	p := root
	for _, part := range strings.Split(filepath.Dir(rel), "/") {
		if part == "." {
			continue
		}
		p = filepath.Join(p, part)
		fi, e := os.Lstat(p)
		if e != nil {
			return "", e
		}
		if !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
			return "", errors.New("unsafe helper directory")
		}
	}
	return filepath.Join(root, rel), nil
}
func readRegular(p string, max int, private bool) ([]byte, os.FileMode, error) {
	fd, e := syscall.Open(p, syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC|syscall.O_RDONLY, 0)
	if e != nil {
		return nil, 0, e
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Size() > int64(max) || fi.Mode().Perm()&0022 != 0 || private && fi.Mode().Perm()&0077 != 0 {
		return nil, 0, errors.New("unsafe helper file")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		return nil, 0, errors.New("unsafe helper file links")
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if e != nil || len(b) > max {
		return nil, 0, errors.New("helper file exceeds bound")
	}
	return b, fi.Mode().Perm(), nil
}
func syncDir(p string) error {
	f, e := os.Open(p)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
func writeAtomic(p string, b []byte, mode os.FileMode) error {
	return writeAtomicWithOwner(p, b, mode, -1)
}
func writeAtomicWithOwner(p string, b []byte, mode os.FileMode, gid int) error {
	f, e := os.CreateTemp(filepath.Dir(p), ".onyx-helper-")
	if e != nil {
		return e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if gid >= 0 {
		if e = f.Chown(0, gid); e != nil {
			_ = f.Close()
			return e
		}
	}
	if e = f.Chmod(mode); e == nil {
		_, e = f.Write(b)
	}
	if e == nil {
		e = f.Sync()
	}
	c := f.Close()
	if e == nil {
		e = c
	}
	if e != nil {
		return e
	}
	if e = os.Rename(tmp, p); e != nil {
		return e
	}
	return syncDir(filepath.Dir(p))
}
func lockFile(p string) (func(), error) {
	fd, e := syscall.Open(p, syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_CREAT|syscall.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), p)
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
		f.Close()
		return nil, errors.New("invalid helper lock")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		f.Close()
		return nil, errors.New("invalid helper lock links")
	}
	if e = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("helper already running")
	}
	return func() { _ = syscall.Flock(fd, syscall.LOCK_UN); _ = f.Close() }, nil
}

// RequireProduction is the common entry-point boundary for future qualified
// adapters. It never allows host IO in the source preview.
func RequireProduction(permit *migrate.RuntimePermit, target, binarySHA256 string) error {
	if permit == nil || !permit.Allows(target, binarySHA256) {
		return migrate.ErrProductionLocked
	}
	return nil
}

type Command struct {
	Executable string
	Args       []string
}
type CommandRunner interface {
	Run(context.Context, Command) error
	Foreground(context.Context, Command) error
}
