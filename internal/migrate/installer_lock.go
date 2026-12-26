package migrate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// AcquireInstallerLock serializes independent signed release, component and
// legacy installation processes using the historical fixed advisory lock.
// Close releases it. Production is denied before any filesystem access.
func AcquireInstallerLock(ctx context.Context, root string, permit *RuntimePermit) (*os.File, error) {
	if root == "/" {
		if _, ok := permit.AuthorityIdentity(); !ok || !LiveExecutionAllowed() || os.Geteuid() != 0 {
			return nil, ErrProductionLocked
		}
	} else {
		if permit != nil || !filepath.IsAbs(root) || filepath.Clean(root) != root {
			return nil, errors.New("private installer fixture required")
		}
		real, e := filepath.EvalSymlinks(root)
		if e != nil || real != root {
			return nil, errors.New("unsafe installer fixture root")
		}
		tmp, e := filepath.EvalSymlinks(os.TempDir())
		if e != nil {
			return nil, e
		}
		rel, e := filepath.Rel(tmp, root)
		if e != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return nil, errors.New("installer fixture outside temporary root")
		}
		st, e := os.Lstat(root)
		if e != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 {
			return nil, errors.New("installer fixture root not private")
		}
	}
	dir := filepath.Join(root, "run/lock")
	if root != "/" {
		if e := os.MkdirAll(dir, 0700); e != nil {
			return nil, e
		}
	}
	real, e := filepath.EvalSymlinks(dir)
	if e != nil || real != dir {
		return nil, errors.New("unsafe installer lock directory")
	}
	for _, p := range []string{filepath.Dir(dir), dir} {
		st, e := os.Lstat(p)
		if e != nil || !st.IsDir() {
			return nil, errors.New("installer lock parent unavailable")
		}
		owner, ok := st.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != uint32(os.Geteuid()) {
			return nil, errors.New("installer lock parent owner rejected")
		}
		// /run/lock is often sticky 1777. Its root-owned regular file is checked
		// separately; arbitrary non-sticky writable directories are never allowed.
		if st.Mode().Perm()&0022 != 0 && (root != "/" || p != dir || st.Mode()&os.ModeSticky == 0) {
			return nil, errors.New("unsafe installer lock parent mode")
		}
	}
	fd, e := syscall.Open(filepath.Join(dir, "onyx-panel.lock"), syscall.O_RDWR|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return nil, errors.New("installer lock unavailable")
	}
	f := os.NewFile(uintptr(fd), "installer lock")
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		f.Close()
		return nil, errors.New("unsafe installer lock")
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || owner.Nlink != 1 {
		f.Close()
		return nil, errors.New("installer lock ownership rejected")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for {
		if e = ctx.Err(); e != nil {
			f.Close()
			return nil, e
		}
		e = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if e == nil {
			return f, nil
		}
		if e != syscall.EWOULDBLOCK && e != syscall.EAGAIN && e != syscall.EINTR {
			f.Close()
			return nil, errors.New("installer lock failed")
		}
		timer := time.NewTimer(50 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			f.Close()
			return nil, errors.New("another installation/update is active")
		case <-timer.C:
		}
	}
}
