package migrate

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// CaddyCoreSHA256 is the exact unpacked caddy ELF from the independently
// pinned 2.11.4 baseline archive (verified archive SHA256 and SHA512).
const CaddyCorePath = "/usr/local/bin/caddy"
const CaddyCoreSHA256 = "b7105518e3ed1c0761f232e44fc09345535533c9cb0abf0e12809416c7ac64d9"

func openPinnedCaddyAt(root string, uid uint32) (*os.File, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, errors.New("invalid Caddy verification root")
	}
	path := filepath.Join(root, CaddyCorePath)
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		fi, e := os.Lstat(dir)
		if e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
			return nil, errors.New("unsafe Caddy binary parent")
		}
		owner, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != uid {
			return nil, errors.New("untrusted Caddy binary parent")
		}
		if dir == root {
			break
		}
		if dir == "/" {
			return nil, errors.New("Caddy binary outside verification root")
		}
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, errors.New("pinned Caddy binary unavailable")
	}
	f := os.NewFile(uintptr(fd), path)
	fail := func() (*os.File, error) { f.Close(); return nil, errors.New("pinned Caddy binary verification failed") }
	before, e := f.Stat()
	if e != nil || !before.Mode().IsRegular() || before.Mode().Perm() != 0755 || before.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || before.Size() < 100000 || before.Size() > 64<<20 {
		return fail()
	}
	owner, ok := before.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uid || owner.Nlink != 1 || (uid == 0 && owner.Gid != 0) {
		return fail()
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(f, 64<<20+1))
	if e != nil || n != before.Size() || hex.EncodeToString(h.Sum(nil)) != CaddyCoreSHA256 {
		return fail()
	}
	after, e := f.Stat()
	if e != nil || after.Size() != before.Size() || after.Mode() != before.Mode() || !after.ModTime().Equal(before.ModTime()) {
		return fail()
	}
	afterOwner, ok := after.Sys().(*syscall.Stat_t)
	if !ok || afterOwner.Uid != owner.Uid || afterOwner.Gid != owner.Gid || afterOwner.Nlink != 1 {
		return fail()
	}
	if _, e = f.Seek(0, io.SeekStart); e != nil {
		return fail()
	}
	return f, nil
}

// OpenPinnedCaddyCore opens the exact verified inode for a qualified runtime.
// A caller executes /proc/self/fd/3 with the returned file in ExtraFiles.
func OpenPinnedCaddyCore(permit *RuntimePermit) (*os.File, error) {
	if !LiveExecutionAllowed() {
		return nil, ErrProductionLocked
	}
	if _, ok := permit.AuthorityIdentity(); !ok || os.Geteuid() != 0 {
		return nil, ErrProductionLocked
	}
	return openPinnedCaddyAt("/", 0)
}

// Validation must never initialize service-owned Caddy storage as root. The
// HOME and XDG state created by an exact parser invocation is disposable and
// confined to one root-private directory under the approved probe location.
func newCaddyValidationEnvironment(base string, uid uint32) ([]string, func() error, error) {
	if !filepath.IsAbs(base) || filepath.Clean(base) != base {
		return nil, nil, errors.New("invalid Caddy validation scratch")
	}
	fi, e := os.Lstat(base)
	if e != nil || !fi.IsDir() || fi.Mode().Perm() != 0700 {
		return nil, nil, errors.New("unsafe Caddy validation scratch")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uid {
		return nil, nil, errors.New("untrusted Caddy scratch owner")
	}
	dir, e := os.MkdirTemp(base, "caddy-validation-")
	if e != nil {
		return nil, nil, e
	}
	created, e := os.Lstat(dir)
	if e != nil {
		return nil, nil, e
	}
	cleanup := func() error {
		// Refuse to follow a substituted directory, and remove only this exact
		// newly allocated basename. The parent is private to the supervisor.
		now, e := os.Lstat(dir)
		if os.IsNotExist(e) {
			return nil
		}
		if e != nil || !now.IsDir() || now.Mode().Perm() != 0700 || !os.SameFile(created, now) {
			return errors.New("Caddy validation scratch changed")
		}
		owner, ok := now.Sys().(*syscall.Stat_t)
		if !ok || owner.Uid != uid {
			return errors.New("Caddy validation scratch owner changed")
		}
		count := 0
		if e = filepath.WalkDir(dir, func(_ string, _ os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			count++
			if count > 4096 {
				return errors.New("Caddy validation scratch cleanup bound exceeded")
			}
			return nil
		}); e != nil {
			return e
		}
		return os.RemoveAll(dir)
	}
	for _, name := range []string{"home", "data", "config", "tmp"} {
		if e = os.Mkdir(filepath.Join(dir, name), 0700); e != nil {
			_ = cleanup()
			return nil, nil, e
		}
	}
	return []string{"HOME=" + filepath.Join(dir, "home"), "XDG_DATA_HOME=" + filepath.Join(dir, "data"), "XDG_CONFIG_HOME=" + filepath.Join(dir, "config"), "TMPDIR=" + filepath.Join(dir, "tmp")}, cleanup, nil
}

func NewCaddyValidationEnvironment(permit *RuntimePermit) ([]string, func() error, error) {
	if !LiveExecutionAllowed() {
		return nil, nil, ErrProductionLocked
	}
	if _, ok := permit.AuthorityIdentity(); !ok || os.Geteuid() != 0 {
		return nil, nil, ErrProductionLocked
	}
	const base = "/var/lib/onyx-panel/probes"
	for dir := filepath.Dir(base); ; dir = filepath.Dir(dir) {
		fi, e := os.Lstat(dir)
		if e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
			return nil, nil, errors.New("unsafe Caddy validation parent")
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return nil, nil, errors.New("untrusted Caddy validation parent")
		}
		if dir == "/" {
			break
		}
	}
	return newCaddyValidationEnvironment(base, 0)
}
