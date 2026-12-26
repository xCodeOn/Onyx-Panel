package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"github.com/xCodeOn/Onyx-Panel/next/internal/openflux"
	"golang.org/x/sys/unix"
)

// FluxServiceGroup is an installer-provided identity lookup for the fixed
// onyx-openflux service account. Neither a profile document nor HTTP may select it.
type FluxServiceGroup func(context.Context) (int, error)

func (f *FixtureOpenFlux) serviceGroup(ctx context.Context) (int, error) {
	if f.ServiceGroup == nil {
		if f.Root == "/" {
			return -1, errors.New("trusted OpenFlux service group required")
		}
		return -1, nil
	}
	gid, e := f.ServiceGroup(ctx)
	if e != nil || gid < 0 || uint64(gid) >= 0xffffffff {
		return -1, errors.New("invalid OpenFlux service group")
	}
	return gid, nil
}
func safeFluxDir(path string, gid int, exact bool) error {
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	fi, e := file.Stat()
	if e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
		return errors.New("unsafe OpenFlux directory")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	n, e := unix.Flistxattr(fd, nil)
	if !ok || n != 0 || e != nil || int(st.Uid) != os.Geteuid() {
		return errors.New("invalid OpenFlux directory identity/ACL")
	}
	if exact && (int(st.Gid) != gid || fi.Mode().Perm() != 0750) {
		return errors.New("OpenFlux service directory ownership mismatch")
	}
	if !exact && fi.Mode().Perm()&0001 == 0 && !(int(st.Gid) == gid && fi.Mode().Perm()&0010 != 0) {
		return errors.New("OpenFlux service cannot traverse parent directory")
	}
	return nil
}
func createFluxDir(path string, gid int) error {
	if e := os.Mkdir(path, 0700); os.IsExist(e) {
		return safeFluxDir(path, gid, true)
	} else if e != nil {
		return e
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	file := os.NewFile(uintptr(fd), path)
	defer file.Close()
	fi, e := file.Stat()
	if e != nil {
		return e
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return errors.New("unsafe new OpenFlux directory")
	}
	n, e := unix.Flistxattr(fd, nil)
	if e != nil || n != 0 {
		return errors.New("OpenFlux directory ACL requires explicit migration")
	}
	if int(st.Gid) != gid {
		if e = file.Chown(os.Geteuid(), gid); e != nil {
			return e
		}
	}
	if e = file.Chmod(0750); e != nil {
		return e
	}
	if e = file.Sync(); e != nil {
		return e
	}
	if e = safeFluxDir(path, gid, true); e != nil {
		return e
	}
	return syncFluxDir(filepath.Dir(path))
}

// Only root-owned fixed ancestors may be traversed. New private directories
// are non-writable for the service identity and reusable after interrupted setup.
func (f *FixtureOpenFlux) provisionFluxDirs(s OpenFluxState, gid int) error {
	if gid < 0 {
		return nil
	}
	bm, e := fluxMap(s)
	if e != nil {
		return e
	}
	if len(bm) == 0 {
		return nil
	}
	// Fixture ancestors are private unless explicitly supplied in a test. They
	// are not actual host parents and only the service subtree is provisioned.
	parent := filepath.Join(f.Root, "etc/onyx-panel")
	if f.Root == "/" {
		for _, p := range []string{"/", "/etc", parent} {
			if e = safeFluxDir(p, gid, false); e != nil {
				return e
			}
		}
	} else if e = os.MkdirAll(parent, 0700); e != nil {
		return e
	}
	base := filepath.Join(parent, "openflux")
	if e = createFluxDir(base, gid); e != nil {
		return e
	}
	for id := range bm {
		if id == "main" {
			continue
		}
		profiles := filepath.Join(base, "profiles")
		if e = createFluxDir(profiles, gid); e != nil {
			return e
		}
		p, _ := openflux.ProfilePaths(f.Root, id)
		if e = createFluxDir(p.Dir, gid); e != nil {
			return e
		}
	}
	return nil
}
