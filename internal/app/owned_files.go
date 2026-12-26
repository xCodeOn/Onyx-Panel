package app

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/xCodeOn/Onyx-Panel/next/internal/host"
	"golang.org/x/sys/unix"
)

// TrustedFilePolicy is installer-only configuration, never part of API state.
type TrustedFilePolicy map[string]host.FileOwnership
type fileOwner struct{ UID, GID int }

func validFileOwner(o *fileOwner) bool {
	return o != nil && o.UID >= 0 && o.GID >= 0 && uint64(o.UID) < 0xffffffff && uint64(o.GID) < 0xffffffff
}
func sameFileOwner(a, b *fileOwner) bool { return validFileOwner(a) && validFileOwner(b) && *a == *b }
func fileMeta(f *os.File, info os.FileInfo) (*fileOwner, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 || !info.Mode().IsRegular() || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return nil, errors.New("unsafe file metadata")
	}
	n, e := unix.Flistxattr(int(f.Fd()), nil)
	if e != nil || n != 0 {
		return nil, errors.New("ACL/extended metadata migration required")
	}
	return &fileOwner{int(st.Uid), int(st.Gid)}, nil
}
func readAppOwned(root, path string, max int, forbidden os.FileMode) ([]byte, uint32, bool, *fileOwner, error) {
	rel, e := filepath.Rel(root, path)
	if e != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return nil, 0, false, nil, errors.New("invalid file path")
	}
	if e = fixturePath(root, rel); e != nil {
		return nil, 0, false, nil, e
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if os.IsNotExist(e) {
		return nil, 0, false, nil, nil
	}
	if e != nil {
		return nil, 0, false, nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	i, e := f.Stat()
	if e != nil || !i.Mode().IsRegular() || i.Mode().Perm()&forbidden != 0 || i.Size() > int64(max) {
		return nil, 0, false, nil, errors.New("unsafe file")
	}
	o, e := fileMeta(f, i)
	if e != nil {
		return nil, 0, false, nil, e
	}
	b, e := io.ReadAll(io.LimitReader(f, int64(max)+1))
	if e != nil || len(b) > max {
		return nil, 0, false, nil, errors.New("invalid file content")
	}
	j, e := f.Stat()
	if e != nil {
		return nil, 0, false, nil, e
	}
	owner, e := fileMeta(f, j)
	if e != nil || !sameFileOwner(o, owner) || i.Mode() != j.Mode() || i.Size() != j.Size() || !i.ModTime().Equal(j.ModTime()) {
		return nil, 0, false, nil, errors.New("file metadata changed")
	}
	return b, uint32(i.Mode().Perm()), true, o, nil
}
func (p TrustedFilePolicy) selectFile(key string, oldMode, defaultMode uint32, old *fileOwner, exists bool, forbidden uint32) (uint32, *fileOwner, error) {
	if !exists {
		return 0, nil, nil
	}
	if old != nil {
		return oldMode, old, nil
	}
	o := &fileOwner{os.Geteuid(), os.Getegid()}
	if s, ok := p[key]; ok {
		o = &fileOwner{s.UID, s.GID}
		if !validFileOwner(o) || s.Mode != s.Mode.Perm() || uint32(s.Mode)&forbidden != 0 {
			return 0, nil, errors.New("invalid installer file ownership policy")
		}
		defaultMode = uint32(s.Mode)
	}
	return defaultMode, o, nil
}
func validMetadataPair(old, new *fileOwner, oldExists, newExists bool, oldMode, newMode, forbidden uint32) bool {
	if oldExists {
		if !validFileOwner(old) || oldMode > 0777 || oldMode&forbidden != 0 {
			return false
		}
	} else if old != nil || oldMode != 0 {
		return false
	}
	if newExists {
		if !validFileOwner(new) || newMode > 0777 || newMode&forbidden != 0 {
			return false
		}
	} else if new != nil || newMode != 0 {
		return false
	}
	return !oldExists || !newExists || sameFileOwner(old, new) && oldMode == newMode
}
func fluxWriteOwned(root, path string, data []byte, mode uint32, exists bool, owner *fileOwner) error {
	rel, e := filepath.Rel(root, path)
	if e != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return errors.New("invalid file path")
	}
	if e = fixturePath(root, rel); e != nil {
		return e
	}
	if !exists {
		if e = os.Remove(path); os.IsNotExist(e) {
			return nil
		}
		if e != nil {
			return e
		}
		return syncFluxDir(filepath.Dir(path))
	}
	if !validFileOwner(owner) || mode > 0777 {
		return errors.New("invalid file ownership")
	}
	if e = os.MkdirAll(filepath.Dir(path), 0700); e != nil {
		return e
	}
	tmp, e := os.CreateTemp(filepath.Dir(path), ".onyx-owned-")
	if e != nil {
		return e
	}
	name := tmp.Name()
	defer os.Remove(name)
	i, e := tmp.Stat()
	if e == nil {
		var o *fileOwner
		o, e = fileMeta(tmp, i)
		if e == nil && !sameFileOwner(o, owner) {
			e = tmp.Chown(owner.UID, owner.GID)
		}
	}
	if e == nil {
		_, e = tmp.Write(data)
	}
	if e == nil {
		e = tmp.Chmod(os.FileMode(mode))
	}
	if e == nil {
		i, e = tmp.Stat()
		if e == nil {
			var o *fileOwner
			o, e = fileMeta(tmp, i)
			if e == nil && (!sameFileOwner(o, owner) || uint32(i.Mode().Perm()) != mode) {
				e = errors.New("target ownership mismatch")
			}
		}
	}
	if e == nil {
		e = tmp.Sync()
	}
	ce := tmp.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	if e = os.Rename(name, path); e != nil {
		return e
	}
	return syncFluxDir(filepath.Dir(path))
}

func readOwnedJournal(root, path string, max int, out any) error {
	b, m, exists, o, e := readAppOwned(root, path, max, 0077)
	if e != nil {
		return e
	}
	if !exists {
		return os.ErrNotExist
	}
	if m != 0600 || !sameFileOwner(o, &fileOwner{os.Geteuid(), os.Getegid()}) {
		return errors.New("unsafe transaction receipt owner")
	}
	return json.Unmarshal(b, out)
}
func writeOwnedJournal(root, path string, value any, max int) error {
	_, m, exists, o, e := readAppOwned(root, path, max, 0077)
	if e != nil {
		return e
	}
	who := &fileOwner{os.Geteuid(), os.Getegid()}
	if exists && (m != 0600 || !sameFileOwner(o, who)) {
		return errors.New("unsafe transaction receipt owner")
	}
	b, e := json.Marshal(value)
	if e != nil || len(b) > max {
		return errors.New("transaction receipt too large")
	}
	return fluxWriteOwned(root, path, b, 0600, true, who)
}
