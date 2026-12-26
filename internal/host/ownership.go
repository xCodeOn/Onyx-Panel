package host

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// FileOwnership is supplied only by trusted installer/composition code, never
// from DeploymentPlan or HTTP. Linux numeric IDs avoid NSS lookup ambiguity.
type FileOwnership struct {
	UID  int
	GID  int
	Mode os.FileMode
}
type OwnershipPolicy map[string]FileOwnership

type ownerID struct {
	UID int `json:"uid"`
	GID int `json:"gid"`
}

func validOwner(o *ownerID) bool {
	return o != nil && o.UID >= 0 && o.GID >= 0 && uint64(o.UID) < 0xffffffff && uint64(o.GID) < 0xffffffff
}
func equalOwner(a, b *ownerID) bool { return validOwner(a) && validOwner(b) && *a == *b }
func corePath(p string) bool        { return p == XrayConfig || p == TUICConfig || p == RelayProfiles }
func coreMode(m os.FileMode) bool   { return m == 0400 || m == 0440 || m == 0600 || m == 0640 }

func (p OwnershipPolicy) validate() error {
	for path, spec := range p {
		if !corePath(path) || !coreMode(spec.Mode) || !validOwner(&ownerID{spec.UID, spec.GID}) {
			return errors.New("invalid trusted core ownership policy")
		}
	}
	return nil
}
func (p OwnershipPolicy) choose(path string, oldMode os.FileMode, oldOwner *ownerID, fallback os.FileMode) (os.FileMode, *ownerID, error) {
	if oldOwner != nil {
		if corePath(path) {
			if !coreMode(oldMode) {
				return 0, nil, errors.New("unsafe existing core config permissions")
			}
			return oldMode, oldOwner, nil
		}
		return fallback, oldOwner, nil
	}
	if spec, ok := p[path]; ok {
		return spec.Mode, &ownerID{spec.UID, spec.GID}, nil
	}
	return fallback, &ownerID{os.Geteuid(), os.Getegid()}, nil
}

// Refuse ACL/extended metadata which cannot be restored exactly by this journal.
// This also protects against inherited default ACL on the staging destination.
func plainFileMetadata(fd int) error {
	n, err := unix.Flistxattr(fd, nil)
	if err != nil {
		return errors.New("cannot establish file ACL metadata")
	}
	if n != 0 {
		return errors.New("extended file metadata/ACL requires explicit migration")
	}
	return nil
}
func ownerFromInfo(fi os.FileInfo) (*ownerID, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 {
		return nil, errors.New("hardlinked or unknown configuration file")
	}
	return &ownerID{int(st.Uid), int(st.Gid)}, nil
}
func stageOwner(o *ownerID) bool { return equalOwner(o, &ownerID{os.Geteuid(), os.Getegid()}) }

func readStage(path string, max int) ([]byte, os.FileMode, error) {
	b, m, o, err := readOwned(path, max)
	if err == nil && !stageOwner(o) {
		err = errors.New("private stage owner changed")
	}
	return b, m, err
}
func matchOwned(path string, exists bool, hash string, mode uint32, owner *ownerID) bool {
	b, m, o, err := readOwned(path, MaxConfigBytes)
	if !exists {
		return errors.Is(err, os.ErrNotExist)
	}
	return err == nil && digest(b) == hash && uint32(m) == mode && equalOwner(o, owner)
}

// Transaction directories are owned by the writing identity and must not
// carry access/default ACL or other unsupported security metadata.
func privateTransactionPath(path string, expected os.FileInfo) error {
	if !privateTransactionDirectory(expected) {
		return errors.New("invalid transaction directory ownership")
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), "transaction directory")
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !os.SameFile(expected, fi) || !privateTransactionDirectory(fi) {
		return errors.New("transaction directory changed")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Gid) != os.Getegid() {
		return errors.New("transaction directory group mismatch")
	}
	return plainFileMetadata(fd)
}
func checkPrivateTransactionPath(path string) error {
	fi, e := os.Lstat(path)
	if e != nil {
		return e
	}
	return privateTransactionPath(path, fi)
}
