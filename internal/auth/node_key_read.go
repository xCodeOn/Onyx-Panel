package auth

import (
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// ReadExistingNodeAPIKey is a non-mutating acceptance check for an already
// provisioned federation bearer. It never creates, rotates, chmods or relinks
// the existing private key, including on malformed or missing input.
func ReadExistingNodeAPIKey(path string) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("invalid node API key path")
	}
	parent, e := os.Lstat(filepath.Dir(path))
	if e != nil {
		return "", e
	}
	owner, ok := parent.Sys().(*syscall.Stat_t)
	if !ok || !parent.IsDir() || parent.Mode().Perm()&0022 != 0 || int(owner.Uid) != os.Geteuid() {
		return "", errors.New("unsafe node API key parent")
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return "", e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || st.Size() < 43 || st.Size() > 128 {
		return "", errors.New("invalid private node API key")
	}
	state, ok := st.Sys().(*syscall.Stat_t)
	if !ok || int(state.Uid) != os.Geteuid() || state.Nlink != 1 || (os.Geteuid() == 0 && state.Gid != 0) {
		return "", errors.New("untrusted node API key owner or links")
	}
	b, e := io.ReadAll(io.LimitReader(f, 129))
	if e != nil || int64(len(b)) != st.Size() {
		return "", errors.New("node API key read failed")
	}
	after, e := f.Stat()
	if e != nil || !os.SameFile(st, after) || after.Mode() != st.Mode() || after.Size() != st.Size() || !after.ModTime().Equal(st.ModTime()) {
		return "", errors.New("node API key changed during read")
	}
	key := strings.TrimSpace(string(b))
	raw, e := base64.RawURLEncoding.Strict().DecodeString(key)
	if e != nil || !nodeKeyPattern.MatchString(key) || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != key {
		return "", errors.New("invalid existing node API key")
	}
	return key, nil
}
