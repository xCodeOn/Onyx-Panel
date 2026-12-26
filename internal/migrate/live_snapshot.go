package migrate

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"github.com/xCodeOn/Onyx-Panel/next/internal/update"
	"golang.org/x/sys/unix"
)

const maxLegacyTar int64 = 16 << 30
const maxLegacyEntries = 100000

var directLegacyUnit = regexp.MustCompile(`^onyx-(?:user-|panel-openflux-)[a-f0-9]{16}\.service$`)

func preservationRoots(root string) ([]string, error) {
	paths := update.LegacyPreservationRoots()
	d, e := os.ReadDir(filepath.Join(root, "etc/systemd/system"))
	if e != nil {
		return nil, e
	}
	for _, u := range d {
		if directLegacyUnit.MatchString(u.Name()) {
			paths = append(paths, "etc/systemd/system/"+u.Name())
		}
	}
	sort.Strings(paths)
	return paths, nil
}
func snapshotAllowed(p string) bool {
	if p == "" || filepath.IsAbs(p) || filepath.Clean(p) != p || p == ".." || strings.HasPrefix(p, "../") || strings.ContainsAny(p, "\x00\r\n\\") {
		return false
	}
	for _, r := range update.LegacyPreservationRoots() {
		if p == r || strings.HasPrefix(p, r+"/") {
			return true
		}
	}
	return filepath.Dir(p) == "etc/systemd/system" && directLegacyUnit.MatchString(filepath.Base(p))
}
func readXattrs(p string) (map[string]string, error) {
	n, e := unix.Llistxattr(p, nil)
	if errors.Is(e, unix.ENOTSUP) {
		return map[string]string{}, nil
	}
	if e != nil || n > 64<<10 {
		return nil, errors.New("cannot establish legacy xattr metadata")
	}
	raw := make([]byte, n)
	n, e = unix.Llistxattr(p, raw)
	if e != nil || n != len(raw) {
		return nil, errors.New("legacy xattr list changed")
	}
	out := map[string]string{}
	if n == 0 {
		return out, nil
	}
	if raw[n-1] != 0 {
		return nil, errors.New("legacy xattr list malformed")
	}
	for _, name := range strings.Split(string(raw[:n-1]), "\x00") {
		if name == "" || len(name) > 255 {
			return nil, errors.New("invalid legacy xattr name")
		}
		n, e := unix.Lgetxattr(p, name, nil)
		if e != nil || n > 64<<10 {
			return nil, errors.New("legacy xattr unavailable")
		}
		b := make([]byte, n)
		actual, e := unix.Lgetxattr(p, name, b)
		if e != nil || actual != n {
			return nil, errors.New("legacy xattr changed")
		}
		out["ONYX.xattr."+base64.RawURLEncoding.EncodeToString([]byte(name))] = base64.StdEncoding.EncodeToString(b)
	}
	return out, nil
}
func applyXattrs(p string, attrs map[string]string) error {
	old, e := readXattrs(p)
	if e != nil {
		return e
	}
	for n := range old {
		if _, ok := attrs[n]; !ok {
			raw, e := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(n, "ONYX.xattr."))
			if e != nil {
				return e
			}
			if e = unix.Lremovexattr(p, string(raw)); e != nil {
				return e
			}
		}
	}
	for n, v := range attrs {
		if !strings.HasPrefix(n, "ONYX.xattr.") {
			continue
		}
		name, e := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(n, "ONYX.xattr."))
		if e != nil || len(name) == 0 || len(name) > 255 || bytes.IndexByte(name, 0) >= 0 {
			return errors.New("invalid archived xattr name")
		}
		b, e := base64.StdEncoding.DecodeString(v)
		if e != nil || len(b) > 64<<10 {
			return errors.New("invalid archived xattr value")
		}
		if e = unix.Lsetxattr(p, string(name), b, 0); e != nil {
			return e
		}
	}
	actual, e := readXattrs(p)
	if e != nil {
		return e
	}
	for n, v := range attrs {
		if strings.HasPrefix(n, "ONYX.xattr.") && actual[n] != v {
			return errors.New("legacy xattr not restored exactly")
		}
	}
	return nil
}
func fileHeader(p, name string) (*tar.Header, error) {
	fi, e := os.Lstat(p)
	if e != nil {
		return nil, e
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, errors.New("legacy inode metadata unavailable")
	}
	link := ""
	if fi.Mode()&os.ModeSymlink != 0 {
		link, e = os.Readlink(p)
		if e != nil || len(link) > 4096 {
			return nil, errors.New("legacy symlink target invalid")
		}
	} else if !fi.IsDir() && !fi.Mode().IsRegular() {
		return nil, errors.New("unsupported legacy file type")
	} else if fi.Mode().IsRegular() && st.Nlink != 1 {
		return nil, errors.New("legacy hardlink requires explicit qualification")
	}
	h, e := tar.FileInfoHeader(fi, link)
	if e != nil {
		return nil, e
	}
	h.Name = name
	h.Format = tar.FormatPAX
	h.Uid = int(st.Uid)
	h.Gid = int(st.Gid)
	h.Uname = ""
	h.Gname = ""
	h.AccessTime = h.ModTime // reading snapshot must not turn old access time into a write-back requirement
	h.ChangeTime = h.ModTime
	h.PAXRecords, e = readXattrs(p)
	if e != nil {
		return nil, e
	}
	return h, nil
}
func snapshotTree(ctx context.Context, root, p string, w *tar.Writer, total *int64, count *int) error {
	return filepath.WalkDir(p, func(path string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		rel, e := filepath.Rel(root, path)
		if e != nil || !snapshotAllowed(rel) {
			return errors.New("snapshot path outside frozen allowlist")
		}
		h, e := fileHeader(path, rel)
		if e != nil {
			return e
		}
		*count++
		if *count > maxLegacyEntries || h.Size < 0 || h.Size > maxLegacyTar-*total {
			return errors.New("legacy snapshot exceeds bound")
		}
		*total += h.Size
		if e = w.WriteHeader(h); e != nil {
			return e
		}
		if h.Typeflag == tar.TypeReg {
			fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
			if e != nil {
				return e
			}
			f := os.NewFile(uintptr(fd), path)
			defer f.Close()
			st, e := f.Stat()
			if e != nil || !st.Mode().IsRegular() || st.Size() != h.Size || !st.ModTime().Equal(h.ModTime) {
				return errors.New("legacy file changed during snapshot")
			}
			n, e := io.Copy(w, &contextLegacyReader{ctx: ctx, r: io.LimitReader(f, h.Size+1)})
			if e != nil || n != h.Size {
				return errors.New("legacy file read changed")
			}
			st, e = f.Stat()
			if e != nil || st.Size() != h.Size || !st.ModTime().Equal(h.ModTime) {
				return errors.New("legacy file changed during snapshot")
			}
		}
		return nil
	})
}

type contextLegacyReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *contextLegacyReader) Read(b []byte) (int, error) {
	if e := c.ctx.Err(); e != nil {
		return 0, e
	}
	return c.r.Read(b)
}
func makeLegacyTar(ctx context.Context, root, destination string) error {
	if _, e := os.Lstat(destination); !errors.Is(e, os.ErrNotExist) {
		return errors.New("snapshot destination already exists")
	}
	paths, e := preservationRoots(root)
	if e != nil {
		return e
	}
	tmp, e := os.MkdirTemp(filepath.Dir(destination), ".onyx-live-backup-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(tmp)
	f, e := os.OpenFile(filepath.Join(tmp, "state.tar"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	h := sha256.New()
	w := tar.NewWriter(io.MultiWriter(f, h))
	total, count := int64(0), 0
	for _, p := range paths {
		// Reject link-bearing ancestors; final symlinks are archived without following.
		src := filepath.Join(root, p)
		if _, e = os.Lstat(src); errors.Is(e, os.ErrNotExist) {
			continue
		} else if e != nil {
			f.Close()
			return e
		}
		for at := filepath.Dir(src); at != root; at = filepath.Dir(at) {
			fi, e := os.Lstat(at)
			if e != nil || !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
				f.Close()
				return errors.New("unsafe legacy snapshot parent")
			}
			if at == "/" {
				f.Close()
				return errors.New("snapshot escapes root")
			}
		}
		if e = snapshotTree(ctx, root, src, w, &total, &count); e != nil {
			f.Close()
			return e
		}
	}
	if count == 0 {
		f.Close()
		return errors.New("empty legacy snapshot")
	}
	if e = w.Close(); e == nil {
		e = f.Sync()
	}
	c := f.Close()
	if e == nil {
		e = c
	}
	if e != nil {
		return e
	}
	if e = write(filepath.Join(tmp, "state.sha256"), []byte(hex.EncodeToString(h.Sum(nil))), 0600); e != nil {
		return e
	}
	if e = fsyncDir(tmp); e != nil {
		return e
	}
	if e = os.Rename(tmp, destination); e != nil {
		return e
	}
	return fsyncDir(filepath.Dir(destination))
}
func applyHeader(path string, h *tar.Header) error {
	if e := os.Lchown(path, h.Uid, h.Gid); e != nil {
		return e
	}
	if h.Typeflag != tar.TypeSymlink {
		if e := os.Chmod(path, h.FileInfo().Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky)); e != nil {
			return e
		}
	}
	if e := applyXattrs(path, h.PAXRecords); e != nil {
		return e
	}
	ts := []unix.Timespec{unix.NsecToTimespec(h.ModTime.UnixNano()), unix.NsecToTimespec(h.ModTime.UnixNano())}
	if e := unix.UtimesNanoAt(unix.AT_FDCWD, path, ts, unix.AT_SYMLINK_NOFOLLOW); e != nil {
		return e
	}
	fi, e := os.Lstat(path)
	if e != nil {
		return e
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != h.Uid || int(st.Gid) != h.Gid || fi.Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != h.FileInfo().Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) {
		return errors.New("legacy ownership/mode restoration mismatch")
	}
	return nil
}
func checkTarParent(root, rel string) error {
	at := root
	for _, part := range strings.Split(filepath.Dir(rel), string(os.PathSeparator)) {
		if part == "." {
			continue
		}
		at = filepath.Join(at, part)
		fi, e := os.Lstat(at)
		if errors.Is(e, os.ErrNotExist) {
			if e = os.Mkdir(at, 0700); e != nil {
				return e
			}
			continue
		}
		if e != nil || !fi.IsDir() {
			return errors.New("snapshot extraction parent is not directory")
		}
	}
	return nil
}
func restoreLegacyTar(ctx context.Context, backup, destination string) error {
	if _, e := os.Lstat(destination); !errors.Is(e, os.ErrNotExist) {
		return errors.New("restore destination exists")
	}
	expected, _, e := read(filepath.Join(backup, "state.sha256"), 64)
	if e != nil || !hashValid(string(expected)) {
		return errors.New("snapshot hash absent")
	}
	fd, e := unix.Open(filepath.Join(backup, "state.tar"), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), "private legacy tar")
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 || fi.Size() > maxLegacyTar+(1<<30) {
		return errors.New("snapshot tar invalid")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) {
		return errors.New("private legacy tar ownership invalid")
	}
	h := sha256.New()
	n, e := io.Copy(h, &contextLegacyReader{ctx: ctx, r: io.LimitReader(f, maxLegacyTar+(1<<30)+1)})
	if e != nil || n != fi.Size() || hex.EncodeToString(h.Sum(nil)) != string(expected) {
		return errors.New("snapshot tar SHA mismatch")
	}
	if _, e = f.Seek(0, 0); e != nil {
		return e
	}
	tmp, e := os.MkdirTemp(filepath.Dir(destination), ".onyx-live-restore-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(tmp)
	reader := tar.NewReader(f)
	seen := map[string]bool{}
	dirs := map[string]*tar.Header{}
	total := int64(0)
	for {
		if e = ctx.Err(); e != nil {
			return e
		}
		hdr, e := reader.Next()
		if errors.Is(e, io.EOF) {
			break
		}
		if e != nil {
			return e
		}
		rel := hdr.Name
		if !snapshotAllowed(rel) || seen[rel] || len(seen) >= maxLegacyEntries || hdr.Size < 0 || hdr.Size > maxLegacyTar-total || hdr.Uid < 0 || hdr.Gid < 0 {
			return errors.New("invalid legacy archive entry")
		}
		seen[rel] = true
		total += hdr.Size
		if e = checkTarParent(tmp, rel); e != nil {
			return e
		}
		dst := filepath.Join(tmp, rel)
		switch hdr.Typeflag {
		case tar.TypeDir:
			if e = os.Mkdir(dst, 0700); e != nil && !errors.Is(e, os.ErrExist) {
				return e
			}
			dirs[dst] = hdr
		case tar.TypeSymlink:
			if len(hdr.Linkname) > 4096 {
				return errors.New("invalid archived link")
			}
			if e = os.Symlink(hdr.Linkname, dst); e != nil {
				return e
			}
			if e = applyHeader(dst, hdr); e != nil {
				return e
			}
		case tar.TypeReg:
			file, e := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			if e != nil {
				return e
			}
			n, e := io.Copy(file, &contextLegacyReader{ctx: ctx, r: reader})
			if e == nil && n == hdr.Size {
				e = file.Sync()
			} else if e == nil {
				e = errors.New("archive file size mismatch")
			}
			c := file.Close()
			if e == nil {
				e = c
			}
			if e != nil {
				return e
			}
			if e = applyHeader(dst, hdr); e != nil {
				return e
			}
		default:
			return errors.New("unsupported archive entry type")
		}
	}
	if len(seen) == 0 {
		return errors.New("empty legacy archive")
	}
	keys := []string{}
	for k := range dirs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	for _, p := range keys {
		if e = applyHeader(p, dirs[p]); e != nil {
			return e
		}
		if e = fsyncDir(p); e != nil {
			return e
		}
	}
	if e = os.Rename(tmp, destination); e != nil {
		return e
	}
	return fsyncDir(filepath.Dir(destination))
}

// For cross-device restore, copy a verified private tree into an exclusive
// sibling staging directory and retain original metadata. Never follow links.
func copyVerifiedTree(ctx context.Context, src, dst string) error {
	return copyVerifiedTreeInner(ctx, src, dst)
}
func copyVerifiedTreeInner(ctx context.Context, src, dst string) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	h, e := fileHeader(src, filepath.Base(src))
	if e != nil {
		return e
	}
	switch h.Typeflag {
	case tar.TypeDir:
		if e = os.Mkdir(dst, 0700); e != nil {
			return e
		}
		children, e := os.ReadDir(src)
		if e != nil {
			return e
		}
		for _, c := range children {
			if e = copyVerifiedTreeInner(ctx, filepath.Join(src, c.Name()), filepath.Join(dst, c.Name())); e != nil {
				return e
			}
		}
	case tar.TypeSymlink:
		if e = os.Symlink(h.Linkname, dst); e != nil {
			return e
		}
	case tar.TypeReg:
		fd, e := unix.Open(src, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return e
		}
		f := os.NewFile(uintptr(fd), src)
		defer f.Close()
		o, e := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		n, e := io.Copy(o, &contextLegacyReader{ctx: ctx, r: io.LimitReader(f, h.Size+1)})
		if e == nil && n != h.Size {
			e = errors.New("verified file changed")
		}
		if e == nil {
			e = o.Sync()
		}
		c := o.Close()
		if e == nil {
			e = c
		}
		if e != nil {
			return e
		}
	default:
		return fmt.Errorf("unsupported restored object")
	}
	if e = applyHeader(dst, h); e != nil {
		return e
	}
	if h.Typeflag == tar.TypeDir {
		return fsyncDir(dst)
	}
	return nil
}

func sameLiveTree(a, b string) (bool, error) {
	x, e := fileHeader(a, filepath.Base(a))
	if e != nil {
		return false, e
	}
	y, e := fileHeader(b, filepath.Base(b))
	if e != nil {
		return false, e
	}
	if x.Typeflag != y.Typeflag || x.Mode != y.Mode || x.Uid != y.Uid || x.Gid != y.Gid || x.Size != y.Size || !x.ModTime.Equal(y.ModTime) || x.Linkname != y.Linkname || len(x.PAXRecords) != len(y.PAXRecords) {
		return false, nil
	}
	for k, v := range x.PAXRecords {
		if y.PAXRecords[k] != v {
			return false, nil
		}
	}
	switch x.Typeflag {
	case tar.TypeDir:
		ad, e := os.ReadDir(a)
		if e != nil {
			return false, e
		}
		bd, e := os.ReadDir(b)
		if e != nil {
			return false, e
		}
		if len(ad) != len(bd) {
			return false, nil
		}
		for i, v := range ad {
			if v.Name() != bd[i].Name() {
				return false, nil
			}
			same, e := sameLiveTree(filepath.Join(a, v.Name()), filepath.Join(b, v.Name()))
			if e != nil || !same {
				return same, e
			}
		}
		return true, nil
	case tar.TypeSymlink:
		return true, nil
	case tar.TypeReg:
		digest := func(p string) (string, error) {
			fd, e := unix.Open(p, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if e != nil {
				return "", e
			}
			f := os.NewFile(uintptr(fd), p)
			defer f.Close()
			h := sha256.New()
			_, e = io.Copy(h, f)
			return hex.EncodeToString(h.Sum(nil)), e
		}
		ax, e := digest(a)
		if e != nil {
			return false, e
		}
		bx, e := digest(b)
		return ax == bx, e
	}
	return false, errors.New("unsupported state object")
}
