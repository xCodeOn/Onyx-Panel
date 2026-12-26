// SPDX-License-Identifier: MIT
package ui

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// DashboardFontDirectory is a separately provisioned font component.  The
// native app never embeds or downloads the two external URW Gothic files.
const DashboardFontDirectory = "/usr/local/share/onyx-panel/fonts"

var dashboardFontPins = [...]struct {
	name   string
	digest string
	size   int64
}{
	{"dashboard-sans-normal.woff2", "43a9849d3ae4e9e76d48a3f183293bb61c4fdcee4cb3adcd2244a310df469dc8", 53512},
	{"dashboard-sans-semibold.woff2", "d54c21d9b4e267f10998803d5707e47232e61fef55a1778d47d445df4e759345", 53264},
}

// DashboardFonts is the immutable verified pair loaded before readiness. No
// mutable bytes, path override, or unverified asset constructor is exported.
type DashboardFonts struct {
	assets map[string]immutableAsset
}

func dashboardFontFile(name string) bool {
	for _, p := range dashboardFontPins {
		if name == "fonts/"+p.name {
			return true
		}
	}
	return false
}

func (f *DashboardFonts) valid() bool {
	if f == nil || len(f.assets) != len(dashboardFontPins) {
		return false
	}
	for _, p := range dashboardFontPins {
		a, ok := f.assets["fonts/"+p.name]
		if !ok || int64(len(a.raw)) != p.size || a.etagRaw != `"`+p.digest+`"` || len(a.gzip) != 0 {
			return false
		}
	}
	return true
}
func (f *DashboardFonts) get(name string) (immutableAsset, error) {
	if f == nil {
		return immutableAsset{}, errors.New("dashboard font component unavailable")
	}
	a, ok := f.assets[name]
	if !ok {
		return immutableAsset{}, errors.New("dashboard font unavailable")
	}
	return a, nil
}

func fixedFontDirectory(root string) (*os.File, uint32, error) {
	bad := errors.New("unsafe dashboard font component directory")
	if root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root || strings.ContainsAny(root, "\x00\r\n") {
		return nil, 0, bad
	}
	// The production root always requires UID 0. An explicitly isolated
	// application's root is checked against its own effective UID instead.
	owner := uint32(0)
	if root != "/" {
		owner = uint32(os.Geteuid())
		real, e := filepath.EvalSymlinks(root)
		if e != nil || real != root {
			return nil, 0, bad
		}
	}
	fd, e := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, 0, bad
	}
	check := func(fd int) bool {
		var st syscall.Stat_t
		return syscall.Fstat(fd, &st) == nil && st.Mode&syscall.S_IFMT == syscall.S_IFDIR && st.Uid == owner && st.Mode&0022 == 0
	}
	if !check(fd) {
		syscall.Close(fd)
		return nil, 0, bad
	}
	// No relative path component or environment supplied at runtime. Each
	// ancestor is independently opened without following symbolic links.
	for _, part := range strings.Split(strings.TrimPrefix(DashboardFontDirectory, "/"), "/") {
		child, e := syscall.Openat(fd, part, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		syscall.Close(fd)
		if e != nil {
			return nil, 0, bad
		}
		fd = child
		if !check(fd) {
			syscall.Close(fd)
			return nil, 0, bad
		}
	}
	return os.NewFile(uintptr(fd), "dashboard-font-dir"), owner, nil
}

// LoadDashboardFonts is pure filesystem admission: it does not fetch, write,
// generate, or silently substitute any asset. For production root="/", all
// directories and files are root-owned and non-writable by group and others.
// A separately staged isolated root uses the same fixed relative directory and
// its effective UID, keeping fixtures independent of the host's installations.
func LoadDashboardFonts(root string) (*DashboardFonts, error) {
	dir, owner, e := fixedFontDirectory(root)
	if e != nil {
		return nil, e
	}
	defer dir.Close()
	f := &DashboardFonts{assets: make(map[string]immutableAsset, len(dashboardFontPins))}
	for _, p := range dashboardFontPins {
		bad := fmt.Errorf("invalid dashboard font component: %s", p.name)
		fd, e := syscall.Openat(int(dir.Fd()), p.name, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		if e != nil {
			return nil, bad
		}
		file := os.NewFile(uintptr(fd), p.name)
		var before, after syscall.Stat_t
		valid := func(st *syscall.Stat_t) bool {
			return st.Mode&syscall.S_IFMT == syscall.S_IFREG && st.Mode&06022 == 0 && st.Uid == owner && st.Nlink == 1 && st.Size == p.size
		}
		if syscall.Fstat(fd, &before) != nil || !valid(&before) {
			file.Close()
			return nil, bad
		}
		b, readErr := io.ReadAll(io.LimitReader(file, p.size+1))
		statErr := syscall.Fstat(fd, &after)
		file.Close()
		if readErr != nil || statErr != nil || !valid(&after) || before.Dev != after.Dev || before.Ino != after.Ino || before.Mode != after.Mode || before.Ctim != after.Ctim || before.Mtim != after.Mtim || int64(len(b)) != p.size || fmt.Sprintf("%x", sha256.Sum256(b)) != p.digest {
			return nil, bad
		}
		f.assets["fonts/"+p.name] = makeAsset(b, false)
	}
	return f, nil
}
