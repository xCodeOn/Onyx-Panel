package engine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"github.com/xCodeOn/Onyx-Panel/next/internal/migrate"
	"github.com/xCodeOn/Onyx-Panel/next/internal/protocols"
)

// InventoryProvider supplies the observed runtime activity and network
// context for a fixture. File inventories are checked against the actual
// fixture filesystem before a typed plan is accepted.
type InventoryProvider func(context.Context) (protocols.DeploymentState, error)

var directName = regexp.MustCompile(`^onyx-user-[a-f0-9]{16}\.service$`)
var awgName = regexp.MustCompile(`^[a-f0-9]{16}\.(conf|json)$`)
var awgID = regexp.MustCompile(`^[a-f0-9]{16}$`)

func safeInventoryDir(root, rel string) (string, error) {
	dir := root
	for _, part := range strings.Split(rel, "/") {
		dir = filepath.Join(dir, part)
		fi, e := os.Lstat(dir)
		if e != nil {
			return "", e
		}
		if !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
			return "", errors.New("unsafe fixture inventory directory")
		}
	}
	return dir, nil
}
func readInventoryFile(dir, name string) (string, error) {
	p := filepath.Join(dir, name)
	fi, e := os.Lstat(p)
	if e != nil {
		return "", e
	}
	if !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
		return "", errors.New("unsafe managed artifact in inventory")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		return "", errors.New("unsafe hardlinked artifact in inventory")
	}
	b, e := os.ReadFile(p)
	if e != nil {
		return "", e
	}
	return string(b), nil
}

// InspectInventoryFiles reads only explicitly managed user units and AWG
// configuration files from a fixture root; runner supplies runtime activity.
func InspectInventoryFiles(root string) ([]string, map[string]string, error) {
	return inspectInventoryFiles(root, nil)
}
func InspectQualifiedInventoryFiles(permit *migrate.RuntimePermit) ([]string, map[string]string, error) {
	return inspectInventoryFiles("/", permit)
}
func inspectInventoryFiles(root string, permit *migrate.RuntimePermit) ([]string, map[string]string, error) {
	if root == "/" {
		if _, ok := permit.AuthorityIdentity(); !ok || !migrate.LiveExecutionAllowed() || os.Geteuid() != 0 {
			return nil, nil, errors.New("live inventory authority unavailable")
		}
	}
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, nil, errors.New("explicit fixture root required")
	}
	real, e := filepath.EvalSymlinks(root)
	if e != nil || real != root {
		return nil, nil, errors.New("unsafe fixture root")
	}
	if root != "/" {
		tmp, e := filepath.EvalSymlinks(os.TempDir())
		if e != nil {
			return nil, nil, e
		}
		rel, e := filepath.Rel(tmp, root)
		if e != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return nil, nil, errors.New("inventory restricted to private temporary fixture roots")
		}
		fi, e := os.Lstat(root)
		if e != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
			return nil, nil, errors.New("inventory fixture root must be private")
		}

	}
	units := []string{}
	awg := map[string]string{}
	sd, e := safeInventoryDir(root, "etc/systemd/system")
	if e != nil {
		return nil, nil, e
	}
	entries, e := os.ReadDir(sd)
	if e != nil {
		return nil, nil, e
	}
	for _, entry := range entries {
		if !directName.MatchString(entry.Name()) {
			continue
		}
		if _, e = readInventoryFile(sd, entry.Name()); e != nil {
			return nil, nil, e
		}
		units = append(units, entry.Name())
	}
	ad, e := safeInventoryDir(root, "etc/onyx-panel/awg")
	if e != nil {
		return nil, nil, e
	}
	entries, e = os.ReadDir(ad)
	if e != nil {
		return nil, nil, e
	}
	for _, entry := range entries {
		if !awgName.MatchString(entry.Name()) {
			continue
		}
		b, e := readInventoryFile(ad, entry.Name())
		if e != nil {
			return nil, nil, e
		}
		awg[entry.Name()] = b
	}
	sort.Strings(units)
	return units, awg, nil
}
func (f *FixtureManager) inventory(ctx context.Context) (protocols.DeploymentState, error) {
	s, e := f.config.Inventory(ctx)
	if e != nil {
		return s, errors.New("fixture runtime inventory failed")
	}
	if s.ExistingUnits == nil || s.AWGFiles == nil || s.AWGActive == nil {
		return s, errors.New("explicit managed fixture inventory required")
	}
	actual, files, e := inspectInventoryFiles(f.root, f.config.Permit)
	if e != nil {
		return s, e
	}
	if len(actual) != len(s.ExistingUnits) || len(files) != len(s.AWGFiles) {
		return s, errors.New("fixture inventory differs from actual managed files")
	}
	entries := append([]string(nil), s.ExistingUnits...)
	sort.Strings(entries)
	for i, u := range entries {
		if u != actual[i] {
			return s, errors.New("fixture unit inventory is stale")
		}
	}
	for p, b := range files {
		if value, ok := s.AWGFiles[p]; !ok || value != b {
			return s, errors.New("fixture AWG inventory is stale")
		}
	}
	for id, active := range s.AWGActive {
		if !awgID.MatchString(id) {
			return s, errors.New("invalid AWG runtime inventory identifier")
		}
		if active {
			_, a := files[id+".conf"]
			_, b := files[id+".json"]
			if !a || !b {
				return s, errors.New("active AWG interface without both managed files")
			}
		}
	}
	s.ExistingUnits = actual
	s.AWGFiles = files
	return s, nil
}
