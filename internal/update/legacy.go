package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// LegacyReport deliberately never contains domains, secret panel paths,
// usernames, key values, backup names, or secret digests.
type LegacyReport struct {
	Version             string   `json:"version,omitempty"`
	Installed           bool     `json:"installed"`
	DomainPresent       bool     `json:"domain_present"`
	PanelAddressPresent bool     `json:"panel_address_present"`
	FilesPresent        int      `json:"required_files_present"`
	FilesRequired       int      `json:"required_files_total"`
	BackupsPresent      bool     `json:"backups_present"`
	Issues              []string `json:"issues"`
	ReadyForMigration   bool     `json:"ready_for_migration"`
}

// These are the data locations used by baseline 3.1.5. Migration must not
// convert or replace them until parity is established.
var legacyRequired = []string{
	"etc/onyx-panel/version",
	"etc/systemd/system/onyx-panel.service",
	"etc/onyx-panel/primary-secret",
	"etc/onyx-panel/users.json",
	"var/lib/onyx-panel/data.json",
	"var/lib/onyx-panel/session.key",
	"etc/tproxy-server/profiles.json",
	"etc/onyx-panel-xray/config.json",
}
var legacyPreserve = []string{
	"etc/onyx-panel", "etc/tproxy-server", "etc/onyx-panel-xray", "etc/mtproxy", "etc/mita",
	"var/lib/onyx-panel", "var/lib/onyx-panel-xray", "var/lib/onyx-panel-update", "var/lib/onyx-panel-components",
	"srv/tproxy-site", "opt/onyx-panel", "opt/onyx-panel-package", "opt/MTProxy",
	"etc/caddy/Caddyfile", "etc/systemd/system/caddy.service.d/tproxy.conf",
	"etc/unbound/unbound.conf.d/onyx-adblock.conf", "etc/onyx-panel-tuic", "var/lib/onyx-panel-tuic",
	"etc/systemd/system/onyx-panel.service", "etc/systemd/system/onyx-panel-firewall.service",
	"etc/systemd/system/onyx-panel-traffic.service", "etc/systemd/system/onyx-panel-traffic.timer",
	"etc/systemd/system/onyx-panel-metrics.service", "etc/systemd/system/onyx-panel-metrics.timer",
	"etc/systemd/system/onyx-panel-sync-tls.service", "etc/systemd/system/onyx-panel-sync-tls.timer",
	"etc/systemd/system/onyx-panel-openflux.service", "etc/systemd/system/onyx-panel-web-update.service",
	"etc/systemd/system/onyx-panel-component-update.service", "etc/systemd/system/onyx-panel-awg@.service",
	"etc/systemd/system/onyx-panel-system-job.service", "etc/systemd/system/onyx-panel-system-job.timer",
	"etc/systemd/system/onyx-panel-restore-job.service", "etc/systemd/system/onyx-panel-restore-job.timer",
	"etc/systemd/system/onyx-panel-xray.service", "etc/systemd/system/tproxy-server.service",
	"etc/systemd/system/mtproxy.service", "etc/sysctl.d/90-onyx-panel-awg.conf",
	"usr/local/bin/amneziawg-go", "usr/local/bin/awg", "usr/local/bin/awg-quick", "usr/local/bin/caddy", "usr/local/bin/tproxy-server",
	"usr/local/sbin/onyx-panelctl", "usr/local/sbin/onyx-panel-user-firewall", "usr/local/sbin/onyx-panel-sync-tls",
	"usr/local/sbin/onyx-panel-awg-run", "usr/local/sbin/onyx-panel-awg-up", "usr/local/sbin/onyx-panel-awg-down",
	"usr/local/sbin/onyx-panel-update", "usr/local/sbin/onyx-panel-uninstall", "usr/local/sbin/ONYX", "usr/local/sbin/onyx",
}
var domainRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*[a-z0-9]$`)
var panelPathRE = regexp.MustCompile(`^/[a-z0-9][a-z0-9-]{2,58}[a-z0-9]$`)

func prefixCheck(prefix string) error {
	if prefix == "" || !filepath.IsAbs(prefix) || filepath.Clean(prefix) != prefix {
		return errors.New("absolute legacy prefix required")
	}
	fi, err := os.Lstat(prefix)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return errors.New("legacy prefix is not a real directory")
	}
	return nil
}
func readLegacy(prefix, p string, limit int64) ([]byte, error) {
	f, err := openRegular(prefix, p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("legacy file oversized")
	}
	return raw, nil
}
func objectJSON(raw []byte) bool {
	var out map[string]json.RawMessage
	return json.Unmarshal(raw, &out) == nil && out != nil
}

// InspectLegacy is read-only and redacts all values except a validated version.
// Missing or invalid fields are reported by fixed path; never include underlying
// parser errors (which may reveal secret JSON).
func InspectLegacy(prefix string) (LegacyReport, error) {
	r := LegacyReport{FilesRequired: len(legacyRequired), Issues: []string{}}
	if err := prefixCheck(prefix); err != nil {
		return r, err
	}
	for _, p := range legacyRequired {
		f, err := openRegular(prefix, p)
		if err != nil {
			r.Issues = append(r.Issues, "missing or unsafe "+p)
			continue
		}
		fi, err := f.Stat()
		f.Close()
		if err != nil || fi.Size() == 0 {
			r.Issues = append(r.Issues, "empty "+p)
			continue
		}
		if strings.HasSuffix(p, ".json") {
			raw, err := readLegacy(prefix, p, 128<<20)
			if err != nil || !objectJSON(raw) {
				r.Issues = append(r.Issues, "invalid JSON "+p)
				continue
			}
		}
		r.FilesPresent++
	}
	version, err := readLegacy(prefix, legacyRequired[0], 128)
	if err == nil && versionRE.MatchString(strings.TrimSpace(string(version))) {
		r.Version = strings.TrimSpace(string(version))
		r.Installed = true
	}
	if r.Version != "3.1.5" {
		r.Issues = append(r.Issues, "not the qualified 3.1.5 baseline")
	}
	if raw, err := readLegacy(prefix, legacyRequired[1], 1<<20); err == nil {
		domainCount, pathCount := 0, 0
		for _, line := range strings.Split(string(raw), "\n") {
			if v, ok := strings.CutPrefix(line, "Environment=ONYX_DOMAIN="); ok {
				domainCount++
				r.DomainPresent = domainRE.MatchString(v) && strings.Contains(v, ".")
			}
			if v, ok := strings.CutPrefix(line, "Environment=ONYX_PANEL_PATH="); ok {
				pathCount++
				r.PanelAddressPresent = panelPathRE.MatchString(v)
			}
		}
		r.DomainPresent = r.DomainPresent && domainCount == 1
		r.PanelAddressPresent = r.PanelAddressPresent && pathCount == 1
	}
	if !r.DomainPresent {
		r.Issues = append(r.Issues, "existing domain could not be validated")
	}
	if !r.PanelAddressPresent {
		r.Issues = append(r.Issues, "existing private panel route could not be validated")
	}
	if fi, err := os.Lstat(filepath.Join(prefix, "var/lib/onyx-panel/backups")); err == nil && fi.IsDir() {
		r.BackupsPresent = true
	}
	// The production migration gate intentionally remains locked until the
	// independently verified Go panel reaches complete behavioral parity.
	r.ReadyForMigration = false
	return r, nil
}

type snapshotEntry struct {
	Path      string `json:"path"`
	Size      int64  `json:"size"`
	Mode      uint32 `json:"mode"`
	SHA256    string `json:"sha256,omitempty"`
	Directory bool   `json:"directory,omitempty"`
}
type snapshotIndex struct {
	Format  int             `json:"format"`
	Entries []snapshotEntry `json:"entries"`
}

const snapshotIndexName = ".onyx-snapshot.json"

func validSnapshotPath(rel string) bool {
	if rel == "" || filepath.IsAbs(rel) || rel != filepath.Clean(rel) {
		return false
	}
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == ".." || part == "." || part == "" || strings.ContainsAny(part, "\x00\r\n\\") {
			return false
		}
	}
	return true
}
func outside(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	return err == nil && (rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func snapshotCopy(ctx context.Context, src, dst string) (snapshotEntry, error) {
	var entry snapshotEntry
	fi, err := os.Lstat(src)
	if err != nil {
		return entry, err
	}
	entry.Mode = uint32(fi.Mode().Perm())
	if fi.IsDir() {
		entry.Directory = true
		return entry, os.MkdirAll(dst, 0700)
	}
	if !fi.Mode().IsRegular() {
		return entry, errors.New("legacy snapshot contains unsupported file type")
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
		return entry, err
	}
	f, err := os.Open(src)
	if err != nil {
		return entry, err
	}
	defer f.Close()
	t, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return entry, err
	}
	defer t.Close()
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(hash, t), contextReader{ctx, f})
	if err != nil {
		return entry, err
	}
	end, err := f.Stat()
	if err != nil {
		return entry, err
	}
	if n != fi.Size() || end.Size() != fi.Size() || end.ModTime() != fi.ModTime() {
		return entry, errors.New("legacy changed during snapshot; use a quiescent copy")
	}
	entry.Size = n
	entry.SHA256 = hex.EncodeToString(hash.Sum(nil))
	if err = t.Sync(); err != nil {
		return entry, err
	}
	return entry, nil
}

// SnapshotLegacyFixture copies a quiescent sandboxed legacy tree to a new
// private directory. This is intentionally restricted to non-root fixture
// prefixes: production migration needs service quiescing and owner/mode
// restoration that cannot be presumed safe from an unverified port.
func SnapshotLegacyFixture(ctx context.Context, prefix, destination string) error {
	if err := prefixCheck(prefix); err != nil {
		return err
	}
	if prefix == "/" || !filepath.IsAbs(destination) || filepath.Clean(destination) != destination || !outside(prefix, destination) {
		return errors.New("snapshot requires isolated fixture and destination")
	}
	if _, err := os.Lstat(destination); err == nil {
		return errors.New("snapshot destination already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	par := filepath.Dir(destination)
	if fi, err := os.Lstat(par); err != nil || !fi.IsDir() {
		return errors.New("snapshot parent is not a real directory")
	}
	tmp, err := os.MkdirTemp(par, ".onyx-backup-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	index := snapshotIndex{Format: 1}
	items := append([]string{}, legacyPreserve...)
	// The baseline supports individually provisioned OpenFlux profiles and
	// AWG units. Include only corresponding actual unit files, never all
	// unrelated systemd files.
	if units, err := os.ReadDir(filepath.Join(prefix, "etc/systemd/system")); err == nil {
		for _, v := range units {
			n := v.Name()
			if (strings.HasPrefix(n, "onyx-user-") || strings.HasPrefix(n, "onyx-panel-openflux-")) && strings.HasSuffix(n, ".service") {
				items = append(items, "etc/systemd/system/"+n)
			}
		}
	}
	sort.Strings(items)
	for _, item := range items {
		src := filepath.Join(prefix, item)
		if _, err := os.Lstat(src); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		// Reject intermediate symlinks before the walk.
		p := prefix
		for _, part := range strings.Split(item, "/") {
			p = filepath.Join(p, part)
			fi, err := os.Lstat(p)
			if err != nil {
				return err
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				return errors.New("legacy snapshot contains symlink")
			}
		}
		err = filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if err = ctx.Err(); err != nil {
				return err
			}
			rel, err := filepath.Rel(prefix, path)
			if err != nil || !validSnapshotPath(rel) {
				return errors.New("invalid snapshot path")
			}
			entry, err := snapshotCopy(ctx, path, filepath.Join(tmp, "state", rel))
			if err != nil {
				return err
			}
			entry.Path = rel
			index.Entries = append(index.Entries, entry)
			return nil
		})
		if err != nil {
			return err
		}
	}
	if len(index.Entries) == 0 {
		return errors.New("empty legacy snapshot")
	}
	raw, err := json.Marshal(index)
	if err != nil {
		return err
	}
	if err = atomicWrite(filepath.Join(tmp, snapshotIndexName), raw, 0600); err != nil {
		return err
	}
	if err = verifySnapshot(ctx, tmp, index); err != nil {
		return err
	}
	if err = os.Rename(tmp, destination); err != nil {
		return err
	}
	return syncDir(par)
}
func loadSnapshot(path string) (snapshotIndex, error) {
	var index snapshotIndex
	if fi, err := os.Lstat(path); err != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return index, errors.New("private snapshot directory required")
	}
	raw, err := readLimitedFile(filepath.Join(path, snapshotIndexName), 16<<20)
	if err != nil {
		return index, err
	}
	if err = decodeStrict(raw, &index); err != nil {
		return index, err
	}
	if index.Format != 1 || len(index.Entries) == 0 {
		return index, errors.New("invalid snapshot index")
	}
	return index, nil
}
func verifySnapshot(ctx context.Context, root string, index snapshotIndex) error {
	base, err := os.Lstat(filepath.Join(root, "state"))
	if err != nil || !base.IsDir() {
		return errors.New("invalid snapshot state directory")
	}
	seen := map[string]bool{}
	for _, a := range index.Entries {
		if !validSnapshotPath(a.Path) || seen[a.Path] || a.Mode > 0777 {
			return errors.New("invalid snapshot entry")
		}
		seen[a.Path] = true
		src := filepath.Join(root, "state", a.Path)
		// Never traverse symlinks in a tampered snapshot.
		p := filepath.Join(root, "state")
		for _, part := range strings.Split(a.Path, "/") {
			p = filepath.Join(p, part)
			fi, err := os.Lstat(p)
			if err != nil {
				return err
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				return errors.New("snapshot symlink")
			}
		}
		fi, err := os.Lstat(src)
		if err != nil {
			return err
		}
		if a.Directory {
			if !fi.IsDir() {
				return errors.New("snapshot directory mismatch")
			}
			continue
		}
		if !fi.Mode().IsRegular() || fi.Size() != a.Size || !validHash(a.SHA256) {
			return errors.New("invalid snapshot file")
		}
		f, err := os.Open(src)
		if err != nil {
			return err
		}
		hash := sha256.New()
		_, err = io.Copy(hash, contextReader{ctx, f})
		f.Close()
		if err != nil {
			return err
		}
		if hex.EncodeToString(hash.Sum(nil)) != a.SHA256 {
			return errors.New("snapshot hash mismatch")
		}
	}
	return nil
}

// RestoreLegacyFixture restores a verified private snapshot into an entirely
// new sandbox tree. It never writes over a real installation. It validates
// every file before copying, then publishes the finished fixture atomically.
func RestoreLegacyFixture(ctx context.Context, backup, destination string) error {
	if backup == "/" || destination == "/" || !filepath.IsAbs(backup) || !filepath.IsAbs(destination) || filepath.Clean(backup) != backup || filepath.Clean(destination) != destination || !outside(backup, destination) {
		return errors.New("isolated absolute fixture paths required")
	}
	if _, err := os.Lstat(destination); err == nil {
		return errors.New("restore destination exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	index, err := loadSnapshot(backup)
	if err != nil {
		return err
	}
	if err = verifySnapshot(ctx, backup, index); err != nil {
		return err
	}
	par := filepath.Dir(destination)
	tmp, err := os.MkdirTemp(par, ".onyx-restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	for _, a := range index.Entries {
		dst := filepath.Join(tmp, a.Path)
		src := filepath.Join(backup, "state", a.Path)
		entry, err := snapshotCopy(ctx, src, dst)
		if err != nil {
			return err
		}
		if a.Directory != entry.Directory || a.Size != entry.Size || a.SHA256 != entry.SHA256 {
			return fmt.Errorf("snapshot changed during restore")
		}
		if !a.Directory {
			if err = os.Chmod(dst, os.FileMode(a.Mode)); err != nil {
				return err
			}
		}
	}
	for i := len(index.Entries) - 1; i >= 0; i-- {
		a := index.Entries[i]
		if a.Directory {
			if err = os.Chmod(filepath.Join(tmp, a.Path), os.FileMode(a.Mode)); err != nil {
				return err
			}
		}
	}
	if err = os.Rename(tmp, destination); err != nil {
		return err
	}
	return syncDir(par)
}

// LegacyPreservationRoots returns the frozen fixed paths for a separately
// authorized migration backup. Callers must still validate path ownership,
// links and metadata and must not broaden them to unrelated host directories.
func LegacyPreservationRoots() []string { return append([]string(nil), legacyPreserve...) }
